//! Constant-size Ristretto255 Sphinx 2-to-4-hop onion ingress routing (`veylith-crypto::onion`).
//!
//! Every onion packet stays an exact `ONION_PACKET_BYTES` bytes at every relay hop with
//! multiplicative ephemeral key blinding and Encrypt-then-MAC (keyed BLAKE3) authentication so
//! entry nodes cannot read destination payloads or link inbound and outbound packets.

use std::fmt;

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::pq_kem::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HYBRID_KEM_CIPHERTEXT_LEN,
};
use crate::pq_sig::{MlDsa65Keypair, MlDsa65PublicKey};
use crate::{
    hash32, hash_to_scalar, hedged_nonzero_scalar, is_valid_non_identity_point, DeterministicRng,
};

/// Classical Ristretto255 Sphinx wire version (`v1`).
pub const ONION_VERSION: u8 = 1;
/// Hybrid post-quantum (`Ristretto255 + X25519 + ML-KEM-768`) Sphinx wire version (`v2`).
pub const ONION_VERSION_PQ: u8 = 2;
/// Maximum number of onion hops (entry -> relays -> exit).
pub const MAX_ONION_HOPS: usize = 4;
/// Fixed per-hop routing slot size (`[kind:1][addr_len:1][addr:94][next_mac:32]`).
pub const HOP_SLOT_BYTES: usize = 128;
/// Maximum UTF-8 byte length of an intermediate `next_addr`.
pub const MAX_HOP_ADDR_BYTES: usize = 94;
/// Fixed encrypted routing header block size (`4 * 128 = 512` bytes).
pub const ONION_ROUTING_BYTES: usize = MAX_ONION_HOPS * HOP_SLOT_BYTES;
/// Fixed Sphinx-encrypted downstream KEM ciphertext slots (`3 * 1,120 = 3,360` bytes).
pub const ONION_PQ_KEM_SLOTS_BYTES: usize = (MAX_ONION_HOPS - 1) * HYBRID_KEM_CIPHERTEXT_LEN;
/// Fixed padded encrypted payload block size (`32_768` bytes, carrying `[u32::le len][body][pad]`).
pub const ONION_PAYLOAD_BYTES: usize = 32_768;
/// Maximum plaintext payload length inside an onion packet (`32_764` bytes).
pub const MAX_ONION_PAYLOAD_LEN: usize = ONION_PAYLOAD_BYTES - 4;
/// Exact constant wire size of every serialized `OnionPacket` (`33_345` bytes).
pub const ONION_PACKET_BYTES: usize = 1 + 32 + 32 + ONION_ROUTING_BYTES + ONION_PAYLOAD_BYTES;
/// Exact constant wire size of every serialized v2 hybrid PQ `OnionPacket` (`37,825` bytes).
pub const ONION_PACKET_V2_PQ_BYTES: usize = 1
    + 32
    + 32
    + HYBRID_KEM_CIPHERTEXT_LEN
    + ONION_ROUTING_BYTES
    + ONION_PQ_KEM_SLOTS_BYTES
    + ONION_PAYLOAD_BYTES;

/// Errors returned during Sphinx onion packet construction, decoding, or hop peeling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnionError {
    InvalidHopCount,
    InvalidPublicKey,
    InvalidNextAddr,
    PayloadTooLarge,
    InvalidPacketSize,
    UnsupportedVersion,
    MacMismatch,
    InvalidHopFormat,
}

impl fmt::Display for OnionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidHopCount => "onion route must contain 1..=4 hops",
            Self::InvalidPublicKey => "onion hop public key is invalid or identity",
            Self::InvalidNextAddr => "invalid onion next_addr configuration",
            Self::PayloadTooLarge => "onion payload exceeds maximum capacity",
            Self::InvalidPacketSize => "onion packet size does not match constant wire length",
            Self::UnsupportedVersion => "unsupported onion packet version",
            Self::MacMismatch => "onion packet MAC authentication failed",
            Self::InvalidHopFormat => "malformed decrypted onion hop slot or payload length",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for OnionError {}

/// Static node identity keypair for peeling classical and hybrid PQ Sphinx onion hops.
///
/// Both the classical Ristretto255 scalar and the FIPS 203 `ML-KEM-768` decapsulation key are
/// derived via one-way domain-separated BLAKE3 from an independent 32-byte `master_seed` that is
/// never exposed as an elliptic-curve public key. Solving ECDLP on `public` therefore reveals
/// nothing about `master_seed` or `kem`. All secret fields are zeroized on drop.
#[derive(Clone)]
pub struct OnionKeypair {
    master_seed: [u8; 32],
    secret: Scalar,
    public: [u8; 32],
    kem: HybridKemKeypair,
    peer_mldsa: MlDsa65Keypair,
}

impl Drop for OnionKeypair {
    fn drop(&mut self) {
        self.master_seed.zeroize();
        self.secret.zeroize();
    }
}

fn derive_onion_material_from_master_seed(
    master_seed: &[u8; 32],
) -> (Scalar, [u8; 32], HybridKemKeypair, MlDsa65Keypair) {
    let mut counter = 0u32;
    let secret = loop {
        let ctr_bytes = counter.to_le_bytes();
        let candidate = hash_to_scalar(
            b"veylith.onion.ristretto_sk.v2",
            &[master_seed.as_slice(), &ctr_bytes],
        );
        if candidate != Scalar::ZERO {
            break candidate;
        }
        counter = counter.wrapping_add(1);
    };
    let public = RistrettoPoint::mul_base(&secret).compress().to_bytes();
    let mut h = blake3::Hasher::new_derive_key("veylith.onion.kem_seed.v2");
    h.update(master_seed);
    let kem_seed = Zeroizing::new(*h.finalize().as_bytes());
    let kem = HybridKemKeypair::from_seed_infallible(&kem_seed);

    let mut dsa_ctr = 0u32;
    let peer_mldsa = loop {
        let mut dh = blake3::Hasher::new_derive_key("veylith.p2p.peer_mldsa65.v4");
        dh.update(master_seed);
        if dsa_ctr > 0 {
            dh.update(&dsa_ctr.to_le_bytes());
        }
        let dsa_seed = Zeroizing::new(*dh.finalize().as_bytes());
        if let Ok(kp) = MlDsa65Keypair::from_seed(&dsa_seed) {
            break kp;
        }
        dsa_ctr = dsa_ctr.wrapping_add(1);
    };

    (secret, public, kem, peer_mldsa)
}

/// Computes the 32-byte post-quantum v4 peer identity pin binding both classical and `ML-DSA-65`
/// static peer identities (`BLAKE3(classical_pk || mldsa_pk_commitment)`).
#[must_use]
pub fn compute_peer_v4_pin(classical_pk: &[u8; 32], mldsa_pk_commitment: &[u8; 32]) -> [u8; 32] {
    hash32(
        b"veylith.p2p.peer_pin.v4",
        &[classical_pk, mldsa_pk_commitment],
    )
}

impl OnionKeypair {
    /// Generates a fresh Ristretto255 + hybrid ML-KEM-768 + ML-DSA-65 peer identity keypair.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut master_seed = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut *master_seed);
            if *master_seed != [0u8; 32] {
                break;
            }
        }
        let (secret, public, kem, peer_mldsa) =
            derive_onion_material_from_master_seed(&master_seed);
        Self {
            master_seed: *master_seed,
            secret,
            public,
            kem,
            peer_mldsa,
        }
    }

    /// Derives a deterministic test/validator onion identity keypair from a seed.
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = DeterministicRng::from_seed(seed);
        Self::generate(&mut rng)
    }

    /// Returns the 32-byte compressed Ristretto255 public key.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// Returns this node's paired post-quantum `X25519 + ML-KEM-768` public key (`1,216` bytes).
    pub fn kem_public(&self) -> HybridKemPublicKey {
        self.kem.public_key()
    }

    /// Returns a reference to this node's paired post-quantum `HybridKemKeypair`.
    pub fn kem_keypair(&self) -> &HybridKemKeypair {
        &self.kem
    }

    /// Returns a reference to this node's paired FIPS 204 `ML-DSA-65` peer authentication keypair.
    pub fn peer_mldsa_keypair(&self) -> &MlDsa65Keypair {
        &self.peer_mldsa
    }

    /// Returns this node's FIPS 204 `ML-DSA-65` peer authentication public key (`1,952` bytes).
    pub fn peer_mldsa_public(&self) -> MlDsa65PublicKey {
        self.peer_mldsa.public_key()
    }

    /// Returns the 32-byte BLAKE3 commitment to this node's `ML-DSA-65` peer authentication key.
    pub fn peer_mldsa_pk_commitment(&self) -> [u8; 32] {
        self.peer_mldsa.public_key().pk_commitment()
    }

    /// Returns the 32-byte v4 post-quantum peer identity pin (`BLAKE3(classical_pk || mldsa_pk_commitment)`).
    pub fn peer_v4_pin(&self) -> [u8; 32] {
        compute_peer_v4_pin(&self.public, &self.peer_mldsa_pk_commitment())
    }

    /// Exports the independent 32-byte master seed wrapped in `Zeroizing`.
    pub fn to_master_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.master_seed)
    }

    /// Reconstructs an `OnionKeypair` (Ristretto255, `HybridKemKeypair`, and `MlDsa65Keypair`)
    /// from a non-zero 32-byte master seed.
    pub fn from_master_seed(master_seed: &[u8; 32]) -> Result<Self, OnionError> {
        if *master_seed == [0u8; 32] {
            return Err(OnionError::InvalidPublicKey);
        }
        let (secret, public, kem, peer_mldsa) = derive_onion_material_from_master_seed(master_seed);
        Ok(Self {
            master_seed: *master_seed,
            secret,
            public,
            kem,
            peer_mldsa,
        })
    }

    /// Computes raw ECDH shared secret with a peer point (already verified non-identity).
    pub fn ecdh_shared(&self, peer_point: &RistrettoPoint) -> [u8; 32] {
        (self.secret * peer_point).compress().to_bytes()
    }

    /// Signs `message` under `domain` with hedged-nonce Ristretto255 Schnorr using this identity scalar.
    pub fn sign_schnorr(
        &self,
        rng: &mut impl CryptoRngCore,
        domain: &[u8],
        message: &[u8],
    ) -> ([u8; 32], [u8; 32]) {
        let k = hedged_nonzero_scalar(
            rng,
            b"veylith.schnorr.nonce.v1",
            &self.secret,
            &[domain, &self.public, message],
        );
        let r_bytes = RistrettoPoint::mul_base(&k).compress().to_bytes();
        let c = hash_to_scalar(domain, &[&self.public, &r_bytes, message]);
        let s = (*k) + c * self.secret;
        (r_bytes, s.to_bytes())
    }
}

/// Verifies a domain-separated Ristretto255 Schnorr signature authored by `OnionKeypair::sign_schnorr`.
pub fn verify_schnorr(
    pubkey: &[u8; 32],
    domain: &[u8],
    message: &[u8],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    let Some(pk_pt) = CompressedRistretto(*pubkey).decompress() else {
        return false;
    };
    if pk_pt == RistrettoPoint::default() {
        return false;
    }
    let Some(r_pt) = CompressedRistretto(*r_bytes).decompress() else {
        return false;
    };
    if r_pt == RistrettoPoint::default() {
        return false;
    }
    let Some(s) = Scalar::from_canonical_bytes(*s_bytes).into_option() else {
        return false;
    };
    let c = hash_to_scalar(domain, &[pubkey, r_bytes, message]);
    RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c), &pk_pt, &s) == r_pt
}

/// Single hop descriptor passed to `build_onion_packet` (classical v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionHop {
    /// Hop's 32-byte Ristretto255 onion public key.
    pub node_pubkey: [u8; 32],
    /// `Some(addr)` for intermediate relays, `None` for the final exit node.
    pub next_addr: Option<String>,
}

/// Single hop descriptor passed to `build_pq_onion_packet` (hybrid PQ v2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOnionHop {
    /// Hop's 32-byte Ristretto255 onion public key.
    pub node_pubkey: [u8; 32],
    /// Hop's 1,216-byte `X25519 + ML-KEM-768` public key.
    pub kem_pubkey: HybridKemPublicKey,
    /// `Some(addr)` for intermediate relays, `None` for the final exit node.
    pub next_addr: Option<String>,
}

/// Constant-size serialized Sphinx onion packet (`ONION_PACKET_BYTES` for v1, `ONION_PACKET_V2_PQ_BYTES` for v2 PQ).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionPacket {
    pub version: u8,
    pub ephem_pk: [u8; 32],
    pub mac: [u8; 32],
    pub kem_ct: Option<HybridKemCiphertext>,
    pub routing_info: [u8; ONION_ROUTING_BYTES],
    pub kem_slots: Vec<u8>,
    pub payload: Vec<u8>,
}

impl OnionPacket {
    /// Encodes this packet into exact canonical wire bytes (`33,345` B for v1, `37,825` B for v2 PQ).
    pub fn encode_bytes(&self) -> Result<Vec<u8>, OnionError> {
        if self.payload.len() != ONION_PAYLOAD_BYTES {
            return Err(OnionError::InvalidPacketSize);
        }
        match self.version {
            ONION_VERSION => {
                if self.kem_ct.is_some() || !self.kem_slots.is_empty() {
                    return Err(OnionError::InvalidPacketSize);
                }
                let mut out = Vec::with_capacity(ONION_PACKET_BYTES);
                out.push(self.version);
                out.extend_from_slice(&self.ephem_pk);
                out.extend_from_slice(&self.mac);
                out.extend_from_slice(&self.routing_info);
                out.extend_from_slice(&self.payload);
                Ok(out)
            }
            ONION_VERSION_PQ => {
                let Some(ref kem_ct) = self.kem_ct else {
                    return Err(OnionError::InvalidPacketSize);
                };
                if self.kem_slots.len() != ONION_PQ_KEM_SLOTS_BYTES {
                    return Err(OnionError::InvalidPacketSize);
                }
                let mut out = Vec::with_capacity(ONION_PACKET_V2_PQ_BYTES);
                out.push(self.version);
                out.extend_from_slice(&self.ephem_pk);
                out.extend_from_slice(&self.mac);
                out.extend_from_slice(&kem_ct.to_byte_array());
                out.extend_from_slice(&self.routing_info);
                out.extend_from_slice(&self.kem_slots);
                out.extend_from_slice(&self.payload);
                Ok(out)
            }
            _ => Err(OnionError::UnsupportedVersion),
        }
    }

    /// Decodes constant-size `OnionPacket` bytes, enforcing exact packet length, version, and canonical KEM encoding.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, OnionError> {
        Self::decode_bytes_with_policy(bytes, false)
    }

    /// Decodes constant-size `OnionPacket` bytes, rejecting classical v1 packets at byte 0 when `pq_only` is true.
    pub fn decode_bytes_with_policy(bytes: &[u8], pq_only: bool) -> Result<Self, OnionError> {
        let Some(&version) = bytes.first() else {
            return Err(OnionError::InvalidPacketSize);
        };
        if pq_only && version != ONION_VERSION_PQ {
            return Err(OnionError::UnsupportedVersion);
        }
        match version {
            ONION_VERSION => {
                if bytes.len() != ONION_PACKET_BYTES {
                    return Err(OnionError::InvalidPacketSize);
                }
                let mut ephem_pk = [0u8; 32];
                ephem_pk.copy_from_slice(&bytes[1..33]);
                if !is_valid_non_identity_point(&ephem_pk) {
                    return Err(OnionError::InvalidPublicKey);
                }
                let mut mac = [0u8; 32];
                mac.copy_from_slice(&bytes[33..65]);
                let mut routing_info = [0u8; ONION_ROUTING_BYTES];
                routing_info.copy_from_slice(&bytes[65..65 + ONION_ROUTING_BYTES]);
                let payload = bytes[65 + ONION_ROUTING_BYTES..].to_vec();
                Ok(Self {
                    version,
                    ephem_pk,
                    mac,
                    kem_ct: None,
                    routing_info,
                    kem_slots: Vec::new(),
                    payload,
                })
            }
            ONION_VERSION_PQ => {
                if bytes.len() != ONION_PACKET_V2_PQ_BYTES {
                    return Err(OnionError::InvalidPacketSize);
                }
                let mut ephem_pk = [0u8; 32];
                ephem_pk.copy_from_slice(&bytes[1..33]);
                if !is_valid_non_identity_point(&ephem_pk) {
                    return Err(OnionError::InvalidPublicKey);
                }
                let mut mac = [0u8; 32];
                mac.copy_from_slice(&bytes[33..65]);
                let ct_end = 65 + HYBRID_KEM_CIPHERTEXT_LEN;
                let kem_ct = HybridKemCiphertext::from_bytes(&bytes[65..ct_end])
                    .map_err(|_| OnionError::InvalidPublicKey)?;
                let route_end = ct_end + ONION_ROUTING_BYTES;
                let mut routing_info = [0u8; ONION_ROUTING_BYTES];
                routing_info.copy_from_slice(&bytes[ct_end..route_end]);
                let kem_slots_end = route_end + ONION_PQ_KEM_SLOTS_BYTES;
                let kem_slots = bytes[route_end..kem_slots_end].to_vec();
                let payload = bytes[kem_slots_end..].to_vec();
                Ok(Self {
                    version,
                    ephem_pk,
                    mac,
                    kem_ct: Some(kem_ct),
                    routing_info,
                    kem_slots,
                    payload,
                })
            }
            _ => Err(OnionError::UnsupportedVersion),
        }
    }
}

impl Serialize for OnionPacket {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.encode_bytes().map_err(serde::ser::Error::custom)?;
        bytes.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OnionPacket {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedOnionVisitor;
        impl<'de> serde::de::Visitor<'de> for FixedOnionVisitor {
            type Value = OnionPacket;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a canonical {ONION_PACKET_BYTES}-byte v1 or {ONION_PACKET_V2_PQ_BYTES}-byte v2 PQ OnionPacket"
                )
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() != ONION_PACKET_BYTES && v.len() != ONION_PACKET_V2_PQ_BYTES {
                    return Err(E::invalid_length(v.len(), &self));
                }
                OnionPacket::decode_bytes(v).map_err(E::custom)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let cap = seq
                    .size_hint()
                    .unwrap_or(ONION_PACKET_BYTES)
                    .min(ONION_PACKET_V2_PQ_BYTES);
                let mut bytes = Vec::with_capacity(cap);
                while let Some(b) = seq.next_element::<u8>()? {
                    if bytes.len() >= ONION_PACKET_V2_PQ_BYTES {
                        return Err(serde::de::Error::invalid_length(bytes.len() + 1, &self));
                    }
                    bytes.push(b);
                }
                if bytes.len() != ONION_PACKET_BYTES && bytes.len() != ONION_PACKET_V2_PQ_BYTES {
                    return Err(serde::de::Error::invalid_length(bytes.len(), &self));
                }
                OnionPacket::decode_bytes(&bytes).map_err(serde::de::Error::custom)
            }
        }
        deserializer.deserialize_seq(FixedOnionVisitor)
    }
}

/// Outcome of peeling one hop from an `OnionPacket`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnionPeelResult {
    Forward {
        next_addr: String,
        packet: Box<OnionPacket>,
        replay_tag: [u8; 32],
    },
    Exit {
        payload: Vec<u8>,
        replay_tag: [u8; 32],
    },
}

struct HopKeys {
    routing_key: [u8; 32],
    payload_key: [u8; 32],
    mac_key: [u8; 32],
    blind: Scalar,
    replay_tag: [u8; 32],
}

impl Drop for HopKeys {
    fn drop(&mut self) {
        self.routing_key.zeroize();
        self.payload_key.zeroize();
        self.mac_key.zeroize();
        self.blind.zeroize();
    }
}

struct HopKeysPq {
    routing_key: [u8; 32],
    kem_slot_key: [u8; 32],
    payload_key: [u8; 32],
    mac_key: [u8; 32],
    blind: Scalar,
    replay_tag: [u8; 32],
}

impl Drop for HopKeysPq {
    fn drop(&mut self) {
        self.routing_key.zeroize();
        self.kem_slot_key.zeroize();
        self.payload_key.zeroize();
        self.mac_key.zeroize();
        self.blind.zeroize();
    }
}

fn derive_hop_keys_pq(
    ephem_pk: &[u8; 32],
    classic_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    kem_ct: &HybridKemCiphertext,
) -> HopKeysPq {
    let mut h = blake3::Hasher::new_derive_key("veylith.onion.hop_kdf.pq.v2");
    h.update(ephem_pk);
    h.update(classic_shared);
    h.update(kem_shared);
    h.update(&kem_ct.to_byte_array());
    let mut block = Zeroizing::new([0u8; 224]);
    h.finalize_xof().fill(&mut block[..]);

    let mut routing_key = [0u8; 32];
    let mut kem_slot_key = [0u8; 32];
    let mut payload_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut blind_wide = Zeroizing::new([0u8; 64]);
    let mut replay_tag = [0u8; 32];

    routing_key.copy_from_slice(&block[0..32]);
    kem_slot_key.copy_from_slice(&block[32..64]);
    payload_key.copy_from_slice(&block[64..96]);
    mac_key.copy_from_slice(&block[96..128]);
    blind_wide.copy_from_slice(&block[128..192]);
    replay_tag.copy_from_slice(&block[192..224]);

    let mut blind = Scalar::from_bytes_mod_order_wide(&blind_wide);
    if blind == Scalar::ZERO {
        blind = Scalar::ONE;
    }
    HopKeysPq {
        routing_key,
        kem_slot_key,
        payload_key,
        mac_key,
        blind,
        replay_tag,
    }
}

fn compute_onion_mac_pq(
    mac_key: &[u8; 32],
    version: u8,
    ephem_pk: &[u8; 32],
    kem_ct: &HybridKemCiphertext,
    routing: &[u8; ONION_ROUTING_BYTES],
    kem_slots: &[u8],
    payload: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mac_key);
    h.update(b"veylith.onion.mac.pq.v2");
    h.update(&[version]);
    h.update(ephem_pk);
    h.update(&kem_ct.to_byte_array());
    h.update(routing);
    h.update(kem_slots);
    h.update(payload);
    *h.finalize().as_bytes()
}

fn derive_hop_keys(ephem_pk: &[u8; 32], shared: &[u8; 32]) -> HopKeys {
    let mut h = blake3::Hasher::new_derive_key("veylith.onion.hop_kdf.v1");
    h.update(ephem_pk);
    h.update(shared);
    let mut block = Zeroizing::new([0u8; 192]);
    h.finalize_xof().fill(&mut block[..]);

    let mut routing_key = [0u8; 32];
    let mut payload_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    let mut blind_wide = Zeroizing::new([0u8; 64]);
    let mut replay_tag = [0u8; 32];

    routing_key.copy_from_slice(&block[0..32]);
    payload_key.copy_from_slice(&block[32..64]);
    mac_key.copy_from_slice(&block[64..96]);
    blind_wide.copy_from_slice(&block[96..160]);
    replay_tag.copy_from_slice(&block[160..192]);

    let mut blind = Scalar::from_bytes_mod_order_wide(&blind_wide);
    if blind == Scalar::ZERO {
        blind = Scalar::ONE;
    }
    HopKeys {
        routing_key,
        payload_key,
        mac_key,
        blind,
        replay_tag,
    }
}

fn stream_xor(key: &[u8; 32], domain: &[u8], data: &mut [u8]) {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(domain);
    let mut xof = h.finalize_xof();
    let mut pad = Zeroizing::new([0u8; 1024]);
    for chunk in data.chunks_mut(1024) {
        let len = chunk.len();
        xof.fill(&mut pad[..len]);
        for (b, k) in chunk.iter_mut().zip(pad[..len].iter()) {
            *b ^= *k;
        }
    }
}

fn stream_bytes(key: &[u8; 32], domain: &[u8], out: &mut [u8]) {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(domain);
    h.finalize_xof().fill(out);
}

fn compute_onion_mac(
    mac_key: &[u8; 32],
    version: u8,
    ephem_pk: &[u8; 32],
    routing: &[u8; ONION_ROUTING_BYTES],
    payload: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(mac_key);
    h.update(b"veylith.onion.mac.v2");
    h.update(&[version]);
    h.update(ephem_pk);
    h.update(routing);
    h.update(payload);
    *h.finalize().as_bytes()
}

/// Constructs a constant-size encrypted Sphinx onion packet across `hops` (`1..=4` hops).
pub fn build_onion_packet(
    rng: &mut impl CryptoRngCore,
    hops: &[OnionHop],
    raw_payload: &[u8],
) -> Result<OnionPacket, OnionError> {
    if hops.is_empty() || hops.len() > MAX_ONION_HOPS {
        return Err(OnionError::InvalidHopCount);
    }
    if raw_payload.len() > MAX_ONION_PAYLOAD_LEN {
        return Err(OnionError::PayloadTooLarge);
    }

    let mut hop_pts = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.iter().enumerate() {
        let Some(pt) = CompressedRistretto(hop.node_pubkey)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&hop.node_pubkey))
        else {
            return Err(OnionError::InvalidPublicKey);
        };
        let is_last = idx + 1 == hops.len();
        match (is_last, &hop.next_addr) {
            (true, Some(_)) | (false, None) => return Err(OnionError::InvalidNextAddr),
            (false, Some(addr)) => {
                if addr.is_empty()
                    || addr.len() > MAX_HOP_ADDR_BYTES
                    || addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
                {
                    return Err(OnionError::InvalidNextAddr);
                }
            }
            (true, None) => {}
        }
        hop_pts.push(pt);
    }

    let mut alpha = Zeroizing::new(crate::random_nonzero_scalar(rng));
    let mut hop_ephems = Vec::with_capacity(hops.len());
    let mut hop_keys = Vec::with_capacity(hops.len());
    for pt in &hop_pts {
        let ephem_pt = *alpha * curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
        let ephem_pk = ephem_pt.compress().to_bytes();
        let shared = Zeroizing::new((*alpha * *pt).compress().to_bytes());
        let keys = derive_hop_keys(&ephem_pk, &shared);
        *alpha *= keys.blind;
        hop_ephems.push(ephem_pk);
        hop_keys.push(keys);
    }

    // Build Sphinx routing filler so tail shifting stays authenticated at all hops.
    let k = hops.len();
    let mut filler = Zeroizing::new(Vec::<u8>::new());
    let mut stream_buf = Zeroizing::new(vec![0u8; ONION_ROUTING_BYTES + HOP_SLOT_BYTES]);
    for (i, keys) in hop_keys.iter().enumerate().take(k.saturating_sub(1)) {
        stream_bytes(
            &keys.routing_key,
            b"veylith.onion.route.v1",
            &mut stream_buf,
        );
        let prev_len = i * HOP_SLOT_BYTES;
        filler.resize((i + 1) * HOP_SLOT_BYTES, 0);
        let tail_start = ONION_ROUTING_BYTES - prev_len;
        for (dst, src) in filler
            .iter_mut()
            .zip(stream_buf[tail_start..ONION_ROUTING_BYTES + HOP_SLOT_BYTES].iter())
        {
            *dst ^= *src;
        }
    }

    // Encode fixed-size payload `[u32::le len][raw_payload][random padding]`.
    let mut cur_payload = vec![0u8; ONION_PAYLOAD_BYTES];
    rng.fill_bytes(&mut cur_payload);
    cur_payload[0..4].copy_from_slice(&(raw_payload.len() as u32).to_le_bytes());
    cur_payload[4..4 + raw_payload.len()].copy_from_slice(raw_payload);

    let mut cur_routing = Zeroizing::new([0u8; ONION_ROUTING_BYTES]);
    rng.fill_bytes(&mut cur_routing[..]);
    let mut cur_mac = [0u8; 32];

    for i in (0..k).rev() {
        stream_xor(
            &hop_keys[i].payload_key,
            b"veylith.onion.payload.v1",
            &mut cur_payload,
        );

        let mut slot = Zeroizing::new([0u8; HOP_SLOT_BYTES]);
        if i + 1 < k {
            slot[0] = 1;
            let addr_bytes = hops[i].next_addr.as_deref().unwrap_or("").as_bytes();
            slot[1] = addr_bytes.len() as u8;
            slot[2..2 + addr_bytes.len()].copy_from_slice(addr_bytes);
            slot[2 + MAX_HOP_ADDR_BYTES..2 + MAX_HOP_ADDR_BYTES + 32].copy_from_slice(&cur_mac);
        }

        cur_routing.copy_within(0..ONION_ROUTING_BYTES - HOP_SLOT_BYTES, HOP_SLOT_BYTES);
        cur_routing[0..HOP_SLOT_BYTES].copy_from_slice(&slot[..]);
        stream_bytes(
            &hop_keys[i].routing_key,
            b"veylith.onion.route.v1",
            &mut stream_buf,
        );
        for (dst, src) in cur_routing
            .iter_mut()
            .zip(stream_buf[..ONION_ROUTING_BYTES].iter())
        {
            *dst ^= *src;
        }

        if i + 1 == k && !filler.is_empty() {
            let f_start = ONION_ROUTING_BYTES - filler.len();
            cur_routing[f_start..].copy_from_slice(&filler);
        }

        cur_mac = compute_onion_mac(
            &hop_keys[i].mac_key,
            ONION_VERSION,
            &hop_ephems[i],
            &cur_routing,
            &cur_payload,
        );
    }

    Ok(OnionPacket {
        version: ONION_VERSION,
        ephem_pk: hop_ephems[0],
        mac: cur_mac,
        kem_ct: None,
        routing_info: *cur_routing,
        kem_slots: Vec::new(),
        payload: cur_payload,
    })
}

/// Constructs a constant-size hybrid post-quantum (`Ristretto255 + X25519 + ML-KEM-768`) Sphinx
/// onion packet across `1..=4` hops (`ONION_PACKET_V2_PQ_BYTES = 37,825` bytes at every hop).
pub fn build_pq_onion_packet(
    rng: &mut impl CryptoRngCore,
    hops: &[PqOnionHop],
    raw_payload: &[u8],
) -> Result<OnionPacket, OnionError> {
    if hops.is_empty() || hops.len() > MAX_ONION_HOPS {
        return Err(OnionError::InvalidHopCount);
    }
    if raw_payload.len() > MAX_ONION_PAYLOAD_LEN {
        return Err(OnionError::PayloadTooLarge);
    }

    let mut hop_pts = Vec::with_capacity(hops.len());
    for (idx, hop) in hops.iter().enumerate() {
        let Some(pt) = CompressedRistretto(hop.node_pubkey)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&hop.node_pubkey))
        else {
            return Err(OnionError::InvalidPublicKey);
        };
        let is_last = idx + 1 == hops.len();
        match (is_last, &hop.next_addr) {
            (true, Some(_)) | (false, None) => return Err(OnionError::InvalidNextAddr),
            (false, Some(addr)) => {
                if addr.is_empty()
                    || addr.len() > MAX_HOP_ADDR_BYTES
                    || addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
                {
                    return Err(OnionError::InvalidNextAddr);
                }
            }
            (true, None) => {}
        }
        hop_pts.push(pt);
    }

    let k = hops.len();
    let mut alpha = Zeroizing::new(crate::random_nonzero_scalar(rng));
    let mut hop_ephems = Vec::with_capacity(k);
    let mut hop_kem_cts = Vec::with_capacity(k);
    let mut hop_keys = Vec::with_capacity(k);
    for (pt, hop) in hop_pts.iter().zip(hops.iter()) {
        let ephem_pt = *alpha * curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
        let ephem_pk = ephem_pt.compress().to_bytes();
        let classic_shared = Zeroizing::new((*alpha * *pt).compress().to_bytes());
        let (kem_ss, kem_ct) = hop
            .kem_pubkey
            .encapsulate(rng)
            .map_err(|_| OnionError::InvalidPublicKey)?;
        let keys = derive_hop_keys_pq(&ephem_pk, &classic_shared, &kem_ss, &kem_ct);
        *alpha *= keys.blind;
        hop_ephems.push(ephem_pk);
        hop_kem_cts.push(kem_ct);
        hop_keys.push(keys);
    }

    // Build Sphinx routing filler and downstream KEM-ciphertext slot filler.
    let mut filler = Zeroizing::new(Vec::<u8>::new());
    let mut stream_buf = Zeroizing::new(vec![0u8; ONION_ROUTING_BYTES + HOP_SLOT_BYTES]);
    let mut kem_filler = Zeroizing::new(Vec::<u8>::new());
    let mut kem_stream_buf = Zeroizing::new(vec![
        0u8;
        ONION_PQ_KEM_SLOTS_BYTES
            + HYBRID_KEM_CIPHERTEXT_LEN
    ]);
    for (i, keys) in hop_keys.iter().enumerate().take(k.saturating_sub(1)) {
        stream_bytes(
            &keys.routing_key,
            b"veylith.onion.route.pq.v2",
            &mut stream_buf,
        );
        let prev_len = i * HOP_SLOT_BYTES;
        filler.resize((i + 1) * HOP_SLOT_BYTES, 0);
        let tail_start = ONION_ROUTING_BYTES - prev_len;
        for (dst, src) in filler
            .iter_mut()
            .zip(stream_buf[tail_start..ONION_ROUTING_BYTES + HOP_SLOT_BYTES].iter())
        {
            *dst ^= *src;
        }

        stream_bytes(
            &keys.kem_slot_key,
            b"veylith.onion.kem_slots.pq.v2",
            &mut kem_stream_buf,
        );
        let kem_prev_len = i * HYBRID_KEM_CIPHERTEXT_LEN;
        kem_filler.resize((i + 1) * HYBRID_KEM_CIPHERTEXT_LEN, 0);
        let kem_tail_start = ONION_PQ_KEM_SLOTS_BYTES - kem_prev_len;
        for (dst, src) in kem_filler.iter_mut().zip(
            kem_stream_buf[kem_tail_start..ONION_PQ_KEM_SLOTS_BYTES + HYBRID_KEM_CIPHERTEXT_LEN]
                .iter(),
        ) {
            *dst ^= *src;
        }
    }

    let mut cur_payload = vec![0u8; ONION_PAYLOAD_BYTES];
    rng.fill_bytes(&mut cur_payload);
    cur_payload[0..4].copy_from_slice(&(raw_payload.len() as u32).to_le_bytes());
    cur_payload[4..4 + raw_payload.len()].copy_from_slice(raw_payload);

    let mut cur_routing = Zeroizing::new([0u8; ONION_ROUTING_BYTES]);
    rng.fill_bytes(&mut cur_routing[..]);
    let mut cur_kem_slots = Zeroizing::new(vec![0u8; ONION_PQ_KEM_SLOTS_BYTES]);
    rng.fill_bytes(&mut cur_kem_slots[..]);
    let mut cur_mac = [0u8; 32];

    for i in (0..k).rev() {
        stream_xor(
            &hop_keys[i].payload_key,
            b"veylith.onion.payload.pq.v2",
            &mut cur_payload,
        );

        let mut slot = Zeroizing::new([0u8; HOP_SLOT_BYTES]);
        if i + 1 < k {
            slot[0] = 1;
            let addr_bytes = hops[i].next_addr.as_deref().unwrap_or("").as_bytes();
            slot[1] = addr_bytes.len() as u8;
            slot[2..2 + addr_bytes.len()].copy_from_slice(addr_bytes);
            slot[2 + MAX_HOP_ADDR_BYTES..2 + MAX_HOP_ADDR_BYTES + 32].copy_from_slice(&cur_mac);
        }

        cur_routing.copy_within(0..ONION_ROUTING_BYTES - HOP_SLOT_BYTES, HOP_SLOT_BYTES);
        cur_routing[0..HOP_SLOT_BYTES].copy_from_slice(&slot[..]);
        stream_bytes(
            &hop_keys[i].routing_key,
            b"veylith.onion.route.pq.v2",
            &mut stream_buf,
        );
        for (dst, src) in cur_routing
            .iter_mut()
            .zip(stream_buf[..ONION_ROUTING_BYTES].iter())
        {
            *dst ^= *src;
        }
        if i + 1 == k && !filler.is_empty() {
            let f_start = ONION_ROUTING_BYTES - filler.len();
            cur_routing[f_start..].copy_from_slice(&filler);
        }

        if i + 1 == k {
            if !kem_filler.is_empty() {
                let kf_start = ONION_PQ_KEM_SLOTS_BYTES - kem_filler.len();
                cur_kem_slots[kf_start..].copy_from_slice(&kem_filler);
            }
        } else {
            cur_kem_slots.copy_within(
                0..ONION_PQ_KEM_SLOTS_BYTES - HYBRID_KEM_CIPHERTEXT_LEN,
                HYBRID_KEM_CIPHERTEXT_LEN,
            );
            cur_kem_slots[0..HYBRID_KEM_CIPHERTEXT_LEN]
                .copy_from_slice(&hop_kem_cts[i + 1].to_byte_array());
            stream_bytes(
                &hop_keys[i].kem_slot_key,
                b"veylith.onion.kem_slots.pq.v2",
                &mut kem_stream_buf,
            );
            for (dst, src) in cur_kem_slots
                .iter_mut()
                .zip(kem_stream_buf[..ONION_PQ_KEM_SLOTS_BYTES].iter())
            {
                *dst ^= *src;
            }
        }

        cur_mac = compute_onion_mac_pq(
            &hop_keys[i].mac_key,
            ONION_VERSION_PQ,
            &hop_ephems[i],
            &hop_kem_cts[i],
            &cur_routing,
            &cur_kem_slots,
            &cur_payload,
        );
    }

    Ok(OnionPacket {
        version: ONION_VERSION_PQ,
        ephem_pk: hop_ephems[0],
        mac: cur_mac,
        kem_ct: Some(hop_kem_cts.remove(0)),
        routing_info: *cur_routing,
        kem_slots: std::mem::take(&mut *cur_kem_slots),
        payload: cur_payload,
    })
}

/// Verifies, authenticates, and peels one onion layer (classical v1 or hybrid PQ v2) using `node_key`.
pub fn peel_onion_packet(
    node_key: &OnionKeypair,
    pkt: &OnionPacket,
) -> Result<OnionPeelResult, OnionError> {
    if pkt.payload.len() != ONION_PAYLOAD_BYTES {
        return Err(OnionError::InvalidPacketSize);
    }
    let Some(ephem_pt) = CompressedRistretto(pkt.ephem_pk)
        .decompress()
        .filter(|_| is_valid_non_identity_point(&pkt.ephem_pk))
    else {
        return Err(OnionError::InvalidPublicKey);
    };

    if pkt.version == ONION_VERSION_PQ {
        let Some(ref kem_ct) = pkt.kem_ct else {
            return Err(OnionError::InvalidPacketSize);
        };
        if pkt.kem_slots.len() != ONION_PQ_KEM_SLOTS_BYTES {
            return Err(OnionError::InvalidPacketSize);
        }
        let classic_shared = Zeroizing::new(node_key.ecdh_shared(&ephem_pt));
        let kem_ss = node_key
            .kem
            .decapsulate(kem_ct)
            .map_err(|_| OnionError::MacMismatch)?;
        let keys = derive_hop_keys_pq(&pkt.ephem_pk, &classic_shared, &kem_ss, kem_ct);
        let expected_mac = compute_onion_mac_pq(
            &keys.mac_key,
            pkt.version,
            &pkt.ephem_pk,
            kem_ct,
            &pkt.routing_info,
            &pkt.kem_slots,
            &pkt.payload,
        );
        if blake3::Hash::from(expected_mac) != blake3::Hash::from(pkt.mac) {
            return Err(OnionError::MacMismatch);
        }

        let mut decrypted_route = Zeroizing::new([0u8; ONION_ROUTING_BYTES + HOP_SLOT_BYTES]);
        decrypted_route[..ONION_ROUTING_BYTES].copy_from_slice(&pkt.routing_info);
        stream_xor(
            &keys.routing_key,
            b"veylith.onion.route.pq.v2",
            &mut decrypted_route[..],
        );

        let slot = Zeroizing::new(
            <[u8; HOP_SLOT_BYTES]>::try_from(&decrypted_route[..HOP_SLOT_BYTES])
                .map_err(|_| OnionError::InvalidHopFormat)?,
        );
        let mut next_payload = Zeroizing::new(pkt.payload.clone());
        stream_xor(
            &keys.payload_key,
            b"veylith.onion.payload.pq.v2",
            &mut next_payload,
        );

        return match slot[0] {
            0 => {
                let msg_len = u32::from_le_bytes([
                    next_payload[0],
                    next_payload[1],
                    next_payload[2],
                    next_payload[3],
                ]) as usize;
                if msg_len > MAX_ONION_PAYLOAD_LEN {
                    return Err(OnionError::InvalidHopFormat);
                }
                Ok(OnionPeelResult::Exit {
                    payload: next_payload[4..4 + msg_len].to_vec(),
                    replay_tag: keys.replay_tag,
                })
            }
            1 => {
                let addr_len = usize::from(slot[1]);
                if addr_len == 0 || addr_len > MAX_HOP_ADDR_BYTES {
                    return Err(OnionError::InvalidHopFormat);
                }
                let addr_str = std::str::from_utf8(&slot[2..2 + addr_len])
                    .map_err(|_| OnionError::InvalidHopFormat)?
                    .to_owned();
                if addr_str.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    return Err(OnionError::InvalidHopFormat);
                }
                let mut next_mac = [0u8; 32];
                next_mac
                    .copy_from_slice(&slot[2 + MAX_HOP_ADDR_BYTES..2 + MAX_HOP_ADDR_BYTES + 32]);
                let mut next_routing = [0u8; ONION_ROUTING_BYTES];
                next_routing.copy_from_slice(&decrypted_route[HOP_SLOT_BYTES..]);

                let mut decrypted_kem_slots = Zeroizing::new(vec![
                    0u8;
                    ONION_PQ_KEM_SLOTS_BYTES
                        + HYBRID_KEM_CIPHERTEXT_LEN
                ]);
                decrypted_kem_slots[..ONION_PQ_KEM_SLOTS_BYTES].copy_from_slice(&pkt.kem_slots);
                stream_xor(
                    &keys.kem_slot_key,
                    b"veylith.onion.kem_slots.pq.v2",
                    &mut decrypted_kem_slots[..],
                );
                let next_kem_ct = HybridKemCiphertext::from_bytes(
                    &decrypted_kem_slots[..HYBRID_KEM_CIPHERTEXT_LEN],
                )
                .map_err(|_| OnionError::InvalidHopFormat)?;
                let next_kem_slots = decrypted_kem_slots[HYBRID_KEM_CIPHERTEXT_LEN..].to_vec();

                let next_ephem = (keys.blind * ephem_pt).compress().to_bytes();
                let fwd_payload = std::mem::take(&mut *next_payload);

                Ok(OnionPeelResult::Forward {
                    next_addr: addr_str,
                    packet: Box::new(OnionPacket {
                        version: ONION_VERSION_PQ,
                        ephem_pk: next_ephem,
                        mac: next_mac,
                        kem_ct: Some(next_kem_ct),
                        routing_info: next_routing,
                        kem_slots: next_kem_slots,
                        payload: fwd_payload,
                    }),
                    replay_tag: keys.replay_tag,
                })
            }
            _ => Err(OnionError::InvalidHopFormat),
        };
    }

    if pkt.version != ONION_VERSION {
        return Err(OnionError::UnsupportedVersion);
    }
    if pkt.kem_ct.is_some() || !pkt.kem_slots.is_empty() {
        return Err(OnionError::InvalidPacketSize);
    }

    let shared = Zeroizing::new(node_key.ecdh_shared(&ephem_pt));
    let keys = derive_hop_keys(&pkt.ephem_pk, &shared);
    let expected_mac = compute_onion_mac(
        &keys.mac_key,
        pkt.version,
        &pkt.ephem_pk,
        &pkt.routing_info,
        &pkt.payload,
    );
    if blake3::Hash::from(expected_mac) != blake3::Hash::from(pkt.mac) {
        return Err(OnionError::MacMismatch);
    }

    let mut decrypted_route = Zeroizing::new([0u8; ONION_ROUTING_BYTES + HOP_SLOT_BYTES]);
    decrypted_route[..ONION_ROUTING_BYTES].copy_from_slice(&pkt.routing_info);
    stream_xor(
        &keys.routing_key,
        b"veylith.onion.route.v1",
        &mut decrypted_route[..],
    );

    let slot = Zeroizing::new(
        <[u8; HOP_SLOT_BYTES]>::try_from(&decrypted_route[..HOP_SLOT_BYTES])
            .map_err(|_| OnionError::InvalidHopFormat)?,
    );
    let mut next_payload = Zeroizing::new(pkt.payload.clone());
    stream_xor(
        &keys.payload_key,
        b"veylith.onion.payload.v1",
        &mut next_payload,
    );

    match slot[0] {
        0 => {
            let msg_len = u32::from_le_bytes([
                next_payload[0],
                next_payload[1],
                next_payload[2],
                next_payload[3],
            ]) as usize;
            if msg_len > MAX_ONION_PAYLOAD_LEN {
                return Err(OnionError::InvalidHopFormat);
            }
            Ok(OnionPeelResult::Exit {
                payload: next_payload[4..4 + msg_len].to_vec(),
                replay_tag: keys.replay_tag,
            })
        }
        1 => {
            let addr_len = usize::from(slot[1]);
            if addr_len == 0 || addr_len > MAX_HOP_ADDR_BYTES {
                return Err(OnionError::InvalidHopFormat);
            }
            let addr_str = std::str::from_utf8(&slot[2..2 + addr_len])
                .map_err(|_| OnionError::InvalidHopFormat)?
                .to_owned();
            if addr_str.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(OnionError::InvalidHopFormat);
            }
            let mut next_mac = [0u8; 32];
            next_mac.copy_from_slice(&slot[2 + MAX_HOP_ADDR_BYTES..2 + MAX_HOP_ADDR_BYTES + 32]);
            let mut next_routing = [0u8; ONION_ROUTING_BYTES];
            next_routing.copy_from_slice(&decrypted_route[HOP_SLOT_BYTES..]);
            let next_ephem = (keys.blind * ephem_pt).compress().to_bytes();
            let fwd_payload = std::mem::take(&mut *next_payload);

            Ok(OnionPeelResult::Forward {
                next_addr: addr_str,
                packet: Box::new(OnionPacket {
                    version: ONION_VERSION,
                    ephem_pk: next_ephem,
                    mac: next_mac,
                    kem_ct: None,
                    routing_info: next_routing,
                    kem_slots: Vec::new(),
                    payload: fwd_payload,
                }),
                replay_tag: keys.replay_tag,
            })
        }
        _ => Err(OnionError::InvalidHopFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_and_three_hop_sphinx_roundtrip_constant_size_and_tamper_rejection() {
        let mut rng = DeterministicRng::from_seed(31337);
        let entry = OnionKeypair::generate(&mut rng);
        let mid = OnionKeypair::generate(&mut rng);
        let exit = OnionKeypair::generate(&mut rng);
        let payload = b"secret-shielded-veylith-tx-bytes-0123456789";

        // 2-hop circuit: entry -> exit
        let hops2 = [
            OnionHop {
                node_pubkey: entry.public(),
                next_addr: Some(String::from("127.0.0.1:9002")),
            },
            OnionHop {
                node_pubkey: exit.public(),
                next_addr: None,
            },
        ];
        let pkt0 = build_onion_packet(&mut rng, &hops2, payload).unwrap();
        let bytes0 = pkt0.encode_bytes().unwrap();
        assert_eq!(bytes0.len(), ONION_PACKET_BYTES);

        // Wrong key cannot peel hop 0.
        assert_eq!(
            peel_onion_packet(&exit, &pkt0),
            Err(OnionError::MacMismatch)
        );

        let OnionPeelResult::Forward {
            next_addr,
            packet: pkt1,
            replay_tag: tag0,
        } = peel_onion_packet(&entry, &pkt0).expect("entry peels hop 0")
        else {
            panic!("expected Forward");
        };
        assert_eq!(next_addr, "127.0.0.1:9002");
        assert_ne!(
            pkt1.ephem_pk, pkt0.ephem_pk,
            "ephemeral pk must blind per hop"
        );
        assert_eq!(pkt1.encode_bytes().unwrap().len(), ONION_PACKET_BYTES);

        // Single-bit payload tamper at hop 1 rejected before decryption.
        let mut bad_pkt1 = (*pkt1).clone();
        bad_pkt1.payload[17] ^= 0x01;
        assert_eq!(
            peel_onion_packet(&exit, &bad_pkt1),
            Err(OnionError::MacMismatch)
        );

        let OnionPeelResult::Exit {
            payload: out_payload,
            replay_tag: tag1,
        } = peel_onion_packet(&exit, &pkt1).expect("exit peels hop 1")
        else {
            panic!("expected Exit");
        };
        assert_eq!(out_payload, payload);
        assert_ne!(tag0, tag1);

        // 3-hop circuit: entry -> mid -> exit
        let hops3 = [
            OnionHop {
                node_pubkey: entry.public(),
                next_addr: Some(String::from("10.0.0.2:9002")),
            },
            OnionHop {
                node_pubkey: mid.public(),
                next_addr: Some(String::from("10.0.0.3:9003")),
            },
            OnionHop {
                node_pubkey: exit.public(),
                next_addr: None,
            },
        ];
        let p3_0 = build_onion_packet(&mut rng, &hops3, payload).unwrap();
        let OnionPeelResult::Forward {
            next_addr: n1,
            packet: p3_1,
            ..
        } = peel_onion_packet(&entry, &p3_0).unwrap()
        else {
            panic!("expected hop 1");
        };
        assert_eq!(n1, "10.0.0.2:9002");
        assert_eq!(p3_1.encode_bytes().unwrap().len(), ONION_PACKET_BYTES);
        let OnionPeelResult::Forward {
            next_addr: n2,
            packet: p3_2,
            ..
        } = peel_onion_packet(&mid, &p3_1).unwrap()
        else {
            panic!("expected hop 2");
        };
        assert_eq!(n2, "10.0.0.3:9003");
        assert_eq!(p3_2.encode_bytes().unwrap().len(), ONION_PACKET_BYTES);
        let OnionPeelResult::Exit { payload: out3, .. } = peel_onion_packet(&exit, &p3_2).unwrap()
        else {
            panic!("expected hop 3 exit");
        };
        assert_eq!(out3, payload);
    }

    #[test]
    fn onion_rejects_oversized_payload_and_identity_pubkey() {
        let mut rng = DeterministicRng::from_seed(99);
        let exit = OnionKeypair::generate(&mut rng);
        let too_big = vec![0xAAu8; MAX_ONION_PAYLOAD_LEN + 1];
        assert_eq!(
            build_onion_packet(
                &mut rng,
                &[OnionHop {
                    node_pubkey: exit.public(),
                    next_addr: None,
                }],
                &too_big,
            ),
            Err(OnionError::PayloadTooLarge)
        );
        let zero_pt = RistrettoPoint::default().compress().to_bytes();
        assert_eq!(
            build_onion_packet(
                &mut rng,
                &[OnionHop {
                    node_pubkey: zero_pt,
                    next_addr: None,
                }],
                b"hi",
            ),
            Err(OnionError::InvalidPublicKey)
        );
    }

    #[test]
    fn onion_keypair_schnorr_sign_and_verify_rejects_tamper() {
        let mut rng = DeterministicRng::from_seed(1414);
        let kp = OnionKeypair::generate(&mut rng);
        let domain = b"veylith.bridge.ticket.test";
        let msg = b"bridge-127.0.0.1:9001";
        let (r, s) = kp.sign_schnorr(&mut rng, domain, msg);
        assert!(verify_schnorr(&kp.public(), domain, msg, &r, &s));
        assert!(!verify_schnorr(&kp.public(), b"other-domain", msg, &r, &s));
        assert!(!verify_schnorr(&kp.public(), domain, b"tampered", &r, &s));
        let zero = RistrettoPoint::default().compress().to_bytes();
        assert!(!verify_schnorr(&zero, domain, msg, &r, &s));
        let mut bad_s = s;
        bad_s[0] ^= 1;
        assert!(!verify_schnorr(&kp.public(), domain, msg, &r, &bad_s));
    }

    #[test]
    fn pq_sphinx_v2_roundtrips_1_to_4_hops_constant_size_unlinkable_and_tamper_checked() {
        let mut rng = DeterministicRng::from_seed(80801);
        let nodes: Vec<OnionKeypair> = (0..4).map(|_| OnionKeypair::generate(&mut rng)).collect();
        // Verify from_master_seed reproduces identical Ristretto255 + KEM keypair, rejects all-zero,
        // and does not derive KEM from the exposed Ristretto255 secret scalar.
        assert_eq!(
            OnionKeypair::from_master_seed(&[0u8; 32]).err(),
            Some(OnionError::InvalidPublicKey)
        );
        let restored = OnionKeypair::from_master_seed(&nodes[0].to_master_seed()).unwrap();
        assert_eq!(restored.public(), nodes[0].public());
        assert_eq!(restored.kem_public(), nodes[0].kem_public());
        let mut bad_h = blake3::Hasher::new_derive_key("veylith.onion.kem_seed.v1");
        bad_h.update(&nodes[0].secret.to_bytes());
        let classical_derived_kem =
            HybridKemKeypair::from_seed_infallible(bad_h.finalize().as_bytes());
        assert_ne!(nodes[0].kem_public(), classical_derived_kem.public_key());
        let mut bad_h2 = blake3::Hasher::new_derive_key("veylith.onion.kem_seed.v2");
        bad_h2.update(&nodes[0].secret.to_bytes());
        let classical_derived_kem_v2 =
            HybridKemKeypair::from_seed_infallible(bad_h2.finalize().as_bytes());
        assert_ne!(nodes[0].kem_public(), classical_derived_kem_v2.public_key());

        let payload = b"pq-phase1-hybrid-mlkem768-sphinx-payload-0123456789";

        for hop_count in 1..=4usize {
            let hops: Vec<PqOnionHop> = (0..hop_count)
                .map(|i| PqOnionHop {
                    node_pubkey: nodes[i].public(),
                    kem_pubkey: nodes[i].kem_public(),
                    next_addr: if i + 1 < hop_count {
                        Some(format!("127.0.0.1:{}", 9100 + i + 1))
                    } else {
                        None
                    },
                })
                .collect();

            let mut pkt = build_pq_onion_packet(&mut rng, &hops, payload).expect("build pq onion");
            assert_eq!(pkt.version, ONION_VERSION_PQ);
            let raw0 = pkt.encode_bytes().expect("encode v2");
            assert_eq!(raw0.len(), ONION_PACKET_V2_PQ_BYTES);
            assert_eq!(OnionPacket::decode_bytes(&raw0).unwrap(), pkt);

            // Tamper kem_slots, kem_ct, and payload must all reject MAC before peeling.
            let mut bad_slots = pkt.clone();
            bad_slots.kem_slots[0] ^= 0x01;
            assert_eq!(
                peel_onion_packet(&nodes[0], &bad_slots),
                Err(OnionError::MacMismatch)
            );
            let mut bad_payload = pkt.clone();
            bad_payload.payload[7] ^= 0x80;
            assert_eq!(
                peel_onion_packet(&nodes[0], &bad_payload),
                Err(OnionError::MacMismatch)
            );
            let mut bad_raw = raw0.clone();
            bad_raw[65] ^= 0x01; // flip X25519/KEM ciphertext byte
            if let Ok(bad_ct_pkt) = OnionPacket::decode_bytes(&bad_raw) {
                assert_eq!(
                    peel_onion_packet(&nodes[0], &bad_ct_pkt),
                    Err(OnionError::MacMismatch)
                );
            }

            let mut prev_ephem = [0u8; 32];
            let mut prev_kem_ct = None;
            let mut prev_mac = [0u8; 32];
            for (i, node) in nodes.iter().enumerate().take(hop_count) {
                let encoded = pkt.encode_bytes().expect("encode hop");
                assert_eq!(encoded.len(), ONION_PACKET_V2_PQ_BYTES);
                if i > 0 {
                    assert_ne!(pkt.ephem_pk, prev_ephem);
                    assert_ne!(pkt.mac, prev_mac);
                    assert_ne!(pkt.kem_ct, prev_kem_ct);
                }
                prev_ephem = pkt.ephem_pk;
                prev_mac = pkt.mac;
                prev_kem_ct = pkt.kem_ct.clone();

                match peel_onion_packet(node, &pkt).expect("peel pq hop") {
                    OnionPeelResult::Forward {
                        next_addr, packet, ..
                    } => {
                        assert_eq!(next_addr, format!("127.0.0.1:{}", 9100 + i + 1));
                        assert!(i + 1 < hop_count);
                        pkt = *packet;
                    }
                    OnionPeelResult::Exit { payload: out, .. } => {
                        assert_eq!(i + 1, hop_count);
                        assert_eq!(out, payload);
                    }
                }
            }
        }
    }
}
