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

use crate::{hash_to_scalar, hedged_nonzero_scalar, is_valid_non_identity_point, DeterministicRng};

/// Current wire version for Veylith Sphinx onion packets.
pub const ONION_VERSION: u8 = 1;
/// Maximum number of onion hops (entry -> relays -> exit).
pub const MAX_ONION_HOPS: usize = 4;
/// Fixed per-hop routing slot size (`[kind:1][addr_len:1][addr:94][next_mac:32]`).
pub const HOP_SLOT_BYTES: usize = 128;
/// Maximum UTF-8 byte length of an intermediate `next_addr`.
pub const MAX_HOP_ADDR_BYTES: usize = 94;
/// Fixed encrypted routing header block size (`4 * 128 = 512` bytes).
pub const ONION_ROUTING_BYTES: usize = MAX_ONION_HOPS * HOP_SLOT_BYTES;
/// Fixed padded encrypted payload block size (`32_768` bytes, carrying `[u32::le len][body][pad]`).
pub const ONION_PAYLOAD_BYTES: usize = 32_768;
/// Maximum plaintext payload length inside an onion packet (`32_764` bytes).
pub const MAX_ONION_PAYLOAD_LEN: usize = ONION_PAYLOAD_BYTES - 4;
/// Exact constant wire size of every serialized `OnionPacket` (`33_345` bytes).
pub const ONION_PACKET_BYTES: usize = 1 + 32 + 32 + ONION_ROUTING_BYTES + ONION_PAYLOAD_BYTES;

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

/// Static node identity keypair for peeling Sphinx onion hops (secret scalar zeroized on drop).
#[derive(Clone)]
pub struct OnionKeypair {
    secret: Scalar,
    public: [u8; 32],
}

impl Drop for OnionKeypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl OnionKeypair {
    /// Generates a fresh Ristretto255 onion identity keypair using `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let secret = crate::random_nonzero_scalar(rng);
        let public = RistrettoPoint::mul_base(&secret).compress().to_bytes();
        Self { secret, public }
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

    /// Exports the canonical 32-byte scalar secret wrapped in `Zeroizing`.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Reconstructs an `OnionKeypair` from canonical non-zero 32-byte secret scalar bytes.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, OnionError> {
        let Some(secret) = Scalar::from_canonical_bytes(*bytes).into_option() else {
            return Err(OnionError::InvalidPublicKey);
        };
        if secret == Scalar::ZERO {
            return Err(OnionError::InvalidPublicKey);
        }
        let public = RistrettoPoint::mul_base(&secret).compress().to_bytes();
        Ok(Self { secret, public })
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

/// Single hop descriptor passed to `build_onion_packet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionHop {
    /// Hop's 32-byte Ristretto255 onion public key.
    pub node_pubkey: [u8; 32],
    /// `Some(addr)` for intermediate relays, `None` for the final exit node.
    pub next_addr: Option<String>,
}

/// Constant-size serialized Sphinx onion packet (`ONION_PACKET_BYTES` bytes on wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionPacket {
    pub version: u8,
    pub ephem_pk: [u8; 32],
    pub mac: [u8; 32],
    pub routing_info: [u8; ONION_ROUTING_BYTES],
    pub payload: Vec<u8>,
}

impl OnionPacket {
    /// Encodes this packet into exact `ONION_PACKET_BYTES` canonical wire bytes.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, OnionError> {
        if self.payload.len() != ONION_PAYLOAD_BYTES {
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

    /// Decodes constant-size `OnionPacket` bytes, enforcing exact packet length and version.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, OnionError> {
        if bytes.len() != ONION_PACKET_BYTES {
            return Err(OnionError::InvalidPacketSize);
        }
        if bytes[0] != ONION_VERSION {
            return Err(OnionError::UnsupportedVersion);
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
            version: bytes[0],
            ephem_pk,
            mac,
            routing_info,
            payload,
        })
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
                write!(f, "an exact {ONION_PACKET_BYTES}-byte OnionPacket")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() != ONION_PACKET_BYTES {
                    return Err(E::invalid_length(v.len(), &self));
                }
                OnionPacket::decode_bytes(v).map_err(E::custom)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::with_capacity(ONION_PACKET_BYTES);
                while let Some(b) = seq.next_element::<u8>()? {
                    if bytes.len() >= ONION_PACKET_BYTES {
                        return Err(serde::de::Error::invalid_length(bytes.len() + 1, &self));
                    }
                    bytes.push(b);
                }
                if bytes.len() != ONION_PACKET_BYTES {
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
        routing_info: *cur_routing,
        payload: cur_payload,
    })
}

/// Verifies, authenticates, and peels one onion layer using `node_key`.
pub fn peel_onion_packet(
    node_key: &OnionKeypair,
    pkt: &OnionPacket,
) -> Result<OnionPeelResult, OnionError> {
    if pkt.version != ONION_VERSION {
        return Err(OnionError::UnsupportedVersion);
    }
    if pkt.payload.len() != ONION_PAYLOAD_BYTES {
        return Err(OnionError::InvalidPacketSize);
    }
    let Some(ephem_pt) = CompressedRistretto(pkt.ephem_pk)
        .decompress()
        .filter(|_| is_valid_non_identity_point(&pkt.ephem_pk))
    else {
        return Err(OnionError::InvalidPublicKey);
    };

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
                    routing_info: next_routing,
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
}
