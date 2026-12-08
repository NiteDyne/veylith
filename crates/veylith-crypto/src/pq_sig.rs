//! Post-quantum FIPS 204 `ML-DSA-65` digital signatures (`veylith-crypto::pq_sig`).
//!
//! Provides domain-separated signing and verification for:
//! - Consensus DAG headers (`DAG_HEADER_SUITE_V2_MLDSA`)
//! - Direct PQ double-sign equivocation fraud proofs (`VeyTx::PqSlash`)
//! - Quorum checkpoint attestations
//! - Post-quantum `VYLTP...` transparent public accounts (`account_id = BLAKE3(pk)`)
//!
//! All secret seeds and private keys are zeroized on drop and redacted in `Debug`.
//! Public keys (`1,952` B) and signatures (`3,309` B) use exact-length streaming serde visitors.

use std::fmt;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::hash32;

/// FIPS 204 ML-DSA-65 public key length in bytes (`1,952`).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
/// FIPS 204 ML-DSA-65 secret key length in bytes (`4,032`).
pub const MLDSA65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
/// FIPS 204 ML-DSA-65 signature length in bytes (`3,309`).
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
/// Independent 256-bit seed length for deterministic ML-DSA-65 key generation.
pub const MLDSA65_SEED_LEN: usize = 32;
/// Maximum FIPS 204 context string length (`255` bytes per NIST FIPS 204 Section 5.2).
pub const MLDSA65_MAX_CONTEXT_LEN: usize = 255;

/// Domain context for `DAG_HEADER_SUITE_V2_MLDSA` consensus header signatures.
pub const MLDSA65_DAG_HEADER_DOMAIN: &[u8] = b"veylith.dag.header.mldsa65.v2";
/// Domain context for quorum checkpoint attestation signatures.
pub const MLDSA65_CHECKPOINT_DOMAIN: &[u8] = b"veylith.checkpoint.mldsa65.v2";
/// Domain context for post-quantum `VeyTx::PqTransparent` public-account signatures.
pub const MLDSA65_TRANSPARENT_TX_DOMAIN: &[u8] = b"veylith.tx.transparent.mldsa65.v2";
/// Domain context for post-quantum `VeyTx::PqShield` turnstile-entry signatures.
pub const MLDSA65_SHIELD_TX_DOMAIN: &[u8] = b"veylith.tx.shield.mldsa65.v2";
/// Domain context for post-quantum `VeyTx::RegisterPqAddress` directory registration signatures.
pub const MLDSA65_REGISTER_PQ_ADDR_DOMAIN: &[u8] = b"veylith.tx.register_pq_addr.mldsa65.v2";
/// Domain context for v4 P2P `EncryptedPeerStream` static `ML-DSA-65` peer authentication.
pub const MLDSA65_P2P_HANDSHAKE_DOMAIN: &[u8] = b"veylith.p2p.handshake.mldsa65.v4";

/// Computes the canonical 32-byte payload signed by every validator checkpoint attestation,
/// authenticating `epoch`, `next_round`, and `bundle_digest` together.
#[must_use]
pub fn checkpoint_attestation_sign_payload(
    epoch: u64,
    next_round: u64,
    bundle_digest: &[u8; 32],
) -> [u8; 32] {
    hash32(
        b"veylith.checkpoint.attest.v3",
        &[
            &epoch.to_le_bytes(),
            &next_round.to_le_bytes(),
            bundle_digest,
        ],
    )
}

/// Structured error type for FIPS 204 ML-DSA-65 operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqSigError {
    InvalidLength { expected: usize, actual: usize },
    InvalidPublicKey,
    InvalidSignature,
    InvalidSeed,
    InvalidContext,
    SigningFailed,
}

impl fmt::Display for PqSigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid ML-DSA-65 length: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidPublicKey => write!(f, "invalid ML-DSA-65 public key encoding"),
            Self::InvalidSignature => write!(f, "invalid ML-DSA-65 signature encoding"),
            Self::InvalidSeed => write!(f, "all-zero ML-DSA-65 seed rejected"),
            Self::InvalidContext => {
                write!(
                    f,
                    "ML-DSA-65 signing domain context must be 1..={MLDSA65_MAX_CONTEXT_LEN} bytes"
                )
            }
            Self::SigningFailed => write!(f, "ML-DSA-65 signature generation failed"),
        }
    }
}

impl std::error::Error for PqSigError {}

fn deserialize_exact_bytes<'de, D, const N: usize>(
    deserializer: D,
    label: &'static str,
) -> Result<Box<[u8; N]>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ExactVisitor<const M: usize>(&'static str);
    impl<'de, const M: usize> serde::de::Visitor<'de> for ExactVisitor<M> {
        type Value = Box<[u8; M]>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "exactly {M} bytes (or {} hex chars) for {}",
                M * 2,
                self.0
            )
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            if v.len() != M * 2 {
                return Err(E::invalid_length(v.len(), &self));
            }
            let decoded = crate::decode_hex(v)
                .ok_or_else(|| E::custom(format!("invalid hex for {}", self.0)))?;
            decoded
                .into_boxed_slice()
                .try_into()
                .map_err(|_| E::invalid_length(v.len() / 2, &self))
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() != M {
                return Err(E::invalid_length(v.len(), &self));
            }
            let mut out = vec![0u8; M];
            out.copy_from_slice(v);
            out.into_boxed_slice()
                .try_into()
                .map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(M);
            while let Some(b) = seq.next_element::<u8>()? {
                if out.len() >= M {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(b);
            }
            if out.len() != M {
                return Err(serde::de::Error::invalid_length(out.len(), &self));
            }
            out.into_boxed_slice()
                .try_into()
                .map_err(|_| serde::de::Error::invalid_length(M, &self))
        }
    }
    deserializer.deserialize_any(ExactVisitor::<N>(label))
}

/// Returns `true` iff `id` lies in the post-quantum `ML-DSA-65` 255-bit BLAKE3 namespace
/// (MSB bit 255 set and lower 255 bits non-zero). Because every canonical compressed Ristretto255
/// point has bit 255 cleared, PQ account/validator IDs are strictly disjoint from classical keys.
#[must_use]
pub fn is_pq_id(id: &[u8; 32]) -> bool {
    (id[31] & 0x80) != 0 && ((id[31] & 0x7f) != 0 || id[..31].iter().any(|&b| b != 0))
}

/// Returns `true` iff `id` is either a valid PQ `ML-DSA-65` ID (bit 255 set) or a valid
/// non-identity classical compressed Ristretto255 point (bit 255 clear).
#[must_use]
pub fn is_valid_account_or_validator_id(id: &[u8; 32]) -> bool {
    if (id[31] & 0x80) != 0 {
        is_pq_id(id)
    } else {
        crate::is_valid_non_identity_point(id)
    }
}

/// Validated FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65PublicKey {
    bytes: Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>,
}

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("account_id", &self.account_id())
            .finish()
    }
}

impl MlDsa65PublicKey {
    /// Parses and validates a canonical `1,952`-byte FIPS 204 ML-DSA-65 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqSigError> {
        if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(PqSigError::InvalidLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = Box::new([0u8; MLDSA65_PUBLIC_KEY_LEN]);
        arr.copy_from_slice(bytes);
        ml_dsa_65::PublicKey::try_from_bytes(*arr).map_err(|_| PqSigError::InvalidPublicKey)?;
        Ok(Self { bytes: arr })
    }

    /// Returns the raw `1,952`-byte FIPS 204 public key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Returns the 32-byte quantum-safe transparent account ID for `VYLTP...` public addresses
    /// (bit 255 set so PQ accounts are strictly disjoint from classical Ristretto255 accounts).
    #[must_use]
    pub fn account_id(&self) -> [u8; 32] {
        let mut h = hash32(b"veylith.mldsa65.account_id.v1", &[self.bytes.as_slice()]);
        h[31] |= 0x80;
        if !is_pq_id(&h) {
            h[0] = 1;
        }
        h
    }

    /// Returns the 32-byte quantum-safe validator identity used in `VeyDag` committees
    /// (bit 255 set so PQ validators are strictly disjoint from classical Ristretto255 keys).
    #[must_use]
    pub fn validator_id(&self) -> [u8; 32] {
        let mut h = hash32(b"veylith.mldsa65.validator_id.v1", &[self.bytes.as_slice()]);
        h[31] |= 0x80;
        if !is_pq_id(&h) {
            h[0] = 1;
        }
        h
    }

    /// Returns the 32-byte committee public-key commitment stored in `EpochValidator.epoch_slope_root`.
    #[must_use]
    pub fn pk_commitment(&self) -> [u8; 32] {
        hash32(b"veylith.mldsa65.pk_commit.v1", &[self.bytes.as_slice()])
    }

    /// Formats this PQ public key's 32-byte `account_id()` as a native `VYLTP...` / `VYTTP...` address.
    #[must_use]
    pub fn transparent_address_for_network(&self, network: crate::AddressNetwork) -> String {
        crate::format_transparent_address_for_network(&self.account_id(), network)
    }

    /// Formats this PQ public key's 32-byte `account_id()` as a canonical mainnet `VYLTP...` address.
    #[must_use]
    pub fn transparent_address(&self) -> String {
        crate::format_transparent_address(&self.account_id())
    }

    /// Verifies `sig` over `message` under non-empty FIPS 204 domain context `domain`.
    #[must_use]
    pub fn verify(&self, domain: &[u8], message: &[u8], sig: &MlDsa65Signature) -> bool {
        if domain.is_empty() || domain.len() > MLDSA65_MAX_CONTEXT_LEN {
            return false;
        }
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*self.bytes) else {
            return false;
        };
        pk.verify(message, &sig.bytes, domain)
    }
}

impl Serialize for MlDsa65PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&crate::encode_hex(&*self.bytes))
        } else {
            self.bytes.as_slice().serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for MlDsa65PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arr =
            deserialize_exact_bytes::<D, MLDSA65_PUBLIC_KEY_LEN>(deserializer, "MlDsa65PublicKey")?;
        ml_dsa_65::PublicKey::try_from_bytes(*arr)
            .map_err(|_| serde::de::Error::custom(PqSigError::InvalidPublicKey))?;
        Ok(Self { bytes: arr })
    }
}

/// Validated FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65Signature {
    bytes: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Signature")
            .field("len", &MLDSA65_SIGNATURE_LEN)
            .finish()
    }
}

impl MlDsa65Signature {
    /// Parses a `3,309`-byte FIPS 204 ML-DSA-65 signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqSigError> {
        if bytes.len() != MLDSA65_SIGNATURE_LEN {
            return Err(PqSigError::InvalidLength {
                expected: MLDSA65_SIGNATURE_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = Box::new([0u8; MLDSA65_SIGNATURE_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self { bytes: arr })
    }

    /// Returns the raw `3,309`-byte FIPS 204 signature array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLDSA65_SIGNATURE_LEN] {
        &self.bytes
    }
}

impl Serialize for MlDsa65Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&crate::encode_hex(&*self.bytes))
        } else {
            self.bytes.as_slice().serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for MlDsa65Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arr =
            deserialize_exact_bytes::<D, MLDSA65_SIGNATURE_LEN>(deserializer, "MlDsa65Signature")?;
        Ok(Self { bytes: arr })
    }
}

/// FIPS 204 `ML-DSA-65` signing keypair backed by an independent 32-byte seed (zeroized on drop).
#[derive(Clone)]
pub struct MlDsa65Keypair {
    seed: [u8; MLDSA65_SEED_LEN],
    pk: MlDsa65PublicKey,
    sk: Box<ml_dsa_65::PrivateKey>,
}

impl fmt::Debug for MlDsa65Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65Keypair")
            .field("account_id", &self.pk.account_id())
            .field("validator_id", &self.pk.validator_id())
            .field("seed", &"<redacted>")
            .field("sk", &"<redacted>")
            .finish()
    }
}

impl Drop for MlDsa65Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.sk.zeroize();
    }
}

impl MlDsa65Keypair {
    /// Generates a fresh independent ML-DSA-65 keypair using `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        loop {
            rng.fill_bytes(&mut *seed);
            if *seed != [0u8; MLDSA65_SEED_LEN] {
                break;
            }
        }
        Self::from_seed_unchecked(&seed)
    }

    /// Deterministically derives an ML-DSA-65 keypair from a non-zero 32-byte independent seed.
    pub fn from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> Result<Self, PqSigError> {
        if *seed == [0u8; MLDSA65_SEED_LEN] {
            return Err(PqSigError::InvalidSeed);
        }
        Ok(Self::from_seed_unchecked(seed))
    }

    /// Deterministically derives a hardened child `ML-DSA-65` keypair (`VYLTP...` sub-address)
    /// from a non-zero 32-byte master seed and 32-bit child index using domain-separated BLAKE3.
    pub fn derive_child(
        master_seed: &[u8; MLDSA65_SEED_LEN],
        index: u32,
    ) -> Result<Self, PqSigError> {
        if *master_seed == [0u8; MLDSA65_SEED_LEN] {
            return Err(PqSigError::InvalidSeed);
        }
        let mut child_seed = Zeroizing::new(hash32(
            b"veylith.mldsa65.hd_child.v1",
            &[master_seed.as_slice(), &index.to_le_bytes()],
        ));
        if *child_seed == [0u8; MLDSA65_SEED_LEN] {
            child_seed[0] = 1;
        }
        Self::from_seed(&child_seed)
    }

    fn from_seed_unchecked(seed: &[u8; MLDSA65_SEED_LEN]) -> Self {
        let (pk_raw, sk_raw) = ml_dsa_65::KG::keygen_from_seed(seed);
        let pk_arr = Box::new(pk_raw.into_bytes());
        Self {
            seed: *seed,
            pk: MlDsa65PublicKey { bytes: pk_arr },
            sk: Box::new(sk_raw),
        }
    }

    /// Exports this keypair's independent 32-byte seed wrapped in `Zeroizing`.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; MLDSA65_SEED_LEN]> {
        Zeroizing::new(self.seed)
    }

    /// Returns this keypair's validated `MlDsa65PublicKey`.
    #[must_use]
    pub fn public_key(&self) -> MlDsa65PublicKey {
        self.pk.clone()
    }

    /// Returns this keypair's 32-byte `VYLTP...` transparent account ID.
    #[must_use]
    pub fn account_id(&self) -> [u8; 32] {
        self.pk.account_id()
    }

    /// Returns this keypair's 32-byte `VeyDag` validator identity.
    #[must_use]
    pub fn validator_id(&self) -> [u8; 32] {
        self.pk.validator_id()
    }

    /// Returns this keypair's 32-byte public-key commitment (`EpochValidator.epoch_slope_root`).
    #[must_use]
    pub fn pk_commitment(&self) -> [u8; 32] {
        self.pk.pk_commitment()
    }

    /// Signs `message` under non-empty FIPS 204 context `domain` using hedged randomness from `rng`.
    pub fn sign(
        &self,
        rng: &mut impl CryptoRngCore,
        domain: &[u8],
        message: &[u8],
    ) -> Result<MlDsa65Signature, PqSigError> {
        if domain.is_empty() || domain.len() > MLDSA65_MAX_CONTEXT_LEN {
            return Err(PqSigError::InvalidContext);
        }
        // Hedged FIPS 204 signing randomness mixes fresh CSPRNG entropy with seed + domain + message.
        let mut fresh = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *fresh);
        let mut h = blake3::Hasher::new_derive_key("veylith.mldsa65.hedged_rnd.v1");
        h.update(&self.seed);
        h.update(&*fresh);
        h.update(&(domain.len() as u32).to_le_bytes());
        h.update(domain);
        h.update(message);
        let rnd = Zeroizing::new(*h.finalize().as_bytes());
        h.reset();
        let sig_bytes = self
            .sk
            .try_sign_with_seed(&rnd, message, domain)
            .map_err(|_| PqSigError::SigningFailed)?;
        Ok(MlDsa65Signature {
            bytes: Box::new(sig_bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeterministicRng;

    #[test]
    fn mldsa65_sign_verify_domain_separation_and_seed_roundtrip() {
        let mut rng = DeterministicRng::from_seed(204_065);
        let kp = MlDsa65Keypair::generate(&mut rng);
        let restored = MlDsa65Keypair::from_seed(&kp.to_seed()).expect("restore seed");
        assert_eq!(restored.public_key(), kp.public_key());
        assert_eq!(restored.account_id(), kp.account_id());
        assert_eq!(restored.validator_id(), kp.validator_id());
        assert_ne!(kp.account_id(), kp.validator_id());
        assert_eq!(
            MlDsa65Keypair::from_seed(&[0u8; 32]).unwrap_err(),
            PqSigError::InvalidSeed
        );
        assert_eq!(
            MlDsa65Keypair::derive_child(&[0u8; 32], 0).unwrap_err(),
            PqSigError::InvalidSeed
        );

        let master = [0x42u8; MLDSA65_SEED_LEN];
        let c0a = MlDsa65Keypair::derive_child(&master, 0).expect("child 0");
        let c0b = MlDsa65Keypair::derive_child(&master, 0).expect("child 0 deterministic");
        let c1 = MlDsa65Keypair::derive_child(&master, 1).expect("child 1");
        assert_eq!(c0a.account_id(), c0b.account_id());
        assert_ne!(c0a.account_id(), c1.account_id());
        assert_ne!(
            c0a.account_id(),
            MlDsa65Keypair::from_seed(&master).unwrap().account_id()
        );
        let addr0 = c0a.public_key().transparent_address();
        assert_eq!(
            crate::parse_transparent_address(&addr0).expect("valid VYLTP child"),
            c0a.account_id()
        );
        let child_sig = c0a
            .sign(&mut rng, MLDSA65_TRANSPARENT_TX_DOMAIN, b"cex-sweep")
            .expect("child sign");
        assert!(c0a
            .public_key()
            .verify(MLDSA65_TRANSPARENT_TX_DOMAIN, b"cex-sweep", &child_sig));

        let msg = b"veylith-mldsa65-test-payload";
        let sig = kp
            .sign(&mut rng, MLDSA65_DAG_HEADER_DOMAIN, msg)
            .expect("sign");
        let pk = kp.public_key();
        assert!(pk.verify(MLDSA65_DAG_HEADER_DOMAIN, msg, &sig));
        assert!(!pk.verify(MLDSA65_CHECKPOINT_DOMAIN, msg, &sig));
        assert!(!pk.verify(MLDSA65_DAG_HEADER_DOMAIN, b"tampered", &sig));
        assert!(!pk.verify(b"", msg, &sig));

        let mut bad_bytes = *sig.as_bytes();
        bad_bytes[42] ^= 0x01;
        let bad_sig = MlDsa65Signature::from_bytes(&bad_bytes).expect("bad sig bytes");
        assert!(!pk.verify(MLDSA65_DAG_HEADER_DOMAIN, msg, &bad_sig));

        let other = MlDsa65Keypair::generate(&mut rng);
        assert!(!other
            .public_key()
            .verify(MLDSA65_DAG_HEADER_DOMAIN, msg, &sig));

        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));
    }
}
