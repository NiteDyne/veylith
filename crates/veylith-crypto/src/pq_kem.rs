//! Opt-in PQ-0 hybrid X25519 + ML-KEM-768 key encapsulation and stealth secret derivation.
//!
//! Combines classical Curve25519 ECDH (`curve25519_dalek::montgomery::MontgomeryPoint::mul_clamped`)
//! with FIPS 203 ML-KEM-768 (`fips203::ml_kem_768`) using domain-separated BLAKE3 (`veylith.pq0.hybrid-kem.v1`)
//! that binds both shared secrets, both public keys, and both ciphertexts.

use std::fmt;

use curve25519_dalek::{montgomery::MontgomeryPoint, ristretto::RistrettoPoint, scalar::Scalar};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    ct_eq_bytes, decompress_non_identity, hash_to_scalar, DomainHasher, OneTimeOutput,
    StealthAddress, StealthKeypair,
};

/// Cryptographic suite identifier for v1 Ristretto255 keys and addresses.
pub const CRYPTO_SUITE_V1_RISTRETTO: u8 = 0x01;
/// Cryptographic suite identifier for PQ-0 hybrid X25519 + ML-KEM-768 keys and KEMs.
pub const CRYPTO_SUITE_PQ0_HYBRID_MLKEM768: u8 = 0x02;

/// X25519 public key byte length.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;
/// X25519 secret key byte length.
pub const X25519_SECRET_KEY_LEN: usize = 32;
/// X25519 ephemeral public key ciphertext byte length.
pub const X25519_CIPHERTEXT_LEN: usize = 32;

/// FIPS 203 ML-KEM-768 encapsulation (public) key byte length (`1,184` bytes).
pub const MLKEM768_PUBLIC_KEY_LEN: usize = ml_kem_768::EK_LEN;
/// FIPS 203 ML-KEM-768 decapsulation (secret) key byte length (`2,400` bytes).
pub const MLKEM768_SECRET_KEY_LEN: usize = ml_kem_768::DK_LEN;
/// FIPS 203 ML-KEM-768 ciphertext byte length (`1,088` bytes).
pub const MLKEM768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;

/// Combined hybrid KEM shared secret byte length.
pub const HYBRID_KEM_SHARED_SECRET_LEN: usize = 32;
/// Combined hybrid public key length (`32 + 1,184 = 1,216` bytes).
pub const HYBRID_KEM_PUBLIC_KEY_LEN: usize = X25519_PUBLIC_KEY_LEN + MLKEM768_PUBLIC_KEY_LEN;
/// Combined hybrid secret key length (`32 + 2,400 = 2,432` bytes).
pub const HYBRID_KEM_SECRET_KEY_LEN: usize = X25519_SECRET_KEY_LEN + MLKEM768_SECRET_KEY_LEN;
/// Combined hybrid ciphertext length (`32 + 1,088 = 1,120` bytes).
pub const HYBRID_KEM_CIPHERTEXT_LEN: usize = X25519_CIPHERTEXT_LEN + MLKEM768_CIPHERTEXT_LEN;

/// Domain separation tag for the hybrid X25519 + ML-KEM-768 shared-secret combiner.
pub const HYBRID_KEM_KDF_DOMAIN: &[u8] = b"veylith.pq0.hybrid-kem.v1";
/// Domain separation tag for opt-in hybrid stealth shared-secret derivation.
pub const HYBRID_STEALTH_KDF_DOMAIN: &[u8] = b"veylith.pq0.hybrid-stealth.v1";
/// Domain separation tag for deriving the Ristretto255 blinding scalar from a hybrid stealth secret.
pub const HYBRID_STEALTH_SCALAR_DOMAIN: &[u8] = b"veylith.pq0.hybrid-stealth-scalar.v1";

// FIPS 203 ML-KEM-768 (`k = 3`) stores `dk_pke` (`384 * 3 = 1,152` bytes) followed by `ek` (`1,184` bytes).
const MLKEM768_DK_PKE_LEN: usize = 384 * 3;
const _: () =
    assert!(MLKEM768_DK_PKE_LEN + MLKEM768_PUBLIC_KEY_LEN + 64 == MLKEM768_SECRET_KEY_LEN);

/// Typed errors for hybrid X25519 + ML-KEM-768 operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqKemError {
    InvalidPublicKeyLength { expected: usize, actual: usize },
    InvalidSecretKeyLength { expected: usize, actual: usize },
    InvalidCiphertextLength { expected: usize, actual: usize },
    InvalidX25519Key,
    LowOrderSharedSecret,
    InvalidMlKemPublicKey,
    InvalidMlKemSecretKey,
    InvalidMlKemCiphertext,
    InvalidSeed,
    RngFailure,
    MlKemFailure(&'static str),
    InvalidStealthSecret,
    UnsupportedCryptoSuite(u8),
}

impl fmt::Display for PqKemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKeyLength { expected, actual } => write!(
                f,
                "invalid hybrid KEM public key length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidSecretKeyLength { expected, actual } => write!(
                f,
                "invalid hybrid KEM secret key length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidCiphertextLength { expected, actual } => write!(
                f,
                "invalid hybrid KEM ciphertext length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidX25519Key => f.write_str("invalid or all-zero X25519 key"),
            Self::LowOrderSharedSecret => {
                f.write_str("X25519 shared secret is all-zero from a low-order point")
            }
            Self::InvalidMlKemPublicKey => f.write_str("invalid ML-KEM-768 encapsulation key"),
            Self::InvalidMlKemSecretKey => f.write_str("invalid ML-KEM-768 decapsulation key"),
            Self::InvalidMlKemCiphertext => f.write_str("invalid ML-KEM-768 ciphertext"),
            Self::InvalidSeed => f.write_str("all-zero hybrid KEM seed rejected"),
            Self::RngFailure => f.write_str("CSPRNG failed to generate random bytes"),
            Self::MlKemFailure(msg) => write!(f, "ML-KEM-768 operation failed: {msg}"),
            Self::InvalidStealthSecret => {
                f.write_str("invalid hybrid stealth parameters or mismatched output key")
            }
            Self::UnsupportedCryptoSuite(suite) => {
                write!(f, "unsupported cryptographic suite version: 0x{suite:02x}")
            }
        }
    }
}

impl std::error::Error for PqKemError {}

/// Returns true iff `suite` is a known Veylith cryptographic suite version byte.
#[must_use]
pub const fn is_supported_crypto_suite(suite: u8) -> bool {
    matches!(
        suite,
        CRYPTO_SUITE_V1_RISTRETTO | CRYPTO_SUITE_PQ0_HYBRID_MLKEM768
    )
}

/// Validates that `suite` is a supported Veylith cryptographic suite byte.
pub const fn validate_crypto_suite(suite: u8) -> Result<u8, PqKemError> {
    if is_supported_crypto_suite(suite) {
        Ok(suite)
    } else {
        Err(PqKemError::UnsupportedCryptoSuite(suite))
    }
}

#[inline]
fn is_all_zero_ct(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    ((u16::from(acc).wrapping_sub(1) >> 8) & 1) != 0
}

#[inline]
fn is_zero_x25519_output_ct(pt: &MontgomeryPoint) -> bool {
    let byte_zero = u8::from(is_all_zero_ct(pt.as_bytes()));
    // MontgomeryPoint::eq delegates to FieldElement::ct_eq (mod p = 2^255 - 19).
    let mod_p_zero = u8::from(*pt == MontgomeryPoint([0u8; 32]));
    (byte_zero | mod_p_zero) != 0
}

fn combine_hybrid_shared_secret_into(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    pk: &HybridKemPublicKey,
    ct: &HybridKemCiphertext,
    out: &mut [u8; HYBRID_KEM_SHARED_SECRET_LEN],
) {
    let mut hasher = DomainHasher::new(HYBRID_KEM_KDF_DOMAIN, 7);
    hasher.update_part(&[CRYPTO_SUITE_PQ0_HYBRID_MLKEM768]);
    hasher.update_part(x25519_ss);
    hasher.update_part(mlkem_ss);
    hasher.update_part(&pk.x25519);
    hasher.update_part(&pk.mlkem768);
    hasher.update_part(&ct.x25519);
    hasher.update_part(&ct.mlkem768);
    hasher.finalize_into(out);
}

/// Returns `true` iff `u` is a canonical, non-zero RFC 7748 X25519 u-coordinate (`0 < u < 2^255 - 19`,
/// with bit 255 cleared). Rejecting non-canonical encodings guarantees 1-to-1 binding between
/// `MontgomeryPoint` scalar multiplication and raw-byte transcript hashing.
fn is_canonical_nonzero_x25519_u(bytes: &[u8; X25519_PUBLIC_KEY_LEN]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    let ge_prime = bytes[31] == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed;
    if ge_prime {
        return false;
    }
    !is_zero_x25519_output_ct(&MontgomeryPoint(*bytes))
}

/// Validated hybrid X25519 + ML-KEM-768 public key (`x25519_pk[32] || mlkem768_ek[1184]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemPublicKey {
    x25519: [u8; X25519_PUBLIC_KEY_LEN],
    mlkem768: [u8; MLKEM768_PUBLIC_KEY_LEN],
}

impl HybridKemPublicKey {
    /// Constructs and validates a `HybridKemPublicKey` from its X25519 and ML-KEM-768 components.
    pub fn from_parts(
        x25519: [u8; X25519_PUBLIC_KEY_LEN],
        mlkem768: [u8; MLKEM768_PUBLIC_KEY_LEN],
    ) -> Result<Self, PqKemError> {
        if !is_canonical_nonzero_x25519_u(&x25519) {
            return Err(PqKemError::InvalidX25519Key);
        }
        ml_kem_768::EncapsKey::try_from_bytes(mlkem768)
            .map_err(|_| PqKemError::InvalidMlKemPublicKey)?;
        Ok(Self { x25519, mlkem768 })
    }

    /// Parses and validates a serialized `HybridKemPublicKey` (`1,216` bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqKemError> {
        if bytes.len() != HYBRID_KEM_PUBLIC_KEY_LEN {
            return Err(PqKemError::InvalidPublicKeyLength {
                expected: HYBRID_KEM_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut x25519 = [0u8; X25519_PUBLIC_KEY_LEN];
        x25519.copy_from_slice(&bytes[..X25519_PUBLIC_KEY_LEN]);
        let mut mlkem768 = [0u8; MLKEM768_PUBLIC_KEY_LEN];
        mlkem768.copy_from_slice(&bytes[X25519_PUBLIC_KEY_LEN..]);
        Self::from_parts(x25519, mlkem768)
    }

    /// Serializes this public key as `x25519[32] || mlkem768[1184]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEM_PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem768);
        out
    }

    /// Serializes this public key into a fixed-size byte array.
    #[must_use]
    pub fn to_byte_array(&self) -> [u8; HYBRID_KEM_PUBLIC_KEY_LEN] {
        let mut out = [0u8; HYBRID_KEM_PUBLIC_KEY_LEN];
        out[..X25519_PUBLIC_KEY_LEN].copy_from_slice(&self.x25519);
        out[X25519_PUBLIC_KEY_LEN..].copy_from_slice(&self.mlkem768);
        out
    }

    /// Returns the 32-byte X25519 Montgomery u-coordinate.
    #[must_use]
    pub const fn x25519_bytes(&self) -> &[u8; X25519_PUBLIC_KEY_LEN] {
        &self.x25519
    }

    /// Returns the 1,184-byte FIPS 203 ML-KEM-768 encapsulation key.
    #[must_use]
    pub const fn mlkem768_bytes(&self) -> &[u8; MLKEM768_PUBLIC_KEY_LEN] {
        &self.mlkem768
    }

    /// Encapsulates a fresh 32-byte hybrid shared secret against `self`.
    pub fn encapsulate(
        &self,
        rng: &mut impl CryptoRngCore,
    ) -> Result<
        (
            Zeroizing<[u8; HYBRID_KEM_SHARED_SECRET_LEN]>,
            HybridKemCiphertext,
        ),
        PqKemError,
    > {
        if is_zero_x25519_output_ct(&MontgomeryPoint(self.x25519)) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let mlkem_ek = ml_kem_768::EncapsKey::try_from_bytes(self.mlkem768)
            .map_err(|_| PqKemError::InvalidMlKemPublicKey)?;

        let mut eph_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        rng.try_fill_bytes(&mut *eph_sk)
            .map_err(|_| PqKemError::RngFailure)?;
        if is_all_zero_ct(&eph_sk) {
            return Err(PqKemError::RngFailure);
        }

        let eph_pk = MontgomeryPoint::mul_base_clamped(*eph_sk);
        if is_zero_x25519_output_ct(&eph_pk) {
            return Err(PqKemError::LowOrderSharedSecret);
        }

        let mut x25519_ss_pt = MontgomeryPoint(self.x25519).mul_clamped(*eph_sk);
        if is_zero_x25519_output_ct(&x25519_ss_pt) {
            x25519_ss_pt.zeroize();
            return Err(PqKemError::LowOrderSharedSecret);
        }
        let x25519_ss = Zeroizing::new(x25519_ss_pt.to_bytes());
        x25519_ss_pt.zeroize();

        let (mlkem_ssk, mlkem_ct) = mlkem_ek
            .try_encaps_with_rng(rng)
            .map_err(PqKemError::MlKemFailure)?;
        let mlkem_ss = Zeroizing::new(mlkem_ssk.into_bytes());

        let ct = HybridKemCiphertext {
            x25519: eph_pk.to_bytes(),
            mlkem768: mlkem_ct.into_bytes(),
        };
        let mut combined = Zeroizing::new([0u8; HYBRID_KEM_SHARED_SECRET_LEN]);
        combine_hybrid_shared_secret_into(&x25519_ss, &mlkem_ss, self, &ct, &mut combined);
        Ok((combined, ct))
    }
}

impl Serialize for HybridKemPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_byte_array();
        if serializer.is_human_readable() {
            serializer.serialize_str(&crate::encode_hex(&bytes))
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}

fn deserialize_exact_bytes<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
    label: &'static str,
) -> Result<[u8; N], D::Error> {
    struct ExactBytesVisitor<const N: usize>(&'static str);
    impl<'de, const N: usize> serde::de::Visitor<'de> for ExactBytesVisitor<N> {
        type Value = [u8; N];
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "exact {N} bytes (or {} hex chars) for {}", N * 2, self.0)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            if v.len() != N * 2 {
                return Err(E::invalid_length(v.len(), &self));
            }
            let decoded = crate::decode_hex(v)
                .ok_or_else(|| E::custom(format!("invalid hex for {}", self.0)))?;
            decoded
                .try_into()
                .map_err(|_| E::invalid_length(v.len() / 2, &self))
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = [0u8; N];
            let mut count = 0usize;
            while let Some(b) = seq.next_element::<u8>()? {
                if count >= N {
                    return Err(serde::de::Error::invalid_length(count + 1, &self));
                }
                out[count] = b;
                count += 1;
            }
            if count != N {
                return Err(serde::de::Error::invalid_length(count, &self));
            }
            Ok(out)
        }
    }
    deserializer.deserialize_any(ExactBytesVisitor::<N>(label))
}

impl<'de> Deserialize<'de> for HybridKemPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_exact_bytes::<D, HYBRID_KEM_PUBLIC_KEY_LEN>(
            deserializer,
            "HybridKemPublicKey",
        )?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// Hybrid X25519 + ML-KEM-768 ciphertext (`x25519_ephem_pk[32] || mlkem768_ct[1088]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemCiphertext {
    x25519: [u8; X25519_CIPHERTEXT_LEN],
    mlkem768: [u8; MLKEM768_CIPHERTEXT_LEN],
}

impl HybridKemCiphertext {
    /// Constructs and validates a `HybridKemCiphertext` from its X25519 and ML-KEM-768 parts.
    pub fn from_parts(
        x25519: [u8; X25519_CIPHERTEXT_LEN],
        mlkem768: [u8; MLKEM768_CIPHERTEXT_LEN],
    ) -> Result<Self, PqKemError> {
        if !is_canonical_nonzero_x25519_u(&x25519) {
            return Err(PqKemError::InvalidX25519Key);
        }
        ml_kem_768::CipherText::try_from_bytes(mlkem768)
            .map_err(|_| PqKemError::InvalidMlKemCiphertext)?;
        Ok(Self { x25519, mlkem768 })
    }

    /// Parses and validates a serialized `HybridKemCiphertext` (`1,120` bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqKemError> {
        if bytes.len() != HYBRID_KEM_CIPHERTEXT_LEN {
            return Err(PqKemError::InvalidCiphertextLength {
                expected: HYBRID_KEM_CIPHERTEXT_LEN,
                actual: bytes.len(),
            });
        }
        let mut x25519 = [0u8; X25519_CIPHERTEXT_LEN];
        x25519.copy_from_slice(&bytes[..X25519_CIPHERTEXT_LEN]);
        let mut mlkem768 = [0u8; MLKEM768_CIPHERTEXT_LEN];
        mlkem768.copy_from_slice(&bytes[X25519_CIPHERTEXT_LEN..]);
        Self::from_parts(x25519, mlkem768)
    }

    /// Serializes this ciphertext as `x25519[32] || mlkem768[1088]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEM_CIPHERTEXT_LEN);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem768);
        out
    }

    /// Serializes this ciphertext into a fixed-size byte array.
    #[must_use]
    pub fn to_byte_array(&self) -> [u8; HYBRID_KEM_CIPHERTEXT_LEN] {
        let mut out = [0u8; HYBRID_KEM_CIPHERTEXT_LEN];
        out[..X25519_CIPHERTEXT_LEN].copy_from_slice(&self.x25519);
        out[X25519_CIPHERTEXT_LEN..].copy_from_slice(&self.mlkem768);
        out
    }

    /// Returns the 32-byte X25519 ephemeral public key.
    #[must_use]
    pub const fn x25519_bytes(&self) -> &[u8; X25519_CIPHERTEXT_LEN] {
        &self.x25519
    }

    /// Returns the 1,088-byte FIPS 203 ML-KEM-768 ciphertext.
    #[must_use]
    pub const fn mlkem768_bytes(&self) -> &[u8; MLKEM768_CIPHERTEXT_LEN] {
        &self.mlkem768
    }
}

impl Serialize for HybridKemCiphertext {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_byte_array();
        if serializer.is_human_readable() {
            serializer.serialize_str(&crate::encode_hex(&bytes))
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}

impl<'de> Deserialize<'de> for HybridKemCiphertext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_exact_bytes::<D, HYBRID_KEM_CIPHERTEXT_LEN>(
            deserializer,
            "HybridKemCiphertext",
        )?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// Recipient hybrid X25519 + ML-KEM-768 keypair (secret material zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemKeypair {
    x25519_sk: [u8; X25519_SECRET_KEY_LEN],
    #[zeroize(skip)]
    x25519_pk: [u8; X25519_PUBLIC_KEY_LEN],
    mlkem_dk: ml_kem_768::DecapsKey,
    #[zeroize(skip)]
    mlkem_ek: ml_kem_768::EncapsKey,
}

impl fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("x25519_pk", &self.x25519_pk)
            .field("mlkem_ek_len", &MLKEM768_PUBLIC_KEY_LEN)
            .finish_non_exhaustive()
    }
}

impl HybridKemKeypair {
    /// Generates a fresh hybrid X25519 + ML-KEM-768 keypair from `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Result<Self, PqKemError> {
        let mut x25519_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        rng.try_fill_bytes(&mut *x25519_sk)
            .map_err(|_| PqKemError::RngFailure)?;
        if is_all_zero_ct(&x25519_sk) {
            return Err(PqKemError::RngFailure);
        }
        let x25519_pk = MontgomeryPoint::mul_base_clamped(*x25519_sk);
        if is_zero_x25519_output_ct(&x25519_pk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let (mlkem_ek, mlkem_dk) =
            ml_kem_768::KG::try_keygen_with_rng(rng).map_err(PqKemError::MlKemFailure)?;
        let out_sk = core::mem::replace(&mut *x25519_sk, [0u8; X25519_SECRET_KEY_LEN]);
        x25519_sk.zeroize();
        Ok(Self {
            x25519_sk: out_sk,
            x25519_pk: x25519_pk.to_bytes(),
            mlkem_dk,
            mlkem_ek,
        })
    }

    /// Deterministically derives a hybrid X25519 + ML-KEM-768 keypair from a non-zero 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, PqKemError> {
        if is_all_zero_ct(seed) {
            return Err(PqKemError::InvalidSeed);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"veylith.pq0.hybrid-kem.keygen.v1");
        hasher.update(seed);
        let mut xof = hasher.finalize_xof();

        let mut x25519_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        let mut mlkem_d = Zeroizing::new([0u8; 32]);
        let mut mlkem_z = Zeroizing::new([0u8; 32]);
        xof.fill(&mut *x25519_sk);
        xof.fill(&mut *mlkem_d);
        xof.fill(&mut *mlkem_z);

        if is_all_zero_ct(&x25519_sk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let x25519_pk = MontgomeryPoint::mul_base_clamped(*x25519_sk);
        if is_zero_x25519_output_ct(&x25519_pk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(*mlkem_d, *mlkem_z);
        let out_sk = core::mem::replace(&mut *x25519_sk, [0u8; X25519_SECRET_KEY_LEN]);
        x25519_sk.zeroize();
        Ok(Self {
            x25519_sk: out_sk,
            x25519_pk: x25519_pk.to_bytes(),
            mlkem_dk,
            mlkem_ek,
        })
    }

    /// Deterministically derives a valid `HybridKemKeypair` from `seed`, advancing a domain-separated
    /// counter if the derived X25519 scalar ever hits an all-zero edge case.
    #[must_use]
    pub fn from_seed_infallible(seed: &[u8; 32]) -> Self {
        if let Ok(kp) = Self::from_seed(seed) {
            return kp;
        }
        let mut ctr = 1u32;
        loop {
            let mut h = blake3::Hasher::new_derive_key("veylith.pq0.hybrid-kem.seed_retry.v1");
            h.update(seed);
            h.update(&ctr.to_le_bytes());
            let next_seed = Zeroizing::new(*h.finalize().as_bytes());
            if let Ok(kp) = Self::from_seed(&next_seed) {
                return kp;
            }
            ctr = ctr.wrapping_add(1);
        }
    }

    /// Returns the validated public key corresponding to this keypair.
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            x25519: self.x25519_pk,
            mlkem768: self.mlkem_ek.clone().into_bytes(),
        }
    }

    /// Exports the serialized secret key material (`x25519_sk[32] || mlkem768_dk[2400]`) wrapped in `Zeroizing`.
    #[must_use]
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; HYBRID_KEM_SECRET_KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; HYBRID_KEM_SECRET_KEY_LEN]);
        out[..X25519_SECRET_KEY_LEN].copy_from_slice(&self.x25519_sk);
        let dk_bytes = Zeroizing::new(self.mlkem_dk.clone().into_bytes());
        out[X25519_SECRET_KEY_LEN..].copy_from_slice(&*dk_bytes);
        out
    }

    /// Reconstructs and validates a `HybridKemKeypair` from serialized secret bytes (`2,432` bytes).
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, PqKemError> {
        if bytes.len() != HYBRID_KEM_SECRET_KEY_LEN {
            return Err(PqKemError::InvalidSecretKeyLength {
                expected: HYBRID_KEM_SECRET_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut x25519_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        x25519_sk.copy_from_slice(&bytes[..X25519_SECRET_KEY_LEN]);
        if is_all_zero_ct(&x25519_sk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let x25519_pk = MontgomeryPoint::mul_base_clamped(*x25519_sk);
        if is_zero_x25519_output_ct(&x25519_pk) {
            return Err(PqKemError::InvalidX25519Key);
        }

        let ek_start = X25519_SECRET_KEY_LEN + MLKEM768_DK_PKE_LEN;
        let mut ek_bytes = [0u8; MLKEM768_PUBLIC_KEY_LEN];
        ek_bytes.copy_from_slice(&bytes[ek_start..ek_start + MLKEM768_PUBLIC_KEY_LEN]);
        let mlkem_ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|_| PqKemError::InvalidMlKemSecretKey)?;

        let mut dk_bytes = Zeroizing::new([0u8; MLKEM768_SECRET_KEY_LEN]);
        dk_bytes.copy_from_slice(&bytes[X25519_SECRET_KEY_LEN..]);
        let mlkem_dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_bytes)
            .map_err(|_| PqKemError::InvalidMlKemSecretKey)?;

        Ok(Self {
            x25519_sk: *x25519_sk,
            x25519_pk: x25519_pk.to_bytes(),
            mlkem_dk,
            mlkem_ek,
        })
    }

    /// Decapsulates `ct` using both X25519 and ML-KEM-768 secret keys.
    pub fn decapsulate(
        &self,
        ct: &HybridKemCiphertext,
    ) -> Result<Zeroizing<[u8; HYBRID_KEM_SHARED_SECRET_LEN]>, PqKemError> {
        if is_all_zero_ct(&self.x25519_sk) {
            return Err(PqKemError::InvalidX25519Key);
        }

        let mut x25519_ss_pt = MontgomeryPoint(ct.x25519).mul_clamped(self.x25519_sk);
        let x25519_is_low_order = is_zero_x25519_output_ct(&x25519_ss_pt);
        let x25519_ss = Zeroizing::new(x25519_ss_pt.to_bytes());
        x25519_ss_pt.zeroize();

        let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(ct.mlkem768)
            .map_err(|_| PqKemError::InvalidMlKemCiphertext)?;
        let mlkem_ssk = self
            .mlkem_dk
            .try_decaps(&mlkem_ct)
            .map_err(PqKemError::MlKemFailure)?;
        let mlkem_ss = Zeroizing::new(mlkem_ssk.into_bytes());

        if x25519_is_low_order {
            return Err(PqKemError::LowOrderSharedSecret);
        }

        let pk = self.public_key();
        let mut combined = Zeroizing::new([0u8; HYBRID_KEM_SHARED_SECRET_LEN]);
        combine_hybrid_shared_secret_into(&x25519_ss, &mlkem_ss, &pk, ct, &mut combined);
        Ok(combined)
    }
}

/// Opt-in PQ-0 hybrid stealth output and derived secret material (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridStealthSecret {
    #[zeroize(skip)]
    pub output: OneTimeOutput,
    #[zeroize(skip)]
    pub kem_ciphertext: HybridKemCiphertext,
    shared_scalar: Scalar,
    shared_secret: [u8; HYBRID_KEM_SHARED_SECRET_LEN],
}

impl fmt::Debug for HybridStealthSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridStealthSecret")
            .field("output", &self.output)
            .field("kem_ciphertext", &self.kem_ciphertext)
            .finish_non_exhaustive()
    }
}

impl HybridStealthSecret {
    /// Returns the Ristretto255 blinding scalar bound to the hybrid stealth shared secret.
    #[must_use]
    pub const fn shared_scalar(&self) -> Scalar {
        self.shared_scalar
    }

    /// Returns the 32-byte hybrid stealth shared secret.
    #[must_use]
    pub const fn shared_secret(&self) -> &[u8; HYBRID_KEM_SHARED_SECRET_LEN] {
        &self.shared_secret
    }
}

/// Recovered PQ-0 hybrid stealth spend key and shared secret material (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridStealthRecovered {
    one_time_spend_sk: Scalar,
    shared_scalar: Scalar,
    shared_secret: [u8; HYBRID_KEM_SHARED_SECRET_LEN],
}

impl fmt::Debug for HybridStealthRecovered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridStealthRecovered")
            .finish_non_exhaustive()
    }
}

impl HybridStealthRecovered {
    /// Returns the recovered one-time Ristretto255 spend secret scalar for this output.
    #[must_use]
    pub const fn one_time_spend_sk(&self) -> Scalar {
        self.one_time_spend_sk
    }

    /// Returns the Ristretto255 blinding scalar matching `HybridStealthSecret::shared_scalar`.
    #[must_use]
    pub const fn shared_scalar(&self) -> Scalar {
        self.shared_scalar
    }

    /// Returns the 32-byte hybrid stealth shared secret matching `HybridStealthSecret::shared_secret`.
    #[must_use]
    pub const fn shared_secret(&self) -> &[u8; HYBRID_KEM_SHARED_SECRET_LEN] {
        &self.shared_secret
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_hybrid_stealth_keys_into(
    classic_shared: &[u8; 32],
    kem_ss: &[u8; HYBRID_KEM_SHARED_SECRET_LEN],
    tx_pubkey: &[u8; 32],
    view_pk: &[u8; 32],
    kem_ciphertext: &HybridKemCiphertext,
    output_index: u32,
    out_secret: &mut [u8; HYBRID_KEM_SHARED_SECRET_LEN],
) -> Scalar {
    let idx_bytes = output_index.to_le_bytes();
    let mut hasher = DomainHasher::new(HYBRID_STEALTH_KDF_DOMAIN, 8);
    hasher.update_part(&[CRYPTO_SUITE_PQ0_HYBRID_MLKEM768]);
    hasher.update_part(classic_shared);
    hasher.update_part(kem_ss);
    hasher.update_part(tx_pubkey);
    hasher.update_part(view_pk);
    hasher.update_part(&kem_ciphertext.x25519);
    hasher.update_part(&kem_ciphertext.mlkem768);
    hasher.update_part(&idx_bytes);
    hasher.finalize_into(out_secret);
    hash_to_scalar(HYBRID_STEALTH_SCALAR_DOMAIN, &[out_secret, &idx_bytes])
}

/// Derives an opt-in PQ-0 hybrid stealth one-time output and shared secret for a recipient
/// holding both a v1 DKSAP-v2 `StealthAddress` and a `HybridKemPublicKey`.
///
/// Combines classical Ristretto255 DKSAP ECDH with hybrid X25519 + ML-KEM-768 encapsulation
/// so passive quantum adversaries cannot recover memo secrets or output linkages.
pub fn derive_hybrid_stealth_secret(
    rng: &mut impl CryptoRngCore,
    addr: &StealthAddress,
    kem_pk: &HybridKemPublicKey,
    tx_secret: Scalar,
    output_index: u32,
) -> Result<HybridStealthSecret, PqKemError> {
    if tx_secret == Scalar::ZERO {
        return Err(PqKemError::InvalidStealthSecret);
    }
    let view_pt = decompress_non_identity(&addr.view_pk).ok_or(PqKemError::InvalidStealthSecret)?;
    let spend_pt =
        decompress_non_identity(&addr.spend_pk).ok_or(PqKemError::InvalidStealthSecret)?;

    let tx_pubkey = RistrettoPoint::mul_base(&tx_secret).compress().to_bytes();
    let classic_shared = Zeroizing::new((tx_secret * view_pt).compress().to_bytes());
    let (kem_ss, kem_ciphertext) = kem_pk.encapsulate(rng)?;

    let mut out = HybridStealthSecret {
        output: OneTimeOutput {
            tx_pubkey,
            output_pubkey: [0u8; 32],
            output_index,
        },
        kem_ciphertext,
        shared_scalar: Scalar::ZERO,
        shared_secret: [0u8; HYBRID_KEM_SHARED_SECRET_LEN],
    };
    let shared_scalar = derive_hybrid_stealth_keys_into(
        &classic_shared,
        &kem_ss,
        &tx_pubkey,
        &addr.view_pk,
        &out.kem_ciphertext,
        output_index,
        &mut out.shared_secret,
    );
    if shared_scalar == Scalar::ZERO {
        return Err(PqKemError::InvalidStealthSecret);
    }

    let one_time_pt = RistrettoPoint::mul_base(&shared_scalar) + spend_pt;
    if one_time_pt == RistrettoPoint::default() {
        return Err(PqKemError::InvalidStealthSecret);
    }
    out.shared_scalar = shared_scalar;
    out.output.output_pubkey = one_time_pt.compress().to_bytes();

    Ok(out)
}

/// Recovers and verifies an opt-in PQ-0 hybrid stealth output and shared secret using the
/// recipient's `StealthKeypair` and `HybridKemKeypair`.
pub fn recover_hybrid_stealth_secret(
    stealth_keys: &StealthKeypair,
    kem_keys: &HybridKemKeypair,
    out: &OneTimeOutput,
    kem_ciphertext: &HybridKemCiphertext,
) -> Result<HybridStealthRecovered, PqKemError> {
    if stealth_keys.view_sk == Scalar::ZERO || stealth_keys.spend_sk == Scalar::ZERO {
        return Err(PqKemError::InvalidStealthSecret);
    }
    let r_pt = decompress_non_identity(&out.tx_pubkey).ok_or(PqKemError::InvalidStealthSecret)?;
    let _out_pt =
        decompress_non_identity(&out.output_pubkey).ok_or(PqKemError::InvalidStealthSecret)?;

    let classic_shared = Zeroizing::new((stealth_keys.view_sk * r_pt).compress().to_bytes());
    let kem_ss = kem_keys.decapsulate(kem_ciphertext)?;
    let view_pk_bytes = stealth_keys.view_pk.compress().to_bytes();

    let mut recovered = HybridStealthRecovered {
        one_time_spend_sk: Scalar::ZERO,
        shared_scalar: Scalar::ZERO,
        shared_secret: [0u8; HYBRID_KEM_SHARED_SECRET_LEN],
    };
    let shared_scalar = Zeroizing::new(derive_hybrid_stealth_keys_into(
        &classic_shared,
        &kem_ss,
        &out.tx_pubkey,
        &view_pk_bytes,
        kem_ciphertext,
        out.output_index,
        &mut recovered.shared_secret,
    ));
    if *shared_scalar == Scalar::ZERO {
        return Err(PqKemError::InvalidStealthSecret);
    }

    let one_time_spend_sk = Zeroizing::new(*shared_scalar + stealth_keys.spend_sk);
    if *one_time_spend_sk == Scalar::ZERO {
        return Err(PqKemError::InvalidStealthSecret);
    }
    let expected_pk = RistrettoPoint::mul_base(&one_time_spend_sk)
        .compress()
        .to_bytes();
    if !ct_eq_bytes(&expected_pk, &out.output_pubkey) {
        return Err(PqKemError::InvalidStealthSecret);
    }

    recovered.one_time_spend_sk = *one_time_spend_sk;
    recovered.shared_scalar = *shared_scalar;
    Ok(recovered)
}

/// TLS 1.3 `X25519MLKEM768` (`0x11EC`, draft-ietf-tls-ecdhe-mlkem) client key share byte length (`1,216`).
pub const TLS_X25519_MLKEM768_CLIENT_SHARE_LEN: usize =
    MLKEM768_PUBLIC_KEY_LEN + X25519_PUBLIC_KEY_LEN;
/// TLS 1.3 `X25519MLKEM768` (`0x11EC`) server key share byte length (`1,120`).
pub const TLS_X25519_MLKEM768_SERVER_SHARE_LEN: usize =
    MLKEM768_CIPHERTEXT_LEN + X25519_PUBLIC_KEY_LEN;
/// TLS 1.3 `X25519MLKEM768` (`0x11EC`) raw combined shared secret length (`64`: `mlkem_ss || x25519_ss`).
pub const TLS_X25519_MLKEM768_SHARED_SECRET_LEN: usize = 64;

/// Ephemeral TLS 1.3 `X25519MLKEM768` client key exchange state (zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TlsX25519MlKem768Keypair {
    x25519_sk: [u8; X25519_SECRET_KEY_LEN],
    mlkem768_dk: ml_kem_768::DecapsKey,
    #[zeroize(skip)]
    client_share: Vec<u8>,
}

impl TlsX25519MlKem768Keypair {
    /// Generates a fresh ephemeral client key share (`mlkem768_ek[1184] || x25519_pk[32]`).
    pub fn generate(rng: &mut impl CryptoRngCore) -> Result<Self, PqKemError> {
        let mut x_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        let mut x_pk_opt = None;
        for _ in 0..64 {
            rng.try_fill_bytes(&mut *x_sk)
                .map_err(|_| PqKemError::RngFailure)?;
            if is_all_zero_ct(&x_sk) {
                continue;
            }
            let pt = MontgomeryPoint::mul_base_clamped(*x_sk);
            if !is_zero_x25519_output_ct(&pt) && is_canonical_nonzero_x25519_u(pt.as_bytes()) {
                x_pk_opt = Some(*pt.as_bytes());
                break;
            }
        }
        let x_pk = x_pk_opt.ok_or(PqKemError::RngFailure)?;
        let (ek, dk) =
            ml_kem_768::KG::try_keygen_with_rng(rng).map_err(|_| PqKemError::RngFailure)?;
        let ek_bytes = ek.into_bytes();
        let mut client_share = Vec::with_capacity(TLS_X25519_MLKEM768_CLIENT_SHARE_LEN);
        client_share.extend_from_slice(&ek_bytes);
        client_share.extend_from_slice(&x_pk);
        let out_sk = core::mem::replace(&mut *x_sk, [0u8; X25519_SECRET_KEY_LEN]);
        Ok(Self {
            x25519_sk: out_sk,
            mlkem768_dk: dk,
            client_share,
        })
    }

    /// Returns the `1,216`-byte TLS 1.3 `X25519MLKEM768` client `KeyShareEntry` bytes.
    #[must_use]
    pub fn client_share(&self) -> &[u8] {
        &self.client_share
    }

    /// Decapsulates the server's `1,120`-byte `KeyShareEntry` (`mlkem768_ct || x25519_pk`) into
    /// the raw 64-byte TLS 1.3 shared secret (`mlkem_ss || x25519_ss`).
    pub fn complete(
        self,
        server_share: &[u8],
    ) -> Result<Zeroizing<[u8; TLS_X25519_MLKEM768_SHARED_SECRET_LEN]>, PqKemError> {
        if server_share.len() != TLS_X25519_MLKEM768_SERVER_SHARE_LEN {
            return Err(PqKemError::InvalidCiphertextLength {
                expected: TLS_X25519_MLKEM768_SERVER_SHARE_LEN,
                actual: server_share.len(),
            });
        }
        let mut ct_arr = [0u8; MLKEM768_CIPHERTEXT_LEN];
        ct_arr.copy_from_slice(&server_share[..MLKEM768_CIPHERTEXT_LEN]);
        let mut srv_x_pk = [0u8; X25519_PUBLIC_KEY_LEN];
        srv_x_pk.copy_from_slice(&server_share[MLKEM768_CIPHERTEXT_LEN..]);
        if !is_canonical_nonzero_x25519_u(&srv_x_pk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let mut x_shared_pt = MontgomeryPoint(srv_x_pk).mul_clamped(self.x25519_sk);
        if is_zero_x25519_output_ct(&x_shared_pt) {
            x_shared_pt.0.zeroize();
            return Err(PqKemError::LowOrderSharedSecret);
        }
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| PqKemError::InvalidMlKemCiphertext)?;
        let mlkem_ss = Zeroizing::new(
            self.mlkem768_dk
                .try_decaps(&ct)
                .map_err(|_| PqKemError::InvalidMlKemCiphertext)?
                .into_bytes(),
        );
        let mut out = Zeroizing::new([0u8; TLS_X25519_MLKEM768_SHARED_SECRET_LEN]);
        out[..32].copy_from_slice(&*mlkem_ss);
        out[32..].copy_from_slice(x_shared_pt.as_bytes());
        x_shared_pt.0.zeroize();
        Ok(out)
    }

    /// Server-side `X25519MLKEM768` encapsulation against a `1,216`-byte client `KeyShareEntry`.
    /// Returns `(server_share_1120B, shared_secret_64B)`.
    pub fn encapsulate_for_tls(
        rng: &mut impl CryptoRngCore,
        client_share: &[u8],
    ) -> Result<
        (
            Vec<u8>,
            Zeroizing<[u8; TLS_X25519_MLKEM768_SHARED_SECRET_LEN]>,
        ),
        PqKemError,
    > {
        if client_share.len() != TLS_X25519_MLKEM768_CLIENT_SHARE_LEN {
            return Err(PqKemError::InvalidPublicKeyLength {
                expected: TLS_X25519_MLKEM768_CLIENT_SHARE_LEN,
                actual: client_share.len(),
            });
        }
        let mut ek_arr = [0u8; MLKEM768_PUBLIC_KEY_LEN];
        ek_arr.copy_from_slice(&client_share[..MLKEM768_PUBLIC_KEY_LEN]);
        let mut cli_x_pk = [0u8; X25519_PUBLIC_KEY_LEN];
        cli_x_pk.copy_from_slice(&client_share[MLKEM768_PUBLIC_KEY_LEN..]);
        if !is_canonical_nonzero_x25519_u(&cli_x_pk) {
            return Err(PqKemError::InvalidX25519Key);
        }
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| PqKemError::InvalidMlKemPublicKey)?;

        // Generate a single valid ephemeral X25519 keypair before ML-KEM encapsulation so
        // low-order client Curve25519 points fail fast without retrying or doing ML-KEM work.
        let mut srv_x_sk = Zeroizing::new([0u8; X25519_SECRET_KEY_LEN]);
        let mut srv_x_pk_opt = None;
        for _ in 0..64 {
            rng.try_fill_bytes(&mut *srv_x_sk)
                .map_err(|_| PqKemError::RngFailure)?;
            if is_all_zero_ct(&srv_x_sk) {
                continue;
            }
            let pk_pt = MontgomeryPoint::mul_base_clamped(*srv_x_sk);
            if !is_zero_x25519_output_ct(&pk_pt) && is_canonical_nonzero_x25519_u(pk_pt.as_bytes())
            {
                srv_x_pk_opt = Some(*pk_pt.as_bytes());
                break;
            }
        }
        let srv_x_pk = srv_x_pk_opt.ok_or(PqKemError::RngFailure)?;
        let mut x_shared_pt = MontgomeryPoint(cli_x_pk).mul_clamped(*srv_x_sk);
        if is_zero_x25519_output_ct(&x_shared_pt) {
            x_shared_pt.0.zeroize();
            return Err(PqKemError::LowOrderSharedSecret);
        }

        let (mlkem_ss_raw, ct_raw) = ek
            .try_encaps_with_rng(rng)
            .map_err(|_| PqKemError::RngFailure)?;
        let mlkem_ss = Zeroizing::new(mlkem_ss_raw.into_bytes());
        let ct_bytes = ct_raw.into_bytes();

        let mut server_share = Vec::with_capacity(TLS_X25519_MLKEM768_SERVER_SHARE_LEN);
        server_share.extend_from_slice(&ct_bytes);
        server_share.extend_from_slice(&srv_x_pk);
        let mut out = Zeroizing::new([0u8; TLS_X25519_MLKEM768_SHARED_SECRET_LEN]);
        out[..32].copy_from_slice(&*mlkem_ss);
        out[32..].copy_from_slice(x_shared_pt.as_bytes());
        x_shared_pt.0.zeroize();
        Ok((server_share, out))
    }
}

/// Decrypted `VeyNote v2` post-quantum note opening and user memo.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PqNoteMemoPlaintext {
    pub value_motes: u64,
    pub blinding: [u64; 4],
    pub memo_text: String,
}

impl fmt::Debug for PqNoteMemoPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqNoteMemoPlaintext")
            .field("value_motes", &"<redacted>")
            .field("blinding", &"<redacted>")
            .field("memo_text_len", &self.memo_text.len())
            .finish()
    }
}

fn pq_note_memo_keys(
    shared_secret: &[u8; HYBRID_KEM_SHARED_SECRET_LEN],
    note_commitment: &[u64; 4],
    kem_ct: &HybridKemCiphertext,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut commit_bytes = [0u8; 32];
    for (i, &limb) in note_commitment.iter().enumerate() {
        commit_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    let ct_bytes = kem_ct.to_byte_array();
    let enc_key = Zeroizing::new(crate::hash32(
        b"veylith.pq_note.memo.enc.v2",
        &[shared_secret.as_slice(), &commit_bytes, &ct_bytes],
    ));
    let mac_key = Zeroizing::new(crate::hash32(
        b"veylith.pq_note.memo.mac.v2",
        &[shared_secret.as_slice(), &commit_bytes, &ct_bytes],
    ));
    (enc_key, mac_key)
}

fn pq_note_memo_tag(
    mac_key: &[u8; 32],
    note_commitment: &[u64; 4],
    kem_ct: &HybridKemCiphertext,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(b"veylith.pq_note.memo.aad.v2");
    for &limb in note_commitment {
        mac.update(&limb.to_le_bytes());
    }
    mac.update(&kem_ct.to_byte_array());
    mac.update(ciphertext);
    *mac.finalize().as_bytes()
}

/// Encrypts a `VeyNote v2` `(value_motes, blinding, memo_text)` opening under a fresh
/// `HybridKemPublicKey` encapsulation bound to `note_commitment`.
pub fn encrypt_pq_note_memo(
    rng: &mut impl CryptoRngCore,
    recipient_kem_pk: &HybridKemPublicKey,
    note_commitment: &[u64; 4],
    value_motes: u64,
    blinding: [u64; 4],
    memo_text: &str,
) -> Result<(HybridKemCiphertext, crate::EncryptedMemo), PqKemError> {
    let (shared_secret, kem_ct) = recipient_kem_pk.encapsulate(rng)?;
    let (enc_key, mac_key) = pq_note_memo_keys(&shared_secret, note_commitment, &kem_ct);

    let mut end = memo_text.len().min(crate::MAX_MEMO_TEXT_LEN);
    while !memo_text.is_char_boundary(end) {
        end -= 1;
    }
    let text_bytes = &memo_text.as_bytes()[..end];

    let mut plain = Zeroizing::new([0u8; crate::MEMO_PLAINTEXT_LEN]);
    // Bytes 0..32 reserved zero for native VYLT (matches MEMO_PLAINTEXT_LEN layout).
    plain[32..40].copy_from_slice(&value_motes.to_le_bytes());
    for (i, &limb) in blinding.iter().enumerate() {
        plain[40 + i * 8..48 + i * 8].copy_from_slice(&limb.to_le_bytes());
    }
    plain[72] = text_bytes.len() as u8;
    plain[73..73 + text_bytes.len()].copy_from_slice(text_bytes);

    let mut stream_hasher = blake3::Hasher::new_keyed(&enc_key);
    stream_hasher.update(b"veylith.pq_note.memo.stream.v2");
    let mut keystream = Zeroizing::new([0u8; crate::MEMO_PLAINTEXT_LEN]);
    stream_hasher.finalize_xof().fill(&mut *keystream);

    let mut ciphertext = vec![0u8; crate::MEMO_PLAINTEXT_LEN];
    for i in 0..crate::MEMO_PLAINTEXT_LEN {
        ciphertext[i] = plain[i] ^ keystream[i];
    }
    let tag = pq_note_memo_tag(&mac_key, note_commitment, &kem_ct, &ciphertext);
    Ok((kem_ct, crate::EncryptedMemo { ciphertext, tag }))
}

/// Attempts to decrypt and authenticate a `VeyNote v2` note memo using `recipient_kem`.
///
/// Verifies the BLAKE3 keyed MAC bound to `(note_commitment, kem_ct)` in constant time,
/// canonical Goldilocks blinding limbs, zero padding bytes, and UTF-8 memo text.
pub fn decrypt_pq_note_memo(
    recipient_kem: &HybridKemKeypair,
    note_commitment: &[u64; 4],
    kem_ct: &HybridKemCiphertext,
    memo: &crate::EncryptedMemo,
) -> Option<PqNoteMemoPlaintext> {
    if memo.ciphertext.len() != crate::MEMO_PLAINTEXT_LEN {
        return None;
    }
    let shared_secret = recipient_kem.decapsulate(kem_ct).ok()?;
    let (enc_key, mac_key) = pq_note_memo_keys(&shared_secret, note_commitment, kem_ct);
    let expected_tag = pq_note_memo_tag(&mac_key, note_commitment, kem_ct, &memo.ciphertext);
    if !crate::ct_eq_bytes(&memo.tag, &expected_tag) {
        return None;
    }

    let mut stream_hasher = blake3::Hasher::new_keyed(&enc_key);
    stream_hasher.update(b"veylith.pq_note.memo.stream.v2");
    let mut keystream = Zeroizing::new([0u8; crate::MEMO_PLAINTEXT_LEN]);
    stream_hasher.finalize_xof().fill(&mut *keystream);

    let mut plain = Zeroizing::new([0u8; crate::MEMO_PLAINTEXT_LEN]);
    for i in 0..crate::MEMO_PLAINTEXT_LEN {
        plain[i] = memo.ciphertext[i] ^ keystream[i];
    }
    if plain[..32] != [0u8; 32] {
        return None;
    }
    let mut val_bytes = [0u8; 8];
    val_bytes.copy_from_slice(&plain[32..40]);
    let value_motes = u64::from_le_bytes(val_bytes);

    let mut blinding = [0u64; 4];
    for (i, limb) in blinding.iter_mut().enumerate() {
        let mut lb = [0u8; 8];
        lb.copy_from_slice(&plain[40 + i * 8..48 + i * 8]);
        let v = u64::from_le_bytes(lb);
        if v >= crate::poseidon2::GOLDILOCKS_MODULUS {
            return None;
        }
        *limb = v;
    }
    let text_len = plain[72] as usize;
    if text_len > crate::MAX_MEMO_TEXT_LEN {
        return None;
    }
    if plain[73 + text_len..].iter().any(|&b| b != 0) {
        return None;
    }
    let memo_text = std::str::from_utf8(&plain[73..73 + text_len])
        .ok()?
        .to_string();
    Some(PqNoteMemoPlaintext {
        value_motes,
        blinding,
        memo_text,
    })
}

#[cfg(test)]
mod pass7_tests {
    use super::*;
    use crate::DeterministicRng;

    #[test]
    fn pq_note_memo_roundtrips_and_rejects_commitment_or_ciphertext_tamper() {
        let mut rng = DeterministicRng::from_seed(7799);
        let kp = HybridKemKeypair::generate(&mut rng).expect("generate hybrid kem");
        let other = HybridKemKeypair::generate(&mut rng).expect("generate other kem");
        let commit = [11u64, 22, 33, 44];
        let blinding = [101u64, 202, 303, 404];
        let (kem_ct, memo) = encrypt_pq_note_memo(
            &mut rng,
            &kp.public_key(),
            &commit,
            42_000,
            blinding,
            "pq-note",
        )
        .expect("encrypt pq memo");

        let opened = decrypt_pq_note_memo(&kp, &commit, &kem_ct, &memo).expect("decrypt pq memo");
        assert_eq!(opened.value_motes, 42_000);
        assert_eq!(opened.blinding, blinding);
        assert_eq!(opened.memo_text, "pq-note");

        // Wrong recipient must fail.
        assert!(decrypt_pq_note_memo(&other, &commit, &kem_ct, &memo).is_none());
        // Tampered commitment AAD must fail.
        let mut bad_commit = commit;
        bad_commit[0] ^= 1;
        assert!(decrypt_pq_note_memo(&kp, &bad_commit, &kem_ct, &memo).is_none());
        // Tampered ciphertext must fail.
        let mut bad_memo = memo.clone();
        bad_memo.ciphertext[0] ^= 0x80;
        assert!(decrypt_pq_note_memo(&kp, &commit, &kem_ct, &bad_memo).is_none());
    }

    #[test]
    fn tls_x25519_mlkem768_rejects_low_order_client_share_immediately() {
        let mut rng = DeterministicRng::from_seed(7798);
        let cli = TlsX25519MlKem768Keypair::generate(&mut rng).expect("generate tls kx");
        let mut low_order_share = cli.client_share().to_vec();
        // Overwrite the 32-byte X25519 client share with order-4 point u = 1 ([1, 0, ..., 0]).
        low_order_share[MLKEM768_PUBLIC_KEY_LEN..].fill(0);
        low_order_share[MLKEM768_PUBLIC_KEY_LEN] = 1;
        assert_eq!(
            TlsX25519MlKem768Keypair::encapsulate_for_tls(&mut rng, &low_order_share),
            Err(PqKemError::LowOrderSharedSecret)
        );
    }

    #[test]
    fn rejects_non_canonical_x25519_u_coordinates_in_pubkey_and_ciphertext() {
        let mut rng = DeterministicRng::from_seed(7701);
        let kp = HybridKemKeypair::generate(&mut rng).expect("generate hybrid kem");
        let pk = kp.public_key();
        let (_, ct) = pk.encapsulate(&mut rng).expect("encapsulate");

        // Bit 255 set in X25519 public key and ciphertext must be rejected.
        let mut bad_pk_x = *pk.x25519_bytes();
        bad_pk_x[31] |= 0x80;
        assert_eq!(
            HybridKemPublicKey::from_parts(bad_pk_x, *pk.mlkem768_bytes()),
            Err(PqKemError::InvalidX25519Key)
        );
        let mut bad_ct_x = *ct.x25519_bytes();
        bad_ct_x[31] |= 0x80;
        assert_eq!(
            HybridKemCiphertext::from_parts(bad_ct_x, *ct.mlkem768_bytes()),
            Err(PqKemError::InvalidX25519Key)
        );

        // Values in [2^255 - 19, 2^255 - 1] must be rejected.
        let mut ge_prime = [0xffu8; 32];
        ge_prime[31] = 0x7f;
        ge_prime[0] = 0xed; // 2^255 - 19 == 0 mod p
        assert_eq!(
            HybridKemPublicKey::from_parts(ge_prime, *pk.mlkem768_bytes()),
            Err(PqKemError::InvalidX25519Key)
        );
        ge_prime[0] = 0xee; // 2^255 - 18 == 1 mod p (non-canonical!)
        assert_eq!(
            HybridKemPublicKey::from_parts(ge_prime, *pk.mlkem768_bytes()),
            Err(PqKemError::InvalidX25519Key)
        );
        assert_eq!(
            HybridKemCiphertext::from_parts(ge_prime, *ct.mlkem768_bytes()),
            Err(PqKemError::InvalidX25519Key)
        );
    }
}
