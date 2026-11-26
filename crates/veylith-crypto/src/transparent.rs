//! Ristretto255 transparent account addresses (`vylt_t...`), HD child derivation, and Schnorr auth.

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::CryptoRngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    decode_hex32, encode_hex, hash_to_scalar, is_valid_non_identity_point, onion,
    random_nonzero_scalar,
};

/// Canonical prefix for public / exchange transparent addresses (`vylt_t<64-hex>`).
pub const TRANSPARENT_ADDR_PREFIX: &str = "vylt_t";

/// Formats a compressed 32-byte Ristretto255 public key into a `vylt_t...` transparent address.
pub fn format_transparent_address(pubkey: &[u8; 32]) -> String {
    format!("{TRANSPARENT_ADDR_PREFIX}{}", encode_hex(pubkey))
}

/// Parses and validates a `vylt_t<64-hex>` transparent / exchange address into a non-identity Ristretto255 key.
pub fn parse_transparent_address(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix(TRANSPARENT_ADDR_PREFIX)
        .ok_or("transparent address must start with 'vylt_t'")?;
    if hex_part.len() != 64 {
        return Err("transparent address must contain 64 hex characters after 'vylt_t'");
    }
    let pk = decode_hex32(hex_part).ok_or("invalid hexadecimal encoding in transparent address")?;
    if !is_valid_non_identity_point(&pk) {
        return Err("transparent address encodes an invalid or identity curve point");
    }
    Ok(pk)
}

/// Ristretto255 transparent account keypair (`vylt_t...`) supporting Schnorr authorization and HD child derivation.
#[derive(Clone, Debug)]
pub struct TransparentKeypair {
    sk: Scalar,
    pk: [u8; 32],
}

impl Drop for TransparentKeypair {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl TransparentKeypair {
    /// Generates a fresh random transparent keypair using `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let sk = random_nonzero_scalar(rng);
        let pk = RistrettoPoint::mul_base(&sk).compress().to_bytes();
        Self { sk, pk }
    }

    /// Constructs a `TransparentKeypair` from a non-zero Ristretto255 scalar.
    pub fn from_secret_scalar(sk: Scalar) -> Option<Self> {
        if sk == Scalar::ZERO {
            return None;
        }
        let pk = RistrettoPoint::mul_base(&sk).compress().to_bytes();
        Some(Self { sk, pk })
    }

    /// Deterministically derives the companion `vylt_t...` account key from a stealth wallet's `spend_sk`.
    pub fn derive_from_spend_key(spend_sk: &Scalar) -> Self {
        let spend_bytes = Zeroizing::new(spend_sk.to_bytes());
        let mut ctr = 0u32;
        loop {
            let ctr_le = ctr.to_le_bytes();
            let s = hash_to_scalar(
                b"veylith.transparent.account_key.v1",
                &[spend_bytes.as_slice(), &ctr_le],
            );
            if s != Scalar::ZERO {
                let pk = RistrettoPoint::mul_base(&s).compress().to_bytes();
                return Self { sk: s, pk };
            }
            ctr = ctr.wrapping_add(1);
        }
    }

    /// Deterministically derives an HD child deposit keypair from a master 32-byte seed and `index`.
    pub fn derive_child(seed: &[u8; 32], index: u32) -> Self {
        let idx_le = index.to_le_bytes();
        let mut tweak = 0u32;
        loop {
            let tweak_le = tweak.to_le_bytes();
            let s = hash_to_scalar(
                b"veylith.transparent.hd_child.v1",
                &[seed, &idx_le, &tweak_le],
            );
            if s != Scalar::ZERO {
                let pk = RistrettoPoint::mul_base(&s).compress().to_bytes();
                return Self { sk: s, pk };
            }
            tweak = tweak.wrapping_add(1);
        }
    }

    /// Returns the compressed 32-byte public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.pk
    }

    /// Returns the canonical `vylt_t...` public / exchange address string.
    pub fn address(&self) -> String {
        format_transparent_address(&self.pk)
    }

    /// Signs `message` under `domain` using domain-separated Ristretto255 Schnorr.
    pub fn sign(
        &self,
        rng: &mut impl CryptoRngCore,
        domain: &[u8],
        message: &[u8],
    ) -> ([u8; 32], [u8; 32]) {
        let k = Zeroizing::new(random_nonzero_scalar(rng));
        let r_bytes = RistrettoPoint::mul_base(&k).compress().to_bytes();
        let c = hash_to_scalar(domain, &[&self.pk, &r_bytes, message]);
        let s = (*k) + c * self.sk;
        (r_bytes, s.to_bytes())
    }
}

/// Verifies a transparent-lane Ristretto255 Schnorr signature authored by `TransparentKeypair::sign`.
pub fn verify_transparent_sig(
    pubkey: &[u8; 32],
    domain: &[u8],
    message: &[u8],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    onion::verify_schnorr(pubkey, domain, message, r_bytes, s_bytes)
}
