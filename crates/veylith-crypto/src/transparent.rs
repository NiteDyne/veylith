//! Ristretto255 transparent account addresses (`VYLTP...`), HD child derivation, and Schnorr auth.

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::CryptoRngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    format_transparent_address, format_transparent_address_for_network, hash_to_scalar,
    hedged_nonzero_scalar, onion, random_nonzero_scalar, AddressNetwork,
};

/// Canonical prefix for public / exchange transparent addresses (`VYLTP...`).
pub const TRANSPARENT_ADDR_PREFIX: &str = crate::address::PUBLIC_ADDR_PREFIX_MAINNET;

/// Ristretto255 transparent account keypair (`VYLTP...`) supporting Schnorr authorization and HD child derivation.
#[derive(Clone)]
pub struct TransparentKeypair {
    sk: Scalar,
    pk: [u8; 32],
}

impl std::fmt::Debug for TransparentKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransparentKeypair")
            .field("pk", &self.pk)
            .field("sk", &"<redacted>")
            .finish()
    }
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

    /// Deterministically derives the companion `VYLTP...` account key from a stealth wallet's `spend_sk`.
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

    /// Returns the canonical `VYLTP...` public / exchange address string.
    pub fn address(&self) -> String {
        format_transparent_address(&self.pk)
    }

    /// Returns the `VYLTP...` (Mainnet) or `VYTTP...` (Testnet) public address string.
    pub fn address_for_network(&self, network: AddressNetwork) -> String {
        format_transparent_address_for_network(&self.pk, network)
    }

    /// Signs `message` under `domain` using hedged-nonce domain-separated Ristretto255 Schnorr.
    pub fn sign(
        &self,
        rng: &mut impl CryptoRngCore,
        domain: &[u8],
        message: &[u8],
    ) -> ([u8; 32], [u8; 32]) {
        let k = hedged_nonzero_scalar(
            rng,
            b"veylith.transparent.nonce.v1",
            &self.sk,
            &[domain, &self.pk, message],
        );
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
