//! Cofactor-free Ristretto255 Verifiable Random Function (`veylith-crypto::vrf`) and
//! deterministic `EpochBeacon` derivation for unpredictable `VeyDAG` leader schedules.

use std::collections::BTreeSet;
use std::fmt;

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar, traits::VartimeMultiscalarMul};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    decompress_non_identity, hash32, hash_to_scalar, hash_wide, random_nonzero_scalar,
    DeterministicRng,
};

/// Verified 32-byte unbiased VRF output `beta = BLAKE3(gamma)`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct VrfOutput(pub [u8; 32]);

/// Compact 96-byte Ristretto255 ECVRF proof (`gamma || challenge || response`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VrfProof {
    pub gamma: [u8; 32],
    pub challenge: [u8; 32],
    pub response: [u8; 32],
}

/// Typed errors for `VrfKeypair` construction or serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VrfError {
    InvalidSecretKey,
}

impl fmt::Display for VrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => f.write_str("VRF secret scalar is zero or non-canonical"),
        }
    }
}

impl std::error::Error for VrfError {}

/// Validator VRF secret/public keypair (`Ristretto255`, zeroized on drop).
#[derive(Clone)]
pub struct VrfKeypair {
    secret: Scalar,
    public: [u8; 32],
}

impl Drop for VrfKeypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn vrf_hash_to_group(pubkey: &[u8; 32], alpha: &[u8]) -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.vrf.h2g.v1", &[pubkey, alpha]))
}

impl VrfKeypair {
    /// Generates a fresh VRF keypair using `rng`.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let secret = random_nonzero_scalar(rng);
        let public = RistrettoPoint::mul_base(&secret).compress().to_bytes();
        Self { secret, public }
    }

    /// Derives a deterministic test VRF keypair from `seed`.
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = DeterministicRng::from_seed(seed);
        Self::generate(&mut rng)
    }

    /// Reconstructs a `VrfKeypair` from canonical non-zero 32-byte scalar bytes.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, VrfError> {
        let Some(secret) = Scalar::from_canonical_bytes(*bytes).into_option() else {
            return Err(VrfError::InvalidSecretKey);
        };
        if secret == Scalar::ZERO {
            return Err(VrfError::InvalidSecretKey);
        }
        let public = RistrettoPoint::mul_base(&secret).compress().to_bytes();
        Ok(Self { secret, public })
    }

    /// Exports the 32-byte secret scalar wrapped in `Zeroizing`.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Returns the 32-byte compressed Ristretto255 VRF public key.
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// Evaluates the VRF on input `alpha` and produces a publicly verifiable proof.
    pub fn prove(&self, rng: &mut impl CryptoRngCore, alpha: &[u8]) -> (VrfOutput, VrfProof) {
        let h_pt = vrf_hash_to_group(&self.public, alpha);
        let h_bytes = h_pt.compress().to_bytes();
        let gamma_pt = self.secret * h_pt;
        let gamma = gamma_pt.compress().to_bytes();

        let mut hedged_rand = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *hedged_rand);
        let secret_bytes = Zeroizing::new(self.secret.to_bytes());
        let k = Zeroizing::new(hash_to_scalar(
            b"veylith.vrf.nonce.v1",
            &[&*secret_bytes, &self.public, &h_bytes, &*hedged_rand],
        ));
        let u_bytes = RistrettoPoint::mul_base(&k).compress().to_bytes();
        let v_bytes = (*k * h_pt).compress().to_bytes();

        let c = hash_to_scalar(
            b"veylith.vrf.chal.v1",
            &[&self.public, &h_bytes, &gamma, &u_bytes, &v_bytes],
        );
        let s = *k + c * self.secret;
        let output = VrfOutput(hash32(b"veylith.vrf.beta.v1", &[&gamma]));
        let proof = VrfProof {
            gamma,
            challenge: c.to_bytes(),
            response: s.to_bytes(),
        };
        (output, proof)
    }
}

/// Verifies an ECVRF proof against `pubkey` and `alpha`, returning `Some(VrfOutput)` iff valid.
pub fn verify_vrf(pubkey: &[u8; 32], alpha: &[u8], proof: &VrfProof) -> Option<VrfOutput> {
    let pk_pt = decompress_non_identity(pubkey)?;
    let gamma_pt = decompress_non_identity(&proof.gamma)?;
    let c = Scalar::from_canonical_bytes(proof.challenge).into_option()?;
    let s = Scalar::from_canonical_bytes(proof.response).into_option()?;

    let h_pt = vrf_hash_to_group(pubkey, alpha);
    let h_bytes = h_pt.compress().to_bytes();
    let neg_c = -c;
    let u_pt = RistrettoPoint::vartime_double_scalar_mul_basepoint(&neg_c, &pk_pt, &s);
    let v_pt = RistrettoPoint::vartime_multiscalar_mul([s, neg_c], [h_pt, gamma_pt]);
    let u_bytes = u_pt.compress().to_bytes();
    let v_bytes = v_pt.compress().to_bytes();

    let expected_c = hash_to_scalar(
        b"veylith.vrf.chal.v1",
        &[pubkey, &h_bytes, &proof.gamma, &u_bytes, &v_bytes],
    );
    if expected_c != c {
        return None;
    }
    Some(VrfOutput(hash32(b"veylith.vrf.beta.v1", &[&proof.gamma])))
}

/// Multiplies two `u128` values into an exact 256-bit unsigned integer `(hi, lo)`.
fn mul_u128_u256(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;

    let lo_lo = a_lo * b_lo;
    let lo_hi = a_lo * b_hi;
    let hi_lo = a_hi * b_lo;
    let hi_hi = a_hi * b_hi;

    let mid = (lo_lo >> 64) + (lo_hi as u64 as u128) + (hi_lo as u64 as u128);
    let lo = (lo_lo & u128::from(u64::MAX)) | (mid << 64);
    let hi = hi_hi + (lo_hi >> 64) + (hi_lo >> 64) + (mid >> 64);
    (hi, lo)
}

/// Deterministic zero-float cryptographic sortition threshold test:
/// returns `true` with probability `min(1, (stake * target_seats) / total_stake)`.
pub fn vrf_sortition_selected(
    beta: &VrfOutput,
    stake: u128,
    total_stake: u128,
    target_seats: u64,
) -> bool {
    if stake == 0 || total_stake == 0 || target_seats == 0 {
        return false;
    }
    let (num_hi, num_lo) = mul_u128_u256(stake, u128::from(target_seats));
    if num_hi > 0 || num_lo >= total_stake {
        return true;
    }
    let mut hi_bytes = [0u8; 16];
    hi_bytes.copy_from_slice(&beta.0[..16]);
    let v = u128::from_be_bytes(hi_bytes);
    let (lhs_hi, _) = mul_u128_u256(v, total_stake);
    lhs_hi < num_lo
}

/// Combines verified per-validator VRF outputs into an order-independent 32-byte `EpochBeacon`.
pub struct EpochBeacon;

impl EpochBeacon {
    /// Derives a unique epoch beacon from `epoch`, `prev_beacon`, and a set of verified VRF outputs.
    pub fn derive(epoch: u64, prev_beacon: [u8; 32], verified_outputs: &[VrfOutput]) -> [u8; 32] {
        let mut unique = BTreeSet::new();
        for out in verified_outputs {
            unique.insert(out.0);
        }
        let epoch_le = epoch.to_le_bytes();
        let count_le = (unique.len() as u64).to_le_bytes();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(3 + unique.len());
        parts.push(&epoch_le);
        parts.push(&prev_beacon);
        parts.push(&count_le);
        for item in &unique {
            parts.push(item);
        }
        hash32(b"veylith.vrf.epoch_beacon.v1", &parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecvrf_proves_verifies_and_rejects_forgeries() {
        let mut rng = DeterministicRng::from_seed(777);
        let kp = VrfKeypair::generate(&mut rng);
        let other = VrfKeypair::generate(&mut rng);
        let alpha = b"veylith-epoch-1-round-seed";

        let (beta, proof) = kp.prove(&mut rng, alpha);
        assert_eq!(verify_vrf(&kp.public(), alpha, &proof), Some(beta));
        assert!(verify_vrf(&other.public(), alpha, &proof).is_none());
        assert!(verify_vrf(&kp.public(), b"wrong-alpha", &proof).is_none());

        let mut bad_gamma = proof;
        bad_gamma.gamma[0] ^= 0x01;
        assert!(verify_vrf(&kp.public(), alpha, &bad_gamma).is_none());

        let mut bad_chal = proof;
        bad_chal.challenge[31] ^= 0x10;
        assert!(verify_vrf(&kp.public(), alpha, &bad_chal).is_none());

        let mut bad_resp = proof;
        bad_resp.response[0] ^= 0x80;
        assert!(verify_vrf(&kp.public(), alpha, &bad_resp).is_none());

        assert!(verify_vrf(&[0u8; 32], alpha, &proof).is_none());
    }

    #[test]
    fn vrf_sortition_and_order_independent_epoch_beacon() {
        let low = VrfOutput([0u8; 32]);
        let mid = VrfOutput([0x7F; 32]);
        let high = VrfOutput([0xFF; 32]);

        assert!(!vrf_sortition_selected(&low, 0, 1_000, 4));
        assert!(!vrf_sortition_selected(&low, 100, 0, 4));
        assert!(vrf_sortition_selected(&high, 1_000, 1_000, 1));
        assert!(vrf_sortition_selected(&high, 300, 1_000, 4));
        assert!(vrf_sortition_selected(&low, 1, 1_000_000, 1));
        assert!(!vrf_sortition_selected(&high, 1, 1_000_000, 1));
        assert!(!vrf_sortition_selected(&mid, 400, 1_000, 1));
        assert!(vrf_sortition_selected(&mid, 600, 1_000, 1));

        let mut rng = DeterministicRng::from_seed(888);
        let v1 = VrfKeypair::from_seed(11);
        let v2 = VrfKeypair::from_seed(22);
        let v3 = VrfKeypair::from_seed(33);
        let (o1, p1) = v1.prove(&mut rng, b"epoch-4");
        let (o2, p2) = v2.prove(&mut rng, b"epoch-4");
        let (o3, p3) = v3.prove(&mut rng, b"epoch-4");
        assert_eq!(verify_vrf(&v1.public(), b"epoch-4", &p1), Some(o1));
        assert_eq!(verify_vrf(&v2.public(), b"epoch-4", &p2), Some(o2));
        assert_eq!(verify_vrf(&v3.public(), b"epoch-4", &p3), Some(o3));

        let prev = [0xAA; 32];
        let b_fwd = EpochBeacon::derive(4, prev, &[o1, o2, o3]);
        let b_rev = EpochBeacon::derive(4, prev, &[o3, o1, o2, o1]);
        assert_eq!(b_fwd, b_rev);
        assert_ne!(b_fwd, EpochBeacon::derive(5, prev, &[o1, o2, o3]));
    }

    #[test]
    fn vrf_hedged_nonce_resists_reused_rng_state() {
        let kp = VrfKeypair::from_seed(777);
        let mut rng_a = DeterministicRng::from_seed(42);
        let mut rng_b = DeterministicRng::from_seed(42);

        let (o1, p1) = kp.prove(&mut rng_a, b"epoch-100");
        let (o2, p2) = kp.prove(&mut rng_b, b"epoch-101");
        assert_eq!(verify_vrf(&kp.public(), b"epoch-100", &p1), Some(o1));
        assert_eq!(verify_vrf(&kp.public(), b"epoch-101", &p2), Some(o2));

        let c1 = Scalar::from_canonical_bytes(p1.challenge).unwrap();
        let s1 = Scalar::from_canonical_bytes(p1.response).unwrap();
        let c2 = Scalar::from_canonical_bytes(p2.challenge).unwrap();
        let s2 = Scalar::from_canonical_bytes(p2.response).unwrap();
        // Distinct nonces mean (s1 - s2) / (c1 - c2) must not recover the secret key.
        assert_ne!(c1, c2);
        let candidate_sk = (s1 - s2) * (c1 - c2).invert();
        assert_ne!(
            RistrettoPoint::mul_base(&candidate_sk)
                .compress()
                .to_bytes(),
            kp.public()
        );
    }
}
