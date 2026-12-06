//! VeilStake 2-of-2 equivocation trapdoor signatures bound to epoch slope Merkle commitments.

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    decompress_non_identity, hash32, hash_to_scalar, hedged_nonzero_scalar,
    merkle::{MerkleAccumulator, MerkleProof},
    onion, random_nonzero_scalar,
};

/// Domain separation tag for validator quorum checkpoint Schnorr attestations.
pub const CHECKPOINT_SIG_DOMAIN: &[u8] = b"veylith.node.checkpoint.sig.v1";

/// Computes the deterministic Merkle leaf binding a VeilStake validator's `(epoch, round)` slope commitment.
pub fn slope_commitment_leaf(epoch: u64, round: u64, slope_commitment: &[u8; 32]) -> [u8; 32] {
    hash32(
        b"veylith.veil_stake.slope_leaf.v1",
        &[&epoch.to_le_bytes(), &round.to_le_bytes(), slope_commitment],
    )
}

/// Returns the required Merkle tree depth for an epoch of `epoch_rounds` rounds.
pub fn epoch_slope_tree_depth(epoch_rounds: u64) -> Option<usize> {
    if epoch_rounds == 0 {
        return None;
    }
    let count = usize::try_from(epoch_rounds).ok()?;
    Some(count.checked_next_power_of_two()?.trailing_zeros() as usize)
}

/// Pre-committed per-epoch VeilStake round slope schedule.
///
/// Fixing `epoch_slope_root` at epoch registration prevents a Byzantine validator from
/// swapping `slope_commitment` between conflicting signatures to evade 2-of-2 extraction.
#[derive(Clone, Debug)]
pub struct EpochTrapdoorSchedule {
    pub epoch: u64,
    pub epoch_rounds: u64,
    pub epoch_slope_root: [u8; 32],
    tree: MerkleAccumulator,
}

/// VeilStake 2-of-2 one-time equivocation trapdoor secret for confidential validator slashing (zeroized on drop).
#[derive(Clone)]
pub struct TrapdoorValidatorKey {
    pub nf_burn_secret: Scalar,
    pub burn_commitment: [u8; 32],
    pub round_seed: [u8; 32],
}

impl std::fmt::Debug for TrapdoorValidatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrapdoorValidatorKey")
            .field("burn_commitment", &self.burn_commitment)
            .field("nf_burn_secret", &"<redacted>")
            .field("round_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for TrapdoorValidatorKey {
    fn drop(&mut self) {
        self.nf_burn_secret.zeroize();
        self.round_seed.zeroize();
    }
}

/// Per-round trapdoor signature emitted inside a VeyDAG header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTrapdoorSig {
    pub epoch: u64,
    pub round: u64,
    pub slope_commitment: [u8; 32],
    pub slope_proof: MerkleProof,
    pub challenge: [u8; 32],
    pub response: [u8; 32],
}

impl TrapdoorValidatorKey {
    /// Creates a new confidential validator trapdoor identity with a non-zero burn secret.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let nf_burn_secret = random_nonzero_scalar(rng);
        let burn_commitment = RistrettoPoint::mul_base(&nf_burn_secret)
            .compress()
            .to_bytes();
        let mut round_seed = [0u8; 32];
        rng.fill_bytes(&mut round_seed);
        Self {
            nf_burn_secret,
            burn_commitment,
            round_seed,
        }
    }

    fn round_slope(&self, epoch: u64, round: u64) -> Scalar {
        hash_to_scalar(
            b"veylith.veil_stake.round_slope.v1",
            &[&self.round_seed, &epoch.to_le_bytes(), &round.to_le_bytes()],
        )
    }

    /// Commits to every round's slope `K_{e,r}` up front for `epoch_rounds` rounds.
    pub fn prepare_epoch(&self, epoch: u64, epoch_rounds: u64) -> Option<EpochTrapdoorSchedule> {
        if epoch_rounds == 0 {
            return None;
        }
        let mut tree = MerkleAccumulator::default();
        for r in 0..epoch_rounds {
            let k_er = Zeroizing::new(self.round_slope(epoch, r));
            let slope_commitment = RistrettoPoint::mul_base(&k_er).compress().to_bytes();
            tree.append(slope_commitment_leaf(epoch, r, &slope_commitment));
        }
        Some(EpochTrapdoorSchedule {
            epoch,
            epoch_rounds,
            epoch_slope_root: tree.root(),
            tree,
        })
    }

    /// Produces a verifiable single-round signature bound to the validator's epoch slope schedule.
    pub fn sign_round_header(
        &self,
        schedule: &EpochTrapdoorSchedule,
        round: u64,
        header_digest: [u8; 32],
    ) -> Option<RoundTrapdoorSig> {
        if round >= schedule.epoch_rounds {
            return None;
        }
        let idx = usize::try_from(round).ok()?;
        let k_er = Zeroizing::new(self.round_slope(schedule.epoch, round));
        if *k_er == Scalar::ZERO {
            return None;
        }
        let slope_commitment = RistrettoPoint::mul_base(&k_er).compress().to_bytes();
        let slope_proof = schedule.tree.prove(idx)?;
        let c = hash_to_scalar(
            b"veylith.veil_stake.challenge.v2",
            &[
                &self.burn_commitment,
                &schedule.epoch_slope_root,
                &slope_commitment,
                &schedule.epoch.to_le_bytes(),
                &round.to_le_bytes(),
                &header_digest,
            ],
        );
        if c == Scalar::ZERO {
            return None;
        }
        let y = self.nf_burn_secret + c * (*k_er);
        Some(RoundTrapdoorSig {
            epoch: schedule.epoch,
            round,
            slope_commitment,
            slope_proof,
            challenge: c.to_bytes(),
            response: y.to_bytes(),
        })
    }

    /// Produces a hedged-nonce Schnorr attestation over `bundle_digest` under `CHECKPOINT_SIG_DOMAIN`.
    ///
    /// Uses an independent hedged ephemeral nonce rather than `round_slope`, so checkpoint
    /// attestations cannot interact algebraically with round-header trapdoors.
    pub fn sign_checkpoint(
        &self,
        rng: &mut impl CryptoRngCore,
        bundle_digest: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let k = hedged_nonzero_scalar(
            rng,
            b"veylith.node.checkpoint.nonce.v1",
            &self.nf_burn_secret,
            &[&self.burn_commitment, bundle_digest],
        );
        let r_bytes = RistrettoPoint::mul_base(&k).compress().to_bytes();
        let c = hash_to_scalar(
            CHECKPOINT_SIG_DOMAIN,
            &[&self.burn_commitment, &r_bytes, bundle_digest],
        );
        let s = (*k) + c * self.nf_burn_secret;
        (r_bytes, s.to_bytes())
    }
}

/// Verifies a validator checkpoint attestation produced by `TrapdoorValidatorKey::sign_checkpoint`.
pub fn verify_checkpoint_sig(
    burn_commitment: &[u8; 32],
    bundle_digest: &[u8; 32],
    sig_r: &[u8; 32],
    sig_s: &[u8; 32],
) -> bool {
    onion::verify_schnorr(
        burn_commitment,
        CHECKPOINT_SIG_DOMAIN,
        bundle_digest,
        sig_r,
        sig_s,
    )
}

/// Verifies a round header signature against the validator's anonymous `burn_commitment`,
/// `expected_epoch`, and `epoch_slope_root`.
pub fn verify_round_sig(
    burn_commitment: [u8; 32],
    epoch_slope_root: [u8; 32],
    expected_epoch: u64,
    epoch_rounds: u64,
    header_digest: [u8; 32],
    sig: &RoundTrapdoorSig,
) -> bool {
    if sig.epoch != expected_epoch || sig.round >= epoch_rounds {
        return false;
    }
    let Ok(round_idx) = usize::try_from(sig.round) else {
        return false;
    };
    if sig.slope_proof.leaf_index != round_idx {
        return false;
    }
    let Some(expected_depth) = epoch_slope_tree_depth(epoch_rounds) else {
        return false;
    };
    let slope_leaf = slope_commitment_leaf(sig.epoch, sig.round, &sig.slope_commitment);
    if !MerkleAccumulator::verify_with_depth(
        epoch_slope_root,
        slope_leaf,
        &sig.slope_proof,
        expected_depth,
    ) {
        return false;
    }

    let Some(c_burn) = decompress_non_identity(&burn_commitment) else {
        return false;
    };
    let Some(k_pt) = decompress_non_identity(&sig.slope_commitment) else {
        return false;
    };
    let Some(y) = Scalar::from_canonical_bytes(sig.response).into_option() else {
        return false;
    };
    let expected_c = hash_to_scalar(
        b"veylith.veil_stake.challenge.v2",
        &[
            &burn_commitment,
            &epoch_slope_root,
            &sig.slope_commitment,
            &sig.epoch.to_le_bytes(),
            &sig.round.to_le_bytes(),
            &header_digest,
        ],
    );
    if expected_c.to_bytes() != sig.challenge {
        return false;
    }
    RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-expected_c), &k_pt, &y) == c_burn
}

/// Extracts `nf_burn_secret` from two conflicting valid signatures in the same `(epoch, round)`.
pub fn extract_burn_secret(
    burn_commitment: [u8; 32],
    epoch_slope_root: [u8; 32],
    epoch_rounds: u64,
    digest_a: [u8; 32],
    sig_a: &RoundTrapdoorSig,
    digest_b: [u8; 32],
    sig_b: &RoundTrapdoorSig,
) -> Option<Scalar> {
    if sig_a.epoch != sig_b.epoch
        || sig_a.round != sig_b.round
        || sig_a.slope_commitment != sig_b.slope_commitment
        || digest_a == digest_b
    {
        return None;
    }
    if !verify_round_sig(
        burn_commitment,
        epoch_slope_root,
        sig_a.epoch,
        epoch_rounds,
        digest_a,
        sig_a,
    ) || !verify_round_sig(
        burn_commitment,
        epoch_slope_root,
        sig_a.epoch,
        epoch_rounds,
        digest_b,
        sig_b,
    ) {
        return None;
    }
    let c1 = Scalar::from_canonical_bytes(sig_a.challenge).into_option()?;
    let c2 = Scalar::from_canonical_bytes(sig_b.challenge).into_option()?;
    let y1 = Scalar::from_canonical_bytes(sig_a.response).into_option()?;
    let y2 = Scalar::from_canonical_bytes(sig_b.response).into_option()?;
    if c1 == c2 {
        return None;
    }
    let denom = (c2 - c1).invert();
    let secret = (c2 * y1 - c1 * y2) * denom;
    let recovered_commit = RistrettoPoint::mul_base(&secret).compress().to_bytes();
    if recovered_commit == burn_commitment {
        Some(secret)
    } else {
        None
    }
}
