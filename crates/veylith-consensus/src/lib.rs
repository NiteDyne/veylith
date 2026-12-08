//! VeyDAG causal DAG-BFT ordering and VeilStake blind equivocation slashing.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use veylith_crypto::pq_sig::{
    is_pq_id, is_valid_account_or_validator_id, MlDsa65PublicKey, MlDsa65Signature,
    MLDSA65_DAG_HEADER_DOMAIN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
};
use veylith_crypto::vrf::{verify_vrf, EpochBeacon, VrfOutput, VrfProof};
use veylith_crypto::{
    hash32, is_valid_non_identity_point, verify_round_sig, MerkleProof, RoundTrapdoorSig,
};
use veylith_ledger::codec::{read_round_sig, write_round_sig, BinReader, BinWriter};
use veylith_ledger::{
    dag_header_mldsa_sign_payload, ValidatorBondRecord, VeyTx, MAX_DELEGATION_MULTIPLE,
    MIN_VALIDATOR_SELF_BOND_VYLT, MOTES_PER_VYLT,
};

/// Canonical DAG header cryptographic suite v1 (VeilStake Ristretto255 round trapdoor).
pub const DAG_HEADER_SUITE_V1_TRAPDOOR: u8 = 0x01;
/// Canonical DAG header cryptographic suite v2 (FIPS 204 `ML-DSA-65` post-quantum signature).
pub const DAG_HEADER_SUITE_V2_MLDSA: u8 = 0x02;

/// Returns `true` when `suite` is an active supported `DagHeader` cryptographic suite.
pub fn is_supported_dag_header_suite(suite: u8) -> bool {
    suite == DAG_HEADER_SUITE_V1_TRAPDOOR || suite == DAG_HEADER_SUITE_V2_MLDSA
}
/// Minimum validator self-bond required for committee sortition eligibility (`10,000 VYLT` in motes).
pub const MIN_COMMITTEE_SELF_BOND_MOTES: u64 = MIN_VALIDATOR_SELF_BOND_VYLT * MOTES_PER_VYLT;
/// Maximum prior-round parent references allowed per DAG header.
pub const MAX_HEADER_PARENTS: usize = 256;
/// Number of rounds per VeyDAG commit wave (anchor at `r`, voters at `r+1`, certifiers at `r+2`).
pub const WAVE_ROUNDS: u64 = 3;
/// Maximum equivocating header variants retained per `(round, author)` to prevent 3-way partition halts.
pub const MAX_HEADERS_PER_AUTHOR_ROUND: usize = 4;

fn default_dag_header_suite() -> u8 {
    DAG_HEADER_SUITE_V1_TRAPDOOR
}
/// Maximum transactions committed in a single DAG header batch manifest.
pub const MAX_BATCH_TX_DIGESTS: usize = 256;
/// Canonical batch manifest entry `(batch_root, ordered_tx_digests)`.
pub type BatchManifestEntry = ([u8; 32], Vec<[u8; 32]>);

/// Computes the deterministic empty batch root for `(epoch, round)`.
pub fn empty_batch_root(epoch: u64, round: u64) -> [u8; 32] {
    hash32(
        b"veylith.batch.empty.v1",
        &[&epoch.to_le_bytes(), &round.to_le_bytes()],
    )
}

/// Computes the canonical commitment root over an ordered slice of transaction digests.
pub fn compute_batch_root(tx_digests: &[[u8; 32]]) -> [u8; 32] {
    let refs: Vec<&[u8]> = tx_digests.iter().map(|d| d.as_slice()).collect();
    hash32(b"veylith.batch.txs.v1", &refs)
}

/// Typed errors enforcing VeyDAG committee, parent, and trapdoor-signature invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    EmptyCommittee,
    InvalidEpochRounds,
    InvalidValidatorKey,
    DuplicateCommitteeMember,
    WrongEpoch { expected: u64, got: u64 },
    RoundOutOfBounds { round: u64, epoch_rounds: u64 },
    UnknownValidator,
    SignatureMetadataMismatch,
    InvalidTrapdoorSignature,
    UnexpectedGenesisParents,
    DuplicateParent,
    InvalidParent,
    TooManyParents { max: usize, got: usize },
    InsufficientParents { required: usize, got: usize },
    UnsupportedCryptoSuite(u8),
    ClassicalSuiteSunset,
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommittee => f.write_str("epoch committee cannot be empty"),
            Self::InvalidEpochRounds => f.write_str("epoch_rounds must be greater than zero"),
            Self::InvalidValidatorKey => {
                f.write_str("validator burn_commitment must be a valid non-identity point")
            }
            Self::DuplicateCommitteeMember => f.write_str("duplicate validator in epoch committee"),
            Self::WrongEpoch { expected, got } => {
                write!(f, "header epoch {got} does not match DAG epoch {expected}")
            }
            Self::RoundOutOfBounds {
                round,
                epoch_rounds,
            } => write!(f, "header round {round} exceeds epoch bound {epoch_rounds}"),
            Self::UnknownValidator => {
                f.write_str("author is not a registered epoch committee validator")
            }
            Self::SignatureMetadataMismatch => {
                f.write_str("round_sig epoch/round metadata does not match header")
            }
            Self::InvalidTrapdoorSignature => {
                f.write_str("invalid VeilStake round trapdoor signature")
            }
            Self::UnexpectedGenesisParents => f.write_str("round 0 header must have zero parents"),
            Self::DuplicateParent => f.write_str("header references duplicate parent digest"),
            Self::InvalidParent => f.write_str("header references unknown or wrong-round parent"),
            Self::TooManyParents { max, got } => {
                write!(f, "header parent count {got} exceeds maximum {max}")
            }
            Self::InsufficientParents { required, got } => {
                write!(
                    f,
                    "insufficient prior-round parents: need {required}, got {got}"
                )
            }
            Self::UnsupportedCryptoSuite(suite) => {
                write!(f, "unsupported DAG header crypto suite: 0x{suite:02x}")
            }
            Self::ClassicalSuiteSunset => {
                f.write_str("classical v1 DAG headers are disabled under pq_only_mode")
            }
        }
    }
}

impl std::error::Error for ConsensusError {}

/// Registered VeilStake epoch committee member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochValidator {
    pub burn_commitment: [u8; 32],
    pub epoch_slope_root: [u8; 32],
}

/// Deterministic wave-leader anchor committed via 3-round causal DAG support.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedAnchor {
    pub round: u64,
    pub leader: [u8; 32],
    pub digest: [u8; 32],
}

/// Uncertified DAG header broadcast by an epoch committee member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagHeader {
    #[serde(default = "default_dag_header_suite")]
    pub crypto_suite: u8,
    pub epoch: u64,
    pub round: u64,
    pub author_burn_commitment: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub tx_batch_root: [u8; 32],
    pub round_sig: RoundTrapdoorSig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig: Option<(Box<MlDsa65PublicKey>, Box<MlDsa65Signature>)>,
}

fn zero_round_sig_sentinel(epoch: u64, round: u64) -> RoundTrapdoorSig {
    RoundTrapdoorSig {
        epoch,
        round,
        slope_commitment: [0u8; 32],
        slope_proof: MerkleProof {
            leaf_index: 0,
            siblings: Vec::new(),
        },
        challenge: [0u8; 32],
        response: [0u8; 32],
    }
}

impl DagHeader {
    /// Constructs a `DagHeader` using the default `DAG_HEADER_SUITE_V1_TRAPDOOR` suite.
    pub fn new(
        epoch: u64,
        round: u64,
        author_burn_commitment: [u8; 32],
        parents: Vec<[u8; 32]>,
        tx_batch_root: [u8; 32],
        round_sig: RoundTrapdoorSig,
    ) -> Self {
        Self {
            crypto_suite: DAG_HEADER_SUITE_V1_TRAPDOOR,
            epoch,
            round,
            author_burn_commitment,
            parents,
            tx_batch_root,
            round_sig,
            pq_sig: None,
        }
    }

    /// Constructs a post-quantum `DAG_HEADER_SUITE_V2_MLDSA` header signed under `ML-DSA-65`.
    pub fn new_pq(
        epoch: u64,
        round: u64,
        author_validator_id: [u8; 32],
        parents: Vec<[u8; 32]>,
        tx_batch_root: [u8; 32],
        pq_pubkey: MlDsa65PublicKey,
        pq_signature: MlDsa65Signature,
    ) -> Self {
        Self {
            crypto_suite: DAG_HEADER_SUITE_V2_MLDSA,
            epoch,
            round,
            author_burn_commitment: author_validator_id,
            parents,
            tx_batch_root,
            round_sig: zero_round_sig_sentinel(epoch, round),
            pq_sig: Some((Box::new(pq_pubkey), Box::new(pq_signature))),
        }
    }

    /// Verifies a `DAG_HEADER_SUITE_V2_MLDSA` header's `ML-DSA-65` public key binding and signature.
    pub fn verify_pq_signature(
        &self,
        expected_pk_commitment: Option<[u8; 32]>,
    ) -> Result<(), ConsensusError> {
        if self.crypto_suite != DAG_HEADER_SUITE_V2_MLDSA {
            return Err(ConsensusError::UnsupportedCryptoSuite(self.crypto_suite));
        }
        if !is_pq_id(&self.author_burn_commitment) {
            return Err(ConsensusError::InvalidValidatorKey);
        }
        let Some((pk, sig)) = self.pq_sig.as_ref() else {
            return Err(ConsensusError::InvalidTrapdoorSignature);
        };
        if pk.validator_id() != self.author_burn_commitment {
            return Err(ConsensusError::InvalidValidatorKey);
        }
        if let Some(expected_commit) = expected_pk_commitment {
            if pk.pk_commitment() != expected_commit {
                return Err(ConsensusError::InvalidTrapdoorSignature);
            }
        }
        let digest = self.digest();
        let payload = dag_header_mldsa_sign_payload(self.epoch, self.round, &digest);
        if !pk.verify(MLDSA65_DAG_HEADER_DOMAIN, &payload, sig) {
            return Err(ConsensusError::InvalidTrapdoorSignature);
        }
        Ok(())
    }

    /// Computes the deterministic header digest signed by the validator's trapdoor key.
    pub fn compute_digest(
        crypto_suite: u8,
        epoch: u64,
        round: u64,
        author_burn_commitment: &[u8; 32],
        parents: &[[u8; 32]],
        tx_batch_root: &[u8; 32],
    ) -> [u8; 32] {
        let mut flat_parents = Vec::with_capacity(parents.len() * 32);
        for p in parents {
            flat_parents.extend_from_slice(p);
        }
        hash32(
            b"veylith.veydag.header.v2",
            &[
                &[crypto_suite],
                &epoch.to_le_bytes(),
                &round.to_le_bytes(),
                author_burn_commitment,
                &flat_parents,
                tx_batch_root,
            ],
        )
    }

    /// Computes the canonical digest signed by the validator's trapdoor key.
    pub fn digest(&self) -> [u8; 32] {
        Self::compute_digest(
            self.crypto_suite,
            self.epoch,
            self.round,
            &self.author_burn_commitment,
            &self.parents,
            &self.tx_batch_root,
        )
    }

    /// Encodes `self` into canonical compact binary format (v2 with explicit `crypto_suite`).
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(256 + self.parents.len() * 32);
        w.write_u8(2);
        w.write_u8(self.crypto_suite);
        w.write_u64(self.epoch);
        w.write_u64(self.round);
        w.write_bytes32(&self.author_burn_commitment);
        w.write_u32(self.parents.len() as u32);
        for p in &self.parents {
            w.write_bytes32(p);
        }
        w.write_bytes32(&self.tx_batch_root);
        if self.crypto_suite == DAG_HEADER_SUITE_V2_MLDSA {
            if let Some((pk, sig)) = self.pq_sig.as_ref() {
                w.write_bytes(pk.as_bytes());
                w.write_bytes(sig.as_bytes());
            } else {
                w.write_bytes(&[]);
                w.write_bytes(&[]);
            }
        } else {
            write_round_sig(&mut w, &self.round_sig);
        }
        w.into_vec()
    }

    /// Decodes a canonical compact binary `DagHeader` (v1 or v2), rejecting oversized parents,
    /// unsupported cryptographic suites, or trailing bytes.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, ConsensusError> {
        Self::decode_binary_with_policy(bytes, false)
    }

    /// Decodes a canonical compact binary `DagHeader`, rejecting classical v1 headers at bytes
    /// `0..2` before parsing epoch, parents, or trapdoor signatures when `pq_only` is true.
    pub fn decode_binary_with_policy(bytes: &[u8], pq_only: bool) -> Result<Self, ConsensusError> {
        let mut r = BinReader::new(bytes);
        let version = r
            .read_u8()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        let crypto_suite = match version {
            1 => DAG_HEADER_SUITE_V1_TRAPDOOR,
            2 => {
                let suite = r
                    .read_u8()
                    .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
                if !is_supported_dag_header_suite(suite) {
                    return Err(ConsensusError::UnsupportedCryptoSuite(suite));
                }
                suite
            }
            _ => return Err(ConsensusError::InvalidTrapdoorSignature),
        };
        if pq_only && crypto_suite != DAG_HEADER_SUITE_V2_MLDSA {
            return Err(ConsensusError::UnsupportedCryptoSuite(crypto_suite));
        }
        let epoch = r
            .read_u64()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        let round = r
            .read_u64()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        let author_burn_commitment = r
            .read_bytes32()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        let parent_len =
            r.read_u32()
                .map_err(|_| ConsensusError::InvalidTrapdoorSignature)? as usize;
        if parent_len > MAX_HEADER_PARENTS {
            return Err(ConsensusError::TooManyParents {
                max: MAX_HEADER_PARENTS,
                got: parent_len,
            });
        }
        let mut parents = Vec::with_capacity(parent_len);
        for _ in 0..parent_len {
            parents.push(
                r.read_bytes32()
                    .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?,
            );
        }
        let tx_batch_root = r
            .read_bytes32()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        let (round_sig, pq_sig) = if crypto_suite == DAG_HEADER_SUITE_V2_MLDSA {
            let pk_bytes = r
                .read_bytes(MLDSA65_PUBLIC_KEY_LEN)
                .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
            let sig_bytes = r
                .read_bytes(MLDSA65_SIGNATURE_LEN)
                .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
            let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|_| ConsensusError::InvalidValidatorKey)?;
            let sig = MlDsa65Signature::from_bytes(&sig_bytes)
                .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
            (
                zero_round_sig_sentinel(epoch, round),
                Some((Box::new(pk), Box::new(sig))),
            )
        } else {
            let rs =
                read_round_sig(&mut r).map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
            (rs, None)
        };
        r.finish()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        Ok(Self {
            crypto_suite,
            epoch,
            round,
            author_burn_commitment,
            parents,
            tx_batch_root,
            round_sig,
            pq_sig,
        })
    }
}

/// Validator stake snapshot evaluated during ECVRF stake-weighted committee sortition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeCandidate {
    pub validator_id: [u8; 32],
    #[serde(default)]
    pub vrf_pubkey: [u8; 32],
    pub self_bond_motes: u64,
    pub delegated_motes: u64,
    pub slashed: bool,
    pub unbonding: bool,
}

impl From<&ValidatorBondRecord> for StakeCandidate {
    fn from(bond: &ValidatorBondRecord) -> Self {
        Self {
            validator_id: bond.validator_id,
            vrf_pubkey: bond.vrf_pubkey,
            self_bond_motes: bond
                .self_bond_motes
                .saturating_add(bond.ecosystem_grant_bond_motes),
            delegated_motes: bond.delegated_motes,
            slashed: bond.slashed,
            unbonding: bond.unbonding_unlock_epoch.is_some(),
        }
    }
}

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

/// Computes `floor((r_256 * total_weight) / 2^256)` using pure 256-bit integer arithmetic.
fn scale_u256_by_u128(r_bytes: [u8; 32], total_weight: u128) -> u128 {
    let mut hi_bytes = [0u8; 16];
    let mut lo_bytes = [0u8; 16];
    hi_bytes.copy_from_slice(&r_bytes[..16]);
    lo_bytes.copy_from_slice(&r_bytes[16..]);
    let r_hi = u128::from_be_bytes(hi_bytes);
    let r_lo = u128::from_be_bytes(lo_bytes);

    let (lo_hi, _) = mul_u128_u256(r_lo, total_weight);
    let (mut hi_hi, hi_lo) = mul_u128_u256(r_hi, total_weight);
    if hi_lo.checked_add(lo_hi).is_none() {
        hi_hi = hi_hi.saturating_add(1);
    }
    hi_hi
}

/// Selects up to `max_committee` validator IDs via deterministic pure-integer 256-bit
/// stake-weighted sortition without replacement seeded by `epoch_beacon`.
///
/// Excludes slashed, unbonding, zero-ID, and under-bonded (`< MIN_COMMITTEE_SELF_BOND_MOTES`)
/// candidates, deduplicates duplicate IDs deterministically, and enforces `MAX_DELEGATION_MULTIPLE`.
pub fn select_epoch_committee_stake_weighted(
    candidates: &[StakeCandidate],
    epoch_beacon: [u8; 32],
    max_committee: usize,
) -> Vec<[u8; 32]> {
    if candidates.is_empty() || max_committee == 0 {
        return Vec::new();
    }

    let mut excluded: HashSet<[u8; 32]> = HashSet::new();
    let mut dedup: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    for cand in candidates {
        if cand.slashed
            || cand.unbonding
            || cand.validator_id == [0u8; 32]
            || cand.self_bond_motes < MIN_COMMITTEE_SELF_BOND_MOTES
        {
            excluded.insert(cand.validator_id);
            dedup.remove(&cand.validator_id);
            continue;
        }
        if excluded.contains(&cand.validator_id) {
            continue;
        }
        let max_del = u128::from(cand.self_bond_motes) * u128::from(MAX_DELEGATION_MULTIPLE);
        let eff_del = u128::from(cand.delegated_motes).min(max_del);
        let weight = u128::from(cand.self_bond_motes).saturating_add(eff_del);
        dedup
            .entry(cand.validator_id)
            .and_modify(|w| *w = (*w).min(weight))
            .or_insert(weight);
    }

    if dedup.is_empty() {
        return Vec::new();
    }

    let mut pool: Vec<([u8; 32], u128)> = dedup.into_iter().collect();
    let seats = max_committee.min(pool.len());
    let mut selected = Vec::with_capacity(seats);

    for step in 0..seats {
        let total_weight = pool
            .iter()
            .fold(0u128, |acc, (_, w)| acc.saturating_add(*w));
        if total_weight == 0 {
            break;
        }
        let draw = hash32(
            b"veylith.veilstake.sortition.step.v1",
            &[
                &epoch_beacon,
                &(step as u64).to_le_bytes(),
                &total_weight.to_le_bytes(),
            ],
        );
        let dart = scale_u256_by_u128(draw, total_weight);

        let mut acc = 0u128;
        let mut chosen_idx = pool.len() - 1;
        for (idx, (_, w)) in pool.iter().enumerate() {
            acc = acc.saturating_add(*w);
            if acc > dart {
                chosen_idx = idx;
                break;
            }
        }
        let (winner_id, _) = pool.remove(chosen_idx);
        selected.push(winner_id);
    }

    selected
}

/// Verifies per-candidate ECVRF proofs against `epoch_beacon`, combines verified outputs via
/// `EpochBeacon::derive(epoch, ...)`, and runs pure-integer 256-bit stake-weighted sortition.
///
/// Requires every eligible candidate to carry a bound non-zero `vrf_pubkey`, verifies proofs
/// before recording deduplication sets so invalid proofs cannot censor honest validators, and
/// sorts inputs deterministically for order-independent committee selection.
pub fn select_epoch_committee_with_vrf_proofs_for_epoch(
    epoch: u64,
    candidates: &[(StakeCandidate, [u8; 32], VrfProof)],
    epoch_beacon: [u8; 32],
    max_committee: usize,
) -> Vec<[u8; 32]> {
    let mut excluded: HashSet<[u8; 32]> = HashSet::new();
    for (cand, _, _) in candidates {
        if cand.slashed
            || cand.unbonding
            || cand.validator_id == [0u8; 32]
            || cand.self_bond_motes < MIN_COMMITTEE_SELF_BOND_MOTES
        {
            excluded.insert(cand.validator_id);
        }
    }

    let mut ordered: Vec<usize> = (0..candidates.len()).collect();
    ordered.sort_by_key(|&i| {
        let (cand, vrf_pk, _) = &candidates[i];
        let max_del = u128::from(cand.self_bond_motes) * u128::from(MAX_DELEGATION_MULTIPLE);
        let eff_del = u128::from(cand.delegated_motes).min(max_del);
        let eff_weight = u128::from(cand.self_bond_motes).saturating_add(eff_del);
        (
            cand.validator_id,
            *vrf_pk,
            eff_weight,
            cand.self_bond_motes,
            cand.delegated_motes,
        )
    });

    let mut seen_ids: HashSet<[u8; 32]> = HashSet::with_capacity(candidates.len());
    let mut seen_vrf_keys: HashSet<[u8; 32]> = HashSet::with_capacity(candidates.len());
    let mut verified_candidates = Vec::with_capacity(candidates.len());
    let mut verified_outputs: Vec<VrfOutput> = Vec::with_capacity(candidates.len());

    for idx in ordered {
        let (cand, vrf_pubkey, proof) = &candidates[idx];
        if excluded.contains(&cand.validator_id)
            || cand.vrf_pubkey == [0u8; 32]
            || *vrf_pubkey != cand.vrf_pubkey
            || seen_ids.contains(&cand.validator_id)
            || seen_vrf_keys.contains(vrf_pubkey)
        {
            continue;
        }
        if let Some(out) = verify_vrf(vrf_pubkey, &epoch_beacon, proof) {
            seen_ids.insert(cand.validator_id);
            seen_vrf_keys.insert(*vrf_pubkey);
            verified_candidates.push(*cand);
            verified_outputs.push(out);
        }
    }
    if verified_candidates.is_empty() {
        return Vec::new();
    }
    let mixed_beacon = EpochBeacon::derive(epoch, epoch_beacon, &verified_outputs);
    select_epoch_committee_stake_weighted(&verified_candidates, mixed_beacon, max_committee)
}

/// Convenience wrapper for `select_epoch_committee_with_vrf_proofs_for_epoch(0, ...)`.
pub fn select_epoch_committee_with_vrf_proofs(
    candidates: &[(StakeCandidate, [u8; 32], VrfProof)],
    epoch_beacon: [u8; 32],
    max_committee: usize,
) -> Vec<[u8; 32]> {
    select_epoch_committee_with_vrf_proofs_for_epoch(0, candidates, epoch_beacon, max_committee)
}

/// Pure post-quantum hash-based stake-weighted epoch committee sortition (zero ECVRF / elliptic curves).
///
/// Filters eligible non-slashed, non-unbonding candidates with valid classical or PQ `ML-DSA-65`
/// validator IDs and `self_bond_motes >= MIN_COMMITTEE_SELF_BOND_MOTES`, domain-separates
/// `(epoch, epoch_beacon)` via BLAKE3, and applies exact 256-bit integer stake-weighted selection.
pub fn select_epoch_committee_pq_hash(
    epoch: u64,
    candidates: &[StakeCandidate],
    epoch_beacon: [u8; 32],
    max_committee: usize,
) -> Vec<[u8; 32]> {
    let eligible: Vec<StakeCandidate> = candidates
        .iter()
        .copied()
        .filter(|c| is_valid_account_or_validator_id(&c.validator_id))
        .collect();
    let pq_beacon = hash32(
        b"veylith.consensus.pq_sortition.v2",
        &[&epoch.to_le_bytes(), &epoch_beacon],
    );
    select_epoch_committee_stake_weighted(&eligible, pq_beacon, max_committee)
}

/// Equivocation slashing proof automatically produced by VeyDAG nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlashEvidence {
    pub slash_tx: VeyTx,
}

/// Deterministic uncertified DAG engine enforcing committee membership, `2f+1` parents,
/// 3-round causal anchor finality, and automatic equivocation extraction.
#[derive(Clone, Debug)]
pub struct VeyDag {
    pub epoch: u64,
    pub epoch_rounds: u64,
    pub epoch_beacon: [u8; 32],
    pub committee: BTreeMap<[u8; 32], [u8; 32]>,
    /// Canonical (first-admitted) header digest per `(round, author)` referencing `headers_by_digest`.
    pub headers: BTreeMap<(u64, [u8; 32]), [u8; 32]>,
    pub headers_by_digest: BTreeMap<[u8; 32], DagHeader>,
    author_round_digests: BTreeMap<(u64, [u8; 32]), Vec<[u8; 32]>>,
    parent_ref_counts: HashMap<[u8; 32], usize>,
    needed_parents_by_ref: BTreeMap<(u64, [u8; 32]), Vec<[u8; 32]>>,
    known_equivocators: HashSet<[u8; 32]>,
    max_admitted_round: u64,
    checkpoint_frontier_round: u64,
    pub committed_anchors: Vec<CommittedAnchor>,
    pub committed_rounds: Vec<u64>,
    pub pq_only_mode: bool,
}

impl VeyDag {
    /// Creates an epoch DAG engine for a registered VeilStake committee (`f < n/3`) with round-robin fallback.
    pub fn new(
        epoch: u64,
        epoch_rounds: u64,
        committee_members: Vec<EpochValidator>,
    ) -> Result<Self, ConsensusError> {
        Self::new_with_beacon(epoch, epoch_rounds, committee_members, [0u8; 32])
    }

    /// Creates an epoch DAG engine whose leader schedule is seeded by a verified `EpochBeacon`.
    pub fn new_with_beacon(
        epoch: u64,
        epoch_rounds: u64,
        committee_members: Vec<EpochValidator>,
        epoch_beacon: [u8; 32],
    ) -> Result<Self, ConsensusError> {
        if committee_members.is_empty() {
            return Err(ConsensusError::EmptyCommittee);
        }
        if epoch_rounds == 0 {
            return Err(ConsensusError::InvalidEpochRounds);
        }
        let mut committee = BTreeMap::new();
        for member in committee_members {
            if !is_valid_account_or_validator_id(&member.burn_commitment) {
                return Err(ConsensusError::InvalidValidatorKey);
            }
            if committee
                .insert(member.burn_commitment, member.epoch_slope_root)
                .is_some()
            {
                return Err(ConsensusError::DuplicateCommitteeMember);
            }
        }
        Ok(Self {
            epoch,
            epoch_rounds,
            epoch_beacon,
            committee,
            headers: BTreeMap::new(),
            headers_by_digest: BTreeMap::new(),
            author_round_digests: BTreeMap::new(),
            parent_ref_counts: HashMap::new(),
            needed_parents_by_ref: BTreeMap::new(),
            known_equivocators: HashSet::new(),
            max_admitted_round: 0,
            checkpoint_frontier_round: 0,
            committed_anchors: Vec::new(),
            committed_rounds: Vec::new(),
            pq_only_mode: false,
        })
    }

    /// Enables irreversible `pq_only_mode` rejecting classical v1 (`DAG_HEADER_SUITE_V1_TRAPDOOR`) headers.
    pub fn enable_pq_only_mode(&mut self) {
        self.pq_only_mode = true;
    }

    /// Returns the starting round of a quorum-seeded checkpoint frontier (`0` for full-epoch DAGs).
    #[must_use]
    pub fn checkpoint_frontier_round(&self) -> u64 {
        self.checkpoint_frontier_round
    }

    /// Seeds a fresh `VeyDag` at a quorum-verified checkpoint frontier so subsequent rounds can
    /// validate parents without carrying all historical epoch headers from round 0.
    pub fn seed_checkpoint_frontier(
        &mut self,
        committed_rounds: &[u64],
        frontier_round: u64,
    ) -> Result<(), ConsensusError> {
        if !self.headers.is_empty() || !self.committed_rounds.is_empty() {
            return Err(ConsensusError::InvalidParent);
        }
        if frontier_round >= self.epoch_rounds {
            return Err(ConsensusError::RoundOutOfBounds {
                round: frontier_round,
                epoch_rounds: self.epoch_rounds,
            });
        }
        let mut prev: Option<u64> = None;
        for &r in committed_rounds {
            if r >= self.epoch_rounds || r % WAVE_ROUNDS != 0 {
                return Err(ConsensusError::RoundOutOfBounds {
                    round: r,
                    epoch_rounds: self.epoch_rounds,
                });
            }
            if let Some(p) = prev {
                if r <= p {
                    return Err(ConsensusError::InvalidParent);
                }
            }
            prev = Some(r);
        }
        self.committed_rounds = committed_rounds.to_vec();
        self.checkpoint_frontier_round = frontier_round;
        self.max_admitted_round = frontier_round;
        Ok(())
    }

    /// Byzantine quorum threshold `floor((n + f) / 2) + 1` for `f = floor((n - 1) / 3)`.
    ///
    /// Guarantees `2Q - n >= f + 1` (at least one honest intersection) and `Q <= n - f`
    /// for every committee size `n >= 1` (equals `2f + 1` whenever `n = 3f + 1`).
    pub fn quorum(&self) -> usize {
        let n = self.committee.len();
        let f = n.saturating_sub(1) / 3;
        (n + f) / 2 + 1
    }

    /// Deterministic round leader selected from the sorted committee set, unpredictable across epochs when `epoch_beacon != 0`.
    pub fn round_leader(&self, round: u64) -> Option<[u8; 32]> {
        if self.committee.is_empty() {
            return None;
        }
        let n = self.committee.len() as u64;
        let idx = if self.epoch_beacon == [0u8; 32] {
            ((round / WAVE_ROUNDS) % n) as usize
        } else {
            let d = hash32(
                b"veylith.veydag.leader.v1",
                &[
                    &self.epoch_beacon,
                    &self.epoch.to_le_bytes(),
                    &round.to_le_bytes(),
                ],
            );
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&d[..8]);
            (u64::from_le_bytes(raw) % n) as usize
        };
        self.committee.keys().nth(idx).copied()
    }

    /// Iterates over all retained headers including capped equivocating variants.
    pub fn all_headers(&self) -> impl Iterator<Item = &DagHeader> {
        self.headers_by_digest.values()
    }

    /// Returns the canonical (first-admitted) header for `(round, author)` if present.
    pub fn header_at(&self, round: u64, author: &[u8; 32]) -> Option<&DagHeader> {
        let digest = self.headers.get(&(round, *author))?;
        self.headers_by_digest.get(digest)
    }

    /// Iterates over canonical (first-admitted) headers keyed by `(round, author)`.
    pub fn canonical_headers(&self) -> impl Iterator<Item = ((u64, [u8; 32]), &DagHeader)> {
        self.headers
            .iter()
            .filter_map(|(key, digest)| self.headers_by_digest.get(digest).map(|hdr| (*key, hdr)))
    }

    fn prune_illegal_needed_parent_refs(
        &mut self,
        parent_round: u64,
        parent_author: [u8; 32],
        candidate_digest: [u8; 32],
    ) {
        let Some(child_round) = parent_round.checked_add(1) else {
            return;
        };
        let start = (child_round, [0u8; 32]);
        let end = (child_round, [0xFFu8; 32]);
        let mut illegal_keys = Vec::new();
        for (ref_key, parents) in self.needed_parents_by_ref.range(start..=end) {
            let mut author_hits = 0usize;
            for p in parents {
                let matches_author = if *p == candidate_digest {
                    true
                } else {
                    self.headers_by_digest.get(p).is_some_and(|h| {
                        h.round == parent_round && h.author_burn_commitment == parent_author
                    })
                };
                if matches_author {
                    author_hits += 1;
                    if author_hits >= 2 {
                        // Provably illegal DuplicateParent r+1 header: purge immediately so it
                        // cannot pin multiple decoys from the same round-r author.
                        illegal_keys.push(*ref_key);
                        break;
                    }
                }
            }
        }
        for k in illegal_keys {
            self.needed_parents_by_ref.remove(&k);
        }
    }

    fn is_needed_parent(&self, round: u64, parent_author: [u8; 32], digest: &[u8; 32]) -> bool {
        let Some(child_round) = round.checked_add(1) else {
            return false;
        };
        let start = (child_round, [0u8; 32]);
        let end = (child_round, [0xFFu8; 32]);
        self.needed_parents_by_ref
            .range(start..=end)
            .any(|(_, parents)| {
                if !parents.contains(digest) {
                    return false;
                }
                // A valid round r+1 header can reference at most one parent per round-r author.
                !parents.iter().any(|p| {
                    p != digest
                        && self.headers_by_digest.get(p).is_some_and(|h| {
                            h.round == round && h.author_burn_commitment == parent_author
                        })
                })
            })
    }

    /// Inserts an uncertified header; detects equivocation automatically and returns `SlashEvidence`.
    pub fn insert_header(
        &mut self,
        header: DagHeader,
    ) -> Result<Option<SlashEvidence>, ConsensusError> {
        self.insert_header_inner(header, false)
    }

    /// Inserts a header from a `2f+1`-attested checkpoint frontier. Verifies full cryptographic
    /// signatures, committee membership, parent cardinality, and equivocation; permits pre-frontier
    /// parent references only on the single base round `checkpoint_frontier_round`.
    pub fn insert_checkpoint_frontier_header(
        &mut self,
        header: DagHeader,
    ) -> Result<Option<SlashEvidence>, ConsensusError> {
        if header.round < self.checkpoint_frontier_round {
            return Err(ConsensusError::InvalidParent);
        }
        self.insert_header_inner(header, true)
    }

    fn insert_header_inner(
        &mut self,
        header: DagHeader,
        allow_frontier_base_parents: bool,
    ) -> Result<Option<SlashEvidence>, ConsensusError> {
        if !is_supported_dag_header_suite(header.crypto_suite) {
            return Err(ConsensusError::UnsupportedCryptoSuite(header.crypto_suite));
        }
        if self.pq_only_mode && header.crypto_suite < DAG_HEADER_SUITE_V2_MLDSA {
            return Err(ConsensusError::ClassicalSuiteSunset);
        }
        if header.epoch != self.epoch {
            return Err(ConsensusError::WrongEpoch {
                expected: self.epoch,
                got: header.epoch,
            });
        }
        if header.round >= self.epoch_rounds {
            return Err(ConsensusError::RoundOutOfBounds {
                round: header.round,
                epoch_rounds: self.epoch_rounds,
            });
        }

        let epoch_slope_root = *self
            .committee
            .get(&header.author_burn_commitment)
            .ok_or(ConsensusError::UnknownValidator)?;

        let digest = header.digest();
        match header.crypto_suite {
            DAG_HEADER_SUITE_V1_TRAPDOOR => {
                if header.pq_sig.is_some()
                    || !is_valid_non_identity_point(&header.author_burn_commitment)
                {
                    return Err(ConsensusError::InvalidTrapdoorSignature);
                }
                if header.round_sig.epoch != header.epoch || header.round_sig.round != header.round
                {
                    return Err(ConsensusError::SignatureMetadataMismatch);
                }
                if !verify_round_sig(
                    header.author_burn_commitment,
                    epoch_slope_root,
                    self.epoch,
                    self.epoch_rounds,
                    digest,
                    &header.round_sig,
                ) {
                    return Err(ConsensusError::InvalidTrapdoorSignature);
                }
            }
            DAG_HEADER_SUITE_V2_MLDSA => {
                header.verify_pq_signature(Some(epoch_slope_root))?;
            }
            other => return Err(ConsensusError::UnsupportedCryptoSuite(other)),
        }

        if header.round == 0 {
            if !header.parents.is_empty() {
                return Err(ConsensusError::UnexpectedGenesisParents);
            }
        } else {
            let max_parents = MAX_HEADER_PARENTS.min(self.committee.len());
            if header.parents.len() > max_parents {
                return Err(ConsensusError::TooManyParents {
                    max: max_parents,
                    got: header.parents.len(),
                });
            }
            let mut seen_parents = HashSet::with_capacity(header.parents.len());
            let mut seen_authors = HashSet::with_capacity(header.parents.len());
            let mut missing_parent = false;
            for p in &header.parents {
                if !seen_parents.insert(*p) {
                    return Err(ConsensusError::DuplicateParent);
                }
                if let Some(parent_hdr) = self.headers_by_digest.get(p) {
                    if parent_hdr.round != header.round - 1 {
                        return Err(ConsensusError::InvalidParent);
                    }
                    if !seen_authors.insert(parent_hdr.author_burn_commitment) {
                        return Err(ConsensusError::DuplicateParent);
                    }
                } else {
                    missing_parent = true;
                }
            }
            if header.parents.len() < self.quorum() {
                return Err(ConsensusError::InsufficientParents {
                    required: self.quorum(),
                    got: header.parents.len(),
                });
            }
            let frontier_base_exempt = allow_frontier_base_parents
                && self.checkpoint_frontier_round > 0
                && header.round == self.checkpoint_frontier_round;
            if missing_parent && !frontier_base_exempt {
                // Record missing parent digests only for frontier-adjacent rounds (<= max_admitted_round + 1)
                // from non-equivocating authors with no admitted header at (round, author), or when this
                // header is itself transitively needed by a non-equivocating descendant. This blocks
                // Byzantine multi-round self-cascades from exhausting equivocation headroom while
                // preserving transitive liveness for honest descendants.
                if header.round <= self.max_admitted_round.saturating_add(1) {
                    let is_fresh_non_equivocator = !self
                        .known_equivocators
                        .contains(&header.author_burn_commitment)
                        && !self
                            .headers
                            .contains_key(&(header.round, header.author_burn_commitment));
                    let is_needed_self =
                        self.is_needed_parent(header.round, header.author_burn_commitment, &digest);
                    if is_fresh_non_equivocator || is_needed_self {
                        self.needed_parents_by_ref
                            .entry((header.round, header.author_burn_commitment))
                            .or_insert_with(|| header.parents.clone());
                    }
                }
                // Even if parents are missing, a valid second signature for (round, author) is
                // cryptographic equivocation proof: record the equivocator and emit SlashEvidence
                // immediately without admitting the orphan header into the DAG.
                if let Some(&existing_digest) = self
                    .headers
                    .get(&(header.round, header.author_burn_commitment))
                {
                    if existing_digest != digest {
                        if let Some(existing) = self.headers_by_digest.get(&existing_digest) {
                            self.known_equivocators
                                .insert(header.author_burn_commitment);
                            return Ok(Some(Self::build_slash_evidence(
                                existing,
                                &header,
                                existing_digest,
                                digest,
                            )));
                        }
                    }
                }
                return Err(ConsensusError::InvalidParent);
            }
        }

        if self.headers_by_digest.contains_key(&digest) {
            return Ok(None);
        }

        // Purge any buffered r+1 entries that illegally cite >= 2 digests from this round-r author.
        self.prune_illegal_needed_parent_refs(header.round, header.author_burn_commitment, digest);

        let key = (header.round, header.author_burn_commitment);
        if let Some(&existing_digest) = self.headers.get(&key) {
            if existing_digest != digest {
                let Some(existing) = self.headers_by_digest.get(&existing_digest).cloned() else {
                    return Err(ConsensusError::InvalidParent);
                };
                self.known_equivocators
                    .insert(header.author_burn_commitment);
                let stored_len = self.author_round_digests.get(&key).map_or(1, Vec::len);
                let is_needed =
                    self.is_needed_parent(header.round, header.author_burn_commitment, &digest);
                let admit = if stored_len < MAX_HEADERS_PER_AUTHOR_ROUND {
                    true
                } else if is_needed {
                    let evict_digest = self.author_round_digests.get(&key).and_then(|digests| {
                        digests.iter().copied().find(|d| {
                            *d != existing_digest
                                && self.parent_ref_counts.get(d).copied().unwrap_or(0) == 0
                                && !self.committed_anchors.iter().any(|a| a.digest == *d)
                                && !self.is_needed_parent(
                                    header.round,
                                    header.author_burn_commitment,
                                    d,
                                )
                        })
                    });
                    if let Some(evicted) = evict_digest {
                        if let Some(digests) = self.author_round_digests.get_mut(&key) {
                            digests.retain(|d| *d != evicted);
                        }
                        if let Some(evicted_hdr) = self.headers_by_digest.remove(&evicted) {
                            for p in &evicted_hdr.parents {
                                if let Some(c) = self.parent_ref_counts.get_mut(p) {
                                    *c = c.saturating_sub(1);
                                }
                            }
                        }
                        true
                    } else {
                        stored_len
                            < MAX_HEADERS_PER_AUTHOR_ROUND.saturating_add(self.committee.len())
                    }
                } else {
                    false
                };
                if admit {
                    for p in &header.parents {
                        *self.parent_ref_counts.entry(*p).or_insert(0) += 1;
                    }
                    self.max_admitted_round = self.max_admitted_round.max(header.round);
                    self.needed_parents_by_ref.remove(&key);
                    self.headers_by_digest.insert(digest, header.clone());
                    self.author_round_digests
                        .entry(key)
                        .or_insert_with(|| vec![existing_digest])
                        .push(digest);
                    self.try_commit_anchors();
                }
                return Ok(Some(Self::build_slash_evidence(
                    &existing,
                    &header,
                    existing_digest,
                    digest,
                )));
            }
            return Ok(None);
        }

        for p in &header.parents {
            *self.parent_ref_counts.entry(*p).or_insert(0) += 1;
        }
        self.max_admitted_round = self.max_admitted_round.max(header.round);
        self.needed_parents_by_ref.remove(&key);
        self.headers.insert(key, digest);
        self.headers_by_digest.insert(digest, header);
        self.author_round_digests.insert(key, vec![digest]);
        self.try_commit_anchors();
        Ok(None)
    }

    fn build_slash_evidence(
        existing: &DagHeader,
        header: &DagHeader,
        existing_digest: [u8; 32],
        digest: [u8; 32],
    ) -> SlashEvidence {
        if header.crypto_suite == DAG_HEADER_SUITE_V2_MLDSA
            && existing.crypto_suite == DAG_HEADER_SUITE_V2_MLDSA
        {
            if let (Some((pk_e, sig_e)), Some((_, sig_h))) =
                (existing.pq_sig.as_ref(), header.pq_sig.as_ref())
            {
                let (digest_a, sig_a, digest_b, sig_b) = if existing_digest < digest {
                    (existing_digest, sig_e.clone(), digest, sig_h.clone())
                } else {
                    (digest, sig_h.clone(), existing_digest, sig_e.clone())
                };
                return SlashEvidence {
                    slash_tx: VeyTx::PqSlash {
                        validator_id: header.author_burn_commitment,
                        pq_pubkey: pk_e.clone(),
                        epoch: header.epoch,
                        round: header.round,
                        digest_a,
                        sig_a,
                        digest_b,
                        sig_b,
                    },
                };
            }
        }
        let (digest_a, sig_a, digest_b, sig_b) = if existing_digest < digest {
            (
                existing_digest,
                existing.round_sig.clone(),
                digest,
                header.round_sig.clone(),
            )
        } else {
            (
                digest,
                header.round_sig.clone(),
                existing_digest,
                existing.round_sig.clone(),
            )
        };
        SlashEvidence {
            slash_tx: VeyTx::Slash {
                burn_commitment: header.author_burn_commitment,
                digest_a,
                sig_a: Box::new(sig_a),
                digest_b,
                sig_b: Box::new(sig_b),
            },
        }
    }

    fn causal_digests(&self, anchor_digest: [u8; 32]) -> HashSet<[u8; 32]> {
        let mut visited = HashSet::new();
        if !self.headers_by_digest.contains_key(&anchor_digest) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(anchor_digest);
        queue.push_back(anchor_digest);

        while let Some(cur) = queue.pop_front() {
            if let Some(hdr) = self.headers_by_digest.get(&cur) {
                for p in &hdr.parents {
                    if self.headers_by_digest.contains_key(p) && visited.insert(*p) {
                        queue.push_back(*p);
                    }
                }
            }
        }
        visited
    }

    fn collect_indirect_anchors(
        &self,
        direct_anchor: CommittedAnchor,
        min_target: u64,
    ) -> Vec<CommittedAnchor> {
        let quorum = self.quorum();
        let mut chain = Vec::new();
        let mut cur_digest = direct_anchor.digest;
        let mut cur_round = direct_anchor.round;
        while cur_round >= min_target.saturating_add(WAVE_ROUNDS) {
            let prev_round = cur_round - WAVE_ROUNDS;
            let Some(leader) = self.round_leader(prev_round) else {
                cur_round = prev_round;
                continue;
            };
            let causal = self.causal_digests(cur_digest);
            let mut candidate_digests: Vec<[u8; 32]> = causal
                .iter()
                .filter_map(|d| {
                    let h = self.headers_by_digest.get(d)?;
                    (h.round == prev_round && h.author_burn_commitment == leader).then_some(*d)
                })
                .collect();
            candidate_digests.sort();

            let mut found = None;
            for cand_digest in candidate_digests {
                let mut voter_authors = HashSet::new();
                for d in &causal {
                    if let Some(h) = self.headers_by_digest.get(d) {
                        if h.round == prev_round + 1 && h.parents.contains(&cand_digest) {
                            voter_authors.insert(h.author_burn_commitment);
                        }
                    }
                }
                if voter_authors.len() >= quorum {
                    found = Some(CommittedAnchor {
                        round: prev_round,
                        leader,
                        digest: cand_digest,
                    });
                    break;
                }
            }
            if let Some(indirect) = found {
                cur_digest = indirect.digest;
                chain.push(indirect);
            }
            cur_round = prev_round;
        }
        chain.reverse();
        chain
    }

    fn try_commit_anchors(&mut self) {
        let Some(max_round) = self.headers_by_digest.values().map(|h| h.round).max() else {
            return;
        };
        let mut target_round = self.committed_rounds.last().map_or(0, |&r| r + WAVE_ROUNDS);
        if max_round < 2 || target_round > max_round - 2 {
            return;
        }
        let quorum = self.quorum();
        while target_round <= max_round - 2 {
            let Some(leader) = self.round_leader(target_round) else {
                target_round = target_round.saturating_add(WAVE_ROUNDS);
                continue;
            };

            let mut candidate_digests: Vec<[u8; 32]> = self
                .headers_by_digest
                .iter()
                .filter(|(_, h)| h.round == target_round && h.author_burn_commitment == leader)
                .map(|(digest, _)| *digest)
                .collect();
            candidate_digests.sort();

            for anchor_digest in candidate_digests {
                let mut voter_digests = HashSet::new();
                let mut voter_authors = HashSet::new();
                for (digest, hdr) in &self.headers_by_digest {
                    if hdr.round == target_round + 1 && hdr.parents.contains(&anchor_digest) {
                        voter_digests.insert(*digest);
                        voter_authors.insert(hdr.author_burn_commitment);
                    }
                }
                if voter_authors.len() < quorum {
                    continue;
                }

                let mut certifier_authors = HashSet::new();
                for hdr in self.headers_by_digest.values() {
                    if hdr.round == target_round + 2
                        && hdr
                            .parents
                            .iter()
                            .filter(|p| voter_digests.contains(*p))
                            .count()
                            >= quorum
                    {
                        certifier_authors.insert(hdr.author_burn_commitment);
                    }
                }

                if certifier_authors.len() >= quorum {
                    let direct = CommittedAnchor {
                        round: target_round,
                        leader,
                        digest: anchor_digest,
                    };
                    let min_target = self.committed_rounds.last().map_or(0, |&r| r + WAVE_ROUNDS);
                    let indirect = self.collect_indirect_anchors(direct, min_target);
                    for anc in indirect {
                        self.committed_rounds.push(anc.round);
                        self.committed_anchors.push(anc);
                    }
                    self.committed_rounds.push(direct.round);
                    self.committed_anchors.push(direct);
                    self.needed_parents_by_ref
                        .retain(|(r, _), _| *r > direct.round);
                    break;
                }
            }
            target_round = target_round.saturating_add(WAVE_ROUNDS);
        }
    }

    /// Returns the deterministic topological causal history of a committed anchor.
    pub fn ordered_causal_history(&self, anchor_digest: [u8; 32]) -> Vec<[u8; 32]> {
        let visited = self.causal_digests(anchor_digest);
        if visited.is_empty() {
            return Vec::new();
        }
        let mut ordered: Vec<(u64, [u8; 32], [u8; 32])> = visited
            .into_iter()
            .filter_map(|d| {
                self.headers_by_digest
                    .get(&d)
                    .map(|h| (h.round, h.author_burn_commitment, d))
            })
            .collect();
        ordered.sort();
        ordered.into_iter().map(|(_, _, d)| d).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylith_crypto::{
        hash_to_scalar, DeterministicRng, EpochTrapdoorSchedule, TrapdoorValidatorKey,
    };
    use veylith_ledger::{LedgerState, MOTES_PER_VYLT};

    fn make_header(
        key: &TrapdoorValidatorKey,
        schedule: &EpochTrapdoorSchedule,
        round: u64,
        parents: Vec<[u8; 32]>,
        tx_batch_root: [u8; 32],
    ) -> DagHeader {
        let placeholder = key.sign_round_header(schedule, round, [0u8; 32]).unwrap();
        let mut h = DagHeader::new(
            schedule.epoch,
            round,
            key.burn_commitment,
            parents,
            tx_batch_root,
            placeholder,
        );
        let d = h.digest();
        h.round_sig = key.sign_round_header(schedule, round, d).unwrap();
        h
    }

    #[test]
    fn veydag_causal_commit_and_equivocation_slashing_e2e() {
        let mut rng = DeterministicRng::from_seed(20);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();

        let mut ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).unwrap();
        let mut committee = Vec::new();
        for (v, s) in vals.iter().zip(schedules.iter()) {
            ledger
                .register_stake(
                    1,
                    s.epoch_rounds,
                    v.burn_commitment,
                    s.epoch_slope_root,
                    50_000 * MOTES_PER_VYLT,
                )
                .unwrap();
            committee.push(EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            });
        }

        let mut dag = VeyDag::new(1, 16, committee).unwrap();
        assert_eq!(dag.quorum(), 3);

        let mut prev_digests = Vec::new();
        for round in 0..3u64 {
            let mut round_digests = Vec::new();
            for (v, s) in vals.iter().zip(schedules.iter()) {
                let h = make_header(v, s, round, prev_digests.clone(), [round as u8; 32]);
                round_digests.push(h.digest());
                assert!(dag.insert_header(h).unwrap().is_none());
            }
            prev_digests = round_digests;
        }
        assert_eq!(dag.committed_rounds, vec![0]);
        assert_eq!(dag.committed_anchors.len(), 1);
        let history = dag.ordered_causal_history(dag.committed_anchors[0].digest);
        assert_eq!(history.len(), 1);

        // Validator 0 double-signs at round 2 -> immediate SlashEvidence emitted and burned on ledger.
        let r1_parents: Vec<[u8; 32]> = dag
            .canonical_headers()
            .filter_map(|((r, _), h)| (r == 1).then_some(h.digest()))
            .collect();
        let evil = make_header(&vals[0], &schedules[0], 2, r1_parents, [99u8; 32]);
        let evidence = dag
            .insert_header(evil)
            .unwrap()
            .expect("must catch double sign");
        ledger
            .apply_tx(&evidence.slash_tx)
            .expect("VeilStake blind slash must burn equivocator stake");
        assert_eq!(ledger.total_slashed_motes, 50_000 * MOTES_PER_VYLT);
    }

    #[test]
    fn rejects_sybil_non_committee_validator() {
        let mut rng = DeterministicRng::from_seed(21);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();
        let committee = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 16, committee).unwrap();

        let sybil = TrapdoorValidatorKey::generate(&mut rng);
        let sybil_sched = sybil.prepare_epoch(1, 16).unwrap();
        let h = make_header(&sybil, &sybil_sched, 0, vec![], [1u8; 32]);
        assert_eq!(dag.insert_header(h), Err(ConsensusError::UnknownValidator));
    }

    #[test]
    fn rejects_mismatched_signature_round_or_epoch() {
        let mut rng = DeterministicRng::from_seed(22);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();
        let committee = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 16, committee).unwrap();

        let mut h = make_header(&vals[0], &schedules[0], 0, vec![], [1u8; 32]);
        h.round_sig = vals[0]
            .sign_round_header(&schedules[0], 1, h.digest())
            .unwrap();
        assert_eq!(
            dag.insert_header(h.clone()),
            Err(ConsensusError::SignatureMetadataMismatch)
        );

        h.epoch = 2;
        assert_eq!(
            dag.insert_header(h),
            Err(ConsensusError::WrongEpoch {
                expected: 1,
                got: 2
            })
        );
    }

    #[test]
    fn rejects_swapped_slope_commitment_on_equivocation() {
        let mut rng = DeterministicRng::from_seed(23);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();
        let committee = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 16, committee).unwrap();

        let h0 = make_header(&vals[0], &schedules[0], 0, vec![], [1u8; 32]);
        dag.insert_header(h0).unwrap();

        // Validator 0 tries to equivocate with a freshly chosen slope to avoid 2-of-2 extraction.
        let mut evil = make_header(&vals[0], &schedules[0], 0, vec![], [2u8; 32]);
        let evil_digest = evil.digest();
        let evil_alt = TrapdoorValidatorKey::generate(&mut rng);
        let k_evil = evil_alt.nf_burn_secret;
        let evil_slope = evil_alt.burn_commitment;
        let evil_c = hash_to_scalar(
            b"veylith.veil_stake.challenge.v2",
            &[
                &vals[0].burn_commitment,
                &schedules[0].epoch_slope_root,
                &evil_slope,
                &1u64.to_le_bytes(),
                &0u64.to_le_bytes(),
                &evil_digest,
            ],
        );
        let evil_y = vals[0].nf_burn_secret + evil_c * k_evil;
        evil.round_sig.slope_commitment = evil_slope;
        evil.round_sig.challenge = evil_c.to_bytes();
        evil.round_sig.response = evil_y.to_bytes();

        assert_eq!(
            dag.insert_header(evil),
            Err(ConsensusError::InvalidTrapdoorSignature)
        );
    }

    #[test]
    fn does_not_commit_anchor_without_causal_quorum_support() {
        let mut rng = DeterministicRng::from_seed(24);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();
        let committee = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 16, committee).unwrap();

        let leader0 = dag.round_leader(0).expect("committee non-empty");
        let mut r0_digests = Vec::new();
        let mut non_leader_r0 = Vec::new();
        for (v, s) in vals.iter().zip(schedules.iter()) {
            let h = make_header(v, s, 0, vec![], [0u8; 32]);
            let d = h.digest();
            if v.burn_commitment != leader0 {
                non_leader_r0.push(d);
            }
            r0_digests.push(d);
            dag.insert_header(h).unwrap();
        }
        assert_eq!(non_leader_r0.len(), 3);

        // Round 1 headers deliberately omit the round 0 leader (referencing only the 3 non-leaders).
        let mut r1_digests = Vec::new();
        for (v, s) in vals.iter().zip(schedules.iter()) {
            let h = make_header(v, s, 1, non_leader_r0.clone(), [1u8; 32]);
            r1_digests.push(h.digest());
            dag.insert_header(h).unwrap();
        }

        // Round 2 headers exist with quorum, but none transitively vote for round 0 leader -> no commit!
        for (v, s) in vals.iter().zip(schedules.iter()) {
            let h = make_header(v, s, 2, r1_digests.clone(), [2u8; 32]);
            dag.insert_header(h).unwrap();
        }
        assert!(dag.committed_rounds.is_empty());
        assert!(dag.committed_anchors.is_empty());
    }

    #[test]
    fn rejects_identity_validator_burn_commitment() {
        let mut rng = DeterministicRng::from_seed(25);
        let sched = TrapdoorValidatorKey::generate(&mut rng)
            .prepare_epoch(1, 16)
            .unwrap();
        let bad = EpochValidator {
            burn_commitment: [0u8; 32],
            epoch_slope_root: sched.epoch_slope_root,
        };
        assert_eq!(
            VeyDag::new(1, 16, vec![bad]).err(),
            Some(ConsensusError::InvalidValidatorKey)
        );
    }

    #[test]
    fn randomized_out_of_order_delivery_keeps_committed_rounds_strictly_monotonic() {
        let mut rng = DeterministicRng::from_seed(26);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 32).unwrap())
            .collect();
        let committee = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 32, committee).unwrap();

        let mut prev_digests: Vec<[u8; 32]> = Vec::new();
        for round in 0..8u64 {
            let mut round_headers: Vec<DagHeader> = vals
                .iter()
                .zip(schedules.iter())
                .map(|(v, s)| make_header(v, s, round, prev_digests.clone(), [round as u8; 32]))
                .collect();

            // Deterministic Fisher-Yates shuffle to simulate arbitrary out-of-order network arrival within each round.
            for i in (1..round_headers.len()).rev() {
                let j = (rng.gen_u32() as usize) % (i + 1);
                round_headers.swap(i, j);
            }

            let mut next_digests = Vec::with_capacity(round_headers.len());
            for h in round_headers {
                next_digests.push(h.digest());
                assert!(dag.insert_header(h).unwrap().is_none());
            }
            prev_digests = next_digests;
        }

        assert!(!dag.committed_rounds.is_empty());
        for pair in dag.committed_rounds.windows(2) {
            assert!(
                pair[0] < pair[1],
                "committed rounds must remain strictly increasing: {:?}",
                dag.committed_rounds
            );
        }
    }

    #[test]
    fn dag_header_binary_codec_roundtrips_and_rejects_malformed_frames() {
        let mut rng = DeterministicRng::from_seed(301);
        let key = TrapdoorValidatorKey::generate(&mut rng);
        let sched = key.prepare_epoch(2, 16).unwrap();
        let hdr = make_header(
            &key,
            &sched,
            3,
            vec![[0x11; 32], [0x22; 32], [0x33; 32]],
            [0x44; 32],
        );

        let encoded = hdr.encode_binary();
        let decoded = DagHeader::decode_binary(&encoded).expect("header decodes");
        assert_eq!(decoded, hdr);

        // Truncated and trailing-byte inputs are rejected.
        assert!(DagHeader::decode_binary(&encoded[..encoded.len() - 1]).is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(0xAA);
        assert!(DagHeader::decode_binary(&with_trailing).is_err());

        // Oversized parent count rejected before allocation (offset 50..54 in v2 header).
        let mut bad_parents = encoded;
        let oversized = (MAX_HEADER_PARENTS as u32 + 1).to_le_bytes();
        bad_parents[50..54].copy_from_slice(&oversized);
        assert!(matches!(
            DagHeader::decode_binary(&bad_parents),
            Err(ConsensusError::TooManyParents { .. })
        ));
    }

    #[test]
    fn veydag_beacon_leader_schedule_is_deterministic_and_unpredictable_across_beacons() {
        use veylith_crypto::vrf::{verify_vrf, EpochBeacon, VrfKeypair};

        let mut rng = DeterministicRng::from_seed(404);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 32).unwrap())
            .collect();
        let committee: Vec<EpochValidator> = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();

        let vrf_keys: Vec<VrfKeypair> = (0..4).map(|i| VrfKeypair::from_seed(500 + i)).collect();
        let outs_a: Vec<_> = vrf_keys
            .iter()
            .map(|k| {
                let (o, p) = k.prove(&mut rng, b"beacon-seed-A");
                verify_vrf(&k.public(), b"beacon-seed-A", &p).unwrap();
                o
            })
            .collect();
        let outs_b: Vec<_> = vrf_keys
            .iter()
            .map(|k| {
                let (o, p) = k.prove(&mut rng, b"beacon-seed-B");
                verify_vrf(&k.public(), b"beacon-seed-B", &p).unwrap();
                o
            })
            .collect();

        let beacon_a = EpochBeacon::derive(1, [0x11; 32], &outs_a);
        let beacon_b = EpochBeacon::derive(1, [0x11; 32], &outs_b);
        assert_ne!(beacon_a, beacon_b);

        let mut dag_a1 = VeyDag::new_with_beacon(1, 32, committee.clone(), beacon_a).unwrap();
        let dag_a2 = VeyDag::new_with_beacon(1, 32, committee.clone(), beacon_a).unwrap();
        let mut dag_b = VeyDag::new_with_beacon(1, 32, committee, beacon_b).unwrap();

        let seq_a1: Vec<[u8; 32]> = (0..16).map(|r| dag_a1.round_leader(r).unwrap()).collect();
        let seq_a2: Vec<[u8; 32]> = (0..16).map(|r| dag_a2.round_leader(r).unwrap()).collect();
        let seq_b: Vec<[u8; 32]> = (0..16).map(|r| dag_b.round_leader(r).unwrap()).collect();
        assert_eq!(seq_a1, seq_a2, "beacon schedule must be 100% deterministic");
        assert_ne!(
            seq_a1, seq_b,
            "distinct beacons must permute leader schedules"
        );

        // Both beacon-scheduled DAGs reach 3-round causal wave finality identically across honest validators.
        for dag in [&mut dag_a1, &mut dag_b] {
            let mut prev = Vec::new();
            for r in 0..6u64 {
                let mut next = Vec::new();
                for (v, s) in vals.iter().zip(schedules.iter()) {
                    let h = make_header(v, s, r, prev.clone(), [r as u8; 32]);
                    next.push(h.digest());
                    assert!(dag.insert_header(h).unwrap().is_none());
                }
                prev = next;
            }
            assert_eq!(dag.committed_rounds, vec![0, 3]);
            assert_eq!(
                dag.committed_anchors[0].leader,
                dag.round_leader(0).unwrap()
            );
            assert_eq!(
                dag.committed_anchors[1].leader,
                dag.round_leader(3).unwrap()
            );
        }
    }

    #[test]
    fn dag_header_suite_codec_v1_compat_and_unsupported_rejection() {
        let mut rng = DeterministicRng::from_seed(601);
        let val = TrapdoorValidatorKey::generate(&mut rng);
        let sched = val.prepare_epoch(1, 16).unwrap();
        let hdr = make_header(&val, &sched, 0, vec![], [0x55; 32]);
        assert_eq!(hdr.crypto_suite, DAG_HEADER_SUITE_V1_TRAPDOOR);

        // Digest binds crypto_suite.
        let d_v1 = DagHeader::compute_digest(
            DAG_HEADER_SUITE_V1_TRAPDOOR,
            hdr.epoch,
            hdr.round,
            &hdr.author_burn_commitment,
            &hdr.parents,
            &hdr.tx_batch_root,
        );
        let d_other = DagHeader::compute_digest(
            0x02,
            hdr.epoch,
            hdr.round,
            &hdr.author_burn_commitment,
            &hdr.parents,
            &hdr.tx_batch_root,
        );
        assert_eq!(d_v1, hdr.digest());
        assert_ne!(d_v1, d_other);

        // Version 2 binary frame encodes version=2 and crypto_suite.
        let v2_bytes = hdr.encode_binary();
        assert_eq!(v2_bytes[0], 2);
        assert_eq!(v2_bytes[1], DAG_HEADER_SUITE_V1_TRAPDOOR);
        assert_eq!(DagHeader::decode_binary(&v2_bytes).unwrap(), hdr);

        // Legacy version 1 binary frame (without crypto_suite byte) decodes defaulting suite to 0x01.
        let mut v1_writer = BinWriter::with_capacity(256);
        v1_writer.write_u8(1);
        v1_writer.write_u64(hdr.epoch);
        v1_writer.write_u64(hdr.round);
        v1_writer.write_bytes32(&hdr.author_burn_commitment);
        v1_writer.write_u32(0);
        v1_writer.write_bytes32(&hdr.tx_batch_root);
        write_round_sig(&mut v1_writer, &hdr.round_sig);
        let decoded_v1 = DagHeader::decode_binary(&v1_writer.into_vec()).unwrap();
        assert_eq!(decoded_v1, hdr);

        // Version 2 frame with unsupported suite is rejected with UnsupportedCryptoSuite.
        let mut bad_suite_bytes = v2_bytes;
        bad_suite_bytes[1] = 0x09;
        assert_eq!(
            DagHeader::decode_binary(&bad_suite_bytes),
            Err(ConsensusError::UnsupportedCryptoSuite(0x09))
        );

        // Default suite helper and VeyDag::insert_header unsupported-suite rejection.
        assert_eq!(default_dag_header_suite(), DAG_HEADER_SUITE_V1_TRAPDOOR);

        let mut dag = VeyDag::new(
            1,
            16,
            vec![EpochValidator {
                burn_commitment: val.burn_commitment,
                epoch_slope_root: sched.epoch_slope_root,
            }],
        )
        .unwrap();
        let mut bad_hdr = hdr;
        bad_hdr.crypto_suite = 0x42;
        assert_eq!(
            dag.insert_header(bad_hdr),
            Err(ConsensusError::UnsupportedCryptoSuite(0x42))
        );
    }

    #[test]
    fn stake_weighted_sortition_excludes_ineligible_and_weights_by_stake() {
        use veylith_crypto::vrf::VrfKeypair;

        let whale = [0x11u8; 32];
        let minnow = [0x22u8; 32];
        let slashed_id = [0x33u8; 32];
        let unbonding_id = [0x44u8; 32];
        let underbonded_id = [0x55u8; 32];

        let candidates = vec![
            StakeCandidate {
                validator_id: whale,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 100_000 * MOTES_PER_VYLT,
                delegated_motes: 1_000_000 * MOTES_PER_VYLT,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: minnow,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: slashed_id,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 500_000 * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: true,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: unbonding_id,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 500_000 * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: false,
                unbonding: true,
            },
            StakeCandidate {
                validator_id: underbonded_id,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES - 1,
                delegated_motes: 500_000 * MOTES_PER_VYLT,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: [0u8; 32],
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 500_000 * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
        ];

        // Determinism and input permutation invariance.
        let beacon = [0xAB; 32];
        let mut reversed = candidates.clone();
        reversed.reverse();
        let res_fwd = select_epoch_committee_stake_weighted(&candidates, beacon, 4);
        let res_rev = select_epoch_committee_stake_weighted(&reversed, beacon, 4);
        assert_eq!(res_fwd, res_rev);
        assert_eq!(res_fwd.len(), 2);
        assert!(res_fwd.contains(&whale));
        assert!(res_fwd.contains(&minnow));
        assert!(!res_fwd.contains(&slashed_id));
        assert!(!res_fwd.contains(&unbonding_id));
        assert!(!res_fwd.contains(&underbonded_id));

        // Poisoned duplicate candidate with slashed=true must exclude that validator_id.
        let mut poisoned = candidates.clone();
        poisoned.push(StakeCandidate {
            validator_id: whale,
            vrf_pubkey: [0u8; 32],
            self_bond_motes: 100_000 * MOTES_PER_VYLT,
            delegated_motes: 0,
            slashed: true,
            unbonding: false,
        });
        assert_eq!(
            select_epoch_committee_stake_weighted(&poisoned, beacon, 4),
            vec![minnow]
        );

        // Statistical stake weighting across 200 distinct beacons for 1 seat.
        let two_cands = vec![candidates[0], candidates[1]];
        let mut whale_wins = 0usize;
        let mut minnow_wins = 0usize;
        for i in 0..200u64 {
            let b = hash32(b"veylith.test.sortition.beacon", &[&i.to_le_bytes()]);
            let picked = select_epoch_committee_stake_weighted(&two_cands, b, 1);
            assert_eq!(picked.len(), 1);
            if picked[0] == whale {
                whale_wins += 1;
            } else {
                minnow_wins += 1;
            }
        }
        assert!(
            whale_wins > minnow_wins * 10,
            "whale ({whale_wins}) must win overwhelmingly over minnow ({minnow_wins})"
        );

        // ECVRF proof wrapper rejects forged VRF proofs and unbound zero VRF keys while selecting valid provers.
        let mut rng = DeterministicRng::from_seed(602);
        let vrf1 = VrfKeypair::from_seed(1);
        let vrf2 = VrfKeypair::from_seed(2);
        let mut bound_c0 = candidates[0];
        bound_c0.vrf_pubkey = vrf1.public();
        let mut bound_c1 = candidates[1];
        bound_c1.vrf_pubkey = vrf2.public();
        let (_, p1) = vrf1.prove(&mut rng, &beacon);
        let (_, mut bad_p2) = vrf2.prove(&mut rng, &beacon);
        bad_p2.response[0] ^= 0x01;
        // Unbound zero vrf_pubkey must be rejected.
        assert!(select_epoch_committee_with_vrf_proofs(
            &[(candidates[0], vrf1.public(), p1)],
            beacon,
            2,
        )
        .is_empty());

        let vrf_winners = select_epoch_committee_with_vrf_proofs(
            &[
                (bound_c0, vrf1.public(), p1),
                (bound_c1, vrf2.public(), bad_p2),
            ],
            beacon,
            2,
        );
        assert_eq!(vrf_winners, vec![whale]);

        // Ineligible (slashed/under-bonded), duplicate, or malformed-before-valid VRF submissions
        // must neither censor honest validators nor grind the mixed beacon.
        let vrf_sybil = VrfKeypair::from_seed(99);
        let (_, p_sybil) = vrf_sybil.prove(&mut rng, &beacon);
        let (_, p2_good) = vrf2.prove(&mut rng, &beacon);
        let clean_order = select_epoch_committee_with_vrf_proofs(
            &[
                (bound_c0, vrf1.public(), p1),
                (bound_c1, vrf2.public(), p2_good),
            ],
            beacon,
            2,
        );
        let polluted_order = select_epoch_committee_with_vrf_proofs(
            &[
                (bound_c1, vrf2.public(), bad_p2),
                (bound_c0, vrf1.public(), p1),
                (bound_c0, vrf1.public(), p1),
                (bound_c1, vrf2.public(), p2_good),
                (candidates[2], vrf_sybil.public(), p_sybil),
                (candidates[3], vrf_sybil.public(), p_sybil),
            ],
            beacon,
            2,
        );
        assert_eq!(polluted_order, clean_order);
        let reversed_order = select_epoch_committee_with_vrf_proofs(
            &[
                (bound_c1, vrf2.public(), p2_good),
                (bound_c0, vrf1.public(), p1),
            ],
            beacon,
            2,
        );
        assert_eq!(reversed_order, clean_order);
    }

    #[test]
    fn veydag_out_of_order_round_commit_and_equivocation_parent_lookup() {
        let mut rng = DeterministicRng::from_seed(603);
        let vals: Vec<TrapdoorValidatorKey> = (0..7)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();
        let committee: Vec<EpochValidator> = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut dag = VeyDag::new(1, 16, committee).unwrap();
        assert_eq!(dag.quorum(), 5);

        let leader0 = dag.round_leader(0).unwrap();
        let leader0_idx = vals
            .iter()
            .position(|v| v.burn_commitment == leader0)
            .unwrap();

        // Round 0: all 7 headers arrive (including equivocation from non-leader validator 0 or 1).
        let eq_idx = if leader0_idx == 0 { 1 } else { 0 };
        let mut r0_digests = Vec::new();
        for (i, (v, s)) in vals.iter().zip(schedules.iter()).enumerate() {
            let h = make_header(v, s, 0, vec![], [i as u8; 32]);
            r0_digests.push(h.digest());
            assert!(dag.insert_header(h).unwrap().is_none());
        }
        // Equivocating validator emits H_B at round 0 -> SlashEvidence emitted AND H_B kept in headers_by_digest.
        let h_b = make_header(&vals[eq_idx], &schedules[eq_idx], 0, vec![], [0xEE; 32]);
        let h_b_digest = h_b.digest();
        let slash = dag
            .insert_header(h_b.clone())
            .unwrap()
            .expect("slash evidence");
        if let VeyTx::Slash {
            digest_a, digest_b, ..
        } = &slash.slash_tx
        {
            assert!(
                digest_a < digest_b,
                "SlashEvidence digests must be canonical"
            );
        } else {
            panic!("expected VeyTx::Slash");
        }
        // Exact re-delivery of H_B is idempotent.
        assert!(dag.insert_header(h_b).unwrap().is_none());

        // 3rd and 4th equivocations are retained up to MAX_HEADERS_PER_AUTHOR_ROUND; 5th is capped.
        let h_c = make_header(&vals[eq_idx], &schedules[eq_idx], 0, vec![], [0xEF; 32]);
        let h_c_digest = h_c.digest();
        let h_d = make_header(&vals[eq_idx], &schedules[eq_idx], 0, vec![], [0xF0; 32]);
        let h_e = make_header(&vals[eq_idx], &schedules[eq_idx], 0, vec![], [0xF1; 32]);
        let before_total = dag.all_headers().count();
        assert!(dag.insert_header(h_c).unwrap().is_some());
        assert_eq!(dag.all_headers().count(), before_total + 1);
        assert!(dag.insert_header(h_d).unwrap().is_some());
        assert_eq!(dag.all_headers().count(), before_total + 2);
        assert!(dag.insert_header(h_e).unwrap().is_some());
        assert_eq!(dag.all_headers().count(), before_total + 2);

        // Attempting to cite BOTH H_A and H_B from the same equivocating author in round 1 is rejected.
        let mut dup_author_parents = vec![r0_digests[eq_idx], h_b_digest];
        for (i, d) in r0_digests.iter().enumerate() {
            if i != eq_idx && dup_author_parents.len() < 5 {
                dup_author_parents.push(*d);
            }
        }
        let bad_r1 = make_header(
            &vals[leader0_idx],
            &schedules[leader0_idx],
            1,
            dup_author_parents,
            [0x91; 32],
        );
        assert_eq!(
            dag.insert_header(bad_r1),
            Err(ConsensusError::DuplicateParent)
        );

        let non_voter_idx = if leader0_idx == 6 { 5 } else { 6 };
        let hb_voter_idx = (0..7usize).find(|&i| i != non_voter_idx).unwrap();
        let hc_voter_idx = (0..7usize)
            .find(|&i| i != non_voter_idx && i != hb_voter_idx)
            .unwrap();

        // Honest round-1 headers referencing H_B or H_C instead of H_A succeed (no 3-way partition halt).
        let mut r1_with_hb_parents = vec![h_b_digest];
        let mut r1_with_hc_parents = vec![h_c_digest];
        for (i, d) in r0_digests.iter().enumerate() {
            if i != eq_idx && r1_with_hb_parents.len() < 5 {
                r1_with_hb_parents.push(*d);
                r1_with_hc_parents.push(*d);
            }
        }
        let mut r1_digests = Vec::new();
        let non_leader0_r0: Vec<[u8; 32]> = r0_digests
            .iter()
            .enumerate()
            .filter_map(|(i, d)| (i != leader0_idx).then_some(*d))
            .collect();
        let mut dag_early = dag.clone();
        for (i, (v, s)) in vals.iter().zip(schedules.iter()).enumerate() {
            let parents = if i == hb_voter_idx {
                r1_with_hb_parents.clone()
            } else if i == hc_voter_idx {
                r1_with_hc_parents.clone()
            } else if i == non_voter_idx {
                non_leader0_r0.clone()
            } else {
                r0_digests.clone()
            };
            let h = make_header(v, s, 1, parents, [0x10 + i as u8; 32]);
            r1_digests.push(h.digest());
            dag.insert_header(h.clone()).unwrap();
            dag_early.insert_header(h).unwrap();
        }

        let r1_voter_indices: Vec<usize> = (0..7usize)
            .filter(|&i| i != non_voter_idx)
            .take(5)
            .collect();
        let r1_voters_subset: Vec<[u8; 32]> =
            r1_voter_indices.iter().map(|&i| r1_digests[i]).collect();
        let r1_four_voters_plus_nonvoter: Vec<[u8; 32]> = vec![
            r1_digests[r1_voter_indices[0]],
            r1_digests[r1_voter_indices[1]],
            r1_digests[r1_voter_indices[2]],
            r1_digests[r1_voter_indices[3]],
            r1_digests[non_voter_idx],
        ];

        // Round 2 arrives with 5 headers: 0..4 certify round 0 (4 certifiers < 5), index 4 has only 4
        // round-0 voters. Round 0 is not directly committed on `dag` yet.
        let mut r2_early_digests = Vec::new();
        for i in 0..5usize {
            let parents = if i < 4 {
                r1_voters_subset.clone()
            } else {
                r1_four_voters_plus_nonvoter.clone()
            };
            let h = make_header(&vals[i], &schedules[i], 2, parents, [0x20 + i as u8; 32]);
            r2_early_digests.push(h.digest());
            dag.insert_header(h.clone()).unwrap();
            dag_early.insert_header(h).unwrap();
        }
        assert!(dag.committed_rounds.is_empty());

        // `dag_early` receives the 5th round-2 certifier BEFORE wave 1 (rounds 3..=5) arrives.
        let h2_delayed_certifier =
            make_header(&vals[5], &schedules[5], 2, r1_voters_subset, [0x25; 32]);
        dag_early
            .insert_header(h2_delayed_certifier.clone())
            .unwrap();
        assert_eq!(dag_early.committed_rounds, vec![0]);

        // Wave 1 (rounds 3, 4, 5) arrives on `dag` BEFORE `h2_delayed_certifier`.
        // Committing wave 1 (round 3) MUST indirectly commit round 0 first so both nodes converge identically.
        let mut prev_digests = r2_early_digests;
        for round in 3..=5u64 {
            let mut next_digests = Vec::new();
            for (i, (v, s)) in vals.iter().zip(schedules.iter()).enumerate() {
                let h = make_header(
                    v,
                    s,
                    round,
                    prev_digests.clone(),
                    [(round as u8) * 0x10 + i as u8; 32],
                );
                next_digests.push(h.digest());
                dag.insert_header(h.clone()).unwrap();
                dag_early.insert_header(h).unwrap();
            }
            prev_digests = next_digests;
        }
        assert_eq!(dag.committed_rounds, vec![0, 3]);
        assert_eq!(dag_early.committed_rounds, vec![0, 3]);
        assert_eq!(dag.committed_anchors, dag_early.committed_anchors);

        // Late arrival of the 5th round-2 certifier is idempotent.
        dag.insert_header(h2_delayed_certifier).unwrap();
        assert_eq!(dag.committed_rounds, vec![0, 3]);
        assert_eq!(dag.committed_anchors, dag_early.committed_anchors);
    }

    #[test]
    fn veydag_equivocated_leader_and_voters_converge_across_arrival_orders() {
        let mut rng = DeterministicRng::from_seed(77);
        let vals: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(1, 16).unwrap())
            .collect();

        let committee: Vec<EpochValidator> = vals
            .iter()
            .zip(schedules.iter())
            .map(|(v, s)| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();

        let mut node1 = VeyDag::new(1, 16, committee.clone()).unwrap();
        let mut node2 = VeyDag::new(1, 16, committee).unwrap();
        assert_eq!(node1.quorum(), 3);

        let leader0 = node1.round_leader(0).unwrap();
        let leader0_idx = vals
            .iter()
            .position(|v| v.burn_commitment == leader0)
            .unwrap();
        let other_indices: Vec<usize> = (0..4).filter(|&i| i != leader0_idx).collect();

        // Leader emits conflicting round-0 headers H_A and H_B; honest round-1 quorum backs H_B.
        let h_a = make_header(
            &vals[leader0_idx],
            &schedules[leader0_idx],
            0,
            vec![],
            [0xA0; 32],
        );
        let h_b = make_header(
            &vals[leader0_idx],
            &schedules[leader0_idx],
            0,
            vec![],
            [0xB0; 32],
        );
        let h_a_digest = h_a.digest();
        let h_b_digest = h_b.digest();

        let mut r0_others = Vec::new();
        for &i in &other_indices {
            let h = make_header(&vals[i], &schedules[i], 0, vec![], [i as u8; 32]);
            r0_others.push((i, h));
        }

        // Node 1 sees H_A first then H_B; Node 2 sees H_B first then H_A.
        assert!(node1.insert_header(h_a.clone()).unwrap().is_none());
        assert!(node1.insert_header(h_b.clone()).unwrap().is_some());
        assert!(node2.insert_header(h_b).unwrap().is_none());
        assert!(node2.insert_header(h_a).unwrap().is_some());
        for (_, h) in &r0_others {
            assert!(node1.insert_header(h.clone()).unwrap().is_none());
            assert!(node2.insert_header(h.clone()).unwrap().is_none());
        }

        let mut parents_ha = vec![h_a_digest];
        let mut parents_hb = vec![h_b_digest];
        for (_, h) in r0_others.iter().take(2) {
            parents_ha.push(h.digest());
            parents_hb.push(h.digest());
        }
        let mut parents_no_leader: Vec<[u8; 32]> =
            r0_others.iter().map(|(_, h)| h.digest()).collect();
        parents_no_leader.truncate(3);

        // Non-leader validator other_indices[0] equivocates at round 1 (first voting H_A, then H_B).
        let eq_voter = other_indices[0];
        let v_ha = make_header(
            &vals[eq_voter],
            &schedules[eq_voter],
            1,
            parents_ha.clone(),
            [0x1A; 32],
        );
        let v_hb = make_header(
            &vals[eq_voter],
            &schedules[eq_voter],
            1,
            parents_hb.clone(),
            [0x1B; 32],
        );
        let h_b_honest_v1 = make_header(
            &vals[other_indices[1]],
            &schedules[other_indices[1]],
            1,
            parents_hb.clone(),
            [0x11; 32],
        );
        let h_b_honest_v2 = make_header(
            &vals[other_indices[2]],
            &schedules[other_indices[2]],
            1,
            parents_hb,
            [0x12; 32],
        );
        // Non-quorum voter for H_A at round 1 (only eq_voter_dup + v_ha -> 1 distinct author < 3).
        let r1_voters_hb = vec![
            v_hb.digest(),
            h_b_honest_v1.digest(),
            h_b_honest_v2.digest(),
        ];

        assert!(node1.insert_header(v_ha.clone()).unwrap().is_none());
        assert!(node1.insert_header(v_hb.clone()).unwrap().is_some());
        assert!(node2.insert_header(v_hb).unwrap().is_none());
        assert!(node2.insert_header(v_ha).unwrap().is_some());
        for h in [&h_b_honest_v1, &h_b_honest_v2] {
            assert!(node1.insert_header(h.clone()).unwrap().is_none());
            assert!(node2.insert_header(h.clone()).unwrap().is_none());
        }
        // Also insert round-1 non-voter headers so parents_no_cert exists for round-2 certifier equivocation.
        let v_non_hb = make_header(
            &vals[leader0_idx],
            &schedules[leader0_idx],
            1,
            parents_no_leader,
            [0x1F; 32],
        );
        assert!(node1.insert_header(v_non_hb.clone()).unwrap().is_none());
        assert!(node2.insert_header(v_non_hb.clone()).unwrap().is_none());

        // Round 2: validator other_indices[1] equivocates between a non-certifying header and a certifying
        // header, plus equivocates a second certifying header: double-signing must count as at most 1 certifier.
        let r2_non_cert_parents = vec![
            v_non_hb.digest(),
            h_b_honest_v1.digest(),
            h_b_honest_v2.digest(),
        ];
        let c_nocert = make_header(
            &vals[other_indices[1]],
            &schedules[other_indices[1]],
            2,
            r2_non_cert_parents,
            [0x20; 32],
        );
        let c_cert_eq_a = make_header(
            &vals[other_indices[1]],
            &schedules[other_indices[1]],
            2,
            r1_voters_hb.clone(),
            [0x21; 32],
        );
        let c_cert_eq_b = make_header(
            &vals[other_indices[1]],
            &schedules[other_indices[1]],
            2,
            r1_voters_hb.clone(),
            [0x22; 32],
        );
        let c_cert_honest_1 = make_header(
            &vals[other_indices[2]],
            &schedules[other_indices[2]],
            2,
            r1_voters_hb.clone(),
            [0x23; 32],
        );
        let c_cert_honest_2 = make_header(
            &vals[eq_voter],
            &schedules[eq_voter],
            2,
            r1_voters_hb,
            [0x24; 32],
        );

        // With only 2 distinct certifier authors (other_indices[1] twice + other_indices[2]), must NOT commit.
        assert!(node1.insert_header(c_nocert.clone()).unwrap().is_none());
        assert!(node1.insert_header(c_cert_eq_a.clone()).unwrap().is_some());
        assert!(node1.insert_header(c_cert_eq_b.clone()).unwrap().is_some());
        assert!(node1
            .insert_header(c_cert_honest_1.clone())
            .unwrap()
            .is_none());
        assert!(node1.committed_rounds.is_empty());

        // On node2, insert c_cert_honest_1 and c_cert_honest_2 and c_nocert first; still 2 distinct certifiers.
        assert!(node2.insert_header(c_cert_honest_1).unwrap().is_none());
        assert!(node2
            .insert_header(c_cert_honest_2.clone())
            .unwrap()
            .is_none());
        assert!(node2.insert_header(c_nocert).unwrap().is_none());
        assert!(node2.committed_rounds.is_empty());

        // Final third distinct certifier triggers commit on node1, while late equivocated c_cert_eq_a on node2
        // runs try_commit_anchors and converges to the exact same committed anchor H_B.
        assert!(node1.insert_header(c_cert_honest_2).unwrap().is_none());
        assert!(node2.insert_header(c_cert_eq_a).unwrap().is_some());

        assert_eq!(node1.committed_rounds, vec![0]);
        assert_eq!(node2.committed_rounds, vec![0]);
        assert_eq!(node1.committed_anchors, node2.committed_anchors);
        assert_eq!(node1.committed_anchors[0].digest, h_b_digest);
        assert_eq!(
            node1.ordered_causal_history(h_b_digest),
            node2.ordered_causal_history(h_b_digest)
        );
    }

    #[test]
    fn quorum_guarantees_honest_intersection_for_all_committee_sizes() {
        let mut rng = DeterministicRng::from_seed(808);
        for n in 1..=10usize {
            let committee: Vec<EpochValidator> = (0..n)
                .map(|_| {
                    let k = TrapdoorValidatorKey::generate(&mut rng);
                    let sched = k.prepare_epoch(1, 8).unwrap();
                    EpochValidator {
                        burn_commitment: k.burn_commitment,
                        epoch_slope_root: sched.epoch_slope_root,
                    }
                })
                .collect();
            let dag = VeyDag::new(1, 8, committee).unwrap();
            let q = dag.quorum();
            let f = (n - 1) / 3;
            assert!(
                2 * q - n > f,
                "n={n}, f={f}, q={q} violates honest quorum intersection"
            );
            assert!(
                q <= n - f,
                "n={n}, f={f}, q={q} violates liveness with f Byzantine faults"
            );
        }

        // Duplicate eligible candidate weights must be permutation-invariant.
        let id_a = [0x11u8; 32];
        let id_b = [0x22u8; 32];
        let fwd = vec![
            StakeCandidate {
                validator_id: id_a,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: id_a,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 50 * MIN_COMMITTEE_SELF_BOND_MOTES,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: id_b,
                vrf_pubkey: [0u8; 32],
                self_bond_motes: 2 * MIN_COMMITTEE_SELF_BOND_MOTES,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
        ];
        let mut rev = fwd.clone();
        rev.reverse();
        let beacon = [0x5Au8; 32];
        assert_eq!(
            select_epoch_committee_stake_weighted(&fwd, beacon, 2),
            select_epoch_committee_stake_weighted(&rev, beacon, 2)
        );
    }

    #[test]
    fn vrf_sortition_enforces_registered_vrf_pubkey_binding_and_epoch_separation() {
        use veylith_crypto::vrf::VrfKeypair;

        let mut rng = DeterministicRng::from_seed(5501);
        let vrf_a = VrfKeypair::generate(&mut rng);
        let vrf_b = VrfKeypair::generate(&mut rng);
        let vrf_rogue = VrfKeypair::generate(&mut rng);
        let beacon = [0xCDu8; 32];

        let cand_a = StakeCandidate {
            validator_id: [0xA1; 32],
            vrf_pubkey: vrf_a.public(),
            self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES * 2,
            delegated_motes: 0,
            slashed: false,
            unbonding: false,
        };
        let cand_b = StakeCandidate {
            validator_id: [0xB2; 32],
            vrf_pubkey: vrf_b.public(),
            self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES * 2,
            delegated_motes: 0,
            slashed: false,
            unbonding: false,
        };

        let (_, proof_a) = vrf_a.prove(&mut rng, &beacon);
        let (_, proof_b) = vrf_b.prove(&mut rng, &beacon);
        let (_, proof_rogue) = vrf_rogue.prove(&mut rng, &beacon);

        // Substituting an unbound VRF keypair for cand_a must be rejected.
        let with_rogue = vec![
            (cand_a, vrf_rogue.public(), proof_rogue),
            (cand_b, vrf_b.public(), proof_b),
        ];
        let selected_rogue =
            select_epoch_committee_with_vrf_proofs_for_epoch(7, &with_rogue, beacon, 2);
        assert_eq!(selected_rogue, vec![cand_b.validator_id]);

        // Valid registered keys succeed and are domain-separated by epoch.
        let valid = vec![
            (cand_a, vrf_a.public(), proof_a),
            (cand_b, vrf_b.public(), proof_b),
        ];
        let picked_both = select_epoch_committee_with_vrf_proofs_for_epoch(7, &valid, beacon, 2);
        assert_eq!(picked_both.len(), 2);
        assert!(picked_both.contains(&cand_a.validator_id));
        assert!(picked_both.contains(&cand_b.validator_id));

        // Duplicate validator_id with differing weights must tie-break identically in any input order.
        let cand_a_heavy = StakeCandidate {
            self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES * 20,
            ..cand_a
        };
        let fwd = vec![
            (cand_a, vrf_a.public(), proof_a),
            (cand_a_heavy, vrf_a.public(), proof_a),
            (cand_b, vrf_b.public(), proof_b),
        ];
        let mut rev = fwd.clone();
        rev.reverse();
        assert_eq!(
            select_epoch_committee_with_vrf_proofs_for_epoch(7, &fwd, beacon, 1),
            select_epoch_committee_with_vrf_proofs_for_epoch(7, &rev, beacon, 1)
        );
    }

    #[test]
    fn round_leader_rotates_all_validators_when_committee_divisible_by_wave_rounds() {
        let mut rng = DeterministicRng::from_seed(5502);
        let committee: Vec<EpochValidator> = (0..6)
            .map(|_| {
                let k = TrapdoorValidatorKey::generate(&mut rng);
                let sched = k.prepare_epoch(1, 24).unwrap();
                EpochValidator {
                    burn_commitment: k.burn_commitment,
                    epoch_slope_root: sched.epoch_slope_root,
                }
            })
            .collect();
        let dag = VeyDag::new(1, 24, committee).unwrap();
        let mut seen = HashSet::new();
        for wave in 0..6u64 {
            seen.insert(dag.round_leader(wave * WAVE_ROUNDS).unwrap());
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn equivocation_decoy_flood_does_not_halt_liveness_for_referenced_parents() {
        let mut rng = DeterministicRng::from_seed(5503);
        let keys: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let scheds: Vec<_> = keys
            .iter()
            .map(|k| k.prepare_epoch(1, 12).unwrap())
            .collect();
        let committee: Vec<EpochValidator> = keys
            .iter()
            .zip(&scheds)
            .map(|(k, s)| EpochValidator {
                burn_commitment: k.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut v0 = VeyDag::new(1, 12, committee).unwrap();

        let make_hdr = |idx: usize, round: u64, parents: Vec<[u8; 32]>, salt: u8| {
            let batch_root = [salt; 32];
            let digest = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V1_TRAPDOOR,
                1,
                round,
                &keys[idx].burn_commitment,
                &parents,
                &batch_root,
            );
            let sig = keys[idx]
                .sign_round_header(&scheds[idx], round, digest)
                .unwrap();
            DagHeader::new(
                1,
                round,
                keys[idx].burn_commitment,
                parents,
                batch_root,
                sig,
            )
        };

        // Honest round-0 headers for v0, v1, v2.
        let h_v0_r0 = make_hdr(0, 0, vec![], 0x10);
        let h_v1_r0 = make_hdr(1, 0, vec![], 0x11);
        let h_v2_r0 = make_hdr(2, 0, vec![], 0x12);
        v0.insert_header(h_v0_r0.clone()).unwrap();
        v0.insert_header(h_v1_r0.clone()).unwrap();
        v0.insert_header(h_v2_r0.clone()).unwrap();

        // Byzantine v3 floods v0 with 4 decoy round-0 headers, filling MAX_HEADERS_PER_AUTHOR_ROUND.
        for salt in 1u8..=4 {
            let decoy = make_hdr(3, 0, vec![], 0x80 + salt);
            let res = v0.insert_header(decoy).unwrap();
            if salt > 1 {
                assert!(res.is_some());
            }
        }
        // v3 also sends distinct equivocations H5 (to v1) and H6 (to v2).
        let h5 = make_hdr(3, 0, vec![], 0x85);
        let h6 = make_hdr(3, 0, vec![], 0x86);

        // Honest v1 and v2 cite H5 and H6 in round-1 headers P1 and P2.
        let p1 = make_hdr(
            1,
            1,
            vec![h_v0_r0.digest(), h_v1_r0.digest(), h5.digest()],
            0x21,
        );
        let p2 = make_hdr(
            2,
            1,
            vec![h_v0_r0.digest(), h_v2_r0.digest(), h6.digest()],
            0x22,
        );

        // P1 and P2 initially miss H5/H6, recording them in needed_parents_by_ref.
        assert_eq!(
            v0.insert_header(p1.clone()),
            Err(ConsensusError::InvalidParent)
        );
        assert_eq!(
            v0.insert_header(p2.clone()),
            Err(ConsensusError::InvalidParent)
        );

        // When H5 and H6 arrive via sync/gossip, v0 evicts unreferenced decoys and admits H5 & H6.
        assert!(v0.insert_header(h5).unwrap().is_some());
        assert!(v0.insert_header(h6).unwrap().is_some());

        // Now P1 and P2 both succeed and liveness continues without halt.
        assert!(v0.insert_header(p1).unwrap().is_none());
        assert!(v0.insert_header(p2).unwrap().is_none());
    }

    #[test]
    fn byzantine_multi_parent_pinning_and_future_round_prefill_cannot_halt_or_bloat_dag() {
        let mut rng = DeterministicRng::from_seed(5504);
        let keys: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let scheds: Vec<_> = keys
            .iter()
            .map(|k| k.prepare_epoch(1, 32).unwrap())
            .collect();
        let committee: Vec<EpochValidator> = keys
            .iter()
            .zip(&scheds)
            .map(|(k, s)| EpochValidator {
                burn_commitment: k.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut v0 = VeyDag::new(1, 32, committee).unwrap();

        let make_hdr = |idx: usize, round: u64, parents: Vec<[u8; 32]>, salt: u8| {
            let batch_root = [salt; 32];
            let digest = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V1_TRAPDOOR,
                1,
                round,
                &keys[idx].burn_commitment,
                &parents,
                &batch_root,
            );
            let sig = keys[idx]
                .sign_round_header(&scheds[idx], round, digest)
                .unwrap();
            DagHeader::new(
                1,
                round,
                keys[idx].burn_commitment,
                parents,
                batch_root,
                sig,
            )
        };

        // 1. Future-round orphan headers (round > max_admitted_round + 1) must not bloat needed_parents_by_ref.
        for r in 2..20u64 {
            let fake_parents = vec![[r as u8; 32], [(r + 100) as u8; 32], [(r + 200) as u8; 32]];
            let future_hdr = make_hdr(3, r, fake_parents, r as u8);
            assert_eq!(
                v0.insert_header(future_hdr),
                Err(ConsensusError::InvalidParent)
            );
        }
        assert!(v0.needed_parents_by_ref.is_empty());

        // 2. Byzantine validator attempting to pin >committee.len() or multiple own round-0 decoys via r=1 header.
        let h_v0_r0 = make_hdr(0, 0, vec![], 0x10);
        let h_v1_r0 = make_hdr(1, 0, vec![], 0x11);
        let h_v2_r0 = make_hdr(2, 0, vec![], 0x12);
        v0.insert_header(h_v0_r0.clone()).unwrap();
        v0.insert_header(h_v1_r0.clone()).unwrap();
        v0.insert_header(h_v2_r0.clone()).unwrap();

        let decoys: Vec<DagHeader> = (0..8u8).map(|i| make_hdr(3, 0, vec![], 0x50 + i)).collect();
        // > committee.len() parents rejected with TooManyParents immediately.
        let oversized_pin = make_hdr(
            3,
            1,
            decoys.iter().take(5).map(DagHeader::digest).collect(),
            0x70,
        );
        assert!(matches!(
            v0.insert_header(oversized_pin),
            Err(ConsensusError::TooManyParents { .. })
        ));
        // Even a 4-parent illegal DuplicateParent r=1 header citing 4 of B's own decoys is purged once >=2 arrive.
        let dup_author_pin = make_hdr(
            3,
            1,
            decoys.iter().take(4).map(DagHeader::digest).collect(),
            0x71,
        );
        assert_eq!(
            v0.insert_header(dup_author_pin),
            Err(ConsensusError::InvalidParent)
        );
        for d in &decoys {
            let _ = v0.insert_header(d.clone()).unwrap();
        }
        assert!(v0.needed_parents_by_ref.is_empty());

        // Honest v1 references H_real; v0 must evict an unpinned decoy and admit H_real + P1.
        let h_real = make_hdr(3, 0, vec![], 0x99);
        let p1 = make_hdr(
            1,
            1,
            vec![h_v0_r0.digest(), h_v1_r0.digest(), h_real.digest()],
            0x21,
        );
        assert_eq!(
            v0.insert_header(p1.clone()),
            Err(ConsensusError::InvalidParent)
        );
        assert!(v0.insert_header(h_real).unwrap().is_some());
        assert!(v0.insert_header(p1).unwrap().is_none());
    }

    #[test]
    fn byzantine_multi_round_self_cascade_cannot_exhaust_equivocation_headroom() {
        let mut rng = DeterministicRng::from_seed(8802);
        let keys: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let scheds: Vec<EpochTrapdoorSchedule> = keys
            .iter()
            .map(|k| k.prepare_epoch(1, 32).expect("sched"))
            .collect();
        let committee: Vec<EpochValidator> = keys
            .iter()
            .zip(scheds.iter())
            .map(|(k, s)| EpochValidator {
                burn_commitment: k.burn_commitment,
                epoch_slope_root: s.epoch_slope_root,
            })
            .collect();
        let mut v0 = VeyDag::new(1, 32, committee).expect("dag");

        let make_hdr = |idx: usize, round: u64, parents: Vec<[u8; 32]>, tag: u8| -> DagHeader {
            let br = [tag; 32];
            let d = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V1_TRAPDOOR,
                1,
                round,
                &keys[idx].burn_commitment,
                &parents,
                &br,
            );
            let sig = keys[idx]
                .sign_round_header(&scheds[idx], round, d)
                .expect("sig");
            DagHeader::new(1, round, keys[idx].burn_commitment, parents, br, sig)
        };

        // Admit honest round-0..5 headers for validators 0, 1, 2.
        let mut honest_by_round: Vec<Vec<[u8; 32]>> = Vec::new();
        for r in 0..=5u64 {
            let parents = if r == 0 {
                vec![]
            } else {
                honest_by_round[(r - 1) as usize].clone()
            };
            let mut digests = Vec::new();
            for idx in 0..3usize {
                let h = make_hdr(idx, r, parents.clone(), (r as u8) * 10 + (idx as u8) + 1);
                digests.push(h.digest());
                v0.insert_header(h).unwrap();
            }
            honest_by_round.push(digests);
        }

        // Byzantine validator 3 admits 4 chained equivocations at rounds 0..=5.
        let mut byz_prev: Vec<[u8; 32]> = Vec::new();
        for i in 0..4u8 {
            let d0 = make_hdr(3, 0, vec![], 0x40 + i);
            byz_prev.push(d0.digest());
            let _ = v0.insert_header(d0).unwrap();
        }
        for r in 1..=5u64 {
            let mut next_prev = Vec::new();
            for (i, prev_d) in byz_prev.iter().enumerate().take(4) {
                let parents = vec![
                    honest_by_round[(r - 1) as usize][0],
                    honest_by_round[(r - 1) as usize][1],
                    *prev_d,
                ];
                let h = make_hdr(3, r, parents, 0x60 + (r as u8) * 8 + (i as u8));
                next_prev.push(h.digest());
                let _ = v0.insert_header(h).unwrap();
            }
            byz_prev = next_prev;
        }

        // Byzantine validator 3 attempts 4 top-down self-cascades (k = 5..=8) to fill cap 4 + 4 = 8.
        for k in 0..4u8 {
            let dk = make_hdr(3, 0, vec![], 0xA0 + k);
            let mut chain = vec![dk];
            for r in 1..=6u64 {
                let parents = vec![
                    honest_by_round[(r - 1) as usize][0],
                    honest_by_round[(r - 1) as usize][1],
                    chain[(r - 1) as usize].digest(),
                ];
                chain.push(make_hdr(3, r, parents, 0xB0 + k * 8 + (r as u8)));
            }
            for r in (1..=6usize).rev() {
                let _ = v0.insert_header(chain[r].clone());
            }
            for h in &chain {
                let _ = v0.insert_header(h.clone());
            }
        }

        // Honest validator 1 submits a delayed round-1 header citing Byzantine's 9th round-0 header H_real.
        let h_real = make_hdr(3, 0, vec![], 0xFE);
        let p_v1 = make_hdr(
            1,
            1,
            vec![
                honest_by_round[0][0],
                honest_by_round[0][1],
                h_real.digest(),
            ],
            0xFD,
        );
        // p_v1 is from honest validator 1 (already has r=1 header, so test fresh honest v2 at r=6 citing a delayed chain or fresh honest round-1 without prior r=1):
        let _ = p_v1;
        // Build a fresh DAG where honest v1 has NOT yet submitted r=1, Byzantine runs self-cascade, then honest v1 submits P_v1 citing H_real.
        let mut dag2 = VeyDag::new(
            1,
            32,
            keys.iter()
                .zip(scheds.iter())
                .map(|(k, s)| EpochValidator {
                    burn_commitment: k.burn_commitment,
                    epoch_slope_root: s.epoch_slope_root,
                })
                .collect(),
        )
        .expect("dag2");
        let r0_0 = make_hdr(0, 0, vec![], 1);
        let r0_1 = make_hdr(1, 0, vec![], 2);
        let r0_2 = make_hdr(2, 0, vec![], 3);
        dag2.insert_header(r0_0.clone()).unwrap();
        dag2.insert_header(r0_1.clone()).unwrap();
        dag2.insert_header(r0_2.clone()).unwrap();
        let mut b0s = Vec::new();
        for i in 0..4u8 {
            let d = make_hdr(3, 0, vec![], 0x40 + i);
            b0s.push(d.digest());
            let _ = dag2.insert_header(d).unwrap();
        }
        for (i, b0_d) in b0s.iter().enumerate().take(4) {
            let h1 = make_hdr(
                3,
                1,
                vec![r0_0.digest(), r0_1.digest(), *b0_d],
                0x50 + i as u8,
            );
            let _ = dag2.insert_header(h1).unwrap();
        }
        // Known equivocator B tries top-down self-cascade at r=2..1 to admit 4 more r=0 decoys.
        for k in 0..4u8 {
            let dk = make_hdr(3, 0, vec![], 0x90 + k);
            let h1k = make_hdr(
                3,
                1,
                vec![r0_0.digest(), r0_1.digest(), dk.digest()],
                0x98 + k,
            );
            // Pre-parent equivocation detection emits SlashEvidence immediately without admitting h1k.
            assert!(dag2.insert_header(h1k.clone()).unwrap().is_some());
            assert!(!dag2.headers_by_digest.contains_key(&h1k.digest()));
            let _ = dag2.insert_header(dk).unwrap();
            let _ = dag2.insert_header(h1k);
        }
        // Only the initial 4 round-0 decoys are stored; self-cascade decoys were never admitted.
        assert_eq!(
            dag2.author_round_digests
                .get(&(0, keys[3].burn_commitment))
                .map_or(0, Vec::len),
            4
        );
        // Honest v1 submits P_v1 citing H_real -> H_real and P_v1 must both admit.
        let p_hon = make_hdr(
            1,
            1,
            vec![r0_0.digest(), r0_2.digest(), h_real.digest()],
            0xFC,
        );
        assert_eq!(
            dag2.insert_header(p_hon.clone()),
            Err(ConsensusError::InvalidParent)
        );
        assert!(dag2.insert_header(h_real).unwrap().is_some());
        assert!(dag2.insert_header(p_hon).unwrap().is_none());
    }

    #[test]
    fn mldsa65_pq_dag_commit_pq_slash_sortition_and_pq_only_sunset() {
        use veylith_crypto::{DeterministicRng, MlDsa65Keypair};
        use veylith_ledger::LedgerState;

        let mut rng = DeterministicRng::from_seed(9191);
        let pq_vals: Vec<MlDsa65Keypair> =
            (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
        let committee: Vec<EpochValidator> = pq_vals
            .iter()
            .map(|kp| EpochValidator {
                burn_commitment: kp.validator_id(),
                epoch_slope_root: kp.public_key().pk_commitment(),
            })
            .collect();

        // Pure PQ hash sortition selects deterministically without ECVRF keys.
        let cands: Vec<StakeCandidate> = pq_vals
            .iter()
            .enumerate()
            .map(|(i, kp)| StakeCandidate {
                validator_id: kp.validator_id(),
                vrf_pubkey: [0u8; 32],
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES + (i as u64) * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            })
            .collect();
        let selected_a = select_epoch_committee_pq_hash(1, &cands, [0x77u8; 32], 4);
        let mut cands_rev = cands.clone();
        cands_rev.reverse();
        let selected_b = select_epoch_committee_pq_hash(1, &cands_rev, [0x77u8; 32], 4);
        assert_eq!(selected_a.len(), 4);
        assert_eq!(selected_a, selected_b);

        let mut dag = VeyDag::new_with_beacon(1, 32, committee, [0x55u8; 32]).unwrap();
        dag.enable_pq_only_mode();

        let sign_pq_hdr = |rng: &mut DeterministicRng,
                           kp: &MlDsa65Keypair,
                           round: u64,
                           parents: Vec<[u8; 32]>,
                           batch_root: [u8; 32]| {
            let vid = kp.validator_id();
            let digest = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V2_MLDSA,
                1,
                round,
                &vid,
                &parents,
                &batch_root,
            );
            let payload = dag_header_mldsa_sign_payload(1, round, &digest);
            let sig = kp
                .sign(rng, MLDSA65_DAG_HEADER_DOMAIN, &payload)
                .expect("sign pq header");
            DagHeader::new_pq(1, round, vid, parents, batch_root, kp.public_key(), sig)
        };

        // 3 rounds of ML-DSA-65 DAG headers commit round-0 wave anchor.
        let mut prev_digests: Vec<[u8; 32]> = Vec::new();
        for r in 0..3u64 {
            let mut next_digests = Vec::new();
            for (i, kp) in pq_vals.iter().enumerate() {
                let hdr = sign_pq_hdr(
                    &mut rng,
                    kp,
                    r,
                    prev_digests.clone(),
                    empty_batch_root(1, r + (i as u64) * 10),
                );
                let bin = hdr.encode_binary();
                assert_eq!(DagHeader::decode_binary(&bin).unwrap(), hdr);
                assert!(dag.insert_header(hdr.clone()).unwrap().is_none());
                next_digests.push(hdr.digest());
            }
            prev_digests = next_digests;
        }
        assert_eq!(dag.committed_anchors.len(), 1);
        assert_eq!(dag.committed_anchors[0].round, 0);

        // Equivocation by PQ validator 0 at round 0 produces a valid VeyTx::PqSlash accepted by LedgerState.
        let dup_hdr = sign_pq_hdr(&mut rng, &pq_vals[0], 0, vec![], [0xFEu8; 32]);
        let evidence = dag
            .insert_header(dup_hdr)
            .unwrap()
            .expect("pq equivocation must yield SlashEvidence");
        assert!(matches!(evidence.slash_tx, VeyTx::PqSlash { .. }));

        let mut ledger = LedgerState::bootstrap(100_000_000, [0x33u8; 32]).unwrap();
        ledger
            .register_stake(
                1,
                32,
                pq_vals[0].validator_id(),
                pq_vals[0].public_key().pk_commitment(),
                10_000_000,
            )
            .unwrap();
        ledger
            .apply_tx(&evidence.slash_tx)
            .expect("ledger applies VeyTx::PqSlash");
        assert_eq!(ledger.total_slashed_motes, 10_000_000);

        // Classical v1 header is rejected under pq_only_mode.
        let cl_val = TrapdoorValidatorKey::generate(&mut rng);
        let cl_sched = cl_val.prepare_epoch(1, 16).unwrap();
        let cl_hdr = make_header(&cl_val, &cl_sched, 0, vec![], [0x11u8; 32]);
        assert_eq!(
            dag.insert_header(cl_hdr),
            Err(ConsensusError::ClassicalSuiteSunset)
        );
    }
}
