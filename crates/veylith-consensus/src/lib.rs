//! VeyDAG causal DAG-BFT ordering and VeilStake blind equivocation slashing.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use veylith_crypto::vrf::{verify_vrf, EpochBeacon, VrfOutput, VrfProof};
use veylith_crypto::{hash32, is_valid_non_identity_point, verify_round_sig, RoundTrapdoorSig};
use veylith_ledger::codec::{read_round_sig, write_round_sig, BinReader, BinWriter};
use veylith_ledger::{
    ValidatorBondRecord, VeyTx, MAX_DELEGATION_MULTIPLE, MIN_VALIDATOR_SELF_BOND_VYLT,
    MOTES_PER_VYLT,
};

/// Canonical DAG header cryptographic suite v1 (VeilStake Ristretto255 round trapdoor).
pub const DAG_HEADER_SUITE_V1_TRAPDOOR: u8 = 0x01;
/// Minimum validator self-bond required for committee sortition eligibility (`10,000 VYLT` in motes).
pub const MIN_COMMITTEE_SELF_BOND_MOTES: u64 = MIN_VALIDATOR_SELF_BOND_VYLT * MOTES_PER_VYLT;
/// Maximum prior-round parent references allowed per DAG header.
pub const MAX_HEADER_PARENTS: usize = 256;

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
        }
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
        write_round_sig(&mut w, &self.round_sig);
        w.into_vec()
    }

    /// Decodes a canonical compact binary `DagHeader` (v1 or v2), rejecting oversized parents,
    /// unsupported cryptographic suites, or trailing bytes.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, ConsensusError> {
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
                if suite != DAG_HEADER_SUITE_V1_TRAPDOOR {
                    return Err(ConsensusError::UnsupportedCryptoSuite(suite));
                }
                suite
            }
            _ => return Err(ConsensusError::InvalidTrapdoorSignature),
        };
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
        let round_sig =
            read_round_sig(&mut r).map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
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
        })
    }
}

/// Validator stake snapshot evaluated during ECVRF stake-weighted committee sortition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeCandidate {
    pub validator_id: [u8; 32],
    pub self_bond_motes: u64,
    pub delegated_motes: u64,
    pub slashed: bool,
    pub unbonding: bool,
}

impl From<&ValidatorBondRecord> for StakeCandidate {
    fn from(bond: &ValidatorBondRecord) -> Self {
        Self {
            validator_id: bond.validator_id,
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
        dedup.entry(cand.validator_id).or_insert(weight);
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
/// `EpochBeacon::derive`, and runs pure-integer 256-bit stake-weighted committee sortition.
pub fn select_epoch_committee_with_vrf_proofs(
    candidates: &[(StakeCandidate, [u8; 32], VrfProof)],
    epoch_beacon: [u8; 32],
    max_committee: usize,
) -> Vec<[u8; 32]> {
    let mut verified_candidates = Vec::with_capacity(candidates.len());
    let mut verified_outputs: Vec<VrfOutput> = Vec::with_capacity(candidates.len());

    for (cand, vrf_pubkey, proof) in candidates {
        if let Some(out) = verify_vrf(vrf_pubkey, &epoch_beacon, proof) {
            verified_candidates.push(*cand);
            verified_outputs.push(out);
        }
    }
    if verified_candidates.is_empty() {
        return Vec::new();
    }
    let mixed_beacon = EpochBeacon::derive(0, epoch_beacon, &verified_outputs);
    select_epoch_committee_stake_weighted(&verified_candidates, mixed_beacon, max_committee)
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
    pub headers: BTreeMap<(u64, [u8; 32]), DagHeader>,
    pub headers_by_digest: BTreeMap<[u8; 32], DagHeader>,
    pub committed_anchors: Vec<CommittedAnchor>,
    pub committed_rounds: Vec<u64>,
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
            if !is_valid_non_identity_point(&member.burn_commitment) {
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
            committed_anchors: Vec::new(),
            committed_rounds: Vec::new(),
        })
    }

    /// Byzantine quorum threshold `2f + 1`.
    pub fn quorum(&self) -> usize {
        let f = self.committee.len().saturating_sub(1) / 3;
        2 * f + 1
    }

    /// Deterministic round leader selected from the sorted committee set, unpredictable across epochs when `epoch_beacon != 0`.
    pub fn round_leader(&self, round: u64) -> Option<[u8; 32]> {
        if self.committee.is_empty() {
            return None;
        }
        let idx = if self.epoch_beacon == [0u8; 32] {
            (round as usize) % self.committee.len()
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
            (u64::from_le_bytes(raw) as usize) % self.committee.len()
        };
        self.committee.keys().nth(idx).copied()
    }

    /// Inserts an uncertified header; detects equivocation automatically and returns `SlashEvidence`.
    pub fn insert_header(
        &mut self,
        header: DagHeader,
    ) -> Result<Option<SlashEvidence>, ConsensusError> {
        if header.crypto_suite != DAG_HEADER_SUITE_V1_TRAPDOOR {
            return Err(ConsensusError::UnsupportedCryptoSuite(header.crypto_suite));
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
        if header.round_sig.epoch != header.epoch || header.round_sig.round != header.round {
            return Err(ConsensusError::SignatureMetadataMismatch);
        }

        let epoch_slope_root = *self
            .committee
            .get(&header.author_burn_commitment)
            .ok_or(ConsensusError::UnknownValidator)?;

        let digest = header.digest();
        if !verify_round_sig(
            header.author_burn_commitment,
            epoch_slope_root,
            self.epoch_rounds,
            digest,
            &header.round_sig,
        ) {
            return Err(ConsensusError::InvalidTrapdoorSignature);
        }

        if header.round == 0 {
            if !header.parents.is_empty() {
                return Err(ConsensusError::UnexpectedGenesisParents);
            }
        } else {
            if header.parents.len() > MAX_HEADER_PARENTS {
                return Err(ConsensusError::TooManyParents {
                    max: MAX_HEADER_PARENTS,
                    got: header.parents.len(),
                });
            }
            let mut seen_parents = HashSet::with_capacity(header.parents.len());
            let mut seen_authors = HashSet::with_capacity(header.parents.len());
            for p in &header.parents {
                if !seen_parents.insert(*p) {
                    return Err(ConsensusError::DuplicateParent);
                }
                let Some(parent_hdr) = self.headers_by_digest.get(p) else {
                    return Err(ConsensusError::InvalidParent);
                };
                if parent_hdr.round != header.round - 1 {
                    return Err(ConsensusError::InvalidParent);
                }
                if !seen_authors.insert(parent_hdr.author_burn_commitment) {
                    return Err(ConsensusError::DuplicateParent);
                }
            }
            if header.parents.len() < self.quorum() {
                return Err(ConsensusError::InsufficientParents {
                    required: self.quorum(),
                    got: header.parents.len(),
                });
            }
        }

        if self.headers_by_digest.contains_key(&digest) {
            return Ok(None);
        }

        let key = (header.round, header.author_burn_commitment);
        if let Some(existing) = self.headers.get(&key).cloned() {
            let existing_digest = existing.digest();
            if existing_digest != digest {
                // Retain the conflicting header by digest so honest r+1 headers referencing it
                // can verify parent links and try_commit_anchors evaluates equivocated candidates.
                self.headers_by_digest.insert(digest, header.clone());
                self.try_commit_anchors();
                return Ok(Some(SlashEvidence {
                    slash_tx: VeyTx::Slash {
                        burn_commitment: header.author_burn_commitment,
                        digest_a: existing_digest,
                        sig_a: Box::new(existing.round_sig),
                        digest_b: digest,
                        sig_b: Box::new(header.round_sig),
                    },
                }));
            }
            return Ok(None);
        }

        self.headers_by_digest.insert(digest, header.clone());
        self.headers.insert(key, header);
        self.try_commit_anchors();
        Ok(None)
    }

    fn try_commit_anchors(&mut self) {
        let Some(max_round) = self.headers_by_digest.values().map(|h| h.round).max() else {
            return;
        };
        if max_round < 2 {
            return;
        }
        let quorum = self.quorum();
        for target_round in 0..=(max_round - 2) {
            if self.committed_rounds.contains(&target_round) {
                continue;
            }
            let Some(leader) = self.round_leader(target_round) else {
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
                    let insert_idx = self
                        .committed_rounds
                        .binary_search(&target_round)
                        .unwrap_or_else(|pos| pos);
                    self.committed_rounds.insert(insert_idx, target_round);
                    self.committed_anchors.insert(
                        insert_idx,
                        CommittedAnchor {
                            round: target_round,
                            leader,
                            digest: anchor_digest,
                        },
                    );
                    break;
                }
            }
        }
    }

    /// Returns the deterministic topological causal history of a committed anchor.
    pub fn ordered_causal_history(&self, anchor_digest: [u8; 32]) -> Vec<[u8; 32]> {
        if !self.headers_by_digest.contains_key(&anchor_digest) {
            return Vec::new();
        }
        let mut visited = HashSet::new();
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
            .headers
            .iter()
            .filter_map(|((r, _), h)| (*r == 1).then_some(h.digest()))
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

        // Both beacon-scheduled DAGs reach 3-round causal finality identically across honest validators.
        for dag in [&mut dag_a1, &mut dag_b] {
            let mut prev = Vec::new();
            for r in 0..4u64 {
                let mut next = Vec::new();
                for (v, s) in vals.iter().zip(schedules.iter()) {
                    let h = make_header(v, s, r, prev.clone(), [r as u8; 32]);
                    next.push(h.digest());
                    assert!(dag.insert_header(h).unwrap().is_none());
                }
                prev = next;
            }
            assert_eq!(dag.committed_rounds, vec![0, 1]);
            assert_eq!(
                dag.committed_anchors[0].leader,
                dag.round_leader(0).unwrap()
            );
            assert_eq!(
                dag.committed_anchors[1].leader,
                dag.round_leader(1).unwrap()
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
                self_bond_motes: 100_000 * MOTES_PER_VYLT,
                delegated_motes: 1_000_000 * MOTES_PER_VYLT,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: minnow,
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES,
                delegated_motes: 0,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: slashed_id,
                self_bond_motes: 500_000 * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: true,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: unbonding_id,
                self_bond_motes: 500_000 * MOTES_PER_VYLT,
                delegated_motes: 0,
                slashed: false,
                unbonding: true,
            },
            StakeCandidate {
                validator_id: underbonded_id,
                self_bond_motes: MIN_COMMITTEE_SELF_BOND_MOTES - 1,
                delegated_motes: 500_000 * MOTES_PER_VYLT,
                slashed: false,
                unbonding: false,
            },
            StakeCandidate {
                validator_id: [0u8; 32],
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

        // ECVRF proof wrapper rejects forged VRF proofs while selecting valid provers.
        let mut rng = DeterministicRng::from_seed(602);
        let vrf1 = VrfKeypair::from_seed(1);
        let vrf2 = VrfKeypair::from_seed(2);
        let (_, p1) = vrf1.prove(&mut rng, &beacon);
        let (_, mut bad_p2) = vrf2.prove(&mut rng, &beacon);
        bad_p2.response[0] ^= 0x01;
        let vrf_winners = select_epoch_committee_with_vrf_proofs(
            &[
                (candidates[0], vrf1.public(), p1),
                (candidates[1], vrf2.public(), bad_p2),
            ],
            beacon,
            2,
        );
        assert_eq!(vrf_winners, vec![whale]);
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
        assert!(matches!(slash.slash_tx, VeyTx::Slash { .. }));
        // Exact re-delivery of H_B is idempotent.
        assert!(dag.insert_header(h_b).unwrap().is_none());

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

        let leader1 = dag.round_leader(1).unwrap();
        let leader1_idx = vals
            .iter()
            .position(|v| v.burn_commitment == leader1)
            .unwrap();
        let non_voter_idx = if leader1_idx == 6 { 5 } else { 6 };
        let hb_voter_idx = (0..7usize).find(|&i| i != non_voter_idx).unwrap();

        // Honest round-1 header referencing H_B instead of H_A succeeds (no InvalidParent).
        let mut r1_with_hb_parents = vec![h_b_digest];
        for (i, d) in r0_digests.iter().enumerate() {
            if i != eq_idx && r1_with_hb_parents.len() < 5 {
                r1_with_hb_parents.push(*d);
            }
        }
        // All 7 round-1 headers arrive (6 vote for leader0, `non_voter_idx` omits leader0).
        let mut r1_digests = Vec::new();
        let non_leader0_r0: Vec<[u8; 32]> = r0_digests
            .iter()
            .enumerate()
            .filter_map(|(i, d)| (i != leader0_idx).then_some(*d))
            .collect();
        for (i, (v, s)) in vals.iter().zip(schedules.iter()).enumerate() {
            let parents = if i == hb_voter_idx {
                r1_with_hb_parents.clone()
            } else if i == non_voter_idx {
                non_leader0_r0.clone()
            } else {
                r0_digests.clone()
            };
            let h = make_header(v, s, 1, parents, [0x10 + i as u8; 32]);
            r1_digests.push(h.digest());
            dag.insert_header(h).unwrap();
        }
        // Select 5 round-1 voters for leader0, guaranteed to include `leader1_idx`.
        let mut r1_voter_indices: Vec<usize> = vec![leader1_idx];
        for i in 0..7usize {
            if i != leader1_idx && i != non_voter_idx && r1_voter_indices.len() < 5 {
                r1_voter_indices.push(i);
            }
        }
        let r1_voters_subset: Vec<[u8; 32]> =
            r1_voter_indices.iter().map(|&i| r1_digests[i]).collect();
        // 4 round-0 voters (including leader1_idx) + 1 non-voter: votes for leader1, does NOT certify round 0.
        let r1_four_voters_plus_nonvoter: Vec<[u8; 32]> = vec![
            r1_digests[r1_voter_indices[0]],
            r1_digests[r1_voter_indices[1]],
            r1_digests[r1_voter_indices[2]],
            r1_digests[r1_voter_indices[3]],
            r1_digests[non_voter_idx],
        ];

        // Round 2 arrives with 5 headers: 0..4 certify round 0 (4 certifiers < 5), index 4 only has 4
        // round-0 voters, while all 5 vote for leader1.
        let mut r2_early_digests = Vec::new();
        for i in 0..5usize {
            let parents = if i < 4 {
                r1_voters_subset.clone()
            } else {
                r1_four_voters_plus_nonvoter.clone()
            };
            let h = make_header(&vals[i], &schedules[i], 2, parents, [0x20 + i as u8; 32]);
            r2_early_digests.push(h.digest());
            dag.insert_header(h).unwrap();
        }
        // Round 3 arrives referencing the 5 round-2 headers -> Round 1 commits BEFORE round 0 gets its 5th certifier.
        for i in 0..5usize {
            let h = make_header(
                &vals[i],
                &schedules[i],
                3,
                r2_early_digests.clone(),
                [0x30 + i as u8; 32],
            );
            dag.insert_header(h).unwrap();
        }
        assert_eq!(dag.committed_rounds, vec![1]);

        // Delayed 5th round-2 certifier arrives (round 2 < max_round 3) -> round 0 commits and
        // committed_rounds stays strictly monotonic [0, 1].
        let h2_delayed_certifier =
            make_header(&vals[5], &schedules[5], 2, r1_voters_subset, [0x25; 32]);
        dag.insert_header(h2_delayed_certifier).unwrap();

        assert_eq!(dag.committed_rounds, vec![0, 1]);
        assert_eq!(dag.committed_anchors[0].round, 0);
        assert_eq!(dag.committed_anchors[1].round, 1);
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
}
