//! VeyDAG causal DAG-BFT ordering and VeilStake blind equivocation slashing.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use veylith_crypto::{hash32, is_valid_non_identity_point, verify_round_sig, RoundTrapdoorSig};
use veylith_ledger::codec::{read_round_sig, write_round_sig, BinReader, BinWriter};
use veylith_ledger::VeyTx;

/// Maximum prior-round parent references allowed per DAG header.
pub const MAX_HEADER_PARENTS: usize = 256;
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
    pub epoch: u64,
    pub round: u64,
    pub author_burn_commitment: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub tx_batch_root: [u8; 32],
    pub round_sig: RoundTrapdoorSig,
}

impl DagHeader {
    /// Computes the deterministic header digest signed by the validator's trapdoor key.
    pub fn compute_digest(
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
            b"veylith.veydag.header.v1",
            &[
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
            self.epoch,
            self.round,
            &self.author_burn_commitment,
            &self.parents,
            &self.tx_batch_root,
        )
    }

    /// Encodes `self` into canonical compact binary format.
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(256 + self.parents.len() * 32);
        w.write_u8(1);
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

    /// Decodes a canonical compact binary `DagHeader`, rejecting oversized parents or trailing bytes.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, ConsensusError> {
        let mut r = BinReader::new(bytes);
        let version = r
            .read_u8()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        if version != 1 {
            return Err(ConsensusError::InvalidTrapdoorSignature);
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
        let round_sig =
            read_round_sig(&mut r).map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        r.finish()
            .map_err(|_| ConsensusError::InvalidTrapdoorSignature)?;
        Ok(Self {
            epoch,
            round,
            author_burn_commitment,
            parents,
            tx_batch_root,
            round_sig,
        })
    }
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
            }
            if header.parents.len() < self.quorum() {
                return Err(ConsensusError::InsufficientParents {
                    required: self.quorum(),
                    got: header.parents.len(),
                });
            }
        }

        let key = (header.round, header.author_burn_commitment);
        if let Some(existing) = self.headers.get(&key) {
            let existing_digest = existing.digest();
            if existing_digest != digest {
                return Ok(Some(SlashEvidence {
                    slash_tx: VeyTx::Slash {
                        burn_commitment: header.author_burn_commitment,
                        digest_a: existing_digest,
                        sig_a: Box::new(existing.round_sig.clone()),
                        digest_b: digest,
                        sig_b: Box::new(header.round_sig),
                    },
                }));
            }
            return Ok(None);
        }

        let round = header.round;
        self.headers_by_digest.insert(digest, header.clone());
        self.headers.insert(key, header);
        self.try_commit_anchors(round);
        Ok(None)
    }

    fn try_commit_anchors(&mut self, latest_round: u64) {
        if latest_round < 2 {
            return;
        }
        let quorum = self.quorum();
        let start_round = self
            .committed_rounds
            .last()
            .map(|r| r.saturating_add(1))
            .unwrap_or(0);
        if start_round > latest_round - 2 {
            return;
        }
        for target_round in start_round..=(latest_round - 2) {
            if self.committed_rounds.contains(&target_round) {
                continue;
            }
            let Some(leader) = self.round_leader(target_round) else {
                continue;
            };
            let Some(anchor) = self.headers.get(&(target_round, leader)) else {
                continue;
            };
            let anchor_digest = anchor.digest();

            let voters: HashSet<[u8; 32]> = self
                .headers
                .iter()
                .filter(|((r, _), h)| *r == target_round + 1 && h.parents.contains(&anchor_digest))
                .map(|(_, h)| h.digest())
                .collect();
            if voters.len() < quorum {
                continue;
            }

            let certifiers = self
                .headers
                .iter()
                .filter(|((r, _), h)| {
                    *r == target_round + 2
                        && h.parents.iter().filter(|p| voters.contains(*p)).count() >= quorum
                })
                .count();

            if certifiers >= quorum {
                self.committed_rounds.push(target_round);
                self.committed_anchors.push(CommittedAnchor {
                    round: target_round,
                    leader,
                    digest: anchor_digest,
                });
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
        let mut h = DagHeader {
            epoch: schedule.epoch,
            round,
            author_burn_commitment: key.burn_commitment,
            parents,
            tx_batch_root,
            round_sig: placeholder,
        };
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

        // Oversized parent count rejected before allocation.
        let mut bad_parents = encoded;
        let oversized = (MAX_HEADER_PARENTS as u32 + 1).to_le_bytes();
        bad_parents[49..53].copy_from_slice(&oversized);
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
}
