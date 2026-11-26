use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use veylith_consensus::{DagHeader, MAX_HEADER_PARENTS};
use veylith_crypto::{
    hash32, hash_to_scalar, is_valid_non_identity_point, slope_commitment_leaf, MerkleAccumulator,
};
use veylith_ledger::{VerifiedCryptoTx, VeyTx};

use crate::{NetError, DEFAULT_DEDUP_CAPACITY};

/// Maximum peer reputation entries stored in `PeerTable`.
const MAX_PEER_RECORDS: usize = 4_096;
/// Peer ban threshold score (`score <= -100` bans the peer).
pub const BAN_SCORE_THRESHOLD: i32 = -100;
/// Penalty applied when a peer sends an invalid proof, bad MAC, or malformed frame.
pub const PENALTY_INVALID_PAYLOAD: i32 = -25;
/// Penalty applied when a peer attempts an oversized frame DoS.
pub const PENALTY_OVERSIZED_FRAME: i32 = -50;

/// Bounded peer reputation score table enforcing DoS penalties and auto-banning (per-IP on external addresses).
#[derive(Clone, Debug, Default)]
pub struct PeerTable {
    scores: BTreeMap<SocketAddr, i32>,
    ip_scores: BTreeMap<IpAddr, i32>,
}

impl PeerTable {
    /// Returns the peer's effective reputation score (`min(socket_score, ip_score)` for non-loopback peers).
    pub fn score(&self, peer: &SocketAddr) -> i32 {
        let sock_score = self.scores.get(peer).copied().unwrap_or(0);
        if peer.ip().is_loopback() {
            sock_score
        } else {
            sock_score.min(self.ip_scores.get(&peer.ip()).copied().unwrap_or(0))
        }
    }

    /// Returns true if the peer's score (or non-loopback IP score) has dropped to or below `BAN_SCORE_THRESHOLD`.
    pub fn is_banned(&self, peer: &SocketAddr) -> bool {
        self.score(peer) <= BAN_SCORE_THRESHOLD
    }

    /// Applies `delta` to `peer`'s score and returns the updated effective score and whether it is now banned.
    pub fn adjust(&mut self, peer: SocketAddr, delta: i32) -> (i32, bool) {
        if !self.scores.contains_key(&peer) && self.scores.len() >= MAX_PEER_RECORDS {
            if let Some(evict) = self
                .scores
                .iter()
                .find(|(_, s)| **s > BAN_SCORE_THRESHOLD)
                .map(|(k, _)| *k)
                .or_else(|| self.scores.keys().next().copied())
            {
                self.scores.remove(&evict);
            }
        }
        let next_sock = self
            .scores
            .get(&peer)
            .copied()
            .unwrap_or(0)
            .saturating_add(delta);
        self.scores.insert(peer, next_sock);

        let effective = if peer.ip().is_loopback() {
            next_sock
        } else {
            if !self.ip_scores.contains_key(&peer.ip()) && self.ip_scores.len() >= MAX_PEER_RECORDS
            {
                if let Some(evict) = self
                    .ip_scores
                    .iter()
                    .find(|(_, s)| **s > BAN_SCORE_THRESHOLD)
                    .map(|(k, _)| *k)
                    .or_else(|| self.ip_scores.keys().next().copied())
                {
                    self.ip_scores.remove(&evict);
                }
            }
            let next_ip = self
                .ip_scores
                .get(&peer.ip())
                .copied()
                .unwrap_or(0)
                .saturating_add(delta);
            self.ip_scores.insert(peer.ip(), next_ip);
            next_sock.min(next_ip)
        };
        (effective, effective <= BAN_SCORE_THRESHOLD)
    }
}

/// Stateless anti-DoS cryptographic pre-verification and bounded deduplication gate.
#[derive(Clone, Debug)]
pub struct PreVerifyGate {
    max_seen: usize,
    order: VecDeque<[u8; 32]>,
    seen: HashSet<[u8; 32]>,
}

impl Default for PreVerifyGate {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_CAPACITY)
    }
}

impl PreVerifyGate {
    /// Creates a pre-verification gate keeping up to `max_seen` recent message digests.
    pub fn new(max_seen: usize) -> Self {
        Self {
            max_seen: max_seen.max(16),
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    /// Computes canonical binary wire digest of a transaction.
    pub fn tx_digest(tx: &VeyTx) -> Result<[u8; 32], NetError> {
        let raw = tx.encode_binary();
        Ok(hash32(b"veylith.net.tx_digest.v1", &[&raw]))
    }

    /// Marks `digest` as seen, returning `true` if newly inserted or `false` if duplicate.
    pub fn record_seen(&mut self, digest: [u8; 32]) -> bool {
        if self.seen.contains(&digest) {
            return false;
        }
        if self.order.len() == self.max_seen {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        self.order.push_back(digest);
        self.seen.insert(digest);
        true
    }

    /// Performs full stateless cryptographic verification before any relay or disk mutation occurs.
    pub fn preverify_tx(tx: &VeyTx) -> Result<[u8; 32], NetError> {
        let digest = Self::tx_digest(tx)?;
        match tx {
            VeyTx::Shielded { .. }
            | VeyTx::Mixed { .. }
            | VeyTx::RingShielded { .. }
            | VeyTx::Transparent { .. }
            | VeyTx::Unshield { .. }
            | VeyTx::Shield { .. } => {
                VerifiedCryptoTx::verify(tx.clone())
                    .map_err(|e| NetError::InvalidTransaction(e.to_string()))?;
                Ok(digest)
            }
            VeyTx::Slash {
                burn_commitment,
                digest_a,
                sig_a,
                digest_b,
                sig_b,
            } => {
                if !is_valid_non_identity_point(burn_commitment) {
                    return Err(NetError::InvalidTransaction(String::from(
                        "invalid burn_commitment",
                    )));
                }
                if digest_a == digest_b
                    || sig_a.epoch != sig_b.epoch
                    || sig_a.round != sig_b.round
                    || sig_a.slope_commitment != sig_b.slope_commitment
                    || !is_valid_non_identity_point(&sig_a.slope_commitment)
                {
                    return Err(NetError::InvalidTransaction(String::from(
                        "inconsistent slash evidence",
                    )));
                }
                Ok(digest)
            }
        }
    }

    /// Performs stateless structural, bounds, Merkle path, and Schnorr trapdoor verification on an incoming `DagHeader`.
    pub fn preverify_header(header: &DagHeader) -> Result<[u8; 32], NetError> {
        if !is_valid_non_identity_point(&header.author_burn_commitment)
            || !is_valid_non_identity_point(&header.round_sig.slope_commitment)
        {
            return Err(NetError::InvalidHeader(String::from(
                "invalid or identity validator key",
            )));
        }
        if header.round_sig.epoch != header.epoch || header.round_sig.round != header.round {
            return Err(NetError::InvalidHeader(String::from(
                "round_sig epoch/round mismatch",
            )));
        }
        if header.round == 0 && !header.parents.is_empty() {
            return Err(NetError::InvalidHeader(String::from(
                "round 0 header must have empty parents",
            )));
        }
        if header.parents.len() > MAX_HEADER_PARENTS {
            return Err(NetError::InvalidHeader(String::from(
                "header exceeds parent limit",
            )));
        }
        let Ok(round_idx) = usize::try_from(header.round) else {
            return Err(NetError::InvalidHeader(String::from(
                "round index overflow",
            )));
        };
        if header.round_sig.slope_proof.leaf_index != round_idx {
            return Err(NetError::InvalidHeader(String::from(
                "slope proof leaf index mismatch",
            )));
        }
        let slope_leaf = slope_commitment_leaf(
            header.epoch,
            header.round,
            &header.round_sig.slope_commitment,
        );
        let Some(epoch_slope_root) =
            MerkleAccumulator::reconstruct_root(slope_leaf, &header.round_sig.slope_proof)
        else {
            return Err(NetError::InvalidHeader(String::from(
                "invalid slope Merkle inclusion proof",
            )));
        };

        let Some(c_burn) = CompressedRistretto(header.author_burn_commitment).decompress() else {
            return Err(NetError::InvalidHeader(String::from(
                "invalid burn_commitment",
            )));
        };
        let Some(k_pt) = CompressedRistretto(header.round_sig.slope_commitment).decompress() else {
            return Err(NetError::InvalidHeader(String::from(
                "invalid slope_commitment",
            )));
        };
        let Some(y) = Scalar::from_canonical_bytes(header.round_sig.response).into_option() else {
            return Err(NetError::InvalidHeader(String::from(
                "non-canonical signature response",
            )));
        };
        let header_digest = header.digest();
        let expected_c = hash_to_scalar(
            b"veylith.veil_stake.challenge.v2",
            &[
                &header.author_burn_commitment,
                &epoch_slope_root,
                &header.round_sig.slope_commitment,
                &header.epoch.to_le_bytes(),
                &header.round.to_le_bytes(),
                &header_digest,
            ],
        );
        if expected_c.to_bytes() != header.round_sig.challenge
            || RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-expected_c), &k_pt, &y)
                != c_burn
        {
            return Err(NetError::InvalidHeader(String::from(
                "invalid VeilStake trapdoor Schnorr signature",
            )));
        }
        Ok(header_digest)
    }
}
