use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use veylith_consensus::{
    is_supported_dag_header_suite as consensus_supported_dag_header_suite, DagHeader,
    DAG_HEADER_SUITE_V1_TRAPDOOR, DAG_HEADER_SUITE_V2_MLDSA, MAX_HEADER_PARENTS,
};
use veylith_crypto::pq_sig::{
    checkpoint_attestation_sign_payload, is_pq_id, MLDSA65_CHECKPOINT_DOMAIN,
};
use veylith_crypto::{
    hash32, hash_to_scalar, is_valid_non_identity_point, slope_commitment_leaf,
    verify_checkpoint_sig, MerkleAccumulator, RoundTrapdoorSig,
};
use veylith_ledger::{VerifiedCryptoTx, VeyTx};

use crate::discovery::conn_rate_limit_ip;
use crate::{NetError, P2pCheckpointAttestation, DEFAULT_DEDUP_CAPACITY};

/// Maximum peer reputation entries stored in `PeerTable`.
const MAX_PEER_RECORDS: usize = 4_096;
/// Peer ban threshold score (`score <= -100` bans the peer).
pub const BAN_SCORE_THRESHOLD: i32 = -100;
/// Penalty applied when a peer sends an invalid proof, bad MAC, or malformed frame.
pub const PENALTY_INVALID_PAYLOAD: i32 = -25;
/// Penalty applied when a peer attempts an oversized frame DoS.
pub const PENALTY_OVERSIZED_FRAME: i32 = -50;

/// Returns `true` when `suite` is a supported `DagHeader` cryptographic suite.
pub fn is_supported_dag_header_suite(suite: u8) -> bool {
    consensus_supported_dag_header_suite(suite)
}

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
        let ip = conn_rate_limit_ip(peer.ip());
        if ip.is_loopback() {
            sock_score
        } else {
            sock_score.min(self.ip_scores.get(&ip).copied().unwrap_or(0))
        }
    }

    /// Returns true if the peer's score (or non-loopback IP score) has dropped to or below `BAN_SCORE_THRESHOLD`.
    pub fn is_banned(&self, peer: &SocketAddr) -> bool {
        self.score(peer) <= BAN_SCORE_THRESHOLD
    }

    /// Applies `delta` to `peer`'s score and returns the updated effective score and whether it is now banned.
    pub fn adjust(&mut self, peer: SocketAddr, delta: i32) -> (i32, bool) {
        self.adjust_with_floor(peer, delta, i32::MIN)
    }

    /// Applies `delta` to `peer`'s score while clamping new penalties at `min_score` without ever
    /// raising an already-lower (e.g. banned) score when `delta < 0`.
    pub fn adjust_with_floor(
        &mut self,
        peer: SocketAddr,
        delta: i32,
        min_score: i32,
    ) -> (i32, bool) {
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
        let prev_sock = self.scores.get(&peer).copied().unwrap_or(0);
        let next_sock = if delta < 0 && prev_sock <= min_score {
            prev_sock
        } else {
            prev_sock.saturating_add(delta).max(min_score)
        };
        self.scores.insert(peer, next_sock);

        let ip = conn_rate_limit_ip(peer.ip());
        let effective = if ip.is_loopback() {
            next_sock
        } else {
            if !self.ip_scores.contains_key(&ip) && self.ip_scores.len() >= MAX_PEER_RECORDS {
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
            let prev_ip = self.ip_scores.get(&ip).copied().unwrap_or(0);
            let next_ip = if delta < 0 && prev_ip <= min_score {
                prev_ip
            } else {
                prev_ip.saturating_add(delta).max(min_score)
            };
            self.ip_scores.insert(ip, next_ip);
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

    /// Returns `true` if `digest` is currently recorded in the bounded seen set.
    pub fn has_seen(&self, digest: &[u8; 32]) -> bool {
        self.seen.contains(digest)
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
        tx.validate_suite()
            .map_err(|e| NetError::InvalidTransaction(e.to_string()))?;
        let digest = Self::tx_digest(tx)?;
        match tx {
            VeyTx::Shielded { .. }
            | VeyTx::Mixed { .. }
            | VeyTx::RingShielded { .. }
            | VeyTx::Transparent { .. }
            | VeyTx::Unshield { .. }
            | VeyTx::Shield { .. }
            | VeyTx::PqTransparent { .. }
            | VeyTx::PqShield { .. }
            | VeyTx::PqShielded { .. }
            | VeyTx::PqUnshield { .. }
            | VeyTx::PqSlash { .. }
            | VeyTx::RegisterPqAddress { .. } => {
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
                if digest_a == digest_b
                    || sig_a.epoch != sig_b.epoch
                    || sig_a.round != sig_b.round
                    || sig_a.slope_commitment != sig_b.slope_commitment
                    || sig_a.challenge == sig_b.challenge
                {
                    return Err(NetError::InvalidTransaction(String::from(
                        "inconsistent slash evidence",
                    )));
                }
                let root_a = verify_stateless_trapdoor_sig(
                    burn_commitment,
                    digest_a,
                    sig_a,
                    NetError::InvalidTransaction,
                )?;
                let root_b = verify_stateless_trapdoor_sig(
                    burn_commitment,
                    digest_b,
                    sig_b,
                    NetError::InvalidTransaction,
                )?;
                if root_a != root_b {
                    return Err(NetError::InvalidTransaction(String::from(
                        "slash evidence slope root mismatch",
                    )));
                }
                Ok(digest)
            }
        }
    }

    /// Performs stateless structural, bounds, and signature verification on an incoming `DagHeader`.
    pub fn preverify_header(header: &DagHeader) -> Result<[u8; 32], NetError> {
        if !is_supported_dag_header_suite(header.crypto_suite) {
            return Err(NetError::InvalidHeader(format!(
                "unsupported DAG header crypto suite: 0x{:02x}",
                header.crypto_suite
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
        let header_digest = header.digest();
        match header.crypto_suite {
            DAG_HEADER_SUITE_V1_TRAPDOOR => {
                if header.pq_sig.is_some() {
                    return Err(NetError::InvalidHeader(String::from(
                        "unexpected pq_sig on v1 trapdoor header",
                    )));
                }
                if header.round_sig.epoch != header.epoch || header.round_sig.round != header.round
                {
                    return Err(NetError::InvalidHeader(String::from(
                        "round_sig epoch/round mismatch",
                    )));
                }
                verify_stateless_trapdoor_sig(
                    &header.author_burn_commitment,
                    &header_digest,
                    &header.round_sig,
                    NetError::InvalidHeader,
                )?;
            }
            DAG_HEADER_SUITE_V2_MLDSA => {
                header
                    .verify_pq_signature(None)
                    .map_err(|e| NetError::InvalidHeader(e.to_string()))?;
            }
            other => {
                return Err(NetError::InvalidHeader(format!(
                    "unsupported DAG header crypto suite: 0x{other:02x}"
                )));
            }
        }
        Ok(header_digest)
    }

    /// Computes canonical deduplication key for a `P2pCheckpointAttestation`, binding all
    /// authenticated fields `(epoch, next_round, bundle_digest, validator_burn_commitment)`.
    pub fn checkpoint_attestation_key(att: &P2pCheckpointAttestation) -> [u8; 32] {
        hash32(
            b"veylith.net.ckpt_attest.v3",
            &[
                &att.epoch.to_le_bytes(),
                &att.next_round.to_le_bytes(),
                &att.bundle_digest,
                &att.validator_burn_commitment,
            ],
        )
    }

    /// Performs stateless classical Schnorr or post-quantum `ML-DSA-65` verification on an incoming
    /// `P2pCheckpointAttestation`, authenticating `(epoch, next_round, bundle_digest)`.
    pub fn preverify_checkpoint_attestation(
        att: &P2pCheckpointAttestation,
    ) -> Result<[u8; 32], NetError> {
        let sign_payload =
            checkpoint_attestation_sign_payload(att.epoch, att.next_round, &att.bundle_digest);
        if let Some((pk, sig)) = att.pq_sig.as_ref() {
            if !is_pq_id(&att.validator_burn_commitment)
                || pk.validator_id() != att.validator_burn_commitment
                || att.sig_r != [0u8; 32]
                || att.sig_s != [0u8; 32]
            {
                return Err(NetError::InvalidHeader(String::from(
                    "PQ checkpoint attestation has invalid validator key or classical sig fields",
                )));
            }
            if !pk.verify(MLDSA65_CHECKPOINT_DOMAIN, &sign_payload, sig) {
                return Err(NetError::InvalidHeader(String::from(
                    "PQ checkpoint attestation ML-DSA-65 signature verification failed",
                )));
            }
            return Ok(Self::checkpoint_attestation_key(att));
        }
        if !is_valid_non_identity_point(&att.validator_burn_commitment) {
            return Err(NetError::InvalidHeader(String::from(
                "checkpoint attestation has invalid validator key",
            )));
        }
        if !verify_checkpoint_sig(
            &att.validator_burn_commitment,
            &sign_payload,
            &att.sig_r,
            &att.sig_s,
        ) {
            return Err(NetError::InvalidHeader(String::from(
                "checkpoint attestation Schnorr signature verification failed",
            )));
        }
        Ok(Self::checkpoint_attestation_key(att))
    }
}

fn verify_stateless_trapdoor_sig(
    burn_commitment: &[u8; 32],
    header_digest: &[u8; 32],
    sig: &RoundTrapdoorSig,
    err_fn: fn(String) -> NetError,
) -> Result<[u8; 32], NetError> {
    if !is_valid_non_identity_point(burn_commitment)
        || !is_valid_non_identity_point(&sig.slope_commitment)
    {
        return Err(err_fn(String::from("invalid or identity validator key")));
    }
    let Ok(round_idx) = usize::try_from(sig.round) else {
        return Err(err_fn(String::from("round index overflow")));
    };
    if sig.slope_proof.leaf_index != round_idx {
        return Err(err_fn(String::from("slope proof leaf index mismatch")));
    }
    let slope_leaf = slope_commitment_leaf(sig.epoch, sig.round, &sig.slope_commitment);
    let Some(epoch_slope_root) = MerkleAccumulator::reconstruct_root(slope_leaf, &sig.slope_proof)
    else {
        return Err(err_fn(String::from("invalid slope Merkle inclusion proof")));
    };

    let Some(c_burn) = CompressedRistretto(*burn_commitment).decompress() else {
        return Err(err_fn(String::from("invalid burn_commitment")));
    };
    let Some(k_pt) = CompressedRistretto(sig.slope_commitment).decompress() else {
        return Err(err_fn(String::from("invalid slope_commitment")));
    };
    let Some(y) = Scalar::from_canonical_bytes(sig.response).into_option() else {
        return Err(err_fn(String::from("non-canonical signature response")));
    };
    let expected_c = hash_to_scalar(
        b"veylith.veil_stake.challenge.v2",
        &[
            burn_commitment,
            &epoch_slope_root,
            &sig.slope_commitment,
            &sig.epoch.to_le_bytes(),
            &sig.round.to_le_bytes(),
            header_digest,
        ],
    );
    if expected_c.to_bytes() != sig.challenge
        || RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-expected_c), &k_pt, &y) != c_burn
    {
        return Err(err_fn(String::from(
            "invalid VeilStake trapdoor Schnorr signature",
        )));
    }
    Ok(epoch_slope_root)
}
