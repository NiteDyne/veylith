//! Core stateful VeyDAG + Ledger validator node engine and persistence helpers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use veylith_consensus::{
    compute_batch_root, empty_batch_root, select_epoch_committee_pq_hash,
    select_epoch_committee_stake_weighted, BatchManifestEntry, ConsensusError, DagHeader,
    EpochValidator, StakeCandidate, VeyDag, DAG_HEADER_SUITE_V1_TRAPDOOR, MAX_BATCH_TX_DIGESTS,
    MAX_HEADERS_PER_AUTHOR_ROUND,
};
use veylith_crypto::onion::OnionKeypair;
use veylith_crypto::pq_kem::recover_hybrid_stealth_secret;
use veylith_crypto::{
    decode_hex32, decrypt_note_memo, derive_key_image_nullifier, derive_stealth_output, encode_hex,
    encrypt_note_memo, format_stealth_address, format_transparent_address, hash32, hash_to_scalar,
    prove_asset_payment_disclosure_as_recipient, prove_blinding_excess, prove_spend_auth,
    random_nonzero_scalar, random_scalar, verify_checkpoint_sig, verify_payment_disclosure_details,
    AssetId, DeterministicRng, EpochTrapdoorSchedule, MerkleAccumulator, RangeProof64,
    StealthAddress, StealthKeypair, TransparentKeypair, TrapdoorValidatorKey, ValueCommitment,
};
use veylith_ledger::{
    compute_shield_tx_binding, compute_tx_binding, IndexedPqOutput, LedgerError, LedgerSnapshot,
    LedgerState, RestitutionVault, ShieldedOutput, ShieldedSpend, ValidatorEpochParticipation,
    VerifiedCryptoTx, VeyTx, MAX_BASE_FEE_MOTES, MIN_VALIDATOR_SELF_BOND_MOTES, MOTES_PER_VYLT,
    SHIELD_TX_SIG_DOMAIN,
};
use veylith_net::{
    current_unix_secs, save_peer_book_filtered, BridgeDirectory, BridgeTicket,
    P2pCheckpointAttestation, P2pNode, WireMessage, MAX_P2P_CHECKPOINT_BUNDLE_BYTES,
};
use veylith_prover::{
    prove_batch, verify_batch, BatchTransitionRow, CONJECTURED_SOUNDNESS_BITS,
    MAX_BATCH_TRANSITIONS, MAX_FEE_MOTES, MAX_OUT_MOTES,
};
use veylith_storage::{FileLedgerStore, LedgerStore};
use zeroize::{Zeroize, Zeroizing};

use crate::types::*;
use crate::{
    BRIDGE_ANNOUNCE_MAX_REQS, BRIDGE_ANNOUNCE_WINDOW_SECS, CHECKPOINT_RATE_MAX_REQS,
    CHECKPOINT_RATE_WINDOW_SECS, DEFAULT_FEE_MOTES, DEFAULT_NOTES_PAGE_LIMIT,
    DEFAULT_PQ_NOTES_PAGE_LIMIT, DISCLOSURE_RATE_MAX_REQS, DISCLOSURE_RATE_WINDOW_SECS,
    HEAVY_READ_RATE_MAX_REQS, HEAVY_READ_RATE_WINDOW_SECS, MAX_APPLIED_TX_DIGESTS,
    MAX_BATCH_MANIFESTS, MAX_BATCH_TXS, MAX_BRIDGES_PER_IP, MAX_FAUCET_ENTRIES,
    MAX_NOTES_PAGE_LIMIT, MAX_PENDING_REMOTE_HEADERS, MAX_PENDING_TXS, MAX_PQ_NOTES_PAGE_LIMIT,
    MAX_RATE_LIMIT_IPS, MAX_REMOTE_CHECKPOINT_DIGESTS, MAX_TRANSPARENT_HISTORY, MAX_TX_LOG,
    MAX_TX_LOOKUP, ONION_RATE_MAX_REQS, ONION_RATE_WINDOW_SECS, TX_VERIFY_MAX_UNITS,
    TX_VERIFY_WINDOW_SECS, VALIDATOR_STAKE_VYLT,
};

const PERSISTED_CONSENSUS_VERSION: u32 = 1;
const MAX_TRANSPARENT_HISTORY_ACCOUNTS: usize = 16_384;
const MAX_PENDING_REMOTE_HEADERS_PER_AUTHOR: usize = 32;
pub(crate) const MAX_RECENT_APPLIED_TXS: usize = 256;
pub(crate) const MAX_RECENT_APPLIED_TX_BYTES: usize = 32 * 1024 * 1024;
const FAUCET_INFLIGHT_NONCE_TTL: Duration = Duration::from_secs(30);

fn derive_deterministic_test_faucet_keypair(seed: u64) -> TransparentKeypair {
    let mut ctr = 0u32;
    loop {
        let sk = hash_to_scalar(
            b"veylith.node.testnet_faucet.v1",
            &[&seed.to_le_bytes(), &ctr.to_le_bytes()],
        );
        if let Some(kp) = TransparentKeypair::from_secret_scalar(sk) {
            return kp;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Parses a 32-byte canonical hex scalar into a `TransparentKeypair`, zeroizing intermediate bytes.
pub fn parse_faucet_secret_hex(raw: &str) -> Result<TransparentKeypair, String> {
    let bytes = Zeroizing::new(
        decode_hex32(raw.trim())
            .ok_or_else(|| String::from("invalid 32-byte faucet secret hex"))?,
    );
    let sk = Zeroizing::new(
        Scalar::from_canonical_bytes(*bytes)
            .into_option()
            .ok_or_else(|| String::from("non-canonical faucet secret scalar"))?,
    );
    TransparentKeypair::from_secret_scalar(*sk)
        .ok_or_else(|| String::from("zero faucet secret scalar disallowed"))
}

fn derive_deterministic_test_pq_faucet_keypair(seed: u64) -> veylith_crypto::MlDsa65Keypair {
    let mut rng = DeterministicRng::from_seed(seed ^ 0x5051_4641_5543_4554);
    veylith_crypto::MlDsa65Keypair::generate(&mut rng)
}

/// Parses a 32-byte hex `ML-DSA-65` seed into a post-quantum faucet keypair, zeroizing intermediate bytes.
pub fn parse_pq_faucet_secret_hex(raw: &str) -> Result<veylith_crypto::MlDsa65Keypair, String> {
    let seed = Zeroizing::new(
        decode_hex32(raw.trim())
            .ok_or_else(|| String::from("invalid 32-byte PQ faucet seed hex"))?,
    );
    veylith_crypto::MlDsa65Keypair::from_seed(&seed)
        .map_err(|e| format!("invalid PQ faucet seed: {e}"))
}

/// Loads persisted CSPRNG `ML-DSA-65` faucet seed from `<data_dir>/pq_faucet_key.secret.hex` or generates a fresh `OsRng` key with `0o600` permissions.
pub fn load_or_generate_pq_faucet_key(
    data_dir: Option<&Path>,
) -> Result<veylith_crypto::MlDsa65Keypair, String> {
    if let Some(dir) = data_dir {
        let key_path = dir.join("pq_faucet_key.secret.hex");
        if key_path.exists() {
            let meta = fs::metadata(&key_path)
                .map_err(|e| format!("failed reading pq_faucet_key.secret.hex metadata: {e}"))?;
            if meta.len() > 4096 {
                return Err(String::from(
                    "pq_faucet_key.secret.hex exceeds maximum size",
                ));
            }
            let raw = Zeroizing::new(
                fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed reading pq_faucet_key.secret.hex: {e}"))?,
            );
            return parse_pq_faucet_secret_hex(&raw);
        }
    }

    let key = veylith_crypto::MlDsa65Keypair::generate(&mut OsRng);
    if let Some(dir) = data_dir {
        let secret_hex = Zeroizing::new(encode_hex(&*key.to_seed()));
        write_secret_file_0600(dir, "pq_faucet_key.secret.hex", secret_hex.as_bytes())?;
    }
    Ok(key)
}

fn write_secret_file_0600(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed creating key directory '{}': {e}", dir.display()))?;
    let key_path = dir.join(filename);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!("{filename}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed creating {filename} temp file: {e}"))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing {filename} temp file: {e}"));
    }
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed securing {filename} temp permissions: {e}"));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, &key_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed committing {filename}: {e}"));
    }
    Ok(())
}

/// Loads persisted CSPRNG faucet secret from `<data_dir>/faucet_key.secret.hex` or generates a fresh `OsRng` key with `0o600` permissions.
pub fn load_or_generate_faucet_key(data_dir: Option<&Path>) -> Result<TransparentKeypair, String> {
    if let Some(dir) = data_dir {
        let key_path = dir.join("faucet_key.secret.hex");
        if key_path.exists() {
            let meta = fs::metadata(&key_path)
                .map_err(|e| format!("failed reading faucet_key.secret.hex metadata: {e}"))?;
            if meta.len() > 4096 {
                return Err(String::from("faucet_key.secret.hex exceeds maximum size"));
            }
            let raw = Zeroizing::new(
                fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed reading faucet_key.secret.hex: {e}"))?,
            );
            return parse_faucet_secret_hex(&raw);
        }
    }

    let sk = Zeroizing::new(random_nonzero_scalar(&mut OsRng));
    let key = TransparentKeypair::from_secret_scalar(*sk)
        .ok_or_else(|| String::from("generated zero faucet scalar"))?;
    if let Some(dir) = data_dir {
        let secret_bytes = Zeroizing::new(sk.to_bytes());
        let secret_hex = Zeroizing::new(encode_hex(&*secret_bytes));
        write_secret_file_0600(dir, "faucet_key.secret.hex", secret_hex.as_bytes())?;
    }
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct PersistedConsensusState {
    version: u32,
    epoch: u64,
    #[serde(default)]
    epoch_rounds: u64,
    next_round: u64,
    confirm_until_round: u64,
    #[serde(default)]
    frontier_start_round: u64,
    dag_headers: Vec<DagHeader>,
    executed_headers: Vec<[u8; 32]>,
    executed_anchor_count: usize,
    #[serde(default)]
    executed_anchor_rounds: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    checkpoint_prior_participation: Vec<([u8; 32], u64)>,
    batch_manifests: Vec<BatchManifestEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_txs: Vec<VeyTx>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mempool_digests: Vec<[u8; 32]>,
    applied_tx_digests: Vec<[u8; 32]>,
    discarded_tx_digests: Vec<[u8; 32]>,
    tx_log: Vec<FinalizedTxRecord>,
    tx_by_digest: Vec<([u8; 32], FinalizedTxRecord)>,
    transparent_history: Vec<([u8; 32], Vec<TransparentTxRecord>)>,
    round_log: Vec<RoundRecord>,
    faucet_next_nonce: u64,
    #[serde(default)]
    last_wave_cert: Option<WaveCertSummary>,
}

struct RestoredConsensusData {
    state: PersistedConsensusState,
    signed_rounds: HashMap<(u64, u64, [u8; 32]), [u8; 32]>,
    reconciled_rollover: bool,
}

struct BootstrappedChain {
    ledger: LedgerState,
    dag: VeyDag,
    epoch: u64,
    schedules: Vec<Option<EpochTrapdoorSchedule>>,
    loaded_persisted: bool,
    restored: Option<RestoredConsensusData>,
}

type CommitteeAndSchedules = (
    Vec<EpochValidator>,
    Vec<Option<EpochTrapdoorSchedule>>,
    bool,
);

impl BootstrappedChain {
    fn build_committee_and_schedules(
        ledger: &LedgerState,
        epoch: u64,
        epoch_rounds: u64,
        validators: &[TrapdoorValidatorKey],
        pq_committee: &[EpochValidator],
    ) -> Result<CommitteeAndSchedules, String> {
        let has_epoch_stakes = ledger.stakes.iter().any(|s| s.epoch == epoch);
        let epoch_uses_pq = ledger.pq_only_mode
            || ledger
                .stakes
                .iter()
                .any(|s| s.epoch == epoch && veylith_crypto::is_pq_id(&s.burn_commitment));
        if epoch_uses_pq {
            let mut committee = Vec::new();
            let mut seen = HashSet::new();
            if has_epoch_stakes {
                for s in &ledger.stakes {
                    if s.epoch == epoch
                        && s.epoch_rounds == epoch_rounds
                        && veylith_crypto::is_pq_id(&s.burn_commitment)
                        && seen.insert(s.burn_commitment)
                    {
                        committee.push(EpochValidator {
                            burn_commitment: s.burn_commitment,
                            epoch_slope_root: s.epoch_slope_root,
                        });
                    }
                }
            } else {
                for member in pq_committee {
                    let vid = member.burn_commitment;
                    let is_slashed = ledger
                        .stakes
                        .iter()
                        .any(|s| s.burn_commitment == vid && s.slashed);
                    if !is_slashed && seen.insert(vid) {
                        committee.push(*member);
                    }
                }
            }
            if !committee.is_empty() {
                return Ok((committee, vec![None; validators.len()], true));
            }
        }
        let mut committee = Vec::with_capacity(validators.len());
        let mut schedules = Vec::with_capacity(validators.len());
        for v in validators {
            let is_slashed = ledger
                .stakes
                .iter()
                .any(|s| s.burn_commitment == v.burn_commitment && s.slashed);
            let in_epoch_committee = if has_epoch_stakes {
                ledger
                    .stakes
                    .iter()
                    .any(|s| s.epoch == epoch && s.burn_commitment == v.burn_commitment)
            } else {
                !is_slashed
            };
            if !in_epoch_committee {
                schedules.push(None);
                continue;
            }
            let sched = v
                .prepare_epoch(epoch, epoch_rounds)
                .ok_or_else(|| String::from("invalid epoch schedule"))?;
            committee.push(EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: sched.epoch_slope_root,
            });
            schedules.push(if is_slashed { None } else { Some(sched) });
        }
        Ok((committee, schedules, false))
    }

    fn from_persisted(
        persisted_ledger: LedgerState,
        epoch_rounds: u64,
        validators: &[TrapdoorValidatorKey],
        pq_committee: &[EpochValidator],
    ) -> Result<Self, String> {
        let last_epoch = persisted_ledger
            .stakes
            .iter()
            .map(|s| s.epoch)
            .max()
            .unwrap_or(1);
        let (committee, schedules, is_pq) = Self::build_committee_and_schedules(
            &persisted_ledger,
            last_epoch,
            epoch_rounds,
            validators,
            pq_committee,
        )?;
        let mut dag = VeyDag::new(last_epoch, epoch_rounds, committee)
            .map_err(|e| format!("dag init failed: {e}"))?;
        if is_pq {
            dag.enable_pq_only_mode();
        }
        Ok(Self {
            ledger: persisted_ledger,
            dag,
            epoch: last_epoch,
            schedules,
            loaded_persisted: true,
            restored: None,
        })
    }

    fn from_persisted_with_consensus(
        persisted_ledger: LedgerState,
        raw_consensus: &[u8],
        store: &dyn LedgerStore,
        epoch_rounds: u64,
        validators: &[TrapdoorValidatorKey],
        pq_committee: &[EpochValidator],
    ) -> Result<Self, String> {
        let mut state: PersistedConsensusState = serde_json::from_slice(raw_consensus)
            .map_err(|e| format!("corrupt persisted consensus state: {e}"))?;
        if state.version != PERSISTED_CONSENSUS_VERSION {
            return Err(format!(
                "unsupported persisted consensus version {}",
                state.version
            ));
        }
        if state.epoch_rounds != 0 && state.epoch_rounds != epoch_rounds {
            return Err(format!(
                "persisted epoch_rounds {} mismatches configured {epoch_rounds}",
                state.epoch_rounds
            ));
        }
        let persisted_epoch = persisted_ledger
            .stakes
            .iter()
            .map(|s| s.epoch)
            .max()
            .unwrap_or(1);

        if persisted_epoch == state.epoch.saturating_add(1) && persisted_epoch > state.epoch {
            let (committee, schedules, is_pq) = Self::build_committee_and_schedules(
                &persisted_ledger,
                persisted_epoch,
                epoch_rounds,
                validators,
                pq_committee,
            )?;
            NodeEngine::verify_stakes_match_committee(
                &persisted_ledger,
                persisted_epoch,
                epoch_rounds,
                &committee,
            )?;
            let mut dag = VeyDag::new(persisted_epoch, epoch_rounds, committee)
                .map_err(|e| format!("dag rollover restore init failed: {e}"))?;
            if is_pq || persisted_ledger.pq_only_mode {
                dag.enable_pq_only_mode();
            }
            state.epoch = persisted_epoch;
            state.epoch_rounds = epoch_rounds;
            state.next_round = 0;
            state.confirm_until_round = 0;
            state.frontier_start_round = 0;
            state.dag_headers.clear();
            state.executed_headers.clear();
            state.executed_anchor_count = 0;
            state.executed_anchor_rounds.clear();
            state.checkpoint_prior_participation.clear();
            state.round_log.clear();

            let loaded_rounds = store
                .load_signed_rounds(persisted_epoch)
                .map_err(|e| format!("failed loading anti-equivocation WAL: {e}"))?;
            let mut signed_rounds = HashMap::with_capacity(loaded_rounds.len());
            for (round, author, digest) in loaded_rounds {
                signed_rounds.insert((persisted_epoch, round, author), digest);
            }
            return Ok(Self {
                ledger: persisted_ledger,
                dag,
                epoch: persisted_epoch,
                schedules,
                loaded_persisted: true,
                restored: Some(RestoredConsensusData {
                    state,
                    signed_rounds,
                    reconciled_rollover: true,
                }),
            });
        }

        if state.epoch != persisted_epoch {
            return Err(format!(
                "persisted consensus epoch {} mismatches ledger stake epoch {persisted_epoch}",
                state.epoch
            ));
        }
        if state.next_round > epoch_rounds {
            return Err(format!(
                "persisted next_round {} exceeds epoch_rounds {epoch_rounds}",
                state.next_round
            ));
        }

        let (committee, schedules, is_pq) = Self::build_committee_and_schedules(
            &persisted_ledger,
            state.epoch,
            epoch_rounds,
            validators,
            pq_committee,
        )?;
        let mut dag = VeyDag::new(state.epoch, epoch_rounds, committee)
            .map_err(|e| format!("dag restore init failed: {e}"))?;
        if is_pq {
            dag.enable_pq_only_mode();
        }
        if state.frontier_start_round > 0 {
            let mut sorted_rounds = state.executed_anchor_rounds.clone();
            sorted_rounds.sort_unstable();
            sorted_rounds.dedup();
            dag.seed_checkpoint_frontier(&sorted_rounds, state.frontier_start_round)
                .map_err(|e| format!("persisted dag frontier seed failed: {e}"))?;
        }
        state
            .dag_headers
            .sort_by_key(|h| (h.round, h.author_burn_commitment, h.digest()));
        for hdr in state.dag_headers.drain(..) {
            let res = if state.frontier_start_round > 0 {
                dag.insert_checkpoint_frontier_header(hdr)
            } else {
                dag.insert_header(hdr)
            };
            let _ = res.map_err(|e| format!("persisted dag header restore failed: {e}"))?;
        }
        if state.executed_anchor_rounds.is_empty() && state.executed_anchor_count > 0 {
            if state.executed_anchor_count > dag.committed_rounds.len() {
                return Err(String::from(
                    "persisted executed_anchor_count exceeds rebuilt DAG anchors",
                ));
            }
            state.executed_anchor_rounds = dag
                .committed_rounds
                .iter()
                .take(state.executed_anchor_count)
                .copied()
                .collect();
        }
        if state.executed_anchor_rounds.len() > dag.committed_rounds.len()
            || !state
                .executed_anchor_rounds
                .iter()
                .all(|r| dag.committed_rounds.contains(r))
        {
            return Err(String::from(
                "persisted executed_anchor_rounds mismatches rebuilt DAG anchors",
            ));
        }

        let loaded_rounds = store
            .load_signed_rounds(state.epoch)
            .map_err(|e| format!("failed loading anti-equivocation WAL: {e}"))?;
        let mut signed_rounds = HashMap::with_capacity(loaded_rounds.len());
        for (round, author, digest) in loaded_rounds {
            signed_rounds.insert((state.epoch, round, author), digest);
        }

        let epoch = state.epoch;
        Ok(Self {
            ledger: persisted_ledger,
            dag,
            epoch,
            schedules,
            loaded_persisted: true,
            restored: Some(RestoredConsensusData {
                state,
                signed_rounds,
                reconciled_rollover: false,
            }),
        })
    }

    fn fresh_genesis(
        epoch_rounds: u64,
        validators: &[TrapdoorValidatorKey],
        pq_committee: &[EpochValidator],
        testnet_faucet_pk: Option<[u8; 32]>,
        pq_only_mode: bool,
    ) -> Result<Self, String> {
        let mut victim_tree = MerkleAccumulator::default();
        victim_tree.append(RestitutionVault::victim_claim_leaf(
            b"0xVictimA",
            15_000 * MOTES_PER_VYLT,
        ));
        victim_tree.append(RestitutionVault::victim_claim_leaf(
            b"0xVictimB",
            25_000 * MOTES_PER_VYLT,
        ));
        let mut ledger = LedgerState::bootstrap(100_000_000, victim_tree.root())
            .map_err(|e| format!("bootstrap failed: {e}"))?;
        if let Some(faucet_pk) = testnet_faucet_pk {
            ledger
                .assign_ops_gas_float_to_account(faucet_pk)
                .map_err(|e| format!("faucet account init failed: {e}"))?;
        }

        let epoch = 1u64;
        if pq_only_mode {
            ledger.enable_pq_only_mode();
            let mut committee = Vec::with_capacity(pq_committee.len());
            for member in pq_committee {
                let vid = member.burn_commitment;
                let pk_commit = member.epoch_slope_root;
                ledger
                    .register_stake(
                        epoch,
                        epoch_rounds,
                        vid,
                        pk_commit,
                        VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT,
                    )
                    .map_err(|e| format!("PQ stake register failed: {e}"))?;
                committee.push(*member);
            }
            let mut dag = VeyDag::new(epoch, epoch_rounds, committee)
                .map_err(|e| format!("PQ dag init failed: {e}"))?;
            dag.enable_pq_only_mode();
            return Ok(Self {
                ledger,
                dag,
                epoch,
                schedules: vec![None; validators.len()],
                loaded_persisted: false,
                restored: None,
            });
        }

        let mut schedules = Vec::with_capacity(validators.len());
        let mut committee = Vec::with_capacity(validators.len());
        for v in validators {
            let sched = v
                .prepare_epoch(epoch, epoch_rounds)
                .ok_or_else(|| String::from("invalid epoch schedule"))?;
            ledger
                .register_stake(
                    epoch,
                    epoch_rounds,
                    v.burn_commitment,
                    sched.epoch_slope_root,
                    VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT,
                )
                .map_err(|e| format!("stake register failed: {e}"))?;
            committee.push(EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: sched.epoch_slope_root,
            });
            schedules.push(Some(sched));
        }
        let dag = VeyDag::new(epoch, epoch_rounds, committee)
            .map_err(|e| format!("dag init failed: {e}"))?;
        Ok(Self {
            ledger,
            dag,
            epoch,
            schedules,
            loaded_persisted: false,
            restored: None,
        })
    }
}

struct IpRateLimiter {
    window: Duration,
    max_reqs: usize,
    entries: HashMap<String, (Instant, usize)>,
}

impl IpRateLimiter {
    fn new(window: Duration, max_reqs: usize) -> Self {
        Self {
            window,
            max_reqs,
            entries: HashMap::new(),
        }
    }

    fn check_and_record(&mut self, key: &str) -> Result<(), u64> {
        self.check_and_record_cost(key, 1)
    }

    fn check_and_record_cost(&mut self, key: &str, cost: usize) -> Result<(), u64> {
        let cost = cost.max(1);
        self.entries
            .retain(|_, (started, _)| started.elapsed() < self.window);
        if let Some((started, count)) = self.entries.get_mut(key) {
            if count.saturating_add(cost) > self.max_reqs {
                let wait = self
                    .window
                    .saturating_sub(started.elapsed())
                    .as_secs()
                    .max(1);
                return Err(wait);
            }
            *count = count.saturating_add(cost);
            return Ok(());
        }
        if cost > self.max_reqs {
            return Err(self.window.as_secs().max(1));
        }
        if self.entries.len() >= MAX_RATE_LIMIT_IPS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (started, _))| *started)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key.to_owned(), (Instant::now(), cost));
        Ok(())
    }

    fn record_penalty(&mut self, key: &str, penalty: usize) {
        if penalty == 0 {
            return;
        }
        self.entries
            .retain(|_, (started, _)| started.elapsed() < self.window);
        if let Some((_, count)) = self.entries.get_mut(key) {
            *count = count.saturating_add(penalty);
            return;
        }
        if self.entries.len() >= MAX_RATE_LIMIT_IPS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (started, _))| *started)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries
            .insert(key.to_owned(), (Instant::now(), penalty));
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedValidatorKeyRecord {
    burn_secret_hex: String,
    round_seed_hex: String,
    burn_commitment_hex: String,
}

impl Drop for PersistedValidatorKeyRecord {
    fn drop(&mut self) {
        self.burn_secret_hex.zeroize();
        self.round_seed_hex.zeroize();
    }
}

/// Loads persisted CSPRNG validator secrets from `<data_dir>/validator_keys.secret.json` or creates fresh `OsRng` keys.
pub fn load_or_generate_validator_keys(
    data_dir: Option<&Path>,
) -> Result<Vec<TrapdoorValidatorKey>, String> {
    if let Some(dir) = data_dir {
        let key_path = dir.join("validator_keys.secret.json");
        if key_path.exists() {
            let meta = fs::metadata(&key_path)
                .map_err(|e| format!("failed reading validator key metadata: {e}"))?;
            if meta.len() > 256 * 1024 {
                return Err(String::from(
                    "validator_keys.secret.json exceeds maximum size",
                ));
            }
            let raw = Zeroizing::new(
                fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed reading validator_keys.secret.json: {e}"))?,
            );
            let records: Vec<PersistedValidatorKeyRecord> = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid validator_keys.secret.json: {e}"))?;
            if records.len() != 4 {
                return Err(String::from(
                    "validator_keys.secret.json must contain 4 validators",
                ));
            }
            let mut out = Vec::with_capacity(4);
            for rec in records {
                let sk_bytes = Zeroizing::new(
                    decode_hex32(&rec.burn_secret_hex)
                        .ok_or_else(|| String::from("invalid validator burn_secret_hex"))?,
                );
                let nf_burn_secret = Scalar::from_canonical_bytes(*sk_bytes)
                    .into_option()
                    .ok_or_else(|| String::from("non-canonical validator burn_secret"))?;
                if nf_burn_secret == Scalar::ZERO {
                    return Err(String::from("zero validator burn_secret"));
                }
                let round_seed = Zeroizing::new(
                    decode_hex32(&rec.round_seed_hex)
                        .ok_or_else(|| String::from("invalid validator round_seed_hex"))?,
                );
                let burn_commitment = decode_hex32(&rec.burn_commitment_hex)
                    .ok_or_else(|| String::from("invalid validator burn_commitment_hex"))?;
                let derived = RistrettoPoint::mul_base(&nf_burn_secret)
                    .compress()
                    .to_bytes();
                if derived != burn_commitment {
                    return Err(String::from(
                        "validator burn_commitment does not match secret",
                    ));
                }
                out.push(TrapdoorValidatorKey {
                    nf_burn_secret,
                    burn_commitment,
                    round_seed: *round_seed,
                });
            }
            return Ok(out);
        }
    }

    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut OsRng))
        .collect();
    if let Some(dir) = data_dir {
        let records: Vec<PersistedValidatorKeyRecord> = validators
            .iter()
            .map(|v| PersistedValidatorKeyRecord {
                burn_secret_hex: encode_hex(&v.nf_burn_secret.to_bytes()),
                round_seed_hex: encode_hex(&v.round_seed),
                burn_commitment_hex: encode_hex(&v.burn_commitment),
            })
            .collect();
        let encoded = Zeroizing::new(
            serde_json::to_vec_pretty(&records)
                .map_err(|e| format!("failed serializing validator keys: {e}"))?,
        );
        write_secret_file_0600(dir, "validator_keys.secret.json", &encoded)?;
    }
    Ok(validators)
}

#[derive(Serialize, Deserialize)]
struct PersistedPqValidatorKeyRecord {
    seed_hex: String,
    validator_id_hex: String,
}

impl Drop for PersistedPqValidatorKeyRecord {
    fn drop(&mut self) {
        self.seed_hex.zeroize();
    }
}

/// Loads persisted CSPRNG `ML-DSA-65` validator secrets from `<data_dir>/pq_validator_keys.secret.json`
/// or creates fresh `OsRng` keys (`0o600` permissions on Unix).
pub fn load_or_generate_pq_validator_keys(
    data_dir: Option<&Path>,
) -> Result<Vec<veylith_crypto::MlDsa65Keypair>, String> {
    if let Some(dir) = data_dir {
        let key_path = dir.join("pq_validator_keys.secret.json");
        if key_path.exists() {
            let meta = fs::metadata(&key_path)
                .map_err(|e| format!("failed reading PQ validator key metadata: {e}"))?;
            if meta.len() > 256 * 1024 {
                return Err(String::from(
                    "pq_validator_keys.secret.json exceeds maximum size",
                ));
            }
            let raw = Zeroizing::new(
                fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed reading pq_validator_keys.secret.json: {e}"))?,
            );
            let records: Vec<PersistedPqValidatorKeyRecord> = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid pq_validator_keys.secret.json: {e}"))?;
            if records.len() != 4 {
                return Err(String::from(
                    "pq_validator_keys.secret.json must contain 4 validators",
                ));
            }
            let mut out = Vec::with_capacity(4);
            for rec in records {
                let seed = Zeroizing::new(
                    decode_hex32(&rec.seed_hex)
                        .ok_or_else(|| String::from("invalid PQ validator seed_hex"))?,
                );
                let expected_vid = decode_hex32(&rec.validator_id_hex)
                    .ok_or_else(|| String::from("invalid PQ validator_id_hex"))?;
                let kp = veylith_crypto::MlDsa65Keypair::from_seed(&seed)
                    .map_err(|e| format!("invalid PQ validator seed: {e}"))?;
                if kp.validator_id() != expected_vid {
                    return Err(String::from(
                        "PQ validator_id does not match persisted ML-DSA-65 seed",
                    ));
                }
                out.push(kp);
            }
            return Ok(out);
        }
    }

    let validators: Vec<veylith_crypto::MlDsa65Keypair> = (0..4)
        .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut OsRng))
        .collect();
    if let Some(dir) = data_dir {
        let records: Vec<PersistedPqValidatorKeyRecord> = validators
            .iter()
            .map(|kp| PersistedPqValidatorKeyRecord {
                seed_hex: encode_hex(&*kp.to_seed()),
                validator_id_hex: encode_hex(&kp.validator_id()),
            })
            .collect();
        let encoded = Zeroizing::new(
            serde_json::to_vec_pretty(&records)
                .map_err(|e| format!("failed serializing PQ validator keys: {e}"))?,
        );
        write_secret_file_0600(dir, "pq_validator_keys.secret.json", &encoded)?;
    }
    Ok(validators)
}

/// Generates an OS CSPRNG 64-bit routing seed for standalone node networking.
pub fn random_os_seed() -> u64 {
    OsRng.next_u64()
}

/// Loads a persisted CSPRNG `OnionKeypair` from `<data_dir>/onion_key.secret.hex` or generates and persists a fresh `OsRng` key with `0o600` permissions.
pub fn load_or_generate_onion_key(data_dir: Option<&Path>) -> Result<OnionKeypair, String> {
    if let Some(dir) = data_dir {
        let key_path = dir.join("onion_key.secret.hex");
        if key_path.exists() {
            let meta = fs::metadata(&key_path)
                .map_err(|e| format!("failed reading onion_key.secret.hex metadata: {e}"))?;
            if meta.len() > 4096 {
                return Err(String::from("onion_key.secret.hex exceeds maximum size"));
            }
            let raw = Zeroizing::new(
                fs::read_to_string(&key_path)
                    .map_err(|e| format!("failed reading onion_key.secret.hex: {e}"))?,
            );
            let bytes = Zeroizing::new(
                decode_hex32(raw.trim())
                    .ok_or_else(|| String::from("invalid hex in onion_key.secret.hex"))?,
            );
            return OnionKeypair::from_master_seed(&bytes)
                .map_err(|e| format!("invalid master seed in onion_key.secret.hex: {e}"));
        }
    }

    let key = OnionKeypair::generate(&mut OsRng);
    if let Some(dir) = data_dir {
        let master_seed = key.to_master_seed();
        let secret_hex = Zeroizing::new(encode_hex(&*master_seed));
        write_secret_file_0600(dir, "onion_key.secret.hex", secret_hex.as_bytes())?;
    }
    Ok(key)
}

struct CheckpointBundleParts {
    summary: CheckpointStateSummary,
    snapshot: LedgerSnapshot,
    frontier_start_round: u64,
    executed_anchor_rounds: Vec<u64>,
    executed_header_digests: Vec<String>,
    dag_headers: Vec<DagHeader>,
    frontier_manifests: Vec<BatchManifestEntry>,
    frontier_txs: Vec<VeyTx>,
    pq_outputs_detached: bool,
    state_digest: [u8; 32],
    bundle_digest: [u8; 32],
}

/// Stateful 4-validator VeyDAG + Ledger devnet/testnet engine.
pub struct NodeEngine {
    rng: DeterministicRng,
    mode: NodeMode,
    faucet_enabled: bool,
    faucet_cooldown_secs: u64,
    max_faucet_vylt: u64,
    faucet_last_claim: HashMap<String, Instant>,
    faucet_key: Option<TransparentKeypair>,
    pq_faucet_key: Option<veylith_crypto::MlDsa65Keypair>,
    faucet_next_nonce: u64,
    faucet_inflight_nonces: HashMap<u64, Instant>,
    faucet_inflight_requesters: HashMap<String, Instant>,
    pub ledger: LedgerState,
    pub dag: VeyDag,
    pub epoch: u64,
    pub epoch_rounds: u64,
    pub next_round: u64,
    confirm_until_round: u64,
    round_wait_started: Option<(u64, Instant)>,
    pub(crate) validator_slots: Option<Vec<usize>>,
    pending_remote_headers: VecDeque<DagHeader>,
    pub(crate) pending_next_epoch_headers: VecDeque<DagHeader>,
    pub(crate) validators: Vec<TrapdoorValidatorKey>,
    pub(crate) pq_validators: Vec<veylith_crypto::MlDsa65Keypair>,
    pub(crate) pq_genesis_committee: Vec<EpochValidator>,
    schedules: Vec<Option<EpochTrapdoorSchedule>>,
    signed_rounds: HashMap<(u64, u64, [u8; 32]), [u8; 32]>,
    demo_wallets: Vec<(String, StealthKeypair)>,
    tx_log: VecDeque<FinalizedTxRecord>,
    tx_by_digest: HashMap<[u8; 32], FinalizedTxRecord>,
    tx_by_digest_order: VecDeque<[u8; 32]>,
    transparent_history: HashMap<[u8; 32], VecDeque<TransparentTxRecord>>,
    transparent_history_order: VecDeque<[u8; 32]>,
    applied_tx_order: VecDeque<[u8; 32]>,
    applied_tx_digests: HashSet<[u8; 32]>,
    discarded_tx_order: VecDeque<[u8; 32]>,
    discarded_tx_digests: HashSet<[u8; 32]>,
    pub(crate) pending_verified_txs: HashMap<[u8; 32], VerifiedCryptoTx>,
    pending_tx_order: VecDeque<[u8; 32]>,
    recent_applied_txs: HashMap<[u8; 32], VeyTx>,
    recent_applied_tx_order: VecDeque<[u8; 32]>,
    recent_applied_tx_bytes: usize,
    batch_manifests: HashMap<[u8; 32], Vec<[u8; 32]>>,
    batch_manifest_order: VecDeque<[u8; 32]>,
    mempool_digests: VecDeque<[u8; 32]>,
    mempool_set: HashSet<[u8; 32]>,
    executed_headers: HashSet<[u8; 32]>,
    pub(crate) executed_anchor_rounds: BTreeSet<u64>,
    pub(crate) executed_anchor_count: usize,
    checkpoint_prior_participation: BTreeMap<[u8; 32], u64>,
    executed_author_rounds: BTreeMap<[u8; 32], BTreeSet<u64>>,
    last_wave_cert: Option<WaveCertSummary>,
    onion_key: OnionKeypair,
    onion_tag_order: VecDeque<[u8; 32]>,
    onion_tags: HashSet<[u8; 32]>,
    onion_limiter: IpRateLimiter,
    bridge_limiter: IpRateLimiter,
    bridge_owners: HashMap<[u8; 32], String>,
    bridge_dir: BridgeDirectory,
    checkpoint_limiter: IpRateLimiter,
    checkpoint_cache: Option<(CheckpointCacheKey, CheckpointSyncBundle)>,
    remote_checkpoint_attestations: HashMap<[u8; 32], HashMap<[u8; 32], CheckpointAttestation>>,
    remote_checkpoint_rounds: HashMap<[u8; 32], u64>,
    remote_checkpoint_order: VecDeque<[u8; 32]>,
    last_signed_checkpoint: Option<([u8; 32], Vec<P2pCheckpointAttestation>)>,
    disclosure_limiter: IpRateLimiter,
    heavy_read_limiter: IpRateLimiter,
    tx_verify_limiter: IpRateLimiter,
    round_log: Vec<RoundRecord>,
    pub(crate) store: Option<Arc<dyn LedgerStore>>,
    p2p: Option<Arc<P2pNode>>,
    peer_book_path: Option<PathBuf>,
    p2p_sync_gaps: u64,
    needs_state_sync: bool,
}

/// Pre-validated payload variant for faucet tx construction outside `RwLock<NodeEngine>`.
pub(crate) enum PreparedFaucetKind {
    Classical {
        mode: NodeMode,
        recipient: StealthAddress,
        transparent_in: u64,
        anchor: [u8; 32],
        faucet_key: Option<TransparentKeypair>,
    },
    PqTransparent {
        to_pubkey: [u8; 32],
        pq_faucet_key: veylith_crypto::MlDsa65Keypair,
        nonce: u64,
    },
}

/// Pre-validated inputs for constructing and proving a faucet transaction outside `RwLock<NodeEngine>`.
pub(crate) struct PreparedFaucetShield {
    requester_key: String,
    amount_motes: u64,
    fee_motes: u64,
    used_nonce: Option<u64>,
    kind: PreparedFaucetKind,
}

/// Outbound transactions, batch manifests, and DAG headers produced under lock to flush after releasing `RwLock<NodeEngine>`.
#[derive(Clone, Default)]
pub struct PendingGossipBatch {
    pub p2p: Option<Arc<P2pNode>>,
    pub txs: Vec<VeyTx>,
    pub manifests: Vec<BatchManifestEntry>,
    pub headers: Vec<DagHeader>,
    pub pending_quorum: bool,
}

impl PendingGossipBatch {
    /// Broadcasts queued transactions, batch manifests, and DAG headers over P2P outside the engine lock.
    pub fn flush(self) {
        let Some(p2p) = self.p2p else {
            return;
        };
        for tx in self.txs {
            let _ = p2p.submit_local_tx(tx);
        }
        for (batch_root, tx_digests) in self.manifests {
            let _ = p2p.broadcast_manifest(batch_root, tx_digests);
        }
        for hdr in self.headers {
            let _ = p2p.broadcast_header(hdr);
        }
    }
}

pub type DeferredTxOutcome = Result<(SubmitTxResponse, PendingGossipBatch), String>;
pub type DeferredHttpTxOutcome =
    Result<(SubmitTxResponse, PendingGossipBatch), (&'static str, String)>;
pub type DeferredBatchOutcome =
    Result<(BatchSubmitResponse, PendingGossipBatch), (&'static str, String)>;
type RoundHeaderProposal = (u64, Vec<DagHeader>, Option<BatchManifestEntry>);
type RemoteHeadersOutcome = (usize, Vec<DagHeader>, Vec<BatchManifestEntry>, Vec<VeyTx>);
type CheckpointCacheKey = (u64, u64, [u8; 32], usize, usize, usize, u64);

impl NodeEngine {
    /// Boots a 4-validator offline devnet from `seed` in memory (`NodeMode::Demo`).
    pub fn new(seed: u64) -> Result<Self, String> {
        Self::new_with_config(
            NodeConfig {
                seed,
                ..NodeConfig::default()
            },
            None,
        )
    }

    /// Boots a 4-validator offline devnet (`NodeMode::Demo`), loading and persisting ledger state if `store` is `Some`.
    pub fn new_with_storage(seed: u64, store: Option<FileLedgerStore>) -> Result<Self, String> {
        Self::new_with_config(
            NodeConfig {
                seed,
                ..NodeConfig::default()
            },
            store,
        )
    }

    /// Boots a 4-validator node from `config`, deriving deterministic test validators from `config.seed`.
    pub fn new_with_config(
        config: NodeConfig,
        store: Option<FileLedgerStore>,
    ) -> Result<Self, String> {
        let dyn_store = store.map(|s| Arc::new(s) as Arc<dyn LedgerStore>);
        Self::new_with_store_default(config, dyn_store)
    }

    /// Boots a 4-validator node with any `LedgerStore` backend (e.g. `RedbLedgerStore` or `FileLedgerStore`) and deterministic validators.
    pub fn new_with_store_default(
        config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
    ) -> Result<Self, String> {
        let mut rng = DeterministicRng::from_seed(config.seed);
        let validators: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        Self::new_with_store(config, store, validators)
    }

    /// Boots a 4-validator node with caller-supplied validator trapdoor keys and `FileLedgerStore`.
    pub fn new_with_validators(
        config: NodeConfig,
        store: Option<FileLedgerStore>,
        validators: Vec<TrapdoorValidatorKey>,
    ) -> Result<Self, String> {
        let dyn_store = store.map(|s| Arc::new(s) as Arc<dyn LedgerStore>);
        Self::new_with_store(config, dyn_store, validators)
    }

    /// Boots a validator node with caller-supplied validator trapdoor keys and any `Arc<dyn LedgerStore>` backend.
    pub fn new_with_store(
        config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
        validators: Vec<TrapdoorValidatorKey>,
    ) -> Result<Self, String> {
        let (faucet_key, faucet_pk) = match config.mode {
            NodeMode::Demo => (None, None),
            NodeMode::Testnet => {
                if config.enable_faucet {
                    let fk = derive_deterministic_test_faucet_keypair(config.seed);
                    let pk = fk.public_key();
                    (Some(fk), Some(pk))
                } else {
                    let ephemeral = TransparentKeypair::generate(&mut OsRng);
                    (None, Some(ephemeral.public_key()))
                }
            }
        };
        Self::new_with_store_and_faucet(config, store, validators, faucet_key, faucet_pk)
    }

    /// Boots a validator node with explicit faucet signing key and/or genesis `OpsGasFloat` public key override.
    pub fn new_with_store_and_faucet(
        config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
        validators: Vec<TrapdoorValidatorKey>,
        faucet_key: Option<TransparentKeypair>,
        faucet_pubkey_override: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let pq_validators: Vec<veylith_crypto::MlDsa65Keypair> = match config.mode {
            NodeMode::Demo => {
                let mut pq_rng = DeterministicRng::from_seed(config.seed ^ 0x5051_5641_4C5F_4B45);
                (0..validators.len())
                    .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut pq_rng))
                    .collect()
            }
            NodeMode::Testnet => (0..validators.len())
                .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut OsRng))
                .collect(),
        };
        Self::new_with_store_and_faucet_pq(
            config,
            store,
            validators,
            pq_validators,
            faucet_key,
            faucet_pubkey_override,
            false,
        )
    }

    /// Boots a validator node with explicit classical and `ML-DSA-65` PQ validator keys and optional genesis `pq_only_mode`.
    pub fn new_with_store_and_faucet_pq(
        config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
        validators: Vec<TrapdoorValidatorKey>,
        pq_validators: Vec<veylith_crypto::MlDsa65Keypair>,
        faucet_key: Option<TransparentKeypair>,
        faucet_pubkey_override: Option<[u8; 32]>,
        pq_only_mode: bool,
    ) -> Result<Self, String> {
        let pq_faucet_key =
            if pq_only_mode && config.enable_faucet && faucet_pubkey_override.is_none() {
                Some(match config.mode {
                    NodeMode::Demo => derive_deterministic_test_pq_faucet_keypair(config.seed),
                    NodeMode::Testnet => veylith_crypto::MlDsa65Keypair::generate(&mut OsRng),
                })
            } else {
                None
            };
        Self::new_with_store_and_faucet_pq_full(
            config,
            store,
            validators,
            pq_validators,
            faucet_key,
            pq_faucet_key,
            faucet_pubkey_override,
            pq_only_mode,
        )
    }

    /// Boots a validator node with explicit classical and `ML-DSA-65` validator + faucet keys and optional genesis `pq_only_mode`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_store_and_faucet_pq_full(
        config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
        validators: Vec<TrapdoorValidatorKey>,
        pq_validators: Vec<veylith_crypto::MlDsa65Keypair>,
        faucet_key: Option<TransparentKeypair>,
        pq_faucet_key: Option<veylith_crypto::MlDsa65Keypair>,
        faucet_pubkey_override: Option<[u8; 32]>,
        pq_only_mode: bool,
    ) -> Result<Self, String> {
        if validators.is_empty() {
            return Err(String::from("node requires at least one validator"));
        }
        if pq_only_mode && pq_validators.is_empty() {
            return Err(String::from(
                "pq_only_mode requires at least one ML-DSA-65 validator key",
            ));
        }
        if !pq_validators.is_empty() && pq_validators.len() != validators.len() {
            return Err(format!(
                "PQ validator count {} must match committee size {}",
                pq_validators.len(),
                validators.len()
            ));
        }
        if let Some(slots) = &config.validator_slots {
            for &s in slots {
                if s >= validators.len() {
                    return Err(format!(
                        "validator slot {s} out of bounds for committee size {}",
                        validators.len()
                    ));
                }
            }
        }
        let epoch_rounds = config.resolved_epoch_rounds()?;
        let genesis_faucet_pk = if pq_only_mode {
            if let Some(pk) = faucet_pubkey_override {
                if !veylith_crypto::is_pq_id(&pk) {
                    return Err(String::from(
                        "faucet_pubkey_override must be a suite-v2 PQ account ID in pq_only_mode",
                    ));
                }
            }
            if let (Some(ref fk), Some(pk)) = (&pq_faucet_key, faucet_pubkey_override) {
                if fk.account_id() != pk {
                    return Err(String::from(
                        "PQ faucet signing key does not match faucet_pubkey_override",
                    ));
                }
            }
            if config.enable_faucet && pq_faucet_key.is_none() {
                return Err(String::from(
                    "faucet enabled in pq_only_mode without an ML-DSA-65 faucet signing key",
                ));
            }
            let resolved_pk = faucet_pubkey_override
                .or_else(|| pq_faucet_key.as_ref().map(|k| k.account_id()))
                .unwrap_or_else(|| {
                    veylith_crypto::MlDsa65Keypair::generate(&mut OsRng).account_id()
                });
            Some(resolved_pk)
        } else {
            match config.mode {
                NodeMode::Demo => None,
                NodeMode::Testnet => {
                    if let (Some(ref fk), Some(pk)) = (&faucet_key, faucet_pubkey_override) {
                        if fk.public_key() != pk {
                            return Err(String::from(
                                "faucet signing key does not match faucet_pubkey_override",
                            ));
                        }
                    }
                    let resolved_pk = faucet_pubkey_override
                        .or_else(|| faucet_key.as_ref().map(|k| k.public_key()))
                        .unwrap_or_else(|| TransparentKeypair::generate(&mut OsRng).public_key());
                    if config.enable_faucet && faucet_key.is_none() {
                        return Err(String::from(
                            "faucet enabled in testnet mode without a faucet signing key",
                        ));
                    }
                    Some(resolved_pk)
                }
            }
        };
        let persisted_ledger = match &store {
            Some(s) => s
                .load_ledger()
                .map_err(|e| format!("failed loading persisted ledger: {e}"))?,
            None => None,
        };
        if let Some(ref ledger) = persisted_ledger {
            if !pq_only_mode && ledger.pq_only_mode {
                return Err(String::from(
                    "persisted ledger is irreversibly in pq_only_mode; omit --legacy-v1 to start this node",
                ));
            }
        }
        let persisted_consensus = match (&store, &persisted_ledger) {
            (Some(s), Some(_)) => s
                .load_consensus_state()
                .map_err(|e| format!("failed loading persisted consensus state: {e}"))?,
            _ => None,
        };
        let pq_genesis_committee: Vec<EpochValidator> = pq_validators
            .iter()
            .map(|kp| EpochValidator {
                burn_commitment: kp.validator_id(),
                epoch_slope_root: kp.public_key().pk_commitment(),
            })
            .collect();
        let had_persisted = persisted_ledger.is_some();
        let chain = match (persisted_ledger, persisted_consensus, &store) {
            (Some(ledger), Some(raw_consensus), Some(s)) => {
                BootstrappedChain::from_persisted_with_consensus(
                    ledger,
                    &raw_consensus,
                    s.as_ref(),
                    epoch_rounds,
                    &validators,
                    &pq_genesis_committee,
                )?
            }
            (Some(ledger), _, _) => BootstrappedChain::from_persisted(
                ledger,
                epoch_rounds,
                &validators,
                &pq_genesis_committee,
            )?,
            (None, _, _) => BootstrappedChain::fresh_genesis(
                epoch_rounds,
                &validators,
                &pq_genesis_committee,
                genesis_faucet_pk,
                pq_only_mode,
            )?,
        };
        let mut engine = Self::assemble_and_warmup(
            config,
            validators,
            pq_validators,
            pq_genesis_committee,
            store,
            faucet_key,
            pq_faucet_key,
            chain,
        )?;
        if had_persisted && pq_only_mode && !engine.ledger.pq_only_mode {
            let can_enable_pq = (engine.next_round == 0 && engine.dag.headers.is_empty())
                || (engine.dag.committee.keys().all(veylith_crypto::is_pq_id)
                    && engine.dag.canonical_headers().all(|(_, h)| {
                        h.crypto_suite == veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA
                    }));
            if !can_enable_pq {
                return Err(String::from(
                    "persisted data directory contains an active classical v1 epoch; pass --legacy-v1 until a PQ epoch boundary or use a fresh PQ data directory",
                ));
            }
            engine.enable_pq_only_mode();
        }
        Ok(engine)
    }

    /// Boots a permissionless post-quantum observer/sync node from public-only genesis committee
    /// commitments (zero validator secret keys, never proposes DAG headers or signs checkpoints).
    pub fn new_pq_observer(
        mut config: NodeConfig,
        store: Option<Arc<dyn LedgerStore>>,
        pq_genesis_committee: Vec<EpochValidator>,
        faucet_pubkey_override: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        if pq_genesis_committee.is_empty()
            || pq_genesis_committee.len() > crate::MAX_PQ_GENESIS_COMMITTEE
        {
            return Err(format!(
                "PQ genesis committee size {} out of range 1..={}",
                pq_genesis_committee.len(),
                crate::MAX_PQ_GENESIS_COMMITTEE
            ));
        }
        let mut seen = HashSet::with_capacity(pq_genesis_committee.len());
        for (idx, member) in pq_genesis_committee.iter().enumerate() {
            if !veylith_crypto::is_pq_id(&member.burn_commitment) {
                return Err(format!(
                    "PQ genesis committee[{idx}] validator_id is not a suite-v2 PQ ID"
                ));
            }
            if member.epoch_slope_root == [0u8; 32] {
                return Err(format!(
                    "PQ genesis committee[{idx}] pk_commitment cannot be all-zero"
                ));
            }
            if !seen.insert(member.burn_commitment) {
                return Err(format!(
                    "duplicate validator_id at PQ genesis committee[{idx}]"
                ));
            }
        }
        if config.enable_faucet {
            return Err(String::from(
                "observer node cannot enable faucet (no signing keys)",
            ));
        }
        if config
            .validator_slots
            .as_ref()
            .is_some_and(|slots| !slots.is_empty())
        {
            return Err(String::from(
                "observer node cannot be assigned --validator-slot indices",
            ));
        }
        config.validator_slots = Some(Vec::new());
        if let Some(pk) = faucet_pubkey_override {
            if !veylith_crypto::is_pq_id(&pk) {
                return Err(String::from(
                    "faucet_pubkey_override must be a suite-v2 PQ account ID in observer mode",
                ));
            }
        }
        let epoch_rounds = config.resolved_epoch_rounds()?;
        let persisted_ledger = match &store {
            Some(s) => s
                .load_ledger()
                .map_err(|e| format!("failed loading persisted ledger: {e}"))?,
            None => None,
        };
        let persisted_consensus = match (&store, &persisted_ledger) {
            (Some(s), Some(_)) => s
                .load_consensus_state()
                .map_err(|e| format!("failed loading persisted consensus state: {e}"))?,
            _ => None,
        };
        let had_persisted = persisted_ledger.is_some();
        let chain = match (persisted_ledger, persisted_consensus, &store) {
            (Some(ledger), Some(raw_consensus), Some(s)) => {
                BootstrappedChain::from_persisted_with_consensus(
                    ledger,
                    &raw_consensus,
                    s.as_ref(),
                    epoch_rounds,
                    &[],
                    &pq_genesis_committee,
                )?
            }
            (Some(ledger), _, _) => {
                BootstrappedChain::from_persisted(ledger, epoch_rounds, &[], &pq_genesis_committee)?
            }
            (None, _, _) => BootstrappedChain::fresh_genesis(
                epoch_rounds,
                &[],
                &pq_genesis_committee,
                faucet_pubkey_override,
                true,
            )?,
        };
        let engine = Self::assemble_and_warmup(
            config,
            Vec::new(),
            Vec::new(),
            pq_genesis_committee,
            store,
            None,
            None,
            chain,
        )?;
        if had_persisted && !engine.ledger.pq_only_mode {
            return Err(String::from(
                "observer node requires a PQ-only data directory; persisted data contains classical v1 state",
            ));
        }
        Ok(engine)
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble_and_warmup(
        config: NodeConfig,
        validators: Vec<TrapdoorValidatorKey>,
        pq_validators: Vec<veylith_crypto::MlDsa65Keypair>,
        pq_genesis_committee: Vec<EpochValidator>,
        store: Option<Arc<dyn LedgerStore>>,
        faucet_key: Option<TransparentKeypair>,
        pq_faucet_key: Option<veylith_crypto::MlDsa65Keypair>,
        mut chain: BootstrappedChain,
    ) -> Result<Self, String> {
        let mut rng = DeterministicRng::from_seed(config.seed);
        let demo_wallets = match config.mode {
            NodeMode::Demo => vec![
                (String::from("alice"), StealthKeypair::generate(&mut rng)),
                (String::from("bob"), StealthKeypair::generate(&mut rng)),
                (String::from("charlie"), StealthKeypair::generate(&mut rng)),
            ],
            NodeMode::Testnet => Vec::new(),
        };
        let onion_key = match config.mode {
            NodeMode::Testnet => OnionKeypair::generate(&mut OsRng),
            NodeMode::Demo => OnionKeypair::from_seed(config.seed ^ 0x4F4E_494F_4E5F_4B45),
        };
        let is_full_local = config.validator_slots.is_none();
        let restored = chain.restored.take();
        let epoch_rounds = chain.dag.epoch_rounds;
        let mut engine = Self {
            rng,
            mode: config.mode,
            faucet_enabled: config.enable_faucet,
            faucet_cooldown_secs: config.faucet_cooldown_secs,
            max_faucet_vylt: config.max_faucet_vylt.max(1),
            faucet_last_claim: HashMap::new(),
            faucet_key,
            pq_faucet_key,
            faucet_next_nonce: 0,
            faucet_inflight_nonces: HashMap::new(),
            faucet_inflight_requesters: HashMap::new(),
            ledger: chain.ledger,
            dag: chain.dag,
            epoch: chain.epoch,
            epoch_rounds,
            next_round: 0,
            confirm_until_round: 0,
            round_wait_started: None,
            validator_slots: config.validator_slots,
            pending_remote_headers: VecDeque::new(),
            pending_next_epoch_headers: VecDeque::new(),
            validators,
            pq_validators,
            pq_genesis_committee,
            schedules: chain.schedules,
            signed_rounds: HashMap::new(),
            demo_wallets,
            tx_log: VecDeque::new(),
            tx_by_digest: HashMap::new(),
            tx_by_digest_order: VecDeque::new(),
            transparent_history: HashMap::new(),
            transparent_history_order: VecDeque::new(),
            applied_tx_order: VecDeque::new(),
            applied_tx_digests: HashSet::new(),
            discarded_tx_order: VecDeque::new(),
            discarded_tx_digests: HashSet::new(),
            pending_verified_txs: HashMap::new(),
            pending_tx_order: VecDeque::new(),
            recent_applied_txs: HashMap::new(),
            recent_applied_tx_order: VecDeque::new(),
            recent_applied_tx_bytes: 0,
            batch_manifests: HashMap::new(),
            batch_manifest_order: VecDeque::new(),
            mempool_digests: VecDeque::new(),
            mempool_set: HashSet::new(),
            executed_headers: HashSet::new(),
            executed_anchor_rounds: BTreeSet::new(),
            executed_anchor_count: 0,
            checkpoint_prior_participation: BTreeMap::new(),
            executed_author_rounds: BTreeMap::new(),
            last_wave_cert: None,
            onion_key,
            onion_tag_order: VecDeque::new(),
            onion_tags: HashSet::new(),
            onion_limiter: IpRateLimiter::new(
                Duration::from_secs(ONION_RATE_WINDOW_SECS),
                ONION_RATE_MAX_REQS,
            ),
            bridge_limiter: IpRateLimiter::new(
                Duration::from_secs(BRIDGE_ANNOUNCE_WINDOW_SECS),
                BRIDGE_ANNOUNCE_MAX_REQS,
            ),
            bridge_owners: HashMap::new(),
            bridge_dir: BridgeDirectory::default(),
            checkpoint_limiter: IpRateLimiter::new(
                Duration::from_secs(CHECKPOINT_RATE_WINDOW_SECS),
                CHECKPOINT_RATE_MAX_REQS,
            ),
            checkpoint_cache: None,
            remote_checkpoint_attestations: HashMap::new(),
            remote_checkpoint_rounds: HashMap::new(),
            remote_checkpoint_order: VecDeque::new(),
            last_signed_checkpoint: None,
            disclosure_limiter: IpRateLimiter::new(
                Duration::from_secs(DISCLOSURE_RATE_WINDOW_SECS),
                DISCLOSURE_RATE_MAX_REQS,
            ),
            heavy_read_limiter: IpRateLimiter::new(
                Duration::from_secs(HEAVY_READ_RATE_WINDOW_SECS),
                HEAVY_READ_RATE_MAX_REQS,
            ),
            tx_verify_limiter: IpRateLimiter::new(
                Duration::from_secs(TX_VERIFY_WINDOW_SECS),
                TX_VERIFY_MAX_UNITS,
            ),
            round_log: Vec::new(),
            store,
            p2p: None,
            peer_book_path: None,
            p2p_sync_gaps: 0,
            needs_state_sync: false,
        };
        if let Some(restored_data) = restored {
            let st = restored_data.state;
            engine.next_round = st.next_round;
            engine.confirm_until_round = st.confirm_until_round;
            engine.executed_headers = st.executed_headers.into_iter().collect();
            engine.executed_anchor_rounds = st.executed_anchor_rounds.into_iter().collect();
            engine.executed_anchor_count = engine.executed_anchor_rounds.len();
            engine.checkpoint_prior_participation =
                st.checkpoint_prior_participation.into_iter().collect();
            engine.rebuild_executed_author_rounds();
            engine.last_wave_cert = st.last_wave_cert;
            engine.faucet_next_nonce = st.faucet_next_nonce;
            engine.round_log = st.round_log;
            engine.signed_rounds = restored_data.signed_rounds;

            for (root, digests) in st.batch_manifests {
                engine.store_batch_manifest(root, digests);
            }
            if !st.pending_txs.is_empty() {
                let verified = VerifiedCryptoTx::verify_batch_parallel(
                    st.pending_txs.into_iter().take(MAX_PENDING_TXS).collect(),
                );
                for vtx in verified.into_iter().flatten() {
                    if !engine.ledger.pq_only_mode
                        || vtx.tx().tx_suite_version() >= veylith_ledger::TX_CRYPTO_SUITE_V2_PQ
                    {
                        if let Ok(d) = Self::tx_digest(vtx.tx()) {
                            engine.store_pending_tx(d, vtx);
                        }
                    }
                }
            }
            for d in st.mempool_digests {
                if engine.pending_verified_txs.contains_key(&d) && engine.mempool_set.insert(d) {
                    engine.mempool_digests.push_back(d);
                }
            }
            for d in st.applied_tx_digests {
                engine.record_applied_digest(d);
            }
            for d in st.discarded_tx_digests {
                engine.record_discarded_digest(d);
            }
            for rec in st.tx_log {
                engine.push_tx_log(rec);
            }
            for (d, rec) in st.tx_by_digest {
                if !engine.tx_by_digest.contains_key(&d) {
                    if engine.tx_by_digest.len() >= MAX_TX_LOOKUP {
                        if let Some(evicted) = engine.tx_by_digest_order.pop_front() {
                            engine.tx_by_digest.remove(&evicted);
                        }
                    }
                    engine.tx_by_digest_order.push_back(d);
                }
                engine.tx_by_digest.insert(d, rec);
            }
            for (acct, recs) in st.transparent_history {
                for rec in recs {
                    engine.push_transparent_history_entry(acct, rec);
                }
            }
            if restored_data.reconciled_rollover {
                engine.persist_consensus_checkpoint()?;
            }
            return Ok(engine);
        }
        if chain.loaded_persisted {
            engine.advance_epoch_on_restart()?;
        }
        let init_rounds = if is_full_local { 3 } else { 1 };
        for _ in 0..init_rounds {
            engine.advance_round(&[])?;
        }
        engine.confirm_until_round = if is_full_local { 2 } else { 0 };
        if let Some(s) = &engine.store {
            let label = if chain.loaded_persisted {
                "failed saving ledger state"
            } else {
                "failed saving initial ledger state"
            };
            s.save_ledger(&engine.ledger)
                .map_err(|e| format!("{label}: {e}"))?;
        }
        engine.persist_consensus_checkpoint()?;
        Ok(engine)
    }
    /// Returns the runtime mode (`Demo` or `Testnet`).
    pub fn mode(&self) -> NodeMode {
        self.mode
    }

    fn is_burn_slashed_locally(&self, burn: &[u8; 32]) -> bool {
        self.ledger
            .stakes
            .iter()
            .any(|s| s.burn_commitment == *burn && s.slashed)
            || self
                .ledger
                .validator_bonds
                .values()
                .any(|b| b.burn_commitment == *burn && b.slashed)
    }

    fn sync_p2p_committee_keys(&self) {
        if let Some(ref p2p) = self.p2p {
            let mut keys: HashSet<[u8; 32]> = self
                .dag
                .committee
                .keys()
                .copied()
                .filter(|burn| !self.is_burn_slashed_locally(burn))
                .collect();
            if !self.ledger.pq_only_mode {
                for v in &self.validators {
                    if !self.is_burn_slashed_locally(&v.burn_commitment) {
                        keys.insert(v.burn_commitment);
                    }
                }
            }
            for member in &self.pq_genesis_committee {
                let vid = member.burn_commitment;
                if !self.is_burn_slashed_locally(&vid) {
                    keys.insert(vid);
                }
            }
            for bond in self.ledger.validator_bonds.values() {
                if !bond.slashed && !self.is_burn_slashed_locally(&bond.burn_commitment) {
                    keys.insert(bond.burn_commitment);
                }
            }
            p2p.set_committee_keys(keys);
        }
    }

    /// Attaches a live `veylith-net` P2P node for Dandelion++ transaction gossip.
    pub fn attach_p2p(&mut self, p2p: Arc<P2pNode>) {
        p2p.set_epoch(self.epoch);
        if self.ledger.pq_only_mode {
            p2p.enable_pq_only_mode();
        }
        self.p2p = Some(p2p);
        self.sync_p2p_committee_keys();
    }

    /// Enables irreversible `pq_only_mode` across ledger, consensus DAG, and attached P2P gossip,
    /// rejecting classical v1 transactions, v1 DAG headers, v1 onions, and classical attestations.
    ///
    /// When activated at fresh genesis (`next_round == 0` and empty DAG), switches the active epoch
    /// committee to `ML-DSA-65` post-quantum validators and enables `DAG_HEADER_SUITE_V2_MLDSA`.
    pub fn enable_pq_only_mode(&mut self) {
        self.ledger.enable_pq_only_mode();
        if self.next_round == 0
            && self.dag.headers.is_empty()
            && !self.pq_genesis_committee.is_empty()
        {
            let mut pq_committee = Vec::with_capacity(self.pq_genesis_committee.len());
            for member in &self.pq_genesis_committee {
                let vid = member.burn_commitment;
                let pk_commit = member.epoch_slope_root;
                let _ = self.ledger.register_stake(
                    self.epoch,
                    self.epoch_rounds,
                    vid,
                    pk_commit,
                    VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT,
                );
                pq_committee.push(*member);
            }
            if let Ok(mut pq_dag) = VeyDag::new_with_beacon(
                self.epoch,
                self.epoch_rounds,
                pq_committee,
                self.dag.epoch_beacon,
            ) {
                pq_dag.enable_pq_only_mode();
                self.dag = pq_dag;
                self.schedules = vec![None; self.validators.len()];
                self.sync_p2p_committee_keys();
            }
        } else if self.dag.committee.keys().all(veylith_crypto::is_pq_id) {
            self.dag.enable_pq_only_mode();
        }
        self.checkpoint_cache = None;
        self.last_signed_checkpoint = None;
        if let Some(ref p2p) = self.p2p {
            p2p.enable_pq_only_mode();
            self.sync_p2p_committee_keys();
        }
        if let Some(s) = &self.store {
            let _ = s.save_ledger(&self.ledger);
            let _ = self.persist_consensus_checkpoint();
        }
    }

    /// Returns whether `pq_only_mode` is active on this node.
    pub fn is_pq_only_mode(&self) -> bool {
        self.ledger.pq_only_mode
    }

    /// Configures the persistent `<data-dir>/peers.json` path updated by `spawn_p2p_sync_loop`.
    pub fn set_peer_book_path(&mut self, path: Option<PathBuf>) {
        self.peer_book_path = path;
    }

    /// Returns the configured persistent peer book file path, if any.
    pub fn peer_book_path(&self) -> Option<&Path> {
        self.peer_book_path.as_deref()
    }

    fn verify_stakes_match_committee(
        ledger: &LedgerState,
        epoch: u64,
        epoch_rounds: u64,
        committee: &[EpochValidator],
    ) -> Result<(), String> {
        for member in committee {
            let matched = ledger.stakes.iter().any(|s| {
                s.epoch == epoch
                    && s.epoch_rounds == epoch_rounds
                    && s.burn_commitment == member.burn_commitment
                    && s.epoch_slope_root == member.epoch_slope_root
            });
            if !matched {
                return Err(format!(
                    "ledger stakes for epoch {epoch} do not match validator committee schedule"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn compute_executed_headers_root(headers: &HashSet<[u8; 32]>) -> [u8; 32] {
        let mut sorted: Vec<[u8; 32]> = headers.iter().copied().collect();
        sorted.sort_unstable();
        let mut buf = Vec::with_capacity(8 + sorted.len() * 32);
        buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        for d in &sorted {
            buf.extend_from_slice(d);
        }
        hash32(b"veylith.node.executed_headers.v1", &[&buf])
    }

    /// Computes the deterministic finalized-state digest signed by `2f+1` committee validators,
    /// committing to `summary.next_round` (the quorum-certified DAG frontier), `executed_headers_root`,
    /// `executed_anchor_count`, and the full `LedgerSnapshot`.
    pub(crate) fn compute_checkpoint_state_digest(
        version: u32,
        summary: &CheckpointStateSummary,
        snapshot: &LedgerSnapshot,
    ) -> Result<[u8; 32], String> {
        let mut canonical_summary = summary.clone();
        // `last_wave_cert` embeds Plonky3 parallel FRI grinding witnesses (`proof_digest`),
        // which are locally valid proofs rather than deterministic consensus bytes.
        canonical_summary.last_wave_cert = None;
        let summary_bytes = serde_json::to_vec(&canonical_summary)
            .map_err(|e| format!("failed serializing canonical checkpoint summary: {e}"))?;
        // When `summary.pq_outputs_digest` commits to all PQ outputs, omit the bulk
        // `pq_committed_outputs` vector from the hashed snapshot so inline and detached
        // checkpoints produce an identical `2f+1`-attested `state_digest`.
        let snapshot_bytes = if canonical_summary.pq_outputs_digest.is_some()
            && !snapshot.pq_committed_outputs.is_empty()
        {
            let mut stripped = snapshot.clone();
            stripped.pq_committed_outputs.clear();
            serde_json::to_vec(&stripped)
                .map_err(|e| format!("failed serializing canonical checkpoint snapshot: {e}"))?
        } else {
            serde_json::to_vec(snapshot)
                .map_err(|e| format!("failed serializing checkpoint snapshot: {e}"))?
        };
        Ok(hash32(
            b"veylith.node.checkpoint_state.v1",
            &[&version.to_le_bytes(), &summary_bytes, &snapshot_bytes],
        ))
    }

    #[cfg(test)]
    pub(crate) fn compute_checkpoint_bundle_digest(
        version: u32,
        summary: &CheckpointStateSummary,
        snapshot: &LedgerSnapshot,
        dag_headers: &[DagHeader],
    ) -> Result<[u8; 32], String> {
        Self::compute_checkpoint_bundle_digest_full(
            version,
            summary,
            snapshot,
            0,
            &[],
            &[],
            dag_headers,
            &[],
            &[],
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compute_checkpoint_bundle_digest_full(
        version: u32,
        summary: &CheckpointStateSummary,
        snapshot: &LedgerSnapshot,
        frontier_start_round: u64,
        executed_anchor_rounds: &[u64],
        executed_header_digests: &[String],
        dag_headers: &[DagHeader],
        frontier_manifests: &[BatchManifestEntry],
        frontier_txs: &[VeyTx],
        pq_outputs_detached: bool,
    ) -> Result<[u8; 32], String> {
        let summary_bytes = serde_json::to_vec(summary)
            .map_err(|e| format!("failed serializing checkpoint summary: {e}"))?;
        let snapshot_bytes = serde_json::to_vec(snapshot)
            .map_err(|e| format!("failed serializing checkpoint snapshot: {e}"))?;
        let headers_bytes = serde_json::to_vec(dag_headers)
            .map_err(|e| format!("failed serializing checkpoint DAG headers: {e}"))?;
        if !pq_outputs_detached
            && frontier_start_round == 0
            && executed_anchor_rounds.is_empty()
            && executed_header_digests.is_empty()
            && frontier_manifests.is_empty()
            && frontier_txs.is_empty()
        {
            return Ok(hash32(
                b"veylith.node.checkpoint.v1",
                &[
                    &version.to_le_bytes(),
                    &summary_bytes,
                    &snapshot_bytes,
                    &headers_bytes,
                ],
            ));
        }
        let anchor_bytes = serde_json::to_vec(executed_anchor_rounds)
            .map_err(|e| format!("failed serializing checkpoint anchor rounds: {e}"))?;
        let exec_digest_bytes = serde_json::to_vec(executed_header_digests)
            .map_err(|e| format!("failed serializing checkpoint executed digests: {e}"))?;
        let manifest_bytes = serde_json::to_vec(frontier_manifests)
            .map_err(|e| format!("failed serializing checkpoint frontier manifests: {e}"))?;
        let tx_bytes = serde_json::to_vec(frontier_txs)
            .map_err(|e| format!("failed serializing checkpoint frontier txs: {e}"))?;
        if pq_outputs_detached {
            return Ok(hash32(
                b"veylith.node.checkpoint.detached.v4",
                &[
                    &version.to_le_bytes(),
                    &frontier_start_round.to_le_bytes(),
                    &[1u8],
                    &summary_bytes,
                    &snapshot_bytes,
                    &anchor_bytes,
                    &exec_digest_bytes,
                    &headers_bytes,
                    &manifest_bytes,
                    &tx_bytes,
                ],
            ));
        }
        Ok(hash32(
            b"veylith.node.checkpoint.frontier.v3",
            &[
                &version.to_le_bytes(),
                &frontier_start_round.to_le_bytes(),
                &summary_bytes,
                &snapshot_bytes,
                &anchor_bytes,
                &exec_digest_bytes,
                &headers_bytes,
                &manifest_bytes,
                &tx_bytes,
            ],
        ))
    }

    #[allow(clippy::type_complexity)]
    fn dag_quorum_next_round(dag: &VeyDag) -> u64 {
        let mut authors_per_round: BTreeMap<u64, HashSet<[u8; 32]>> = BTreeMap::new();
        for hdr in dag.headers_by_digest.values() {
            authors_per_round
                .entry(hdr.round)
                .or_default()
                .insert(hdr.author_burn_commitment);
        }
        authors_per_round
            .iter()
            .rev()
            .find(|(_, authors)| authors.len() >= dag.quorum())
            .and_then(|(round, _)| round.checked_add(1))
            .unwrap_or(0)
    }

    fn checkpoint_bundle_parts(&self) -> Result<CheckpointBundleParts, String> {
        self.checkpoint_bundle_parts_with_mode(false)
    }

    fn checkpoint_bundle_parts_with_mode(
        &self,
        force_detach_pq_outputs: bool,
    ) -> Result<CheckpointBundleParts, String> {
        let pq_output_count = self.ledger.pq_committed_outputs.len();
        let has_pq_commitment = pq_output_count > 0 || self.ledger.pq_only_mode;
        let pq_fcmp_root = has_pq_commitment.then(|| self.ledger.pq_note_tree.root());
        let pq_outputs_digest = has_pq_commitment
            .then(|| veylith_ledger::compute_pq_outputs_digest(&self.ledger.pq_committed_outputs));
        let pq_outputs_detached = pq_output_count > CHECKPOINT_INLINE_PQ_OUTPUTS_CAP
            || (force_detach_pq_outputs && pq_output_count > 0);
        let snapshot = if pq_outputs_detached {
            self.ledger.to_snapshot_without_pq_outputs()
        } else {
            self.ledger.to_snapshot()
        };
        // Cap exported frontier below any unexecuted committed anchor's certifier round (r+2)
        // so an exported bundle's DAG headers always match `executed_headers_root` identically.
        let unexecuted_cap = self
            .dag
            .committed_anchors
            .iter()
            .filter(|a| !self.executed_anchor_rounds.contains(&a.round))
            .map(|a| a.round.saturating_add(2))
            .min();
        let mut quorum_next_round = Self::dag_quorum_next_round(&self.dag);
        if let Some(cap) = unexecuted_cap {
            quorum_next_round = quorum_next_round.min(cap);
        }
        let summary = CheckpointStateSummary {
            epoch: self.epoch,
            next_round: quorum_next_round,
            epoch_rounds: self.epoch_rounds,
            accumulator_root: self.ledger.accumulator.root(),
            poseidon2_root: self.ledger.poseidon2_accumulator.root(),
            committed_output_count: snapshot.committed_outputs.len(),
            spent_nullifier_count: snapshot.spent_nullifiers.len(),
            shielded_pool_motes: snapshot.shielded_pool_motes,
            transparent_pool_motes: snapshot.transparent_pool_motes,
            burned_fees_motes: snapshot.burned_fees_motes,
            executed_headers_root: Self::compute_executed_headers_root(&self.executed_headers),
            executed_anchor_count: self.executed_anchor_count,
            epoch_participation: self.compute_epoch_participation(),
            pq_output_count,
            pq_fcmp_root,
            pq_outputs_digest,
            last_wave_cert: self.last_wave_cert.clone(),
        };
        const MAX_FRONTIER_EXTEND_ROUNDS: u64 = 18;
        let target_frontier = quorum_next_round.saturating_sub(CHECKPOINT_FRONTIER_ROUNDS);
        let frontier_start_round = if target_frontier == 0 {
            0
        } else {
            let last_exec_anchor = self
                .executed_anchor_rounds
                .iter()
                .next_back()
                .copied()
                .unwrap_or(0);
            let desired = last_exec_anchor
                .saturating_add(1)
                .min(target_frontier)
                .max(quorum_next_round.saturating_sub(MAX_FRONTIER_EXTEND_ROUNDS))
                .max(self.dag.checkpoint_frontier_round());
            desired.min(target_frontier)
        };
        let mut dag_headers: Vec<DagHeader> = self
            .dag
            .all_headers()
            .filter(|h| h.round >= frontier_start_round && h.round < quorum_next_round)
            .cloned()
            .collect();
        dag_headers.sort_by_key(|h| (h.round, h.author_burn_commitment, h.digest()));
        let max_dag_headers = (self.epoch_rounds as usize)
            .saturating_mul(self.dag.committee.len())
            .saturating_mul(MAX_HEADERS_PER_AUTHOR_ROUND);
        if dag_headers.len() > max_dag_headers {
            return Err(format!(
                "checkpoint DAG header count {} exceeds maximum {max_dag_headers}",
                dag_headers.len()
            ));
        }
        let (executed_anchor_rounds, executed_header_digests) = if frontier_start_round > 0 {
            let anchors: Vec<u64> = self.executed_anchor_rounds.iter().copied().collect();
            let mut digests: Vec<[u8; 32]> = self.executed_headers.iter().copied().collect();
            digests.sort_unstable();
            let hex_digests: Vec<String> = digests.iter().map(|d| encode_hex(d)).collect();
            (anchors, hex_digests)
        } else {
            (Vec::new(), Vec::new())
        };
        let mut seen_froots = HashSet::new();
        let mut seen_ftxs = HashSet::new();
        let mut frontier_manifests = Vec::new();
        let mut frontier_txs = Vec::new();
        for hdr in &dag_headers {
            if self.executed_headers.contains(&hdr.digest())
                || hdr.tx_batch_root == empty_batch_root(hdr.epoch, hdr.round)
                || !seen_froots.insert(hdr.tx_batch_root)
            {
                continue;
            }
            if let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) {
                if !digests.is_empty() {
                    frontier_manifests.push((hdr.tx_batch_root, digests.clone()));
                    for d in digests {
                        if !seen_ftxs.insert(*d) {
                            continue;
                        }
                        if let Some(tx) = self
                            .pending_verified_txs
                            .get(d)
                            .map(|v| v.tx())
                            .or_else(|| self.recent_applied_txs.get(d))
                        {
                            frontier_txs.push(tx.clone());
                        }
                    }
                }
            }
        }
        let state_digest =
            Self::compute_checkpoint_state_digest(CHECKPOINT_BUNDLE_VERSION, &summary, &snapshot)?;
        let bundle_digest = Self::compute_checkpoint_bundle_digest_full(
            CHECKPOINT_BUNDLE_VERSION,
            &summary,
            &snapshot,
            frontier_start_round,
            &executed_anchor_rounds,
            &executed_header_digests,
            &dag_headers,
            &frontier_manifests,
            &frontier_txs,
            pq_outputs_detached,
        )?;
        Ok(CheckpointBundleParts {
            summary,
            snapshot,
            frontier_start_round,
            executed_anchor_rounds,
            executed_header_digests,
            dag_headers,
            frontier_manifests,
            frontier_txs,
            pq_outputs_detached,
            state_digest,
            bundle_digest,
        })
    }

    fn validator_bond_for_burn(
        &self,
        burn_commitment: &[u8; 32],
    ) -> Option<&veylith_ledger::ValidatorBondRecord> {
        self.ledger
            .validator_bonds
            .values()
            .find(|b| b.burn_commitment == *burn_commitment)
    }

    fn is_active_committee_signer(&self, burn_commitment: &[u8; 32]) -> bool {
        if !self.dag.committee.contains_key(burn_commitment) {
            return false;
        }
        if self
            .ledger
            .stakes
            .iter()
            .any(|s| s.burn_commitment == *burn_commitment && s.slashed)
        {
            return false;
        }
        if let Some(bond) = self.validator_bond_for_burn(burn_commitment) {
            if bond.slashed {
                return false;
            }
        }
        true
    }

    /// Exports an authenticated bounded `CheckpointSyncBundle` (`GET /api/checkpoint`),
    /// merging local validator attestations with verified P2P-gossiped peer attestations.
    pub fn export_checkpoint_bundle(&self) -> Result<CheckpointSyncBundle, String> {
        self.export_checkpoint_bundle_with_mode(false)
    }

    /// Exports an authenticated `CheckpointSyncBundle` forcing `pq_committed_outputs` to be
    /// detached whenever `pq_output_count > 0`.
    pub fn export_checkpoint_bundle_detached(&self) -> Result<CheckpointSyncBundle, String> {
        self.export_checkpoint_bundle_with_mode(true)
    }

    fn export_checkpoint_bundle_with_mode(
        &self,
        force_detach_pq_outputs: bool,
    ) -> Result<CheckpointSyncBundle, String> {
        let CheckpointBundleParts {
            summary,
            snapshot,
            frontier_start_round,
            executed_anchor_rounds,
            executed_header_digests,
            dag_headers,
            frontier_manifests,
            frontier_txs,
            pq_outputs_detached,
            state_digest,
            bundle_digest,
        } = self.checkpoint_bundle_parts_with_mode(force_detach_pq_outputs)?;
        let mut merged: HashMap<[u8; 32], CheckpointAttestation> = HashMap::new();
        if let Some(remote) = self.remote_checkpoint_attestations.get(&state_digest) {
            for (burn, att) in remote {
                if self.is_active_committee_signer(burn) {
                    merged.insert(*burn, att.clone());
                }
            }
        }
        let cached_local = self
            .last_signed_checkpoint
            .as_ref()
            .filter(|(d, _)| *d == state_digest)
            .map(|(_, atts)| atts.as_slice());
        for idx in self.local_signer_indices() {
            if self.dag.pq_only_mode {
                if let Some(pq_v) = self.pq_validators.get(idx) {
                    let vid = pq_v.validator_id();
                    if !self.is_active_committee_signer(&vid) {
                        continue;
                    }
                    if let Some(existing) = cached_local.and_then(|list| {
                        list.iter()
                            .find(|a| a.validator_burn_commitment == vid && a.pq_sig.is_some())
                    }) {
                        merged.insert(
                            vid,
                            CheckpointAttestation {
                                validator_burn_commitment: existing.validator_burn_commitment,
                                sig_r: existing.sig_r,
                                sig_s: existing.sig_s,
                                pq_sig: existing.pq_sig.clone(),
                            },
                        );
                    } else if let Ok(sig) = pq_v.sign(
                        &mut OsRng,
                        veylith_crypto::MLDSA65_CHECKPOINT_DOMAIN,
                        &veylith_crypto::checkpoint_attestation_sign_payload(
                            summary.epoch,
                            summary.next_round,
                            &state_digest,
                        ),
                    ) {
                        merged.insert(
                            vid,
                            CheckpointAttestation {
                                validator_burn_commitment: vid,
                                sig_r: [0u8; 32],
                                sig_s: [0u8; 32],
                                pq_sig: Some((Box::new(pq_v.public_key()), Box::new(sig))),
                            },
                        );
                    }
                }
            } else if let Some(v) = self.validators.get(idx) {
                if !self.is_active_committee_signer(&v.burn_commitment) {
                    continue;
                }
                if let Some(existing) = cached_local.and_then(|list| {
                    list.iter()
                        .find(|a| a.validator_burn_commitment == v.burn_commitment)
                }) {
                    merged.insert(
                        v.burn_commitment,
                        CheckpointAttestation {
                            validator_burn_commitment: existing.validator_burn_commitment,
                            sig_r: existing.sig_r,
                            sig_s: existing.sig_s,
                            pq_sig: existing.pq_sig.clone(),
                        },
                    );
                } else {
                    let sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
                        summary.epoch,
                        summary.next_round,
                        &state_digest,
                    );
                    let (sig_r, sig_s) = v.sign_checkpoint(&mut OsRng, &sign_payload);
                    merged.insert(
                        v.burn_commitment,
                        CheckpointAttestation {
                            validator_burn_commitment: v.burn_commitment,
                            sig_r,
                            sig_s,
                            pq_sig: None,
                        },
                    );
                }
            }
        }
        let mut attestations: Vec<CheckpointAttestation> = merged.into_values().collect();
        attestations.sort_by_key(|a| a.validator_burn_commitment);
        let bundle = CheckpointSyncBundle {
            version: CHECKPOINT_BUNDLE_VERSION,
            summary,
            snapshot,
            frontier_start_round,
            executed_anchor_rounds,
            executed_header_digests,
            dag_headers,
            frontier_manifests,
            frontier_txs,
            pq_outputs_detached,
            bundle_digest,
            attestations,
        };
        let encoded_len = serde_json::to_vec(&bundle)
            .map_err(|e| format!("failed sizing checkpoint bundle: {e}"))?
            .len();
        if encoded_len > MAX_CHECKPOINT_BUNDLE_BYTES {
            return Err(format!(
                "checkpoint bundle size {encoded_len} exceeds maximum {MAX_CHECKPOINT_BUNDLE_BYTES}"
            ));
        }
        Ok(bundle)
    }

    /// Produces (or returns cached) local validator Schnorr attestations for the current
    /// deterministic checkpoint state digest, along with whether the digest changed since last call.
    pub fn collect_local_checkpoint_attestations(
        &mut self,
    ) -> Result<(Vec<P2pCheckpointAttestation>, bool), String> {
        let CheckpointBundleParts {
            summary,
            state_digest,
            ..
        } = self.checkpoint_bundle_parts()?;
        if let Some((prev_digest, prev_atts)) = &self.last_signed_checkpoint {
            if *prev_digest == state_digest {
                return Ok((prev_atts.clone(), false));
            }
        }
        let sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
            summary.epoch,
            summary.next_round,
            &state_digest,
        );
        let mut atts = Vec::new();
        for idx in self.local_signer_indices() {
            if self.dag.pq_only_mode {
                if let Some(pq_v) = self.pq_validators.get(idx) {
                    let vid = pq_v.validator_id();
                    if self.is_active_committee_signer(&vid) {
                        if let Ok(sig) = pq_v.sign(
                            &mut OsRng,
                            veylith_crypto::MLDSA65_CHECKPOINT_DOMAIN,
                            &sign_payload,
                        ) {
                            atts.push(P2pCheckpointAttestation::new_pq(
                                summary.epoch,
                                summary.next_round,
                                state_digest,
                                vid,
                                pq_v.public_key(),
                                sig,
                            ));
                        }
                    }
                }
            } else if let Some(v) = self.validators.get(idx) {
                if self.is_active_committee_signer(&v.burn_commitment) {
                    let (sig_r, sig_s) = v.sign_checkpoint(&mut OsRng, &sign_payload);
                    atts.push(P2pCheckpointAttestation {
                        epoch: summary.epoch,
                        next_round: summary.next_round,
                        bundle_digest: state_digest,
                        validator_burn_commitment: v.burn_commitment,
                        sig_r,
                        sig_s,
                        pq_sig: None,
                    });
                }
            }
        }
        self.last_signed_checkpoint = Some((state_digest, atts.clone()));
        Ok((atts, true))
    }

    /// Verifies and stores incoming P2P checkpoint attestations from active committee peers.
    pub fn ingest_remote_checkpoint_attestations(
        &mut self,
        incoming: Vec<P2pCheckpointAttestation>,
    ) -> usize {
        const MAX_REMOTE_DIGESTS_PER_SIGNER: usize = 4;
        let local_digest = self.last_signed_checkpoint.as_ref().map(|(d, _)| *d);
        let mut accepted = 0usize;
        for att in incoming {
            // Accept any valid same-epoch active-committee attestation up to `epoch_rounds`
            // (still strictly bounded to <= 4 digests per signer) so lagging/restarting peers
            // do not drop and permanently deduplicate higher-round quorum attestations before catch-up.
            if att.epoch != self.epoch || att.next_round > self.epoch_rounds {
                continue;
            }
            if !self.is_active_committee_signer(&att.validator_burn_commitment) {
                continue;
            }
            if let Some(existing) = self.remote_checkpoint_attestations.get(&att.bundle_digest) {
                if existing.contains_key(&att.validator_burn_commitment) {
                    continue;
                }
            }
            let is_local_digest = local_digest == Some(att.bundle_digest);
            let signer_digest_count = self
                .remote_checkpoint_attestations
                .values()
                .filter(|signers| signers.contains_key(&att.validator_burn_commitment))
                .count();
            // Bound digests per signer to 4: reject same-round spam from a single validator,
            // while allowing honest validators advancing to strictly higher rounds (or signing
            // our own current local state digest) to replace their oldest stale-round entry.
            let evictable_signer_digest = if signer_digest_count >= MAX_REMOTE_DIGESTS_PER_SIGNER {
                let candidate = self.remote_checkpoint_order.iter().copied().find(|d| {
                    Some(*d) != local_digest
                        && self
                            .remote_checkpoint_attestations
                            .get(d)
                            .is_some_and(|s| s.contains_key(&att.validator_burn_commitment))
                        && (is_local_digest
                            || self.remote_checkpoint_rounds.get(d).copied().unwrap_or(0)
                                < att.next_round)
                });
                if candidate.is_none() {
                    continue;
                }
                candidate
            } else {
                None
            };
            if self.ledger.pq_only_mode && att.pq_sig.is_none() {
                continue;
            }
            if let Some((ref pq_pk, _)) = att.pq_sig {
                let expected = self
                    .dag
                    .committee
                    .get(&att.validator_burn_commitment)
                    .copied();
                if expected != Some(pq_pk.pk_commitment()) {
                    continue;
                }
            }
            if veylith_net::PreVerifyGate::preverify_checkpoint_attestation(&att).is_err() {
                continue;
            }
            if let Some(old_digest) = evictable_signer_digest {
                let became_empty = if let Some(signers) =
                    self.remote_checkpoint_attestations.get_mut(&old_digest)
                {
                    signers.remove(&att.validator_burn_commitment);
                    signers.is_empty()
                } else {
                    false
                };
                if became_empty {
                    self.remote_checkpoint_attestations.remove(&old_digest);
                    self.remote_checkpoint_rounds.remove(&old_digest);
                    self.remote_checkpoint_order.retain(|d| *d != old_digest);
                }
            }
            if !self
                .remote_checkpoint_attestations
                .contains_key(&att.bundle_digest)
            {
                if self.remote_checkpoint_attestations.len() >= MAX_REMOTE_CHECKPOINT_DIGESTS {
                    // Evict the oldest single-signer non-local digest first; if all stored digests
                    // are multi-signer, only evict stale historical rounds well behind the frontier.
                    let single_victim_pos = self
                        .remote_checkpoint_order
                        .iter()
                        .enumerate()
                        .filter(|(_, d)| Some(**d) != local_digest)
                        .min_by_key(|(idx, d)| {
                            let count = self
                                .remote_checkpoint_attestations
                                .get(*d)
                                .map(HashMap::len)
                                .unwrap_or(0);
                            (count, *idx)
                        })
                        .filter(|(_, d)| {
                            self.remote_checkpoint_attestations
                                .get(*d)
                                .map(HashMap::len)
                                .unwrap_or(0)
                                <= 1
                        })
                        .map(|(idx, _)| idx);
                    let stale_cutoff = if is_local_digest {
                        att.next_round
                    } else {
                        self.next_round.saturating_sub(2)
                    };
                    let victim_pos = single_victim_pos.or_else(|| {
                        self.remote_checkpoint_order
                            .iter()
                            .enumerate()
                            .filter(|(_, d)| {
                                Some(**d) != local_digest
                                    && self.remote_checkpoint_rounds.get(*d).copied().unwrap_or(0)
                                        < stale_cutoff
                            })
                            .min_by_key(|(idx, d)| {
                                let r = self.remote_checkpoint_rounds.get(*d).copied().unwrap_or(0);
                                let count = self
                                    .remote_checkpoint_attestations
                                    .get(*d)
                                    .map(HashMap::len)
                                    .unwrap_or(0);
                                (r, count, *idx)
                            })
                            .map(|(idx, _)| idx)
                    });
                    let Some(pos) = victim_pos else {
                        continue;
                    };
                    if let Some(evicted) = self.remote_checkpoint_order.remove(pos) {
                        self.remote_checkpoint_attestations.remove(&evicted);
                        self.remote_checkpoint_rounds.remove(&evicted);
                    }
                }
                self.remote_checkpoint_order.push_back(att.bundle_digest);
            }
            self.remote_checkpoint_rounds
                .entry(att.bundle_digest)
                .and_modify(|r| *r = (*r).max(att.next_round))
                .or_insert(att.next_round);
            let entry = self
                .remote_checkpoint_attestations
                .entry(att.bundle_digest)
                .or_default();
            if let std::collections::hash_map::Entry::Vacant(v) =
                entry.entry(att.validator_burn_commitment)
            {
                v.insert(CheckpointAttestation {
                    validator_burn_commitment: att.validator_burn_commitment,
                    sig_r: att.sig_r,
                    sig_s: att.sig_s,
                    pq_sig: att.pq_sig,
                });
                accepted += 1;
            }
        }
        if accepted > 0 {
            self.checkpoint_cache = None;
        }
        accepted
    }

    /// Exports a rate-limited, cached `CheckpointSyncBundle` for `GET /api/checkpoint`.
    /// When `force_detach_pq_outputs` is set (`?detached=1`), omits inline `pq_committed_outputs`.
    pub fn export_checkpoint_bundle_for_rpc(
        &mut self,
        requester_key: &str,
        force_detach_pq_outputs: bool,
    ) -> Result<CheckpointSyncBundle, (&'static str, String)> {
        self.checkpoint_limiter
            .check_and_record(requester_key)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("checkpoint rate limit exceeded; retry in {wait}s"),
                )
            })?;
        if force_detach_pq_outputs {
            return self
                .export_checkpoint_bundle_detached()
                .map_err(|e| ("500 Internal Server Error", e));
        }
        let remote_att_total: usize = self
            .remote_checkpoint_attestations
            .values()
            .map(HashMap::len)
            .sum();
        let cache_key: CheckpointCacheKey = (
            self.epoch,
            self.next_round,
            self.ledger.accumulator.root(),
            self.dag.all_headers().count(),
            self.local_signer_indices()
                .len()
                .saturating_add(remote_att_total),
            self.executed_headers.len(),
            self.ledger.burned_fees_motes,
        );
        if let Some((cached_key, cached_bundle)) = &self.checkpoint_cache {
            if *cached_key == cache_key {
                return Ok(cached_bundle.clone());
            }
        }
        let bundle = self
            .export_checkpoint_bundle()
            .map_err(|e| ("500 Internal Server Error", e))?;
        self.checkpoint_cache = Some((cache_key, bundle.clone()));
        Ok(bundle)
    }

    /// Pre-verifies `2f+1` trusted local committee attestations on a detached `CheckpointSyncBundle`
    /// BEFORE fetching paginated PQ note payloads from a peer (blocks forged-checkpoint fetch DoS).
    pub fn verify_checkpoint_quorum_for_detached_fetch(
        &self,
        bundle: &CheckpointSyncBundle,
    ) -> Result<(usize, [u64; 4], [u8; 32]), String> {
        if bundle.version != CHECKPOINT_BUNDLE_VERSION {
            return Err(format!("unsupported checkpoint version {}", bundle.version));
        }
        if !bundle.pq_outputs_detached || !bundle.snapshot.pq_committed_outputs.is_empty() {
            return Err(String::from(
                "checkpoint bundle is not a valid detached PQ checkpoint",
            ));
        }
        let encoded_len = serde_json::to_vec(bundle)
            .map_err(|e| format!("failed serializing checkpoint bundle: {e}"))?
            .len();
        if encoded_len > MAX_CHECKPOINT_BUNDLE_BYTES {
            return Err(format!(
                "checkpoint bundle size {encoded_len} exceeds maximum {MAX_CHECKPOINT_BUNDLE_BYTES}"
            ));
        }
        let expected_digest = Self::compute_checkpoint_bundle_digest_full(
            bundle.version,
            &bundle.summary,
            &bundle.snapshot,
            bundle.frontier_start_round,
            &bundle.executed_anchor_rounds,
            &bundle.executed_header_digests,
            &bundle.dag_headers,
            &bundle.frontier_manifests,
            &bundle.frontier_txs,
            bundle.pq_outputs_detached,
        )?;
        if expected_digest != bundle.bundle_digest {
            return Err(String::from("checkpoint bundle BLAKE3 digest mismatch"));
        }
        if bundle.summary.epoch_rounds != self.epoch_rounds {
            return Err(String::from("checkpoint epoch_rounds mismatch"));
        }
        if bundle.summary.epoch < self.epoch
            || (bundle.summary.epoch == self.epoch
                && (bundle.summary.next_round < self.next_round
                    || (bundle.summary.next_round == self.next_round
                        && bundle.summary.executed_anchor_count <= self.executed_anchor_count)))
        {
            return Err(String::from("checkpoint precedes local state"));
        }
        if bundle.summary.next_round > self.epoch_rounds {
            return Err(String::from("checkpoint next_round exceeds epoch_rounds"));
        }
        if self.ledger.pq_only_mode && !bundle.snapshot.pq_only_mode {
            return Err(String::from(
                "cannot downgrade active pq_only_mode via detached checkpoint",
            ));
        }
        if bundle.snapshot.genesis != self.ledger.genesis
            || bundle.snapshot.restitution.merkle_root != self.ledger.restitution.merkle_root
        {
            return Err(String::from(
                "checkpoint genesis or restitution root mismatch",
            ));
        }
        if bundle.summary.pq_output_count == 0 {
            return Err(String::from(
                "detached PQ checkpoint cannot have zero pq_output_count",
            ));
        }
        let Some(fcmp_root) = bundle.summary.pq_fcmp_root else {
            return Err(String::from(
                "detached PQ checkpoint missing pq_fcmp_root commitment",
            ));
        };
        let Some(outputs_digest) = bundle.summary.pq_outputs_digest else {
            return Err(String::from(
                "detached PQ checkpoint missing pq_outputs_digest commitment",
            ));
        };
        let expected_state_digest = Self::compute_checkpoint_state_digest(
            bundle.version,
            &bundle.summary,
            &bundle.snapshot,
        )?;
        let local_active_burns: HashSet<[u8; 32]> = self
            .dag
            .committee
            .keys()
            .copied()
            .filter(|burn| {
                !self
                    .ledger
                    .stakes
                    .iter()
                    .any(|s| s.burn_commitment == *burn && s.slashed)
            })
            .collect();
        let require_pq = self.ledger.pq_only_mode || bundle.snapshot.pq_only_mode;
        let max_attestations = self.dag.committee.len().saturating_mul(2).max(16);
        if bundle.attestations.len() > max_attestations {
            return Err(String::from("checkpoint attestation count exceeds bound"));
        }
        let mut seen = HashSet::with_capacity(bundle.attestations.len());
        let mut local_quorum = 0usize;
        for att in &bundle.attestations {
            if !local_active_burns.contains(&att.validator_burn_commitment) {
                continue;
            }
            if !seen.insert(att.validator_burn_commitment) {
                return Err(String::from(
                    "duplicate validator attestation in detached checkpoint",
                ));
            }
            if require_pq && att.pq_sig.is_none() {
                return Err(String::from(
                    "classical attestation rejected under pq_only_mode",
                ));
            }
            let sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
                bundle.summary.epoch,
                bundle.summary.next_round,
                &expected_state_digest,
            );
            if let Some((pq_pk, pq_sig)) = att.pq_sig.as_ref() {
                if !veylith_crypto::is_pq_id(&att.validator_burn_commitment)
                    || pq_pk.validator_id() != att.validator_burn_commitment
                    || att.sig_r != [0u8; 32]
                    || att.sig_s != [0u8; 32]
                    || self
                        .dag
                        .committee
                        .get(&att.validator_burn_commitment)
                        .copied()
                        != Some(pq_pk.pk_commitment())
                    || !pq_pk.verify(
                        veylith_crypto::MLDSA65_CHECKPOINT_DOMAIN,
                        &sign_payload,
                        pq_sig,
                    )
                {
                    return Err(String::from(
                        "invalid PQ attestation in detached checkpoint",
                    ));
                }
            } else if veylith_crypto::is_pq_id(&att.validator_burn_commitment)
                || !verify_checkpoint_sig(
                    &att.validator_burn_commitment,
                    &sign_payload,
                    &att.sig_r,
                    &att.sig_s,
                )
            {
                return Err(String::from(
                    "invalid classical attestation in detached checkpoint",
                ));
            }
            local_quorum += 1;
        }
        if local_quorum < self.dag.quorum() {
            return Err(format!(
                "detached checkpoint lacks local committee quorum ({local_quorum} < {})",
                self.dag.quorum()
            ));
        }
        Ok((bundle.summary.pq_output_count, fcmp_root, outputs_digest))
    }

    /// Verifies and imports an authenticated `CheckpointSyncBundle`, checking BLAKE3 digest,
    /// genesis identity, `LedgerState::from_snapshot` supply/pool invariants, and committee stakes.
    pub fn import_verified_checkpoint(
        &mut self,
        bundle: CheckpointSyncBundle,
    ) -> Result<(), String> {
        self.import_verified_checkpoint_with_pq_outputs(bundle, Vec::new())
    }

    /// Verifies and imports an authenticated `CheckpointSyncBundle`, hydrating detached
    /// `pq_committed_outputs` (fetched via paginated `/api/pq_notes` or P2P `PqNotesPage`)
    /// after verifying their canonical `pq_outputs_digest` and rebuilt `pq_fcmp_root`.
    pub fn import_verified_checkpoint_with_pq_outputs(
        &mut self,
        mut bundle: CheckpointSyncBundle,
        pq_outputs: Vec<IndexedPqOutput>,
    ) -> Result<(), String> {
        if bundle.version != CHECKPOINT_BUNDLE_VERSION {
            return Err(format!("unsupported checkpoint version {}", bundle.version));
        }
        let encoded_len = serde_json::to_vec(&bundle)
            .map_err(|e| format!("failed serializing checkpoint bundle: {e}"))?
            .len();
        if encoded_len > MAX_CHECKPOINT_BUNDLE_BYTES {
            return Err(format!(
                "checkpoint bundle size {encoded_len} exceeds maximum {MAX_CHECKPOINT_BUNDLE_BYTES}"
            ));
        }
        let expected_digest = Self::compute_checkpoint_bundle_digest_full(
            bundle.version,
            &bundle.summary,
            &bundle.snapshot,
            bundle.frontier_start_round,
            &bundle.executed_anchor_rounds,
            &bundle.executed_header_digests,
            &bundle.dag_headers,
            &bundle.frontier_manifests,
            &bundle.frontier_txs,
            bundle.pq_outputs_detached,
        )?;
        if expected_digest != bundle.bundle_digest {
            return Err(String::from("checkpoint bundle BLAKE3 digest mismatch"));
        }
        let expected_state_digest = Self::compute_checkpoint_state_digest(
            bundle.version,
            &bundle.summary,
            &bundle.snapshot,
        )?;
        if bundle.summary.epoch_rounds != self.epoch_rounds {
            return Err(format!(
                "checkpoint epoch_rounds {} mismatches local {}",
                bundle.summary.epoch_rounds, self.epoch_rounds
            ));
        }
        if bundle.summary.epoch < self.epoch
            || (bundle.summary.epoch == self.epoch
                && (bundle.summary.next_round < self.next_round
                    || (bundle.summary.next_round == self.next_round
                        && bundle.summary.executed_anchor_count <= self.executed_anchor_count)))
        {
            return Err(format!(
                "checkpoint epoch/round ({}, {}) precedes local ({}, {})",
                bundle.summary.epoch, bundle.summary.next_round, self.epoch, self.next_round
            ));
        }
        if bundle.summary.next_round > self.epoch_rounds {
            return Err(format!(
                "checkpoint next_round {} exceeds epoch_rounds {}",
                bundle.summary.next_round, self.epoch_rounds
            ));
        }
        if bundle.summary.committed_output_count != bundle.snapshot.committed_outputs.len()
            || bundle.summary.spent_nullifier_count != bundle.snapshot.spent_nullifiers.len()
            || bundle.summary.shielded_pool_motes != bundle.snapshot.shielded_pool_motes
            || bundle.summary.transparent_pool_motes != bundle.snapshot.transparent_pool_motes
            || bundle.summary.burned_fees_motes != bundle.snapshot.burned_fees_motes
        {
            return Err(String::from(
                "checkpoint summary mismatches ledger snapshot",
            ));
        }
        if bundle.snapshot.genesis != self.ledger.genesis
            || bundle.snapshot.restitution.merkle_root != self.ledger.restitution.merkle_root
        {
            return Err(String::from(
                "checkpoint genesis or restitution root mismatches local chain",
            ));
        }

        if bundle.pq_outputs_detached {
            if !bundle.snapshot.pq_committed_outputs.is_empty() {
                return Err(String::from(
                    "detached PQ checkpoint must not carry inline pq_committed_outputs",
                ));
            }
            if bundle.summary.pq_output_count == 0 {
                return Err(String::from(
                    "detached PQ checkpoint cannot have zero pq_output_count",
                ));
            }
            let Some(expected_outputs_digest) = bundle.summary.pq_outputs_digest else {
                return Err(String::from(
                    "detached PQ checkpoint missing pq_outputs_digest commitment",
                ));
            };
            if bundle.summary.pq_fcmp_root.is_none() {
                return Err(String::from(
                    "detached PQ checkpoint missing pq_fcmp_root commitment",
                ));
            }
            if pq_outputs.len() != bundle.summary.pq_output_count {
                return Err(format!(
                    "detached PQ output count {} mismatches checkpoint summary {}",
                    pq_outputs.len(),
                    bundle.summary.pq_output_count
                ));
            }
            let actual_outputs_digest = veylith_ledger::compute_pq_outputs_digest(&pq_outputs);
            if actual_outputs_digest != expected_outputs_digest {
                return Err(String::from(
                    "fetched PQ outputs digest mismatches attested checkpoint commitment",
                ));
            }
            bundle.snapshot.pq_committed_outputs = pq_outputs;
        } else {
            if !pq_outputs.is_empty() {
                return Err(String::from(
                    "unexpected external PQ outputs supplied for inline checkpoint",
                ));
            }
            let has_pq_outputs = !bundle.snapshot.pq_committed_outputs.is_empty()
                || bundle.summary.pq_output_count > 0
                || bundle.snapshot.pq_shielded_pool_motes > 0
                || bundle.summary.pq_outputs_digest.is_some();
            if has_pq_outputs {
                if bundle.summary.pq_output_count != bundle.snapshot.pq_committed_outputs.len() {
                    return Err(String::from(
                        "checkpoint summary pq_output_count mismatches inline snapshot",
                    ));
                }
                if (!bundle.snapshot.pq_committed_outputs.is_empty()
                    || bundle.snapshot.pq_shielded_pool_motes > 0)
                    && (bundle.summary.pq_outputs_digest.is_none()
                        || bundle.summary.pq_fcmp_root.is_none())
                {
                    return Err(String::from(
                        "PQ checkpoint missing pq_fcmp_root or pq_outputs_digest commitment",
                    ));
                }
                if let Some(expected_outputs_digest) = bundle.summary.pq_outputs_digest {
                    let actual_outputs_digest = veylith_ledger::compute_pq_outputs_digest(
                        &bundle.snapshot.pq_committed_outputs,
                    );
                    if actual_outputs_digest != expected_outputs_digest {
                        return Err(String::from(
                            "inline PQ outputs digest mismatches checkpoint summary",
                        ));
                    }
                }
            }
        }

        let verified_ledger = LedgerState::from_snapshot(bundle.snapshot)
            .map_err(|e| format!("checkpoint snapshot failed ledger verification: {e}"))?;
        if self.ledger.pq_only_mode && !verified_ledger.pq_only_mode {
            return Err(String::from(
                "cannot downgrade active pq_only_mode via checkpoint import",
            ));
        }
        if verified_ledger.accumulator.root() != bundle.summary.accumulator_root
            || verified_ledger.poseidon2_accumulator.root() != bundle.summary.poseidon2_root
        {
            return Err(String::from(
                "checkpoint rebuilt accumulator root mismatches summary",
            ));
        }
        if let Some(expected_fcmp_root) = bundle.summary.pq_fcmp_root {
            if verified_ledger.pq_note_tree.root() != expected_fcmp_root {
                return Err(String::from(
                    "checkpoint rebuilt PQ FCMP root mismatches attested summary",
                ));
            }
        }
        let stake_epoch = verified_ledger
            .stakes
            .iter()
            .map(|s| s.epoch)
            .max()
            .unwrap_or(1);
        if stake_epoch != bundle.summary.epoch {
            return Err(format!(
                "checkpoint summary epoch {} mismatches ledger stake epoch {stake_epoch}",
                bundle.summary.epoch
            ));
        }

        let (committee, schedules, is_pq) = BootstrappedChain::build_committee_and_schedules(
            &verified_ledger,
            bundle.summary.epoch,
            self.epoch_rounds,
            &self.validators,
            &self.pq_genesis_committee,
        )?;
        Self::verify_stakes_match_committee(
            &verified_ledger,
            bundle.summary.epoch,
            self.epoch_rounds,
            &committee,
        )?;
        let mut dag = VeyDag::new(bundle.summary.epoch, self.epoch_rounds, committee)
            .map_err(|e| format!("checkpoint DAG init failed: {e}"))?;
        if is_pq || verified_ledger.pq_only_mode {
            dag.enable_pq_only_mode();
        }
        if bundle.summary.epoch == self.epoch && dag.committee != self.dag.committee {
            return Err(String::from(
                "same-epoch checkpoint committee mismatches trusted local committee",
            ));
        }
        let max_attestations = self.dag.committee.len().saturating_add(dag.committee.len());
        if bundle.attestations.len() > max_attestations {
            return Err(format!(
                "checkpoint attestation count {} exceeds committee bound {max_attestations}",
                bundle.attestations.len()
            ));
        }
        let is_slashed_anywhere = |burn: &[u8; 32]| -> bool {
            verified_ledger
                .stakes
                .iter()
                .any(|s| s.burn_commitment == *burn && s.slashed)
                || self
                    .ledger
                    .stakes
                    .iter()
                    .any(|s| s.burn_commitment == *burn && s.slashed)
        };
        let local_active_burns: HashSet<[u8; 32]> = self
            .dag
            .committee
            .keys()
            .copied()
            .filter(|burn| !is_slashed_anywhere(burn))
            .collect();
        let imported_active_burns: HashSet<[u8; 32]> = dag
            .committee
            .keys()
            .copied()
            .filter(|burn| !is_slashed_anywhere(burn))
            .collect();
        let mut seen_attestation_signers = HashSet::with_capacity(bundle.attestations.len());
        let mut local_quorum_count = 0usize;
        let mut imported_quorum_count = 0usize;
        let require_pq = self.ledger.pq_only_mode || verified_ledger.pq_only_mode;
        for att in &bundle.attestations {
            let in_local = local_active_burns.contains(&att.validator_burn_commitment);
            let in_imported = imported_active_burns.contains(&att.validator_burn_commitment);
            if !in_local && !in_imported {
                return Err(String::from(
                    "checkpoint attestation from unknown or slashed validator",
                ));
            }
            if !seen_attestation_signers.insert(att.validator_burn_commitment) {
                return Err(String::from(
                    "duplicate validator attestation in checkpoint bundle",
                ));
            }
            if require_pq && att.pq_sig.is_none() {
                return Err(String::from(
                    "classical checkpoint attestation rejected under pq_only_mode",
                ));
            }
            if let Some((pq_pk, pq_sig)) = att.pq_sig.as_ref() {
                if !veylith_crypto::is_pq_id(&att.validator_burn_commitment)
                    || pq_pk.validator_id() != att.validator_burn_commitment
                    || att.sig_r != [0u8; 32]
                    || att.sig_s != [0u8; 32]
                {
                    return Err(String::from(
                        "malformed PQ validator attestation in checkpoint bundle",
                    ));
                }
                let expected_pk_commit = pq_pk.pk_commitment();
                if in_local {
                    let local_commit = self
                        .dag
                        .committee
                        .get(&att.validator_burn_commitment)
                        .copied();
                    if local_commit != Some(expected_pk_commit) {
                        return Err(String::from(
                            "PQ checkpoint attestation public key mismatches trusted local committee commitment",
                        ));
                    }
                }
                if in_imported {
                    let imported_commit =
                        dag.committee.get(&att.validator_burn_commitment).copied();
                    if imported_commit != Some(expected_pk_commit) {
                        return Err(String::from(
                            "PQ checkpoint attestation public key mismatches imported committee commitment",
                        ));
                    }
                }
                let expected_sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
                    bundle.summary.epoch,
                    bundle.summary.next_round,
                    &expected_state_digest,
                );
                if !pq_pk.verify(
                    veylith_crypto::MLDSA65_CHECKPOINT_DOMAIN,
                    &expected_sign_payload,
                    pq_sig,
                ) {
                    return Err(String::from(
                        "invalid validator ML-DSA-65 attestation in checkpoint bundle",
                    ));
                }
            } else {
                if veylith_crypto::is_pq_id(&att.validator_burn_commitment) {
                    return Err(String::from(
                        "PQ validator ID used with classical checkpoint attestation",
                    ));
                }
                let expected_sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
                    bundle.summary.epoch,
                    bundle.summary.next_round,
                    &expected_state_digest,
                );
                if !verify_checkpoint_sig(
                    &att.validator_burn_commitment,
                    &expected_sign_payload,
                    &att.sig_r,
                    &att.sig_s,
                ) {
                    return Err(String::from(
                        "invalid validator Schnorr attestation in checkpoint bundle",
                    ));
                }
            }
            if in_local {
                local_quorum_count += 1;
            }
            if in_imported {
                imported_quorum_count += 1;
            }
        }
        if local_quorum_count < self.dag.quorum() {
            return Err(format!(
                "insufficient checkpoint quorum attestations from trusted local committee: got {local_quorum_count}, need {}",
                self.dag.quorum()
            ));
        }
        if imported_quorum_count < dag.quorum() {
            return Err(format!(
                "insufficient checkpoint quorum attestations from imported committee: got {imported_quorum_count}, need {}",
                dag.quorum()
            ));
        }
        let max_dag_headers = (self.epoch_rounds as usize)
            .saturating_mul(dag.committee.len())
            .saturating_mul(MAX_HEADERS_PER_AUTHOR_ROUND);
        if bundle.dag_headers.len() > max_dag_headers {
            return Err(format!(
                "checkpoint DAG header count {} exceeds maximum {max_dag_headers}",
                bundle.dag_headers.len()
            ));
        }
        if bundle.frontier_start_round > bundle.summary.next_round {
            return Err(format!(
                "checkpoint frontier_start_round {} exceeds next_round {}",
                bundle.frontier_start_round, bundle.summary.next_round
            ));
        }
        let frontier_mode = bundle.frontier_start_round > 0;
        let mut imported_executed_rounds = BTreeSet::new();
        let mut imported_executed_headers = HashSet::new();
        if frontier_mode {
            if bundle.executed_header_digests.len() > max_dag_headers {
                return Err(format!(
                    "checkpoint executed_header_digests count {} exceeds maximum {max_dag_headers}",
                    bundle.executed_header_digests.len()
                ));
            }
            for hex_d in &bundle.executed_header_digests {
                let d = decode_hex32(hex_d).ok_or_else(|| {
                    String::from("invalid hex digest in checkpoint executed_header_digests")
                })?;
                if !imported_executed_headers.insert(d) {
                    return Err(String::from(
                        "duplicate digest in checkpoint executed_header_digests",
                    ));
                }
            }
            for &r in &bundle.executed_anchor_rounds {
                if r >= bundle.summary.next_round {
                    return Err(format!(
                        "checkpoint executed anchor round {r} out of bounds for next_round {}",
                        bundle.summary.next_round
                    ));
                }
                if !imported_executed_rounds.insert(r) {
                    return Err(String::from(
                        "duplicate round in checkpoint executed_anchor_rounds",
                    ));
                }
            }
            dag.seed_checkpoint_frontier(
                &bundle.executed_anchor_rounds,
                bundle.frontier_start_round,
            )
            .map_err(|e| format!("checkpoint DAG frontier seed failed: {e}"))?;
        }
        let mut dag_headers = bundle.dag_headers;
        dag_headers.sort_by_key(|h| (h.round, h.author_burn_commitment, h.digest()));
        for hdr in dag_headers {
            if hdr.epoch != bundle.summary.epoch
                || hdr.round >= self.epoch_rounds
                || (frontier_mode
                    && (hdr.round < bundle.frontier_start_round
                        || hdr.round >= bundle.summary.next_round))
            {
                return Err(String::from(
                    "checkpoint DAG header epoch/round out of bounds",
                ));
            }
            let insert_res = if frontier_mode {
                dag.insert_checkpoint_frontier_header(hdr)
            } else {
                dag.insert_header(hdr)
            };
            if insert_res
                .map_err(|e| format!("checkpoint DAG header verification failed: {e}"))?
                .is_some()
            {
                return Err(String::from(
                    "checkpoint DAG headers contain equivocating validator header",
                ));
            }
        }
        // Compute highest round certified by >= quorum distinct committee authors so a single
        // Byzantine validator cannot inject an uncertified frontier header to skip a round.
        let quorum_next_round = Self::dag_quorum_next_round(&dag);
        if bundle.summary.next_round != quorum_next_round {
            return Err(format!(
                "checkpoint next_round {} mismatches verified DAG frontier {quorum_next_round}",
                bundle.summary.next_round
            ));
        }

        if !frontier_mode {
            for anc in &dag.committed_anchors {
                imported_executed_rounds.insert(anc.round);
                for hdr_digest in dag.ordered_causal_history(anc.digest) {
                    imported_executed_headers.insert(hdr_digest);
                }
            }
        }
        if Self::compute_executed_headers_root(&imported_executed_headers)
            != bundle.summary.executed_headers_root
        {
            return Err(String::from(
                "checkpoint DAG headers committed history mismatches attested executed_headers_root",
            ));
        }
        let imported_anchor_count = imported_executed_rounds.len();
        if imported_anchor_count != bundle.summary.executed_anchor_count {
            return Err(format!(
                "checkpoint executed_anchor_count {} mismatches verified DAG anchor count {imported_anchor_count}",
                bundle.summary.executed_anchor_count
            ));
        }
        let mut imported_frontier_rounds: BTreeMap<[u8; 32], BTreeSet<u64>> = BTreeMap::new();
        for hdr in dag.all_headers() {
            if hdr.epoch == bundle.summary.epoch
                && hdr.round < bundle.summary.epoch_rounds
                && imported_executed_headers.contains(&hdr.digest())
            {
                imported_frontier_rounds
                    .entry(hdr.author_burn_commitment)
                    .or_default()
                    .insert(hdr.round);
            }
        }
        if bundle.frontier_start_round > 0
            && !imported_executed_headers.is_empty()
            && bundle.summary.epoch_participation.is_empty()
        {
            return Err(String::from(
                "pruned checkpoint missing attested epoch_participation counts",
            ));
        }
        let mut imported_prior_participation: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut seen_part_authors = HashSet::new();
        for &(burn, total_rounds) in &bundle.summary.epoch_participation {
            if !seen_part_authors.insert(burn) {
                return Err(String::from(
                    "checkpoint epoch_participation contains duplicate validator entries",
                ));
            }
            if total_rounds > bundle.summary.epoch_rounds {
                return Err(format!(
                    "checkpoint epoch_participation rounds {total_rounds} exceeds epoch_rounds {}",
                    bundle.summary.epoch_rounds
                ));
            }
            let frontier_cnt = imported_frontier_rounds
                .get(&burn)
                .map_or(0u64, |s| s.len() as u64);
            if total_rounds < frontier_cnt {
                return Err(format!(
                    "checkpoint epoch_participation rounds {total_rounds} below verified frontier count {frontier_cnt}"
                ));
            }
            if bundle.frontier_start_round == 0 && total_rounds != frontier_cnt {
                return Err(format!(
                    "non-pruned checkpoint epoch_participation {total_rounds} mismatches verified DAG count {frontier_cnt}"
                ));
            }
            let prior = total_rounds - frontier_cnt;
            if prior > 0 {
                imported_prior_participation.insert(burn, prior);
            }
        }

        let reloaded_signed_rounds = if bundle.summary.epoch != self.epoch {
            if let Some(s) = &self.store {
                let loaded = s.load_signed_rounds(bundle.summary.epoch).map_err(|e| {
                    format!("failed loading anti-equivocation WAL for imported epoch: {e}")
                })?;
                let mut map = HashMap::with_capacity(loaded.len());
                for (round, author, digest) in loaded {
                    map.insert((bundle.summary.epoch, round, author), digest);
                }
                Some(map)
            } else {
                Some(HashMap::new())
            }
        } else {
            None
        };

        self.faucet_next_nonce = if verified_ledger.pq_only_mode {
            self.pq_faucet_key
                .as_ref()
                .and_then(|fk| verified_ledger.transparent_accounts.get(&fk.account_id()))
                .map(|a| a.nonce)
                .unwrap_or(0)
        } else {
            self.faucet_key
                .as_ref()
                .and_then(|fk| verified_ledger.transparent_accounts.get(&fk.public_key()))
                .map(|a| a.nonce)
                .unwrap_or(0)
        };
        self.faucet_inflight_nonces.clear();
        self.faucet_inflight_requesters.clear();
        self.ledger = verified_ledger;
        self.dag = dag;
        self.epoch = bundle.summary.epoch;
        self.next_round = quorum_next_round;
        self.confirm_until_round = quorum_next_round;
        if let Some(map) = reloaded_signed_rounds {
            self.signed_rounds = map;
        }
        self.round_wait_started = None;
        self.schedules = schedules;
        self.pending_remote_headers.clear();
        self.pending_next_epoch_headers.clear();
        self.executed_headers = imported_executed_headers;
        self.executed_anchor_rounds = imported_executed_rounds;
        self.executed_anchor_count = imported_anchor_count;
        self.checkpoint_prior_participation = imported_prior_participation;
        self.executed_author_rounds = imported_frontier_rounds;
        self.pending_verified_txs.clear();
        self.pending_tx_order.clear();
        self.recent_applied_txs.clear();
        self.recent_applied_tx_order.clear();
        self.recent_applied_tx_bytes = 0;
        self.mempool_digests.clear();
        self.mempool_set.clear();
        for (root, digests) in bundle.frontier_manifests {
            if !digests.is_empty()
                && digests.len() <= MAX_BATCH_TX_DIGESTS
                && compute_batch_root(&digests) == root
            {
                self.store_batch_manifest(root, digests);
            }
        }
        if !bundle.frontier_txs.is_empty() {
            let verified = VerifiedCryptoTx::verify_batch_parallel(
                bundle
                    .frontier_txs
                    .into_iter()
                    .take(MAX_PENDING_TXS)
                    .collect(),
            );
            for vtx in verified.into_iter().flatten() {
                if !self.ledger.pq_only_mode
                    || vtx.tx().tx_suite_version() >= veylith_ledger::TX_CRYPTO_SUITE_V2_PQ
                {
                    if let Ok(d) = Self::tx_digest(vtx.tx()) {
                        self.store_pending_tx(d, vtx);
                    }
                }
            }
        }
        self.last_wave_cert = None;
        self.checkpoint_cache = None;
        self.remote_checkpoint_attestations.clear();
        self.remote_checkpoint_rounds.clear();
        self.remote_checkpoint_order.clear();
        self.last_signed_checkpoint = None;
        self.needs_state_sync = false;
        self.p2p_sync_gaps = 0;
        if let Some(ref p2p) = self.p2p {
            p2p.set_epoch(self.epoch);
            if self.ledger.pq_only_mode {
                p2p.enable_pq_only_mode();
            }
        }
        self.sync_p2p_committee_keys();
        if let Some(s) = &self.store {
            s.save_ledger(&self.ledger)
                .map_err(|e| format!("failed persisting imported checkpoint ledger: {e}"))?;
        }
        self.persist_consensus_checkpoint()?;
        Ok(())
    }

    /// Returns `true` when this node is running as a zero-key read-only observer.
    #[must_use]
    pub fn is_observer(&self) -> bool {
        self.validator_slots.as_ref().is_some_and(Vec::is_empty)
    }

    /// Returns `(current_att_count, committee_len)` for the latest locally signed checkpoint digest.
    #[must_use]
    pub fn checkpoint_quorum_progress(&self) -> (usize, usize) {
        let committee_len = self.dag.committee.len();
        let Some((digest, local_atts)) = &self.last_signed_checkpoint else {
            return (0, committee_len);
        };
        let mut signers: HashSet<[u8; 32]> = local_atts
            .iter()
            .map(|a| a.validator_burn_commitment)
            .collect();
        if let Some(remote) = self.remote_checkpoint_attestations.get(digest) {
            for burn in remote.keys() {
                if self.is_active_committee_signer(burn) {
                    signers.insert(*burn);
                }
            }
        }
        (signers.len(), committee_len)
    }

    /// Returns `(epoch, sync_from_round, is_observer, needs_pull_sync)` for the background P2P loop.
    #[must_use]
    pub fn p2p_sync_status(&self) -> (u64, u64, bool, bool) {
        let frontier_floor = self.dag.checkpoint_frontier_round();
        let committee_len = self.dag.committee.len();
        let remote_far_ahead = self
            .remote_checkpoint_rounds
            .values()
            .any(|&r| r >= self.next_round.saturating_add(2));
        let min_orphan_parent = self
            .pending_remote_headers
            .iter()
            .filter(|h| h.epoch == self.epoch)
            .map(|h| h.round.saturating_sub(1))
            .min();
        let min_unavailable_round = self
            .dag
            .canonical_headers()
            .filter(|(_, h)| !self.is_header_locally_available(h))
            .map(|((r, _), _)| r)
            .min();
        let earliest_incomplete_round = if committee_len > 0 && self.next_round > frontier_floor {
            let lookback_start = self.next_round.saturating_sub(16).max(frontier_floor);
            (lookback_start..self.next_round).find(|&r| {
                self.dag.headers.keys().filter(|(hr, _)| *hr == r).count() < committee_len
            })
        } else {
            None
        };
        let (att_cnt, _) = self.checkpoint_quorum_progress();
        let missing_quorum_atts =
            !self.is_observer() && self.next_round > 0 && att_cnt < self.dag.quorum();
        let mut sync_from = self.next_round;
        if let Some(r) = min_orphan_parent {
            sync_from = sync_from.min(r);
        }
        if let Some(r) = min_unavailable_round {
            sync_from = sync_from.min(r);
        }
        if let Some(r) = earliest_incomplete_round {
            sync_from = sync_from.min(r);
        }
        let needs_pull = self.needs_state_sync
            || self.p2p_sync_gaps > 0
            || !self.pending_next_epoch_headers.is_empty()
            || remote_far_ahead
            || min_orphan_parent.is_some()
            || min_unavailable_round.is_some()
            || earliest_incomplete_round.is_some_and(|r| self.next_round.saturating_sub(r) >= 2)
            || missing_quorum_atts;
        (self.epoch, sync_from, self.is_observer(), needs_pull)
    }

    /// Builds a bounded list of `WireMessage` frames answering a peer's `SyncRequest`.
    /// Serves a compact `2f+1`-attested `CheckpointBundle` when the requester is far behind
    /// (or on an older epoch), otherwise streams missing manifests, transactions, headers, and attestations.
    pub fn build_p2p_sync_response(&self, req_epoch: u64, req_from_round: u64) -> Vec<WireMessage> {
        const DELTA_PULL_MAX_ROUND_GAP: u64 = 12;
        const MAX_PULL_HEADERS: usize = 48;
        const MAX_PULL_MANIFESTS: usize = 16;
        const MAX_PULL_TXS: usize = 24;

        if self.epoch < req_epoch || (self.epoch == req_epoch && self.next_round < req_from_round) {
            return Vec::new();
        }
        let frontier_floor = self.dag.checkpoint_frontier_round();
        let prefer_checkpoint = self.epoch > req_epoch
            || req_from_round < frontier_floor
            || self.next_round.saturating_sub(req_from_round) > DELTA_PULL_MAX_ROUND_GAP;
        if prefer_checkpoint {
            if let Ok(bundle) = self.export_checkpoint_bundle() {
                if bundle.attestations.len() >= self.dag.quorum() {
                    if let Ok(bytes) = serde_json::to_vec(&bundle) {
                        if !bytes.is_empty() && bytes.len() <= MAX_P2P_CHECKPOINT_BUNDLE_BYTES {
                            return vec![WireMessage::CheckpointBundle(bytes)];
                        }
                    }
                }
            }
            if self.epoch > req_epoch || req_from_round < frontier_floor {
                return Vec::new();
            }
        }

        let start_round = req_from_round.saturating_sub(1).max(frontier_floor);
        let mut hdrs: Vec<DagHeader> = self
            .dag
            .all_headers()
            .filter(|h| h.round >= start_round && h.round < self.next_round)
            .cloned()
            .collect();
        hdrs.sort_by_key(|h| (h.round, h.author_burn_commitment, h.digest()));
        hdrs.truncate(MAX_PULL_HEADERS);

        let mut seen_roots = HashSet::new();
        let mut seen_txs = HashSet::new();
        let mut out_manifests = Vec::new();
        let mut out_txs = Vec::new();
        for hdr in &hdrs {
            if hdr.tx_batch_root == empty_batch_root(hdr.epoch, hdr.round)
                || !seen_roots.insert(hdr.tx_batch_root)
            {
                continue;
            }
            if out_manifests.len() >= MAX_PULL_MANIFESTS {
                break;
            }
            if let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) {
                if !digests.is_empty() {
                    out_manifests.push(WireMessage::BatchManifest {
                        batch_root: hdr.tx_batch_root,
                        tx_digests: digests.clone(),
                    });
                    for d in digests {
                        if out_txs.len() >= MAX_PULL_TXS {
                            break;
                        }
                        if !seen_txs.insert(*d) {
                            continue;
                        }
                        if let Some(tx) = self
                            .pending_verified_txs
                            .get(d)
                            .map(|v| v.tx())
                            .or_else(|| self.recent_applied_txs.get(d))
                        {
                            out_txs.push(WireMessage::TxFluff(Box::new(tx.clone())));
                        }
                    }
                }
            }
        }

        let mut frames = Vec::with_capacity(out_manifests.len() + out_txs.len() + hdrs.len() + 4);
        frames.extend(out_manifests);
        frames.extend(out_txs);
        for hdr in hdrs {
            frames.push(WireMessage::DagHeaderBroadcast(Box::new(hdr)));
        }
        if let Some((digest, atts)) = &self.last_signed_checkpoint {
            let mut sent_signers = HashSet::new();
            for att in atts.iter().take(8) {
                if sent_signers.insert(att.validator_burn_commitment) {
                    frames.push(WireMessage::CheckpointAttest(att.clone()));
                }
            }
            if let Some(first) = atts.first() {
                if let Some(remote) = self.remote_checkpoint_attestations.get(digest) {
                    for (burn, r_att) in remote {
                        if sent_signers.len() >= 8 {
                            break;
                        }
                        if sent_signers.insert(*burn) {
                            frames.push(WireMessage::CheckpointAttest(P2pCheckpointAttestation {
                                epoch: first.epoch,
                                next_round: first.next_round,
                                bundle_digest: *digest,
                                validator_burn_commitment: r_att.validator_burn_commitment,
                                sig_r: r_att.sig_r,
                                sig_s: r_att.sig_s,
                                pq_sig: r_att.pq_sig.clone(),
                            }));
                        }
                    }
                }
            }
        }
        frames
    }

    /// Returns the number of configured P2P peers (`0` when running standalone).
    pub fn p2p_peer_count(&self) -> usize {
        self.p2p.as_ref().map(|p| p.peer_count()).unwrap_or(0)
    }

    /// Returns a cloned handle to the attached `P2pNode` if present.
    pub fn p2p_node(&self) -> Option<Arc<P2pNode>> {
        self.p2p.clone()
    }

    /// Returns the active Sphinx onion keypair (`P2pNode` keypair if attached, else standalone engine keypair).
    pub fn active_onion_keypair(&self) -> OnionKeypair {
        self.p2p
            .as_ref()
            .map(|p| p.onion_keypair())
            .unwrap_or_else(|| self.onion_key.clone())
    }

    /// Returns the active 32-byte Ristretto255 Sphinx onion public key for this node.
    pub fn onion_pubkey(&self) -> [u8; 32] {
        self.active_onion_keypair().public()
    }

    /// Replaces this engine's standalone Sphinx onion keypair (typically loaded from `onion_key.secret.hex`).
    pub fn set_onion_key(&mut self, key: OnionKeypair) {
        self.onion_key = key;
    }

    fn filter_unseen_raw_txs(&self, raw_txs: Vec<VeyTx>) -> Vec<VeyTx> {
        let mut out = Vec::with_capacity(raw_txs.len());
        let mut seen = HashSet::with_capacity(raw_txs.len());
        for tx in raw_txs {
            if let Ok(d) = Self::tx_digest(&tx) {
                if self.applied_tx_digests.contains(&d)
                    || self.discarded_tx_digests.contains(&d)
                    || self.pending_verified_txs.contains_key(&d)
                    || !seen.insert(d)
                {
                    continue;
                }
            }
            out.push(tx);
        }
        out
    }

    pub(crate) fn record_onion_tag(&mut self, tag: [u8; 32]) -> bool {
        if !self.onion_tags.insert(tag) {
            return false;
        }
        if self.onion_tag_order.len() >= MAX_APPLIED_TX_DIGESTS {
            if let Some(evicted) = self.onion_tag_order.pop_front() {
                self.onion_tags.remove(&evicted);
            }
        }
        self.onion_tag_order.push_back(tag);
        true
    }

    /// Enforces per-IP ingress rate limiting before Sphinx ECDH peeling on `POST /api/onion`.
    pub fn check_onion_rate_limit(
        &mut self,
        requester_key: &str,
    ) -> Result<(), (&'static str, String)> {
        self.onion_limiter
            .check_and_record(requester_key)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("onion ingress rate limit exceeded; retry in {wait}s"),
                )
            })
    }

    /// Enforces per-IP rate limiting before Ristretto255 disclosure verification on `POST /api/verify_disclosure`.
    pub fn check_disclosure_rate_limit(
        &mut self,
        requester_key: &str,
    ) -> Result<(), (&'static str, String)> {
        self.disclosure_limiter
            .check_and_record(requester_key)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("disclosure verification rate limit exceeded; retry in {wait}s"),
                )
            })
    }

    /// Enforces per-IP rate limiting on heavy paginated read endpoints (`/api/notes`, `/api/pq_notes`, `/api/pq_keys`).
    pub fn check_heavy_read_rate_limit(
        &mut self,
        requester_key: &str,
    ) -> Result<(), (&'static str, String)> {
        self.heavy_read_limiter
            .check_and_record(requester_key)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("paginated read rate limit exceeded; retry in {wait}s"),
                )
            })
    }

    /// Enforces per-IP transaction cryptographic verification CPU budget before Bulletproof/Triptych verification.
    pub fn check_tx_verify_budget(
        &mut self,
        requester_key: &str,
        cost: usize,
    ) -> Result<(), (&'static str, String)> {
        self.tx_verify_limiter
            .check_and_record_cost(requester_key, cost)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("tx verification budget exceeded; retry in {wait}s"),
                )
            })
    }

    /// Charges additional verification budget units against `requester_key` after invalid cryptographic proofs.
    pub fn penalize_tx_verify_budget(&mut self, requester_key: &str, penalty: usize) {
        self.tx_verify_limiter
            .record_penalty(requester_key, penalty);
    }

    /// Cheap O(1) stateful pre-filter executed under a shared read lock BEFORE expensive
    /// Bulletproof/Triptych verification to drop stale-root, spent-nullifier, low-fee, and duplicate spam.
    pub fn precheck_tx_cheap(&self, tx: &VeyTx) -> Result<(), (&'static str, String)> {
        tx.validate_suite()
            .map_err(|e| ("400 Bad Request", format!("unsupported tx suite: {e}")))?;
        if self.mode == NodeMode::Testnet && matches!(tx, VeyTx::Mixed { .. }) {
            return Err((
                "403 Forbidden",
                String::from("VeyTx::Mixed is disabled on /api/tx in testnet mode"),
            ));
        }
        if let Ok(digest) = Self::tx_digest(tx) {
            if self.applied_tx_digests.contains(&digest)
                || self.discarded_tx_digests.contains(&digest)
                || self.pending_verified_txs.contains_key(&digest)
            {
                return Err((
                    "400 Bad Request",
                    String::from("duplicate transaction already processed or pending"),
                ));
            }
        }
        let check_fee = |fee_motes: u64| -> Result<(), (&'static str, String)> {
            if fee_motes < self.ledger.fee_market.base_fee_motes {
                return Err((
                    "400 Bad Request",
                    format!(
                        "transaction fee {fee_motes} motes is below active base fee {} motes",
                        self.ledger.fee_market.base_fee_motes
                    ),
                ));
            }
            if fee_motes > MAX_BASE_FEE_MOTES {
                return Err((
                    "400 Bad Request",
                    format!("transaction fee {fee_motes} exceeds maximum {MAX_BASE_FEE_MOTES}"),
                ));
            }
            Ok(())
        };
        let check_anchor = |anchor_root: &[u8; 32]| -> Result<(), (&'static str, String)> {
            if !self.ledger.valid_roots.contains(anchor_root) {
                return Err((
                    "400 Bad Request",
                    String::from("unknown or expired anchor_root"),
                ));
            }
            Ok(())
        };
        let check_nullifiers = |nfs: &[&[u8; 32]]| -> Result<(), (&'static str, String)> {
            let mut local = HashSet::with_capacity(nfs.len());
            for &&nf in nfs {
                if !local.insert(nf) || self.ledger.spent_nullifiers.contains(&nf) {
                    return Err((
                        "400 Bad Request",
                        String::from("duplicate or already-spent nullifier"),
                    ));
                }
            }
            Ok(())
        };
        if self.ledger.pq_only_mode && tx.tx_suite_version() < veylith_ledger::TX_CRYPTO_SUITE_V2_PQ
        {
            return Err((
                "400 Bad Request",
                String::from("classical v1 cryptographic suite is disabled under pq_only_mode"),
            ));
        }
        match tx {
            VeyTx::Shielded {
                anchor_root,
                inputs,
                fee_motes,
                ..
            } => {
                if self.ledger.pool_freeze.frozen {
                    return Err(("400 Bad Request", String::from("shielded pool is frozen")));
                }
                if inputs.is_empty() {
                    return Err(("400 Bad Request", String::from("empty shielded inputs")));
                }
                check_fee(*fee_motes)?;
                check_anchor(anchor_root)?;
                let nfs: Vec<&[u8; 32]> = inputs.iter().map(|i| &i.nullifier).collect();
                check_nullifiers(&nfs)?;
            }
            VeyTx::Mixed {
                anchor_root,
                shielded_inputs,
                fee_motes,
                ..
            } => {
                if self.ledger.pool_freeze.frozen {
                    return Err(("400 Bad Request", String::from("shielded pool is frozen")));
                }
                check_fee(*fee_motes)?;
                check_anchor(anchor_root)?;
                let nfs: Vec<&[u8; 32]> = shielded_inputs.iter().map(|i| &i.nullifier).collect();
                check_nullifiers(&nfs)?;
            }
            VeyTx::RingShielded {
                anchor_root,
                inputs,
                fee_motes,
                ..
            } => {
                if self.ledger.pool_freeze.frozen {
                    return Err(("400 Bad Request", String::from("shielded pool is frozen")));
                }
                if inputs.is_empty() {
                    return Err(("400 Bad Request", String::from("empty ring inputs")));
                }
                check_fee(*fee_motes)?;
                check_anchor(anchor_root)?;
                let nfs: Vec<&[u8; 32]> = inputs.iter().map(|i| &i.nullifier).collect();
                check_nullifiers(&nfs)?;
            }
            VeyTx::Unshield {
                anchor_root,
                inputs,
                fee_motes,
                ..
            } => {
                if self.ledger.pool_freeze.frozen {
                    return Err(("400 Bad Request", String::from("shielded pool is frozen")));
                }
                if inputs.is_empty() {
                    return Err(("400 Bad Request", String::from("empty unshield inputs")));
                }
                check_fee(*fee_motes)?;
                check_anchor(anchor_root)?;
                let nfs: Vec<&[u8; 32]> = inputs.iter().map(|i| &i.nullifier).collect();
                check_nullifiers(&nfs)?;
            }
            VeyTx::Shield {
                anchor_root,
                from_pubkey,
                nonce,
                fee_motes,
                ..
            } => {
                if self.ledger.pool_freeze.frozen {
                    return Err(("400 Bad Request", String::from("shielded pool is frozen")));
                }
                check_fee(*fee_motes)?;
                check_anchor(anchor_root)?;
                let Some(acct) = self.ledger.transparent_accounts.get(from_pubkey) else {
                    return Err((
                        "400 Bad Request",
                        String::from("unknown transparent sender account"),
                    ));
                };
                if *nonce < acct.nonce {
                    return Err((
                        "400 Bad Request",
                        format!("stale transparent nonce {nonce} < {}", acct.nonce),
                    ));
                }
                if acct.balance_motes < *fee_motes {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient transparent balance for fee"),
                    ));
                }
            }
            VeyTx::Transparent {
                from_pubkey,
                nonce,
                fee_motes,
                ..
            } => {
                check_fee(*fee_motes)?;
                let Some(acct) = self.ledger.transparent_accounts.get(from_pubkey) else {
                    return Err((
                        "400 Bad Request",
                        String::from("unknown transparent sender account"),
                    ));
                };
                if *nonce < acct.nonce {
                    return Err((
                        "400 Bad Request",
                        format!("stale transparent nonce {nonce} < {}", acct.nonce),
                    ));
                }
                if acct.balance_motes < *fee_motes {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient transparent balance for fee"),
                    ));
                }
            }
            VeyTx::Slash { .. } | VeyTx::PqSlash { .. } => {}
            VeyTx::PqTransparent {
                from_pubkey,
                nonce,
                fee_motes,
                ..
            } => {
                check_fee(*fee_motes)?;
                let from_id = from_pubkey.account_id();
                let Some(acct) = self.ledger.transparent_accounts.get(&from_id) else {
                    return Err((
                        "400 Bad Request",
                        String::from("unknown PQ transparent sender account"),
                    ));
                };
                if *nonce < acct.nonce {
                    return Err((
                        "400 Bad Request",
                        format!("stale transparent nonce {nonce} < {}", acct.nonce),
                    ));
                }
                if acct.balance_motes < *fee_motes {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient transparent balance for fee"),
                    ));
                }
            }
            VeyTx::RegisterPqAddress {
                from_pubkey,
                nonce,
                owner_pk,
                kem_pubkey,
                fee_motes,
                ..
            } => {
                check_fee(*fee_motes)?;
                let min_reg_fee = self
                    .ledger
                    .fee_market
                    .base_fee_motes
                    .max(veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES);
                if *fee_motes < min_reg_fee {
                    return Err((
                        "400 Bad Request",
                        format!(
                            "PQ address registration fee {fee_motes} motes is below required minimum {min_reg_fee} motes"
                        ),
                    ));
                }
                veylith_ledger::validate_pq_owner_pk(owner_pk)
                    .map_err(|e| ("400 Bad Request", e.to_string()))?;
                let addr_id = veylith_crypto::compute_pq_shielded_address_id(
                    &veylith_ledger::owner_pk_to_bytes(owner_pk),
                    &kem_pubkey.to_byte_array(),
                );
                if self.ledger.lookup_pq_address(&addr_id).is_some() {
                    return Err((
                        "400 Bad Request",
                        String::from("compact PQ shielded address is already registered"),
                    ));
                }
                if self.ledger.pq_address_directory.len()
                    >= veylith_ledger::MAX_PQ_ADDRESS_DIRECTORY_ENTRIES
                {
                    return Err((
                        "400 Bad Request",
                        String::from("on-chain PQ address directory has reached capacity"),
                    ));
                }
                let from_id = from_pubkey.account_id();
                let Some(acct) = self.ledger.transparent_accounts.get(&from_id) else {
                    return Err((
                        "400 Bad Request",
                        String::from("unknown PQ transparent sender account"),
                    ));
                };
                if *nonce < acct.nonce {
                    return Err((
                        "400 Bad Request",
                        format!("stale transparent nonce {nonce} < {}", acct.nonce),
                    ));
                }
                if acct.balance_motes < *fee_motes {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient transparent balance for fee"),
                    ));
                }
            }
            VeyTx::PqShield {
                anchor_root,
                from_pubkey,
                nonce,
                fee_motes,
                ..
            } => {
                check_fee(*fee_motes)?;
                if !self.ledger.valid_fcmp_roots.contains(anchor_root) {
                    return Err(("400 Bad Request", String::from("unknown PQ anchor root")));
                }
                let from_id = from_pubkey.account_id();
                let Some(acct) = self.ledger.transparent_accounts.get(&from_id) else {
                    return Err((
                        "400 Bad Request",
                        String::from("unknown PQ transparent sender account"),
                    ));
                };
                if *nonce < acct.nonce {
                    return Err((
                        "400 Bad Request",
                        format!("stale transparent nonce {nonce} < {}", acct.nonce),
                    ));
                }
                if acct.balance_motes < *fee_motes {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient transparent balance for fee"),
                    ));
                }
            }
            VeyTx::PqShielded {
                anchor_root,
                fee_motes,
                proof,
                ..
            } => {
                if proof.nullifiers.is_empty() {
                    return Err(("400 Bad Request", String::from("empty PQ shielded inputs")));
                }
                check_fee(*fee_motes)?;
                if !self.ledger.valid_fcmp_roots.contains(anchor_root) {
                    return Err(("400 Bad Request", String::from("unknown PQ anchor root")));
                }
                for nf in &proof.nullifiers {
                    if self.ledger.spent_pq_nullifiers.contains(nf) {
                        return Err((
                            "400 Bad Request",
                            String::from("duplicate PQ nullifier already spent"),
                        ));
                    }
                }
            }
            VeyTx::PqUnshield {
                anchor_root,
                fee_motes,
                proof,
                ..
            } => {
                if proof.nullifiers.is_empty() {
                    return Err(("400 Bad Request", String::from("empty PQ unshield inputs")));
                }
                check_fee(*fee_motes)?;
                if !self.ledger.valid_fcmp_roots.contains(anchor_root) {
                    return Err(("400 Bad Request", String::from("unknown PQ anchor root")));
                }
                for nf in &proof.nullifiers {
                    if self.ledger.spent_pq_nullifiers.contains(nf) {
                        return Err((
                            "400 Bad Request",
                            String::from("duplicate PQ nullifier already spent"),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns currently valid non-expired `BridgeTicket`s registered with this node.
    pub fn list_bridges(&self) -> BridgesResponse {
        BridgesResponse {
            bridges: self.bridge_dir.active_tickets_snapshot(current_unix_secs()),
        }
    }

    /// Verifies and registers a signed `BridgeTicket`, enforcing per-IP announcement rate limits
    /// and a per-IP active-bridge cap (`MAX_BRIDGES_PER_IP`).
    pub fn announce_bridge_with_limit(
        &mut self,
        requester_key: &str,
        ticket: BridgeTicket,
    ) -> Result<BridgeAnnounceResponse, (&'static str, String)> {
        self.bridge_limiter
            .check_and_record(requester_key)
            .map_err(|wait| {
                (
                    "429 Too Many Requests",
                    format!("bridge announcement rate limit exceeded; retry in {wait}s"),
                )
            })?;
        let now_secs = current_unix_secs();
        let active_now = self.bridge_dir.active_tickets_snapshot(now_secs);
        let active_pks: HashSet<[u8; 32]> = active_now.iter().map(|t| t.bridge_pubkey).collect();
        self.bridge_owners.retain(|pk, _| active_pks.contains(pk));

        let ticket_pk = ticket.bridge_pubkey;
        if let Some(existing_owner) = self.bridge_owners.get(&ticket_pk) {
            if existing_owner != requester_key {
                let ip_count = self
                    .bridge_owners
                    .values()
                    .filter(|owner| owner.as_str() == requester_key)
                    .count();
                if ip_count >= MAX_BRIDGES_PER_IP {
                    return Err((
                        "429 Too Many Requests",
                        format!(
                            "per-IP active bridge limit ({MAX_BRIDGES_PER_IP}) reached for {requester_key}"
                        ),
                    ));
                }
            }
        } else {
            let ip_count = self
                .bridge_owners
                .values()
                .filter(|owner| owner.as_str() == requester_key)
                .count();
            if ip_count >= MAX_BRIDGES_PER_IP {
                return Err((
                    "429 Too Many Requests",
                    format!(
                        "per-IP active bridge limit ({MAX_BRIDGES_PER_IP}) reached for {requester_key}"
                    ),
                ));
            }
        }
        let active_bridges = self
            .bridge_dir
            .announce(ticket, now_secs)
            .map_err(|e| ("400 Bad Request", format!("bridge ticket rejected: {e}")))?;
        self.bridge_owners
            .insert(ticket_pk, requester_key.to_owned());
        Ok(BridgeAnnounceResponse {
            accepted: true,
            active_bridges,
        })
    }

    fn active_validator_burn_at(&self, idx: usize) -> Option<[u8; 32]> {
        if self.dag.pq_only_mode {
            self.pq_genesis_committee
                .get(idx)
                .map(|m| m.burn_commitment)
        } else {
            self.validators.get(idx).map(|v| v.burn_commitment)
        }
    }

    pub(crate) fn active_validator_indices(&self) -> Vec<usize> {
        let count = if self.dag.pq_only_mode {
            self.pq_genesis_committee.len()
        } else {
            self.validators.len()
        };
        (0..count)
            .filter_map(|idx| {
                let burn = self.active_validator_burn_at(idx)?;
                let is_slashed = self
                    .ledger
                    .stakes
                    .iter()
                    .any(|s| s.burn_commitment == burn && s.slashed);
                if is_slashed {
                    return None;
                }
                if let Some(bond) = self.validator_bond_for_burn(&burn) {
                    if bond.slashed
                        || bond.unbonding_unlock_epoch.is_some()
                        || bond.total_self_bond_motes().unwrap_or(0) < MIN_VALIDATOR_SELF_BOND_MOTES
                    {
                        return None;
                    }
                }
                Some(idx)
            })
            .collect()
    }

    fn local_signer_indices(&self) -> Vec<usize> {
        let active = self.active_validator_indices();
        match &self.validator_slots {
            Some(slots) => active.into_iter().filter(|i| slots.contains(i)).collect(),
            None => active,
        }
    }

    fn is_header_locally_available(&self, hdr: &DagHeader) -> bool {
        if hdr.tx_batch_root == empty_batch_root(hdr.epoch, hdr.round)
            || self.executed_headers.contains(&hdr.digest())
        {
            return true;
        }
        let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) else {
            return false;
        };
        digests.iter().all(|d| {
            self.applied_tx_digests.contains(d)
                || self.discarded_tx_digests.contains(d)
                || self.pending_verified_txs.contains_key(d)
        })
    }

    fn round_parent_digests(&self, round: u64) -> Vec<[u8; 32]> {
        self.dag
            .canonical_headers()
            .filter_map(|((r, _), h)| {
                (r == round && self.is_header_locally_available(h)).then_some(h.digest())
            })
            .collect()
    }

    /// Returns headers for recent rounds that still lack full committee observations or full
    /// checkpoint attestation convergence, preserving causal parent ordering without letting old
    /// gaps starve the active frontier rounds.
    pub fn uncertified_local_headers(&self) -> Vec<DagHeader> {
        const MAX_CATCHUP_ROUND_LOOKBACK: u64 = 16;
        const QUORUM_PENDING_FRONTIER_ROUNDS: u64 = 8;
        const MAX_REBROADCAST_HEADERS: usize = 48;
        if self.validator_slots.as_ref().is_none_or(Vec::is_empty) || self.next_round == 0 {
            return Vec::new();
        }
        let committee_len = self.dag.committee.len();
        let frontier_floor = self.dag.checkpoint_frontier_round();
        let start = self
            .next_round
            .saturating_sub(MAX_CATCHUP_ROUND_LOOKBACK)
            .max(frontier_floor);
        let tail_start = self.next_round.saturating_sub(2).max(frontier_floor);
        let (att_cnt, _) = self.checkpoint_quorum_progress();
        let quorum_pending = committee_len > 0 && att_cnt < committee_len;
        let frontier_start = if quorum_pending {
            self.next_round
                .saturating_sub(QUORUM_PENDING_FRONTIER_ROUNDS)
                .max(frontier_floor)
        } else {
            tail_start
        };
        let earliest_incomplete = (start..self.next_round)
            .find(|&r| self.dag.headers.keys().filter(|(hr, _)| *hr == r).count() < committee_len);
        if earliest_incomplete.is_some() || quorum_pending {
            let catchup_start = earliest_incomplete.map_or(frontier_start, |g| {
                g.saturating_sub(1).max(frontier_floor).min(frontier_start)
            });
            let mut candidates = Vec::new();
            for r in catchup_start..self.next_round {
                let round_count = self.dag.headers.keys().filter(|(hr, _)| *hr == r).count();
                if r == catchup_start || round_count < committee_len || r >= frontier_start {
                    let mut round_hdrs: Vec<([u8; 32], DagHeader)> = self
                        .dag
                        .canonical_headers()
                        .filter_map(|((hr, author), hdr)| {
                            (hr == r).then_some((author, hdr.clone()))
                        })
                        .collect();
                    round_hdrs.sort_by_key(|(author, _)| *author);
                    for (_, hdr) in round_hdrs {
                        candidates.push(hdr);
                    }
                }
            }
            if candidates.len() > MAX_REBROADCAST_HEADERS {
                let drop_n = candidates.len() - MAX_REBROADCAST_HEADERS;
                candidates.drain(..drop_n);
            }
            return candidates;
        }
        let mut out = Vec::new();
        let local_burn: HashSet<[u8; 32]> = self
            .local_signer_indices()
            .into_iter()
            .filter_map(|i| self.active_validator_burn_at(i))
            .collect();
        for r in tail_start..self.next_round {
            for ((hr, author), hdr) in self.dag.canonical_headers() {
                if hr == r && local_burn.contains(&author) {
                    out.push(hdr.clone());
                }
            }
        }
        out
    }

    fn record_bounded_digest(
        order: &mut VecDeque<[u8; 32]>,
        set: &mut HashSet<[u8; 32]>,
        cap: usize,
        digest: [u8; 32],
    ) {
        if set.insert(digest) {
            while order.len() >= cap {
                if let Some(oldest) = order.pop_front() {
                    set.remove(&oldest);
                } else {
                    break;
                }
            }
            order.push_back(digest);
        }
    }

    fn active_referenced_batch_roots(&self) -> HashSet<[u8; 32]> {
        self.dag
            .all_headers()
            .filter(|hdr| {
                !self.executed_headers.contains(&hdr.digest())
                    && hdr.tx_batch_root != empty_batch_root(hdr.epoch, hdr.round)
            })
            .map(|hdr| hdr.tx_batch_root)
            .collect()
    }

    fn active_referenced_tx_digests(&self) -> HashSet<[u8; 32]> {
        let mut out = HashSet::new();
        for root in self.active_referenced_batch_roots() {
            if let Some(digests) = self.batch_manifests.get(&root) {
                for d in digests {
                    out.insert(*d);
                }
            }
        }
        out
    }

    fn insert_bounded_entry_protected<V>(
        order: &mut VecDeque<[u8; 32]>,
        map: &mut HashMap<[u8; 32], V>,
        cap: usize,
        key: [u8; 32],
        value: V,
        protected: &HashSet<[u8; 32]>,
    ) {
        if !map.contains_key(&key) {
            let max_spins = order.len();
            let mut spins = 0usize;
            while map.len() >= cap {
                let Some(candidate) = order.pop_front() else {
                    break;
                };
                if !map.contains_key(&candidate) {
                    continue;
                }
                if protected.contains(&candidate) {
                    order.push_back(candidate);
                    if spins < max_spins {
                        spins += 1;
                    } else if !protected.contains(&key) {
                        return;
                    } else {
                        break;
                    }
                } else {
                    map.remove(&candidate);
                }
            }
            if order.len() >= cap.saturating_mul(2) {
                order.retain(|k| map.contains_key(k));
            }
            order.push_back(key);
        }
        map.insert(key, value);
    }

    fn record_discarded_digest(&mut self, digest: [u8; 32]) {
        self.pending_verified_txs.remove(&digest);
        self.mempool_set.remove(&digest);
        Self::record_bounded_digest(
            &mut self.discarded_tx_order,
            &mut self.discarded_tx_digests,
            MAX_APPLIED_TX_DIGESTS,
            digest,
        );
    }

    fn store_pending_tx(&mut self, digest: [u8; 32], vtx: VerifiedCryptoTx) {
        if self.applied_tx_digests.contains(&digest) || self.discarded_tx_digests.contains(&digest)
        {
            return;
        }
        let protected = self.active_referenced_tx_digests();
        Self::insert_bounded_entry_protected(
            &mut self.pending_tx_order,
            &mut self.pending_verified_txs,
            MAX_PENDING_TXS,
            digest,
            vtx,
            &protected,
        );
    }

    fn store_batch_manifest(&mut self, batch_root: [u8; 32], tx_digests: Vec<[u8; 32]>) {
        if tx_digests.is_empty()
            || tx_digests.len() > MAX_BATCH_TX_DIGESTS
            || compute_batch_root(&tx_digests) != batch_root
        {
            return;
        }
        let protected = self.active_referenced_batch_roots();
        Self::insert_bounded_entry_protected(
            &mut self.batch_manifest_order,
            &mut self.batch_manifests,
            MAX_BATCH_MANIFESTS,
            batch_root,
            tx_digests,
            &protected,
        );
    }

    fn enqueue_mempool_digest(&mut self, digest: [u8; 32]) {
        if self.applied_tx_digests.contains(&digest)
            || self.discarded_tx_digests.contains(&digest)
            || !self.pending_verified_txs.contains_key(&digest)
        {
            return;
        }
        if self.mempool_set.insert(digest) {
            while self.mempool_digests.len() >= MAX_PENDING_TXS {
                if let Some(oldest) = self.mempool_digests.pop_front() {
                    self.mempool_set.remove(&oldest);
                } else {
                    break;
                }
            }
            self.mempool_digests.push_back(digest);
        }
    }

    fn peek_mempool_batch(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(MAX_BATCH_TX_DIGESTS);
        for d in &self.mempool_digests {
            if self.applied_tx_digests.contains(d)
                || self.discarded_tx_digests.contains(d)
                || !self.pending_verified_txs.contains_key(d)
            {
                continue;
            }
            out.push(*d);
            if out.len() >= MAX_BATCH_TX_DIGESTS {
                break;
            }
        }
        out
    }

    fn remove_mempool_digests(&mut self, digests: &[[u8; 32]]) {
        let mut removed = false;
        for d in digests {
            if self.mempool_set.remove(d) {
                removed = true;
            }
        }
        if removed {
            self.mempool_digests
                .retain(|d| self.mempool_set.contains(d));
        }
    }

    /// Registers verified remote `(batch_root, tx_digests)` manifests and attempts causal execution.
    pub fn apply_remote_manifests(&mut self, manifests: Vec<BatchManifestEntry>) -> usize {
        let mut stored = 0usize;
        for (batch_root, tx_digests) in manifests {
            if tx_digests.is_empty()
                || tx_digests.len() > MAX_BATCH_TX_DIGESTS
                || compute_batch_root(&tx_digests) != batch_root
            {
                continue;
            }
            if !self.batch_manifests.contains_key(&batch_root) {
                stored += 1;
            }
            self.store_batch_manifest(batch_root, tx_digests);
        }
        if stored > 0 {
            let _ = self.execute_committed_anchors_and_checkpoint();
            if self.validator_slots.is_some()
                && !self.is_epoch_sealed()
                && self.has_unapplied_local_work()
            {
                let target = self.next_wave_cert_round(self.next_round);
                self.confirm_until_round = self.confirm_until_round.max(target);
            }
        }
        stored
    }

    fn next_wave_cert_round(&self, round: u64) -> u64 {
        let cap = self.epoch_rounds.saturating_sub(1);
        ((round / veylith_consensus::WAVE_ROUNDS) + 1)
            .saturating_mul(veylith_consensus::WAVE_ROUNDS)
            .saturating_add(2)
            .min(cap)
    }

    fn has_unapplied_local_work(&self) -> bool {
        if !self.mempool_digests.is_empty() {
            return true;
        }
        self.dag.canonical_headers().any(|(_, h)| {
            h.tx_batch_root != empty_batch_root(h.epoch, h.round)
                && !self.executed_headers.contains(&h.digest())
                && !self.is_burn_slashed_locally(&h.author_burn_commitment)
                && self.is_header_locally_available(h)
                && self
                    .batch_manifests
                    .get(&h.tx_batch_root)
                    .is_some_and(|ds| {
                        ds.iter().any(|d| {
                            !self.applied_tx_digests.contains(d)
                                && !self.discarded_tx_digests.contains(d)
                        })
                    })
        })
    }

    fn execute_committed_anchors_and_checkpoint(&mut self) -> Result<usize, String> {
        let anchors_before = self.executed_anchor_count;
        let total = self.execute_committed_anchors()?;
        if self.executed_anchor_count > anchors_before {
            self.persist_consensus_checkpoint()?;
        }
        Ok(total)
    }

    fn persist_consensus_checkpoint(&self) -> Result<(), String> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let mut dag_headers: Vec<DagHeader> =
            self.dag.headers_by_digest.values().cloned().collect();
        dag_headers.sort_by_key(|h| (h.round, h.author_burn_commitment, h.digest()));
        let executed_headers: Vec<[u8; 32]> = self.executed_headers.iter().copied().collect();
        let executed_anchor_rounds: Vec<u64> =
            self.executed_anchor_rounds.iter().copied().collect();
        let batch_manifests: Vec<BatchManifestEntry> = self
            .batch_manifest_order
            .iter()
            .filter_map(|r| self.batch_manifests.get(r).map(|d| (*r, d.clone())))
            .collect();
        let pending_txs: Vec<VeyTx> = self
            .pending_tx_order
            .iter()
            .filter_map(|d| self.pending_verified_txs.get(d).map(|v| v.tx().clone()))
            .collect();
        let mempool_digests: Vec<[u8; 32]> = self.mempool_digests.iter().copied().collect();
        let applied_tx_digests: Vec<[u8; 32]> = self.applied_tx_order.iter().copied().collect();
        let discarded_tx_digests: Vec<[u8; 32]> = self.discarded_tx_order.iter().copied().collect();
        let tx_log: Vec<FinalizedTxRecord> = self.tx_log.iter().cloned().collect();
        let tx_by_digest: Vec<([u8; 32], FinalizedTxRecord)> = self
            .tx_by_digest_order
            .iter()
            .filter_map(|d| self.tx_by_digest.get(d).map(|r| (*d, r.clone())))
            .collect();
        let transparent_history: Vec<([u8; 32], Vec<TransparentTxRecord>)> = self
            .transparent_history
            .iter()
            .map(|(pk, q)| (*pk, q.iter().cloned().collect()))
            .collect();
        let state = PersistedConsensusState {
            version: PERSISTED_CONSENSUS_VERSION,
            epoch: self.epoch,
            epoch_rounds: self.epoch_rounds,
            next_round: self.next_round,
            confirm_until_round: self.confirm_until_round,
            frontier_start_round: self.dag.checkpoint_frontier_round(),
            dag_headers,
            executed_headers,
            executed_anchor_count: self.executed_anchor_rounds.len(),
            executed_anchor_rounds,
            checkpoint_prior_participation: self
                .checkpoint_prior_participation
                .iter()
                .map(|(&k, &v)| (k, v))
                .collect(),
            batch_manifests,
            pending_txs,
            mempool_digests,
            applied_tx_digests,
            discarded_tx_digests,
            tx_log,
            tx_by_digest,
            transparent_history,
            round_log: self.round_log.clone(),
            faucet_next_nonce: self.faucet_next_nonce,
            last_wave_cert: self.last_wave_cert.clone(),
        };
        let bytes = serde_json::to_vec(&state)
            .map_err(|e| format!("failed serializing consensus state: {e}"))?;
        store
            .save_consensus_state(&bytes)
            .map_err(|e| format!("failed persisting consensus state: {e}"))
    }

    /// Returns bounded unexecuted (or recent incomplete-round catch-up) manifests and transactions
    /// for periodic P2P rebroadcast so temporarily offline validators can replay missed waves.
    pub fn uncommitted_manifests_and_txs(&self) -> (Vec<BatchManifestEntry>, Vec<VeyTx>) {
        const REBROADCAST_CAP: usize = 64;
        const MAX_CATCHUP_ROUND_LOOKBACK: u64 = 16;
        let committee_len = self.dag.committee.len();
        let catchup_start = self.next_round.saturating_sub(MAX_CATCHUP_ROUND_LOOKBACK);
        let mut manifests = Vec::new();
        let mut txs = Vec::new();
        let mut seen_roots = HashSet::new();
        let mut seen_txs = HashSet::new();

        for (_, hdr) in self.dag.canonical_headers() {
            if hdr.tx_batch_root == empty_batch_root(hdr.epoch, hdr.round) {
                continue;
            }
            let executed = self.executed_headers.contains(&hdr.digest());
            if executed {
                if hdr.round < catchup_start {
                    continue;
                }
                let round_count = self
                    .dag
                    .headers
                    .keys()
                    .filter(|(hr, _)| *hr == hdr.round)
                    .count();
                if round_count >= committee_len {
                    continue;
                }
            }
            if let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) {
                if seen_roots.insert(hdr.tx_batch_root) && manifests.len() < REBROADCAST_CAP {
                    manifests.push((hdr.tx_batch_root, digests.clone()));
                }
                for d in digests {
                    if txs.len() >= REBROADCAST_CAP {
                        break;
                    }
                    if seen_txs.insert(*d) {
                        if let Some(vtx) = self.pending_verified_txs.get(d) {
                            txs.push(vtx.tx().clone());
                        } else if let Some(tx) = self.recent_applied_txs.get(d) {
                            txs.push(tx.clone());
                        }
                    }
                }
            }
        }
        (manifests, txs)
    }

    fn build_wave_transition_row(
        tx_digest: [u8; 32],
        tx: &VeyTx,
    ) -> Result<BatchTransitionRow, String> {
        let nullifier_hash = match tx {
            VeyTx::Shielded { inputs, .. } if inputs.len() == 1 => inputs[0].nullifier,
            VeyTx::Shielded { inputs, .. } => {
                let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + inputs.len());
                refs.push(&tx_digest);
                for sp in inputs {
                    refs.push(&sp.nullifier);
                }
                hash32(b"veylith.wave.nf.v1", &refs)
            }
            VeyTx::Mixed {
                shielded_inputs, ..
            } if shielded_inputs.len() == 1 => shielded_inputs[0].nullifier,
            VeyTx::Mixed {
                shielded_inputs, ..
            } if !shielded_inputs.is_empty() => {
                let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + shielded_inputs.len());
                refs.push(&tx_digest);
                for sp in shielded_inputs {
                    refs.push(&sp.nullifier);
                }
                hash32(b"veylith.wave.nf.v1", &refs)
            }
            VeyTx::RingShielded { inputs, .. } | VeyTx::Unshield { inputs, .. }
                if inputs.len() == 1 =>
            {
                inputs[0].nullifier
            }
            VeyTx::RingShielded { inputs, .. } | VeyTx::Unshield { inputs, .. } => {
                let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + inputs.len());
                refs.push(&tx_digest);
                for sp in inputs {
                    refs.push(&sp.nullifier);
                }
                hash32(b"veylith.wave.nf.v1", &refs)
            }
            VeyTx::Transparent { .. }
            | VeyTx::Shield { .. }
            | VeyTx::Mixed { .. }
            | VeyTx::Slash { .. }
            | VeyTx::PqTransparent { .. }
            | VeyTx::PqShield { .. }
            | VeyTx::PqShielded { .. }
            | VeyTx::PqUnshield { .. }
            | VeyTx::PqSlash { .. }
            | VeyTx::RegisterPqAddress { .. } => hash32(b"veylith.wave.tx_nf.v1", &[&tx_digest]),
        };

        let shielded_outputs: &[ShieldedOutput] = match tx {
            VeyTx::Shielded { outputs, .. }
            | VeyTx::RingShielded { outputs, .. }
            | VeyTx::Shield { outputs, .. } => outputs.as_slice(),
            VeyTx::Mixed {
                shielded_outputs, ..
            } => shielded_outputs.as_slice(),
            VeyTx::Unshield {
                shielded_change, ..
            } => shielded_change.as_slice(),
            VeyTx::Transparent { .. }
            | VeyTx::Slash { .. }
            | VeyTx::PqTransparent { .. }
            | VeyTx::PqShield { .. }
            | VeyTx::PqShielded { .. }
            | VeyTx::PqUnshield { .. }
            | VeyTx::PqSlash { .. }
            | VeyTx::RegisterPqAddress { .. } => &[],
        };
        let output_commitment = if shielded_outputs.len() == 1 {
            shielded_outputs[0].commitment_hash
        } else if !shielded_outputs.is_empty() {
            let mut refs: Vec<&[u8]> = Vec::with_capacity(1 + shielded_outputs.len());
            refs.push(&tx_digest);
            for out in shielded_outputs {
                refs.push(&out.commitment_hash);
            }
            hash32(b"veylith.wave.cm.v1", &refs)
        } else {
            hash32(b"veylith.wave.tx_cm.v1", &[&tx_digest])
        };

        let (out_motes, fee_motes) = match tx {
            VeyTx::Shielded { fee_motes, .. }
            | VeyTx::RingShielded { fee_motes, .. }
            | VeyTx::PqShielded { fee_motes, .. }
            | VeyTx::RegisterPqAddress { fee_motes, .. } => (0u64, *fee_motes),
            VeyTx::Transparent {
                outputs, fee_motes, ..
            }
            | VeyTx::PqTransparent {
                outputs, fee_motes, ..
            } => {
                let mut sum = 0u64;
                for o in outputs {
                    sum = sum
                        .checked_add(o.amount_motes)
                        .ok_or_else(|| String::from("wave cert transparent out_motes overflow"))?;
                }
                (sum, *fee_motes)
            }
            VeyTx::Shield {
                transparent_in_motes,
                fee_motes,
                ..
            }
            | VeyTx::PqShield {
                transparent_in_motes,
                fee_motes,
                ..
            } => (
                transparent_in_motes
                    .checked_sub(*fee_motes)
                    .ok_or_else(|| String::from("wave cert shield underflow"))?,
                *fee_motes,
            ),
            VeyTx::Unshield {
                transparent_outputs,
                fee_motes,
                ..
            }
            | VeyTx::PqUnshield {
                transparent_outputs,
                fee_motes,
                ..
            } => {
                let mut sum = 0u64;
                for o in transparent_outputs {
                    sum = sum
                        .checked_add(o.amount_motes)
                        .ok_or_else(|| String::from("wave cert unshield out_motes overflow"))?;
                }
                (sum, *fee_motes)
            }
            VeyTx::Mixed {
                transparent_in_motes,
                transparent_out_motes,
                fee_motes,
                ..
            } => {
                let out = if *transparent_in_motes > 0 {
                    transparent_in_motes.saturating_sub(*fee_motes)
                } else {
                    *transparent_out_motes
                };
                (out, *fee_motes)
            }
            VeyTx::Slash { .. } | VeyTx::PqSlash { .. } => (0u64, 0u64),
        };

        if out_motes >= MAX_OUT_MOTES {
            return Err(format!(
                "wave cert out_motes {out_motes} exceeds MAX_OUT_MOTES ({MAX_OUT_MOTES})"
            ));
        }
        if fee_motes >= MAX_FEE_MOTES {
            return Err(format!(
                "wave cert fee_motes {fee_motes} exceeds MAX_FEE_MOTES ({MAX_FEE_MOTES})"
            ));
        }
        let in_motes = out_motes
            .checked_add(fee_motes)
            .ok_or_else(|| String::from("wave cert in_motes overflow"))?;
        Ok(BatchTransitionRow {
            in_motes,
            out_motes,
            fee_motes,
            nullifier_hash,
            output_commitment,
        })
    }

    pub(crate) fn execute_committed_anchors(&mut self) -> Result<usize, String> {
        let seal_min = self.epoch_seal_min_round();
        if self.validator_slots.is_some()
            && self.executed_anchor_rounds.iter().any(|&r| r >= seal_min)
        {
            return Ok(0);
        }
        let mut executed_tx_total = 0usize;
        let anchors = self.dag.committed_anchors.clone();
        for anchor in anchors {
            if self.executed_anchor_rounds.contains(&anchor.round) {
                continue;
            }
            let history = self.dag.ordered_causal_history(anchor.digest);
            let mut pending_hdrs = Vec::with_capacity(history.len());
            for hdr_digest in history {
                if self.executed_headers.contains(&hdr_digest) {
                    continue;
                }
                if let Some(hdr) = self.dag.headers_by_digest.get(&hdr_digest) {
                    pending_hdrs.push(hdr.clone());
                }
            }

            // Availability check across all unexecuted headers in this anchor wave before mutating ledger.
            for hdr in &pending_hdrs {
                if hdr.tx_batch_root == empty_batch_root(hdr.epoch, hdr.round) {
                    continue;
                }
                let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) else {
                    return Ok(executed_tx_total);
                };
                for tx_d in digests {
                    if !self.applied_tx_digests.contains(tx_d)
                        && !self.discarded_tx_digests.contains(tx_d)
                        && !self.pending_verified_txs.contains_key(tx_d)
                    {
                        return Ok(executed_tx_total);
                    }
                }
            }

            // Stage all wave mutations onto a cloned LedgerState so a proving or persistence
            // failure leaves in-memory ledger and consensus state strictly unchanged.
            let mut staged_ledger = self.ledger.clone();
            let burned_before = staged_ledger.burned_fees_motes;
            let tips_before = staged_ledger.validator_tips_motes;
            let mut wave_applied_txs = Vec::new();
            let mut wave_applied_digests = Vec::new();
            let mut wave_discarded_digests = Vec::new();
            let mut wave_removed_pending = Vec::new();
            let mut wave_cert_rows = Vec::new();
            let mut wave_applied_fees = 0u64;
            let mut wave_executed_hdrs = Vec::with_capacity(pending_hdrs.len());
            let mut saw_slash = false;
            let mut active_val_count = self.active_validator_indices().len();
            for hdr in &pending_hdrs {
                let hdr_digest = hdr.digest();
                if hdr.tx_batch_root != empty_batch_root(hdr.epoch, hdr.round) {
                    let digests = self
                        .batch_manifests
                        .get(&hdr.tx_batch_root)
                        .cloned()
                        .unwrap_or_default();
                    for tx_d in digests {
                        if self.applied_tx_digests.contains(&tx_d)
                            || self.discarded_tx_digests.contains(&tx_d)
                            || wave_applied_digests.contains(&tx_d)
                            || wave_discarded_digests.contains(&tx_d)
                        {
                            wave_removed_pending.push(tx_d);
                            continue;
                        }
                        let Some(vtx) = self.pending_verified_txs.get(&tx_d) else {
                            continue;
                        };
                        wave_removed_pending.push(tx_d);
                        let is_slash =
                            matches!(vtx.tx(), VeyTx::Slash { .. } | VeyTx::PqSlash { .. });
                        let slash_blocked = is_slash && active_val_count <= 1;
                        let Ok(row) = Self::build_wave_transition_row(tx_d, vtx.tx()) else {
                            wave_discarded_digests.push(tx_d);
                            continue;
                        };
                        let next_wave_fees = wave_applied_fees.checked_add(row.fee_motes);
                        let bounds_ok = wave_cert_rows.len() < MAX_BATCH_TRANSITIONS
                            && next_wave_fees.is_some_and(|fees| {
                                staged_ledger
                                    .shielded_pool_motes
                                    .checked_add(fees)
                                    .is_some_and(|p| p < MAX_OUT_MOTES)
                                    && burned_before
                                        .checked_add(tips_before)
                                        .and_then(|b| b.checked_add(fees))
                                        .is_some_and(|f| f < MAX_OUT_MOTES)
                            });
                        if !bounds_ok
                            || !self.allow_external_gossip_tx(vtx.tx())
                            || slash_blocked
                            || staged_ledger.validate_tx_fee(vtx.tx()).is_err()
                            || staged_ledger.apply_verified_tx(vtx).is_err()
                        {
                            wave_discarded_digests.push(tx_d);
                            continue;
                        }
                        if is_slash {
                            saw_slash = true;
                            active_val_count = active_val_count.saturating_sub(1);
                        }
                        wave_applied_fees = wave_applied_fees.saturating_add(row.fee_motes);
                        wave_cert_rows.push(row);
                        wave_applied_digests.push(tx_d);
                        wave_applied_txs.push(vtx.tx().clone());
                    }
                }
                wave_executed_hdrs.push((hdr_digest, hdr.author_burn_commitment, hdr.round));
            }

            let next_wave_cert = if !wave_applied_txs.is_empty() {
                staged_ledger
                    .fee_market
                    .update_after_block(wave_applied_txs.len());
                let burned_fees_delta = staged_ledger
                    .burned_fees_motes
                    .checked_sub(burned_before)
                    .ok_or_else(|| String::from("wave burned fees delta underflow"))?;
                let tips_delta = staged_ledger
                    .validator_tips_motes
                    .checked_sub(tips_before)
                    .ok_or_else(|| String::from("wave validator tips delta underflow"))?;
                let wave_total_fees = burned_fees_delta
                    .checked_add(tips_delta)
                    .ok_or_else(|| String::from("wave total fees overflow"))?;
                let row_fee_sum = wave_cert_rows.iter().try_fold(0u64, |acc, r| {
                    acc.checked_add(r.fee_motes)
                        .ok_or_else(|| String::from("wave cert fee sum overflow"))
                })?;
                if row_fee_sum != wave_total_fees {
                    return Err(format!(
                        "wave cert fee accounting mismatch: rows={row_fee_sum}, ledger_delta={wave_total_fees}"
                    ));
                }
                let init_pool = staged_ledger
                    .shielded_pool_motes
                    .checked_add(wave_total_fees)
                    .ok_or_else(|| String::from("wave cert init_pool overflow"))?;
                if init_pool >= MAX_OUT_MOTES {
                    return Err(format!(
                        "wave cert init_pool {init_pool} exceeds MAX_OUT_MOTES ({MAX_OUT_MOTES})"
                    ));
                }
                let init_burned = burned_before
                    .checked_add(tips_before)
                    .ok_or_else(|| String::from("wave cert init_burned overflow"))?;
                let final_burned_check = init_burned
                    .checked_add(wave_total_fees)
                    .ok_or_else(|| String::from("wave cert final_burned overflow"))?;
                if final_burned_check >= MAX_OUT_MOTES {
                    return Err(format!(
                        "wave cert final_burned {final_burned_check} exceeds MAX_OUT_MOTES ({MAX_OUT_MOTES})"
                    ));
                }
                let init_digest = self
                    .last_wave_cert
                    .as_ref()
                    .map(|c| c.final_digest)
                    .unwrap_or([0; 4]);
                let proof = prove_batch(&wave_cert_rows, init_pool, init_burned, init_digest)
                    .map_err(|e| format!("wave STARK proving failed: {e}"))?;
                verify_batch(&proof)
                    .map_err(|e| format!("wave STARK self-verification failed: {e}"))?;
                let proof_digest =
                    encode_hex(&hash32(b"veylith.wave.stark.v1", &[&proof.proof_json]));
                if let Some(s) = &self.store {
                    s.persist_batch(&staged_ledger, &wave_applied_txs)
                        .map_err(|e| format!("failed persisting DAG anchor batch: {e}"))?;
                }
                Some(WaveCertSummary {
                    committed_round: anchor.round,
                    tx_count: wave_applied_txs.len(),
                    soundness_bits: CONJECTURED_SOUNDNESS_BITS,
                    final_acc1: proof.public_inputs.final_digest[0],
                    final_acc2: proof.public_inputs.final_digest[1],
                    final_digest: proof.public_inputs.final_digest,
                    proof_bytes: proof.proof_bytes_len(),
                    proof_digest,
                    verified: true,
                })
            } else {
                staged_ledger.fee_market.update_after_block(0);
                if let Some(s) = &self.store {
                    s.persist_batch(&staged_ledger, &[])
                        .map_err(|e| format!("failed persisting empty-wave fee update: {e}"))?;
                }
                None
            };

            // Atomic commit to in-memory state after proving and durable persistence succeed.
            self.ledger = staged_ledger;
            if let Some(cert) = next_wave_cert {
                self.last_wave_cert = Some(cert);
            }
            let mut mempool_touched = false;
            for tx_d in wave_removed_pending {
                self.pending_verified_txs.remove(&tx_d);
                if self.mempool_set.remove(&tx_d) {
                    mempool_touched = true;
                }
            }
            if mempool_touched {
                self.mempool_digests
                    .retain(|d| self.mempool_set.contains(d));
            }
            for tx_d in wave_discarded_digests {
                self.record_discarded_digest(tx_d);
            }
            for (tx_d, tx) in wave_applied_digests
                .into_iter()
                .zip(wave_applied_txs.iter())
            {
                let (kind, summary) = Self::summarize_tx(tx);
                self.record_applied_digest(tx_d);
                self.record_recent_applied_tx(tx_d, tx.clone());
                self.push_tx_log_with_digest(
                    tx_d,
                    FinalizedTxRecord {
                        kind,
                        epoch: self.epoch,
                        committed_round: anchor.round,
                        digest: encode_hex(&tx_d),
                        summary,
                    },
                    Some(tx),
                );
            }
            for (hdr_digest, author, round) in wave_executed_hdrs {
                self.executed_headers.insert(hdr_digest);
                if round < self.epoch_rounds {
                    self.executed_author_rounds
                        .entry(author)
                        .or_default()
                        .insert(round);
                }
            }
            if saw_slash {
                self.sync_p2p_committee_keys();
            }
            executed_tx_total = executed_tx_total.saturating_add(wave_applied_txs.len());
            self.executed_anchor_rounds.insert(anchor.round);
            self.executed_anchor_count = self.executed_anchor_rounds.len();
            self.checkpoint_cache = None;
            if self.validator_slots.is_some() && anchor.round >= seal_min {
                break;
            }
        }
        if self.validator_slots.is_some() && !self.pending_verified_txs.is_empty() {
            let recent_cutoff = self.next_round.saturating_sub(4);
            let mut active_recent_txs = HashSet::new();
            for hdr in self.dag.all_headers() {
                if hdr.round >= recent_cutoff
                    && !self.executed_headers.contains(&hdr.digest())
                    && hdr.tx_batch_root != empty_batch_root(hdr.epoch, hdr.round)
                {
                    if let Some(digests) = self.batch_manifests.get(&hdr.tx_batch_root) {
                        active_recent_txs.extend(digests.iter().copied());
                    }
                }
            }
            let orphan_digests: Vec<[u8; 32]> = self
                .pending_verified_txs
                .keys()
                .copied()
                .filter(|d| {
                    !self.applied_tx_digests.contains(d)
                        && !self.discarded_tx_digests.contains(d)
                        && !self.mempool_set.contains(d)
                        && !active_recent_txs.contains(d)
                })
                .collect();
            for d in orphan_digests {
                self.enqueue_mempool_digest(d);
            }
        }
        Ok(executed_tx_total)
    }

    fn rebuild_executed_author_rounds(&mut self) {
        self.executed_author_rounds.clear();
        for hdr in self.dag.all_headers() {
            if hdr.epoch == self.epoch
                && hdr.round < self.epoch_rounds
                && self.executed_headers.contains(&hdr.digest())
            {
                self.executed_author_rounds
                    .entry(hdr.author_burn_commitment)
                    .or_default()
                    .insert(hdr.round);
            }
        }
    }

    fn compute_epoch_participation(&self) -> Vec<([u8; 32], u64)> {
        let mut totals: BTreeMap<[u8; 32], u64> = self.checkpoint_prior_participation.clone();
        for (burn, rounds) in &self.executed_author_rounds {
            let entry = totals.entry(*burn).or_insert(0);
            *entry = entry
                .saturating_add(rounds.len() as u64)
                .min(self.epoch_rounds);
        }
        totals.into_iter().filter(|(_, count)| *count > 0).collect()
    }

    fn settle_completed_epoch_rewards(&mut self) -> Result<(), String> {
        if self.ledger.settled_reward_epochs.contains(&self.epoch) {
            return Ok(());
        }
        // Tally validator participation from cumulative committed causal history (including
        // attested pre-frontier counts carried across bounded checkpoint syncs) so nodes that
        // recovered mid-epoch compute bit-for-bit identical epoch reward payouts at rollover.
        let participation: Vec<ValidatorEpochParticipation> = self
            .compute_epoch_participation()
            .into_iter()
            .map(
                |(burn_commitment, participated_rounds)| ValidatorEpochParticipation {
                    burn_commitment,
                    participated_rounds,
                },
            )
            .collect();
        if participation.is_empty() {
            return Ok(());
        }
        self.ledger
            .settle_epoch_rewards(self.epoch, &participation)
            .map_err(|e| format!("epoch {} reward settlement failed: {e}", self.epoch))?;
        Ok(())
    }

    fn reset_epoch_dag_and_rotate(&mut self) -> Result<(), String> {
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| String::from("epoch counter overflow"))?;
        let mut committee = Vec::new();
        let mut next_schedules = Vec::with_capacity(self.validators.len());
        let mut pending_stakes: Vec<([u8; 32], [u8; 32], u64)> = Vec::new();
        let next_pq_mode = self.ledger.pq_only_mode && !self.pq_genesis_committee.is_empty();

        if next_pq_mode {
            let mut active_pq: HashSet<usize> = if self.ledger.validator_bonds.is_empty() {
                (0..self.pq_genesis_committee.len())
                    .filter(|&idx| {
                        let vid = self.pq_genesis_committee[idx].burn_commitment;
                        !self
                            .ledger
                            .stakes
                            .iter()
                            .any(|s| s.burn_commitment == vid && s.slashed)
                    })
                    .collect()
            } else {
                let known_pq_ids: HashSet<[u8; 32]> = self
                    .pq_genesis_committee
                    .iter()
                    .map(|m| m.burn_commitment)
                    .collect();
                let candidates: Vec<StakeCandidate> = self
                    .ledger
                    .validator_bonds
                    .values()
                    .filter(|b| known_pq_ids.contains(&b.burn_commitment))
                    .map(StakeCandidate::from)
                    .collect();
                let epoch_beacon = hash32(
                    b"veylith.node.epoch_beacon.v2",
                    &[&next_epoch.to_le_bytes(), &self.ledger.accumulator.root()],
                );
                let elected_ids: HashSet<[u8; 32]> = select_epoch_committee_pq_hash(
                    next_epoch,
                    &candidates,
                    epoch_beacon,
                    self.pq_genesis_committee.len(),
                )
                .into_iter()
                .filter_map(|vid| {
                    self.ledger
                        .validator_bonds
                        .get(&vid)
                        .map(|b| b.burn_commitment)
                })
                .collect();
                (0..self.pq_genesis_committee.len())
                    .filter(|&idx| {
                        let vid = self.pq_genesis_committee[idx].burn_commitment;
                        elected_ids.contains(&vid)
                            && !self
                                .ledger
                                .stakes
                                .iter()
                                .any(|s| s.burn_commitment == vid && s.slashed)
                    })
                    .collect()
            };
            if active_pq.is_empty() {
                active_pq = (0..self.pq_genesis_committee.len())
                    .filter(|&idx| {
                        let vid = self.pq_genesis_committee[idx].burn_commitment;
                        !self
                            .ledger
                            .stakes
                            .iter()
                            .any(|s| s.burn_commitment == vid && s.slashed)
                    })
                    .collect();
            }
            for (idx, member) in self.pq_genesis_committee.iter().enumerate() {
                if active_pq.contains(&idx) {
                    let vid = member.burn_commitment;
                    let pk_commit = member.epoch_slope_root;
                    let stake_motes = self
                        .validator_bond_for_burn(&vid)
                        .and_then(|b| b.total_self_bond_motes().ok())
                        .filter(|&m| m >= MIN_VALIDATOR_SELF_BOND_MOTES)
                        .unwrap_or(VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT);
                    pending_stakes.push((vid, pk_commit, stake_motes));
                    committee.push(*member);
                }
            }
            next_schedules.resize(self.validators.len(), None);
        } else {
            let mut active: HashSet<usize> = if self.ledger.validator_bonds.is_empty() {
                self.active_validator_indices().into_iter().collect()
            } else {
                let known_burns: HashSet<[u8; 32]> =
                    self.validators.iter().map(|v| v.burn_commitment).collect();
                let candidates: Vec<StakeCandidate> = self
                    .ledger
                    .validator_bonds
                    .values()
                    .filter(|b| known_burns.contains(&b.burn_commitment))
                    .map(StakeCandidate::from)
                    .collect();
                let epoch_beacon = hash32(
                    b"veylith.node.epoch_beacon.v1",
                    &[&next_epoch.to_le_bytes(), &self.ledger.accumulator.root()],
                );
                let elected_burns: HashSet<[u8; 32]> = select_epoch_committee_stake_weighted(
                    &candidates,
                    epoch_beacon,
                    self.validators.len(),
                )
                .into_iter()
                .filter_map(|vid| {
                    self.ledger
                        .validator_bonds
                        .get(&vid)
                        .map(|b| b.burn_commitment)
                })
                .collect();
                self.active_validator_indices()
                    .into_iter()
                    .filter(|idx| elected_burns.contains(&self.validators[*idx].burn_commitment))
                    .collect()
            };
            if active.is_empty() {
                active = self.active_validator_indices().into_iter().collect();
            }

            for (idx, v) in self.validators.iter().enumerate() {
                if active.contains(&idx) {
                    let sched = v
                        .prepare_epoch(next_epoch, self.epoch_rounds)
                        .ok_or_else(|| String::from("failed to prepare rollover epoch"))?;
                    let stake_motes = self
                        .validator_bond_for_burn(&v.burn_commitment)
                        .and_then(|b| b.total_self_bond_motes().ok())
                        .filter(|&m| m >= MIN_VALIDATOR_SELF_BOND_MOTES)
                        .unwrap_or(VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT);
                    pending_stakes.push((v.burn_commitment, sched.epoch_slope_root, stake_motes));
                    committee.push(EpochValidator {
                        burn_commitment: v.burn_commitment,
                        epoch_slope_root: sched.epoch_slope_root,
                    });
                    next_schedules.push(Some(sched));
                } else {
                    next_schedules.push(None);
                }
            }
        }

        // Validate DAG initialization and stake registration preconditions before mutating `self`.
        let mut next_dag = VeyDag::new(next_epoch, self.epoch_rounds, committee)
            .map_err(|e| format!("rollover dag init failed: {e}"))?;
        if next_pq_mode {
            next_dag.enable_pq_only_mode();
        }
        let mut staged_ledger = self.ledger.clone();
        for &(burn, slope_root, stake_motes) in &pending_stakes {
            staged_ledger
                .register_stake(next_epoch, self.epoch_rounds, burn, slope_root, stake_motes)
                .map_err(|e| format!("rollover stake registration failed: {e}"))?;
        }
        let reloaded_signed_rounds = if let Some(s) = &self.store {
            let loaded = s.load_signed_rounds(next_epoch).map_err(|e| {
                format!("failed loading anti-equivocation WAL for rollover epoch: {e}")
            })?;
            let mut map = HashMap::with_capacity(loaded.len());
            for (round, author, digest) in loaded {
                map.insert((next_epoch, round, author), digest);
            }
            map
        } else {
            HashMap::new()
        };

        // Atomic commit of the validated rollover state.
        self.ledger = staged_ledger;
        self.epoch = next_epoch;
        self.next_round = 0;
        self.confirm_until_round = 0;
        self.round_wait_started = None;
        self.pending_remote_headers.clear();
        self.executed_headers.clear();
        self.executed_anchor_rounds.clear();
        self.executed_anchor_count = 0;
        self.checkpoint_prior_participation.clear();
        self.executed_author_rounds.clear();
        self.signed_rounds = reloaded_signed_rounds;
        self.checkpoint_cache = None;
        self.remote_checkpoint_attestations.clear();
        self.remote_checkpoint_rounds.clear();
        self.remote_checkpoint_order.clear();
        self.last_signed_checkpoint = None;
        self.schedules = next_schedules;
        self.dag = next_dag;
        let buffered_next = std::mem::take(&mut self.pending_next_epoch_headers);
        for hdr in buffered_next {
            if hdr.epoch == self.epoch {
                Self::push_bounded_pending_header(&mut self.pending_remote_headers, hdr);
            }
        }
        // If pending mempool txs (including end-of-epoch Slash proofs) survived rollover,
        // arm confirm_until_round so wave 0 of the new epoch proposes and commits them.
        if !self.mempool_digests.is_empty() {
            let cap = self.epoch_rounds.saturating_sub(1);
            self.confirm_until_round = self.confirm_until_round.max(4.min(cap));
        }
        if let Some(ref p2p) = self.p2p {
            p2p.set_epoch(self.epoch);
            if self.ledger.pq_only_mode {
                p2p.enable_pq_only_mode();
            }
        }
        self.sync_p2p_committee_keys();
        Ok(())
    }

    fn push_bounded_pending_header(buf: &mut VecDeque<DagHeader>, hdr: DagHeader) {
        let digest = hdr.digest();
        if buf.iter().any(|h| h.digest() == digest) {
            return;
        }
        let author_count = buf
            .iter()
            .filter(|h| h.author_burn_commitment == hdr.author_burn_commitment)
            .count();
        if author_count >= MAX_PENDING_REMOTE_HEADERS_PER_AUTHOR {
            return;
        }
        if buf.len() >= MAX_PENDING_REMOTE_HEADERS {
            buf.pop_front();
        }
        buf.push_back(hdr);
    }

    /// Deterministic minimum wave anchor round that seals the current epoch in multi-operator mode.
    ///
    /// Leaves at least `f + 1` trailing wave anchors before `epoch_rounds` so at least one honest
    /// leader is guaranteed to commit a sealing anchor under `f < n / 3` Byzantine faults, and all
    /// honest validators agree on the exact same sealing anchor prefix via DAG-BFT total order.
    pub fn epoch_seal_min_round(&self) -> u64 {
        let wave = veylith_consensus::WAVE_ROUNDS;
        let last_committable_wave = if self.epoch_rounds >= wave {
            ((self.epoch_rounds - wave) / wave) * wave
        } else {
            0
        };
        let f = self.dag.committee.len().saturating_sub(1) / 3;
        last_committable_wave.saturating_sub((f as u64).saturating_mul(wave))
    }

    fn is_epoch_sealed(&self) -> bool {
        let seal_min = self.epoch_seal_min_round();
        self.executed_anchor_rounds.iter().any(|&r| r >= seal_min)
    }

    fn can_rollover_epoch(&self) -> bool {
        if self.validator_slots.is_none() {
            return self.next_round >= self.epoch_rounds;
        }
        let final_round = self.epoch_rounds.saturating_sub(1);
        let local_done =
            self.local_signer_indices().is_empty() || self.next_round >= self.epoch_rounds;
        local_done
            && self.is_epoch_sealed()
            && self.round_parent_digests(final_round).len() >= self.dag.quorum()
    }

    fn advance_epoch_on_restart(&mut self) -> Result<(), String> {
        self.reset_epoch_dag_and_rotate()
    }

    fn rollover_epoch(&mut self) -> Result<(), String> {
        let _ = self.execute_committed_anchors()?;
        self.persist_consensus_checkpoint()?;
        self.settle_completed_epoch_rewards()?;
        self.reset_epoch_dag_and_rotate()?;
        if let Some(s) = &self.store {
            s.save_ledger(&self.ledger)
                .map_err(|e| format!("failed saving rolled-over ledger state: {e}"))?;
        }
        self.persist_consensus_checkpoint()?;
        Ok(())
    }

    /// Advances the local VeyDAG committee by one round and returns newly signed headers.
    pub fn advance_round_collect_headers(
        &mut self,
        batch_tx_digests: &[[u8; 32]],
    ) -> Result<(u64, Vec<DagHeader>), String> {
        let (round, headers, _) =
            self.advance_round_collect_headers_with_manifest(batch_tx_digests)?;
        Ok((round, headers))
    }

    fn advance_round_collect_headers_with_manifest(
        &mut self,
        batch_tx_digests: &[[u8; 32]],
    ) -> Result<RoundHeaderProposal, String> {
        if batch_tx_digests.len() > MAX_BATCH_TX_DIGESTS {
            return Err(format!(
                "DAG batch digest count {} exceeds maximum {MAX_BATCH_TX_DIGESTS}",
                batch_tx_digests.len()
            ));
        }
        if self.next_round >= self.epoch_rounds {
            if !self.can_rollover_epoch() {
                return Err(format!(
                    "epoch {} awaiting final-round quorum and anchor execution before rollover",
                    self.epoch
                ));
            }
            self.rollover_epoch()?;
        }

        let round = self.next_round;
        let effective_batch: &[[u8; 32]] = if round >= self.epoch_rounds.saturating_sub(2)
            || (self.validator_slots.is_some() && self.is_epoch_sealed())
        {
            &[]
        } else {
            batch_tx_digests
        };
        let parents: Vec<[u8; 32]> = if round == 0 {
            Vec::new()
        } else {
            let p = self.round_parent_digests(round - 1);
            if p.len() < self.dag.quorum() {
                return Err(format!(
                    "insufficient prior-round parents at round {}: need {}, got {}",
                    round - 1,
                    self.dag.quorum(),
                    p.len()
                ));
            }
            p
        };

        let (batch_root, manifest_opt) = if effective_batch.is_empty() {
            (empty_batch_root(self.epoch, round), None)
        } else {
            let root = compute_batch_root(effective_batch);
            let owned = effective_batch.to_vec();
            self.store_batch_manifest(root, owned.clone());
            (root, Some((root, owned)))
        };

        let signers = self.local_signer_indices();
        let before_commits = self.dag.committed_rounds.len();
        let mut emitted = Vec::with_capacity(signers.len());

        for idx in signers {
            if self.dag.pq_only_mode {
                let Some(pq_v) = self.pq_validators.get(idx) else {
                    continue;
                };
                let vid = pq_v.validator_id();
                if self.dag.headers.contains_key(&(round, vid)) {
                    continue;
                }
                let d = DagHeader::compute_digest(
                    veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA,
                    self.epoch,
                    round,
                    &vid,
                    &parents,
                    &batch_root,
                );
                if let Some(prev) = self.signed_rounds.get(&(self.epoch, round, vid)) {
                    if *prev != d {
                        return Err(format!(
                            "anti-equivocation guard blocked conflicting PQ signature at epoch {} round {round}",
                            self.epoch
                        ));
                    }
                }
                if let Some(s) = &self.store {
                    s.record_signed_round(self.epoch, round, vid, d)
                        .map_err(|e| format!("anti-equivocation WAL blocked header: {e}"))?;
                }
                self.signed_rounds.insert((self.epoch, round, vid), d);
                let payload = veylith_ledger::dag_header_mldsa_sign_payload(self.epoch, round, &d);
                let pq_sig = pq_v
                    .sign(
                        &mut OsRng,
                        veylith_crypto::MLDSA65_DAG_HEADER_DOMAIN,
                        &payload,
                    )
                    .map_err(|e| format!("ML-DSA-65 header sign failed: {e}"))?;
                let header = DagHeader::new_pq(
                    self.epoch,
                    round,
                    vid,
                    parents.clone(),
                    batch_root,
                    pq_v.public_key(),
                    pq_sig,
                );
                self.dag
                    .insert_header(header.clone())
                    .map_err(|e| format!("dag insert failed: {e}"))?;
                emitted.push(header);
                continue;
            }
            let v = &self.validators[idx];
            if self.dag.headers.contains_key(&(round, v.burn_commitment)) {
                continue;
            }
            let Some(sched) = self.schedules[idx].as_ref() else {
                continue;
            };
            let d = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V1_TRAPDOOR,
                self.epoch,
                round,
                &v.burn_commitment,
                &parents,
                &batch_root,
            );
            if let Some(prev) = self
                .signed_rounds
                .get(&(self.epoch, round, v.burn_commitment))
            {
                if *prev != d {
                    return Err(format!(
                        "anti-equivocation guard blocked conflicting signature at epoch {} round {round}",
                        self.epoch
                    ));
                }
            }
            if let Some(s) = &self.store {
                s.record_signed_round(self.epoch, round, v.burn_commitment, d)
                    .map_err(|e| format!("anti-equivocation WAL blocked header: {e}"))?;
            }
            self.signed_rounds
                .insert((self.epoch, round, v.burn_commitment), d);
            let round_sig = v
                .sign_round_header(sched, round, d)
                .ok_or_else(|| String::from("header sign failed"))?;
            let header = DagHeader::new(
                self.epoch,
                round,
                v.burn_commitment,
                parents.clone(),
                batch_root,
                round_sig,
            );
            self.dag
                .insert_header(header.clone())
                .map_err(|e| format!("dag insert failed: {e}"))?;
            emitted.push(header);
        }

        self.next_round += 1;
        let committed_anchor = self.dag.committed_rounds.len() > before_commits;
        self.round_log.push(RoundRecord {
            epoch: self.epoch,
            round,
            header_count: self
                .dag
                .headers
                .keys()
                .filter(|(hr, _)| *hr == round)
                .count(),
            tx_count: effective_batch.len(),
            committed_anchor,
        });
        if self.round_log.len() > 64 {
            let drop_n = self.round_log.len() - 64;
            self.round_log.drain(0..drop_n);
        }
        self.execute_committed_anchors()?;
        self.persist_consensus_checkpoint()?;

        Ok((round, emitted, manifest_opt))
    }

    /// Advances the local VeyDAG committee by one round, rolling epoch when needed.
    pub fn advance_round(&mut self, batch_tx_digests: &[[u8; 32]]) -> Result<u64, String> {
        let (round, _) = self.advance_round_collect_headers(batch_tx_digests)?;
        Ok(round)
    }

    fn propose_next_round_if_ready_with_manifest(
        &mut self,
        batch_tx_digests: &[[u8; 32]],
    ) -> Result<Option<RoundHeaderProposal>, String> {
        if self.next_round >= self.epoch_rounds {
            if !self.can_rollover_epoch() {
                return Ok(None);
            }
            self.rollover_epoch()?;
        }
        if self.next_round > 0 {
            let prev_round = self.next_round - 1;
            let parent_count = self.round_parent_digests(prev_round).len();
            if parent_count < self.dag.quorum() {
                return Ok(None);
            }
            if self.p2p.is_some() {
                let has_pending_unavailable = self
                    .dag
                    .canonical_headers()
                    .any(|((r, _), h)| r == prev_round && !self.is_header_locally_available(h));
                if has_pending_unavailable {
                    const AVAILABILITY_WAIT: Duration = Duration::from_millis(80);
                    let wait_elapsed = match self.round_wait_started {
                        Some((r, started)) if r == prev_round => {
                            started.elapsed() >= AVAILABILITY_WAIT
                        }
                        _ => {
                            self.round_wait_started = Some((prev_round, Instant::now()));
                            false
                        }
                    };
                    if !wait_elapsed {
                        return Ok(None);
                    }
                }
            }
        }
        self.round_wait_started = None;
        self.advance_round_collect_headers_with_manifest(batch_tx_digests)
            .map(Some)
    }

    fn commit_dag_wave_for_batch(
        &mut self,
        batch_digests: &[[u8; 32]],
    ) -> Result<(u64, Vec<DagHeader>, Vec<BatchManifestEntry>), String> {
        if self.validator_slots.is_none() {
            if self.next_round + 3 > self.epoch_rounds {
                self.rollover_epoch()?;
            }
            let mut emitted = Vec::new();
            let mut manifests = Vec::new();
            let (_, h0, m0) = self.advance_round_collect_headers_with_manifest(batch_digests)?;
            let (_, h1, _) = self.advance_round_collect_headers_with_manifest(&[])?;
            let (final_round, h2, _) = self.advance_round_collect_headers_with_manifest(&[])?;
            emitted.extend(h0);
            emitted.extend(h1);
            emitted.extend(h2);
            if let Some(m) = m0 {
                manifests.push(m);
            }
            self.confirm_until_round = final_round;
            Ok((final_round, emitted, manifests))
        } else {
            if self.next_round >= self.epoch_rounds {
                if !self.can_rollover_epoch() {
                    return Ok((self.next_round.saturating_sub(1), Vec::new(), Vec::new()));
                }
                self.rollover_epoch()?;
            }
            let batch = if self.mempool_digests.is_empty() {
                batch_digests.to_vec()
            } else {
                self.peek_mempool_batch()
            };
            match self.propose_next_round_if_ready_with_manifest(&batch)? {
                Some((round, hdrs, manifest_opt)) => {
                    if manifest_opt.is_some() && !batch.is_empty() {
                        self.remove_mempool_digests(&batch);
                    }
                    let target = self.next_wave_cert_round(round);
                    self.confirm_until_round = self.confirm_until_round.max(target);
                    let manifests = manifest_opt.into_iter().collect();
                    Ok((round, hdrs, manifests))
                }
                None => {
                    let target = self.next_wave_cert_round(self.next_round);
                    self.confirm_until_round = self.confirm_until_round.max(target);
                    Ok((self.next_round.saturating_sub(1), Vec::new(), Vec::new()))
                }
            }
        }
    }

    /// Inserts remote peer `DagHeader`s (retrying out-of-order parents), queues equivocation proofs, and proposes confirmation rounds.
    pub fn apply_remote_headers(&mut self, incoming: Vec<DagHeader>) -> RemoteHeadersOutcome {
        self.apply_remote_headers_inner(incoming, true)
    }

    fn apply_remote_headers_inner(
        &mut self,
        incoming: Vec<DagHeader>,
        allow_rollover: bool,
    ) -> RemoteHeadersOutcome {
        let mut queue: Vec<DagHeader> = self.pending_remote_headers.drain(..).collect();
        queue.extend(incoming);
        queue.sort_by_key(|h| h.round);

        let mut inserted = 0usize;
        let mut max_seen_round: Option<u64> = None;
        let mut max_non_empty_round: Option<u64> = None;
        let mut slash_txs = Vec::new();
        let cap = self.epoch_rounds.saturating_sub(1);

        loop {
            let mut made_progress = false;
            let mut next_deferred = Vec::new();
            let mut next_deferred_by_author: HashMap<[u8; 32], usize> = HashMap::new();
            for hdr in queue {
                if hdr.epoch == self.epoch + 1 && hdr.round < self.epoch_rounds {
                    let known_author =
                        self.dag.committee.contains_key(&hdr.author_burn_commitment)
                            || (!self.ledger.pq_only_mode
                                && self
                                    .validators
                                    .iter()
                                    .any(|v| v.burn_commitment == hdr.author_burn_commitment))
                            || self
                                .pq_genesis_committee
                                .iter()
                                .any(|m| m.burn_commitment == hdr.author_burn_commitment)
                            || self.ledger.validator_bonds.values().any(|b| {
                                !b.slashed && b.burn_commitment == hdr.author_burn_commitment
                            });
                    if !known_author {
                        continue;
                    }
                    Self::push_bounded_pending_header(&mut self.pending_next_epoch_headers, hdr);
                    continue;
                }
                if hdr.epoch != self.epoch || hdr.round >= self.epoch_rounds {
                    continue;
                }
                let round = hdr.round;
                match self.dag.insert_header(hdr.clone()) {
                    Ok(None) => {
                        inserted += 1;
                        made_progress = true;
                        max_seen_round = Some(max_seen_round.map_or(round, |m| m.max(round)));
                        if hdr.tx_batch_root != empty_batch_root(hdr.epoch, round) {
                            max_non_empty_round =
                                Some(max_non_empty_round.map_or(round, |m| m.max(round)));
                        }
                    }
                    Ok(Some(evidence)) => {
                        made_progress = true;
                        if let Ok(vtx) = VerifiedCryptoTx::verify(evidence.slash_tx.clone()) {
                            if let Ok(digest) = Self::tx_digest(vtx.tx()) {
                                self.store_pending_tx(digest, vtx);
                                self.enqueue_mempool_digest(digest);
                                let f = self.dag.committee.len().saturating_sub(1) / 3;
                                let horizon = ((f as u64).saturating_add(1))
                                    .saturating_mul(veylith_consensus::WAVE_ROUNDS)
                                    .saturating_add(2);
                                self.confirm_until_round = self
                                    .confirm_until_round
                                    .max(self.next_round.saturating_add(horizon).min(cap));
                                slash_txs.push(evidence.slash_tx);
                            }
                        }
                    }
                    Err(ConsensusError::InvalidParent) => {
                        let cnt = next_deferred_by_author
                            .entry(hdr.author_burn_commitment)
                            .or_insert(0);
                        if *cnt < MAX_PENDING_REMOTE_HEADERS_PER_AUTHOR
                            && next_deferred.len() < MAX_PENDING_REMOTE_HEADERS
                        {
                            *cnt += 1;
                            next_deferred.push(hdr);
                        }
                    }
                    Err(_) => {}
                }
            }
            queue = next_deferred;
            if !made_progress || queue.is_empty() {
                break;
            }
        }

        for hdr in queue {
            Self::push_bounded_pending_header(&mut self.pending_remote_headers, hdr);
        }

        let _ = self.execute_committed_anchors_and_checkpoint();

        if let Some(r) = max_seen_round {
            if r > 0 {
                // Catch up to peers' current round without extending past it on empty headers;
                // only unexecuted non-empty headers extend the wave-confirmation horizon.
                self.confirm_until_round = self.confirm_until_round.max(r.min(cap));
            }
        }
        if let Some(r) = max_non_empty_round {
            let target = self.next_wave_cert_round(r);
            self.confirm_until_round = self.confirm_until_round.max(target);
        }

        let mut emitted = Vec::new();
        let mut emitted_manifests = Vec::new();
        if self.validator_slots.is_some() {
            for _ in 0..2 {
                while self.next_round <= self.confirm_until_round
                    && self.next_round < self.epoch_rounds
                {
                    let batch = self.peek_mempool_batch();
                    match self.propose_next_round_if_ready_with_manifest(&batch) {
                        Ok(Some((_, hdrs, manifest_opt))) => {
                            if manifest_opt.is_some() && !batch.is_empty() {
                                self.remove_mempool_digests(&batch);
                            }
                            emitted.extend(hdrs);
                            if let Some(m) = manifest_opt {
                                emitted_manifests.push(m);
                            }
                        }
                        _ => break,
                    }
                }
                let _ = self.execute_committed_anchors_and_checkpoint();
                // If an earlier wave anchor was skipped under async delivery while a mempool tx or
                // a locally-available non-empty header still carries an unapplied tx, extend by one
                // wave so it commits, then return to full quiescence once every tx is settled.
                if !self.is_epoch_sealed()
                    && self.has_unapplied_local_work()
                    && self.next_round > self.confirm_until_round
                    && self.next_round < self.epoch_rounds
                {
                    let target = self.next_wave_cert_round(self.next_round);
                    if target > self.confirm_until_round {
                        self.confirm_until_round = target;
                        continue;
                    }
                }
                break;
            }
        }
        if inserted > 0 && emitted.is_empty() {
            let _ = self.persist_consensus_checkpoint();
        }
        if allow_rollover
            && self.validator_slots.is_some()
            && self.can_rollover_epoch()
            && self.rollover_epoch().is_ok()
            && (!self.pending_remote_headers.is_empty() || !self.mempool_digests.is_empty())
        {
            let (ins2, emit2, man2, slash2) = self.apply_remote_headers_inner(Vec::new(), false);
            inserted = inserted.saturating_add(ins2);
            emitted.extend(emit2);
            emitted_manifests.extend(man2);
            slash_txs.extend(slash2);
        }

        (inserted, emitted, emitted_manifests, slash_txs)
    }

    fn record_applied_digest(&mut self, digest: [u8; 32]) {
        Self::record_bounded_digest(
            &mut self.applied_tx_order,
            &mut self.applied_tx_digests,
            MAX_APPLIED_TX_DIGESTS,
            digest,
        );
    }

    pub(crate) fn record_recent_applied_tx(&mut self, digest: [u8; 32], tx: VeyTx) {
        let tx_bytes = tx.approx_heap_bytes();
        if tx_bytes > MAX_RECENT_APPLIED_TX_BYTES {
            return;
        }
        if let Some(prev) = self.recent_applied_txs.remove(&digest) {
            self.recent_applied_tx_bytes = self
                .recent_applied_tx_bytes
                .saturating_sub(prev.approx_heap_bytes());
            self.recent_applied_tx_order.retain(|d| *d != digest);
        }
        while self.recent_applied_txs.len() >= MAX_RECENT_APPLIED_TXS
            || self.recent_applied_tx_bytes.saturating_add(tx_bytes) > MAX_RECENT_APPLIED_TX_BYTES
        {
            let Some(oldest) = self.recent_applied_tx_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.recent_applied_txs.remove(&oldest) {
                self.recent_applied_tx_bytes = self
                    .recent_applied_tx_bytes
                    .saturating_sub(evicted.approx_heap_bytes());
            }
        }
        self.recent_applied_tx_order.push_back(digest);
        self.recent_applied_txs.insert(digest, tx);
        self.recent_applied_tx_bytes = self.recent_applied_tx_bytes.saturating_add(tx_bytes);
    }

    #[cfg(test)]
    pub(crate) fn recent_applied_tx_stats(&self) -> (usize, usize) {
        (self.recent_applied_txs.len(), self.recent_applied_tx_bytes)
    }

    fn push_tx_log(&mut self, record: FinalizedTxRecord) {
        if self.tx_log.len() >= MAX_TX_LOG {
            self.tx_log.pop_front();
        }
        self.tx_log.push_back(record);
    }

    fn push_transparent_history_entry(&mut self, account: [u8; 32], item: TransparentTxRecord) {
        if !self.transparent_history.contains_key(&account) {
            while self.transparent_history.len() >= MAX_TRANSPARENT_HISTORY_ACCOUNTS {
                let Some(evicted) = self.transparent_history_order.pop_front() else {
                    break;
                };
                self.transparent_history.remove(&evicted);
            }
            self.transparent_history_order.push_back(account);
        }
        let queue = self.transparent_history.entry(account).or_default();
        if queue.len() >= MAX_TRANSPARENT_HISTORY {
            queue.pop_front();
        }
        queue.push_back(item);
    }

    fn record_transparent_history(
        &mut self,
        tx: &VeyTx,
        digest_hex: &str,
        kind: &str,
        committed_round: u64,
    ) {
        match tx {
            VeyTx::Transparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => {
                let from_addr = format_transparent_address(from_pubkey);
                for out in outputs {
                    let rec = TransparentTxRecord {
                        digest: digest_hex.to_owned(),
                        kind: kind.to_owned(),
                        committed_round,
                        from_address: Some(from_addr.clone()),
                        nonce: Some(*nonce),
                        to_address: format_transparent_address(&out.to_pubkey),
                        amount_motes: out.amount_motes,
                        memo_tag: out.memo_tag,
                        fee_motes: *fee_motes,
                    };
                    self.push_transparent_history_entry(*from_pubkey, rec.clone());
                    if out.to_pubkey != *from_pubkey {
                        self.push_transparent_history_entry(out.to_pubkey, rec);
                    }
                }
            }
            VeyTx::Unshield {
                transparent_outputs,
                fee_motes,
                ..
            } => {
                for out in transparent_outputs {
                    let rec = TransparentTxRecord {
                        digest: digest_hex.to_owned(),
                        kind: kind.to_owned(),
                        committed_round,
                        from_address: None,
                        nonce: None,
                        to_address: format_transparent_address(&out.to_pubkey),
                        amount_motes: out.amount_motes,
                        memo_tag: out.memo_tag,
                        fee_motes: *fee_motes,
                    };
                    self.push_transparent_history_entry(out.to_pubkey, rec);
                }
            }
            VeyTx::Shield {
                from_pubkey,
                nonce,
                transparent_in_motes,
                fee_motes,
                ..
            } => {
                let rec = TransparentTxRecord {
                    digest: digest_hex.to_owned(),
                    kind: kind.to_owned(),
                    committed_round,
                    from_address: Some(format_transparent_address(from_pubkey)),
                    nonce: Some(*nonce),
                    to_address: String::from("shielded_pool"),
                    amount_motes: transparent_in_motes.saturating_sub(*fee_motes),
                    memo_tag: None,
                    fee_motes: *fee_motes,
                };
                self.push_transparent_history_entry(*from_pubkey, rec);
            }
            VeyTx::PqTransparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => {
                let from_id = from_pubkey.account_id();
                let from_addr = format_transparent_address(&from_id);
                for out in outputs {
                    let rec = TransparentTxRecord {
                        digest: digest_hex.to_owned(),
                        kind: kind.to_owned(),
                        committed_round,
                        from_address: Some(from_addr.clone()),
                        nonce: Some(*nonce),
                        to_address: format_transparent_address(&out.to_pubkey),
                        amount_motes: out.amount_motes,
                        memo_tag: out.memo_tag,
                        fee_motes: *fee_motes,
                    };
                    self.push_transparent_history_entry(from_id, rec.clone());
                    if out.to_pubkey != from_id {
                        self.push_transparent_history_entry(out.to_pubkey, rec);
                    }
                }
            }
            VeyTx::PqShield {
                from_pubkey,
                nonce,
                transparent_in_motes,
                fee_motes,
                ..
            } => {
                let from_id = from_pubkey.account_id();
                let rec = TransparentTxRecord {
                    digest: digest_hex.to_owned(),
                    kind: kind.to_owned(),
                    committed_round,
                    from_address: Some(format_transparent_address(&from_id)),
                    nonce: Some(*nonce),
                    to_address: String::from("pq_shielded_pool"),
                    amount_motes: transparent_in_motes.saturating_sub(*fee_motes),
                    memo_tag: None,
                    fee_motes: *fee_motes,
                };
                self.push_transparent_history_entry(from_id, rec);
            }
            VeyTx::PqUnshield {
                transparent_outputs,
                fee_motes,
                ..
            } => {
                for out in transparent_outputs {
                    let rec = TransparentTxRecord {
                        digest: digest_hex.to_owned(),
                        kind: kind.to_owned(),
                        committed_round,
                        from_address: None,
                        nonce: None,
                        to_address: format_transparent_address(&out.to_pubkey),
                        amount_motes: out.amount_motes,
                        memo_tag: out.memo_tag,
                        fee_motes: *fee_motes,
                    };
                    self.push_transparent_history_entry(out.to_pubkey, rec);
                }
            }
            VeyTx::RegisterPqAddress {
                from_pubkey,
                nonce,
                owner_pk,
                kem_pubkey,
                fee_motes,
                ..
            } => {
                let from_id = from_pubkey.account_id();
                let addr_id = veylith_crypto::compute_pq_shielded_address_id(
                    &veylith_ledger::owner_pk_to_bytes(owner_pk),
                    &kem_pubkey.to_byte_array(),
                );
                let rec = TransparentTxRecord {
                    digest: digest_hex.to_owned(),
                    kind: kind.to_owned(),
                    committed_round,
                    from_address: Some(format_transparent_address(&from_id)),
                    nonce: Some(*nonce),
                    to_address: veylith_crypto::format_pq_shielded_address(&addr_id),
                    amount_motes: 0,
                    memo_tag: None,
                    fee_motes: *fee_motes,
                };
                self.push_transparent_history_entry(from_id, rec);
            }
            VeyTx::Mixed { .. }
            | VeyTx::Shielded { .. }
            | VeyTx::RingShielded { .. }
            | VeyTx::Slash { .. }
            | VeyTx::PqShielded { .. }
            | VeyTx::PqSlash { .. } => {}
        }
    }

    fn push_tx_log_with_digest(
        &mut self,
        digest_bytes: [u8; 32],
        record: FinalizedTxRecord,
        tx: Option<&VeyTx>,
    ) {
        if !self.tx_by_digest.contains_key(&digest_bytes) {
            if self.tx_by_digest.len() >= MAX_TX_LOOKUP {
                if let Some(evicted) = self.tx_by_digest_order.pop_front() {
                    self.tx_by_digest.remove(&evicted);
                }
            }
            self.tx_by_digest_order.push_back(digest_bytes);
        }
        self.tx_by_digest.insert(digest_bytes, record.clone());
        if let Some(tx_ref) = tx {
            self.record_transparent_history(
                tx_ref,
                &record.digest,
                &record.kind,
                record.committed_round,
            );
        }
        self.push_tx_log(record);
    }

    pub(crate) fn tx_digest(tx: &VeyTx) -> Result<[u8; 32], String> {
        const _: () =
            assert!(veylith_ledger::MAX_ENCODED_TX_BYTES < veylith_net::MAX_P2P_FRAME_BYTES);
        let raw = tx.encode_binary();
        if raw.len() > veylith_ledger::MAX_ENCODED_TX_BYTES {
            return Err(format!(
                "encoded transaction ({} bytes) exceeds MAX_ENCODED_TX_BYTES ({})",
                raw.len(),
                veylith_ledger::MAX_ENCODED_TX_BYTES
            ));
        }
        Ok(hash32(b"veylith.tx.id.v1", &[&raw]))
    }

    fn summarize_tx(tx: &VeyTx) -> (String, String) {
        match tx {
            VeyTx::Mixed {
                transparent_in_motes,
                ..
            } => (
                String::from("Test Faucet"),
                format!(
                    "Added {} VYLT to a private wallet",
                    transparent_in_motes / MOTES_PER_VYLT
                ),
            ),
            VeyTx::Shielded { .. } => (
                String::from("Private Transfer"),
                String::from("Sender, recipient, and amount hidden"),
            ),
            VeyTx::RingShielded { inputs, .. } => (
                String::from("Anonymous Ring Transfer"),
                format!(
                    "1-of-{} hidden-index MASP spend",
                    inputs.first().map(|i| i.ring_indices.len()).unwrap_or(0)
                ),
            ),
            VeyTx::Transparent { outputs, .. } => {
                let total: u64 = outputs
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.amount_motes));
                (
                    String::from("Public Transfer"),
                    format!(
                        "{} VYLT across {} public output(s)",
                        total / MOTES_PER_VYLT,
                        outputs.len()
                    ),
                )
            }
            VeyTx::Unshield {
                inputs,
                transparent_outputs,
                ..
            } => {
                let total: u64 = transparent_outputs
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.amount_motes));
                let ring_n = inputs.first().map(|i| i.ring_indices.len()).unwrap_or(0);
                (
                    String::from("Unshield"),
                    format!(
                        "{} VYLT moved to {} public output(s) (1-of-{ring_n} ring)",
                        total / MOTES_PER_VYLT,
                        transparent_outputs.len()
                    ),
                )
            }
            VeyTx::Shield {
                transparent_in_motes,
                fee_motes,
                ..
            } => (
                String::from("Shield"),
                format!(
                    "{} VYLT shielded from public account",
                    transparent_in_motes.saturating_sub(*fee_motes) / MOTES_PER_VYLT
                ),
            ),
            VeyTx::Slash { .. } => (
                String::from("Validator Slashed"),
                String::from("Double-sign detected: stake burned"),
            ),
            VeyTx::PqTransparent { outputs, .. } => {
                let total: u64 = outputs
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.amount_motes));
                (
                    String::from("PQ Public Transfer"),
                    format!(
                        "{} VYLT across {} output(s) (ML-DSA-65)",
                        total / MOTES_PER_VYLT,
                        outputs.len()
                    ),
                )
            }
            VeyTx::PqShield {
                transparent_in_motes,
                fee_motes,
                ..
            } => (
                String::from("PQ Shield"),
                format!(
                    "{} VYLT shielded into VeyNote v2 STARK pool",
                    transparent_in_motes.saturating_sub(*fee_motes) / MOTES_PER_VYLT
                ),
            ),
            VeyTx::PqShielded { .. } => (
                String::from("PQ Private Transfer"),
                String::from("VeyNote v2 FRI-STARK transfer"),
            ),
            VeyTx::PqUnshield {
                transparent_outputs,
                ..
            } => {
                let total: u64 = transparent_outputs
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.amount_motes));
                (
                    String::from("PQ Unshield"),
                    format!(
                        "{} VYLT moved to {} public output(s) (VeyNote v2)",
                        total / MOTES_PER_VYLT,
                        transparent_outputs.len()
                    ),
                )
            }
            VeyTx::PqSlash { .. } => (
                String::from("PQ Validator Slashed"),
                String::from("ML-DSA-65 double-sign detected: stake burned"),
            ),
            VeyTx::RegisterPqAddress { .. } => (
                String::from("PQ Address Registration"),
                String::from("Registered 66-char VYLTZ PQ shielded receive key"),
            ),
        }
    }

    /// Verifies and commits a single `VeyTx`, advancing VeyDAG and gossiping via Dandelion++ if attached.
    pub fn submit_tx(&mut self, tx: VeyTx) -> Result<SubmitTxResponse, String> {
        let vtx = VerifiedCryptoTx::verify(tx)
            .map_err(|e| format!("ledger rejected transaction: {e}"))?;
        let (resp, gossip) = self.submit_verified_tx_deferred(vtx, true)?;
        gossip.flush();
        Ok(resp)
    }

    /// Commits a pre-verified public transaction under lock (`POST /api/tx`), rejecting `VeyTx::Mixed` in testnet mode.
    pub fn submit_public_tx_verified_deferred(
        &mut self,
        vtx: VerifiedCryptoTx,
    ) -> DeferredHttpTxOutcome {
        if self.mode == NodeMode::Testnet && matches!(vtx.tx(), VeyTx::Mixed { .. }) {
            return Err((
                "403 Forbidden",
                String::from(
                    "VeyTx::Mixed is disabled on /api/tx in testnet mode; use POST /api/faucet",
                ),
            ));
        }
        self.submit_verified_tx_deferred(vtx, true)
            .map_err(|e| ("400 Bad Request", e))
    }

    /// Public JSON-RPC transaction submission entrypoint (`POST /api/tx`).
    pub fn submit_public_tx_deferred(&mut self, tx: VeyTx) -> DeferredHttpTxOutcome {
        let vtx = VerifiedCryptoTx::verify(tx).map_err(|e| {
            (
                "400 Bad Request",
                format!("ledger rejected transaction: {e}"),
            )
        })?;
        self.submit_public_tx_verified_deferred(vtx)
    }

    pub(crate) fn submit_verified_tx_deferred(
        &mut self,
        vtx: VerifiedCryptoTx,
        broadcast_p2p: bool,
    ) -> DeferredTxOutcome {
        if self.mode == NodeMode::Testnet && matches!(vtx.tx(), VeyTx::Mixed { .. }) {
            return Err(String::from(
                "VeyTx::Mixed is disabled in testnet mode; use signed Shield/Transparent txs",
            ));
        }
        let digest = Self::tx_digest(vtx.tx())?;
        if self.applied_tx_digests.contains(&digest) {
            return Err(String::from("transaction already applied"));
        }
        if self.discarded_tx_digests.contains(&digest) {
            return Err(String::from("transaction already discarded"));
        }
        if matches!(vtx.tx(), VeyTx::Slash { .. } | VeyTx::PqSlash { .. })
            && self.active_validator_indices().len() <= 1
        {
            return Err(String::from(
                "cannot slash last active validator without emptying committee",
            ));
        }
        self.ledger
            .check_verified_tx_admissible(&vtx)
            .map_err(|e| format!("ledger rejected transaction: {e}"))?;

        let tx_for_gossip = vtx.tx().clone();
        self.store_pending_tx(digest, vtx);
        if self.validator_slots.is_some() {
            self.enqueue_mempool_digest(digest);
        }

        let (final_round, emitted_headers, emitted_manifests) =
            self.commit_dag_wave_for_batch(&[digest])?;
        let _ = self.execute_committed_anchors_and_checkpoint()?;
        let pending_quorum =
            self.validator_slots.is_some() && !self.applied_tx_digests.contains(&digest);
        if !pending_quorum && !self.applied_tx_digests.contains(&digest) {
            return Err(String::from(
                "ledger rejected transaction during DAG execution",
            ));
        }

        let committed_round = self
            .tx_by_digest
            .get(&digest)
            .map(|rec| rec.committed_round)
            .unwrap_or(final_round);
        let gossip = PendingGossipBatch {
            p2p: self.p2p.clone(),
            txs: if broadcast_p2p {
                vec![tx_for_gossip]
            } else {
                Vec::new()
            },
            manifests: emitted_manifests,
            headers: emitted_headers,
            pending_quorum,
        };

        Ok((
            SubmitTxResponse {
                tx_digest: encode_hex(&digest),
                epoch: self.epoch,
                committed_round,
                accumulator_root: encode_hex(&self.ledger.accumulator.root()),
            },
            gossip,
        ))
    }

    /// Admits a pre-verified batch of transactions into VeyDAG for consensus-ordered execution.
    pub fn submit_verified_batch_deferred(
        &mut self,
        batch: Vec<VerifiedCryptoTx>,
        broadcast_txs: bool,
        enforce_testnet_ops_guard: bool,
    ) -> DeferredBatchOutcome {
        if batch.len() > MAX_BATCH_TXS {
            return Err((
                "400 Bad Request",
                format!("batch size {} exceeds maximum {MAX_BATCH_TXS}", batch.len()),
            ));
        }
        let mut admitted_txs = Vec::with_capacity(batch.len());
        let mut admitted_digests = Vec::with_capacity(batch.len());
        let mut seen_in_batch = HashSet::with_capacity(batch.len());
        let mut rejected = 0usize;
        let mut forbidden_count = 0usize;

        for vtx in batch {
            if enforce_testnet_ops_guard
                && self.mode == NodeMode::Testnet
                && matches!(vtx.tx(), VeyTx::Mixed { .. })
            {
                rejected += 1;
                forbidden_count += 1;
                continue;
            }
            let Ok(digest) = Self::tx_digest(vtx.tx()) else {
                rejected += 1;
                continue;
            };
            if !seen_in_batch.insert(digest)
                || self.applied_tx_digests.contains(&digest)
                || self.discarded_tx_digests.contains(&digest)
            {
                rejected += 1;
                continue;
            }
            if matches!(vtx.tx(), VeyTx::Slash { .. } | VeyTx::PqSlash { .. })
                && self.active_validator_indices().len() <= 1
            {
                rejected += 1;
                continue;
            }
            if self.ledger.check_verified_tx_admissible(&vtx).is_err() {
                rejected += 1;
                continue;
            }
            let tx_clone = vtx.tx().clone();
            self.store_pending_tx(digest, vtx);
            if self.validator_slots.is_some() {
                self.enqueue_mempool_digest(digest);
            }
            admitted_txs.push(tx_clone);
            admitted_digests.push(digest);
        }

        if admitted_digests.is_empty() {
            if forbidden_count > 0 && forbidden_count == rejected {
                return Err((
                    "403 Forbidden",
                    String::from(
                        "VeyTx::Mixed is disabled on /api/tx in testnet mode; use POST /api/faucet",
                    ),
                ));
            }
            return Err((
                "400 Bad Request",
                String::from("no transactions in batch could be admitted"),
            ));
        }

        let (committed_round, emitted_headers, emitted_manifests) = self
            .commit_dag_wave_for_batch(&admitted_digests)
            .map_err(|e| ("400 Bad Request", e))?;
        self.execute_committed_anchors_and_checkpoint()
            .map_err(|e| ("500 Internal Server Error", e))?;

        let pending_quorum = self.validator_slots.is_some()
            && !admitted_digests
                .iter()
                .any(|d| self.applied_tx_digests.contains(d));
        let mut surviving_txs = Vec::with_capacity(admitted_txs.len());
        let mut accepted_hex = Vec::with_capacity(admitted_digests.len());

        if self.validator_slots.is_none() {
            for (tx, d) in admitted_txs.into_iter().zip(admitted_digests.iter()) {
                if self.applied_tx_digests.contains(d) {
                    accepted_hex.push(encode_hex(d));
                    surviving_txs.push(tx);
                } else {
                    rejected = rejected.saturating_add(1);
                }
            }
            if accepted_hex.is_empty() {
                return Err((
                    "400 Bad Request",
                    String::from("no transactions in batch could be applied"),
                ));
            }
        } else {
            for (tx, d) in admitted_txs.into_iter().zip(admitted_digests.iter()) {
                if !self.discarded_tx_digests.contains(d) {
                    accepted_hex.push(encode_hex(d));
                    surviving_txs.push(tx);
                } else {
                    rejected = rejected.saturating_add(1);
                }
            }
        }

        let gossip = PendingGossipBatch {
            p2p: self.p2p.clone(),
            txs: if broadcast_txs {
                surviving_txs
            } else {
                Vec::new()
            },
            manifests: emitted_manifests,
            headers: emitted_headers,
            pending_quorum,
        };
        Ok((
            BatchSubmitResponse {
                accepted: accepted_hex.len(),
                rejected,
                epoch: self.epoch,
                committed_round,
                accumulator_root: encode_hex(&self.ledger.accumulator.root()),
                tx_digests: accepted_hex,
            },
            gossip,
        ))
    }

    fn allow_external_gossip_tx(&self, tx: &VeyTx) -> bool {
        !(self.mode == NodeMode::Testnet && matches!(tx, VeyTx::Mixed { .. }))
    }

    /// Drains newly received P2P transactions starting at `cursor` and applies unseen ones in batch.
    pub fn sync_gossip_txs(&mut self, cursor: &mut usize) -> usize {
        let Some(p2p) = self.p2p.clone() else {
            return 0;
        };
        let txs = p2p.received_txs_since(*cursor);
        *cursor = cursor.saturating_add(txs.len());
        self.apply_external_gossip_batch(txs)
    }

    /// Applies an externally pre-fetched slice of gossiped transactions without re-broadcasting.
    pub fn apply_external_gossip_batch(&mut self, txs: Vec<VeyTx>) -> usize {
        let verified: Vec<VerifiedCryptoTx> = VerifiedCryptoTx::verify_batch_parallel(txs)
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        let (applied, gossip) = self.apply_external_verified_batch(verified);
        gossip.flush();
        applied
    }

    /// Stores verified gossiped transactions for availability, admits admissible ones, and returns headers/manifests to gossip.
    pub fn apply_external_verified_batch(
        &mut self,
        verified: Vec<VerifiedCryptoTx>,
    ) -> (usize, PendingGossipBatch) {
        let referenced = self.active_referenced_tx_digests();
        let mut admitted_digests = Vec::with_capacity(verified.len());
        for vtx in verified {
            let Ok(digest) = Self::tx_digest(vtx.tx()) else {
                continue;
            };
            if self.applied_tx_digests.contains(&digest)
                || self.discarded_tx_digests.contains(&digest)
            {
                continue;
            }
            if !self.allow_external_gossip_tx(vtx.tx()) {
                continue;
            }
            let slash_blocked = matches!(vtx.tx(), VeyTx::Slash { .. } | VeyTx::PqSlash { .. })
                && self.active_validator_indices().len() <= 1;
            let fee_ok = self.ledger.validate_tx_fee(vtx.tx()).is_ok();
            let ledger_check = self.ledger.check_verified_tx_admissible(&vtx);
            let admissible = !slash_blocked && fee_ok && ledger_check.is_ok();
            if admissible {
                self.store_pending_tx(digest, vtx);
                if self.validator_slots.is_none() || !referenced.contains(&digest) {
                    if self.validator_slots.is_some() {
                        self.enqueue_mempool_digest(digest);
                    }
                    admitted_digests.push(digest);
                } else {
                    // Already named by an existing DAG header/manifest: count as admitted for
                    // availability without re-proposing a duplicate header in a later round.
                    admitted_digests.push(digest);
                }
            } else if referenced.contains(&digest) {
                // Only cache inadmissible txs already named by a received manifest/header so waves cannot stall.
                self.store_pending_tx(digest, vtx);
            } else if matches!(
                ledger_check,
                Err(LedgerError::DuplicateNullifier | LedgerError::DuplicateNoteOutput)
            ) {
                // Record conflicting double-spend/replay digests compactly so late headers do not stall execution.
                self.record_discarded_digest(digest);
            }
        }

        let _ = self.execute_committed_anchors_and_checkpoint();

        let mut gossip = PendingGossipBatch::default();
        if !admitted_digests.is_empty() {
            if self.validator_slots.is_none() {
                if let Ok((_, hdrs, manifests)) = self.commit_dag_wave_for_batch(&admitted_digests)
                {
                    gossip.headers = hdrs;
                    gossip.manifests = manifests;
                }
            } else {
                let batch = self.peek_mempool_batch();
                if !batch.is_empty() {
                    let target = self.next_wave_cert_round(self.next_round);
                    self.confirm_until_round = self.confirm_until_round.max(target);
                    if let Ok(Some((_, hdrs, manifest_opt))) =
                        self.propose_next_round_if_ready_with_manifest(&batch)
                    {
                        self.remove_mempool_digests(&batch);
                        gossip.headers = hdrs;
                        gossip.manifests = manifest_opt.into_iter().collect();
                    }
                }
            }
        }
        let _ = self.execute_committed_anchors_and_checkpoint();
        (admitted_digests.len(), gossip)
    }

    /// Shields test VYLT from `OpsGasFloat` to any external stealth address under rate limiting.
    pub fn faucet_shield(
        &mut self,
        requester_key: &str,
        address_raw: &str,
        amount_vylt: u64,
    ) -> Result<SubmitTxResponse, String> {
        let (resp, gossip) = self
            .faucet_shield_with_status_deferred(requester_key, address_raw, amount_vylt)
            .map_err(|(_, msg)| msg)?;
        gossip.flush();
        Ok(resp)
    }

    pub(crate) fn prepare_faucet_shield(
        &mut self,
        requester_key: &str,
        address_raw: &str,
        amount_vylt: u64,
    ) -> Result<PreparedFaucetShield, (&'static str, String)> {
        if !self.faucet_enabled {
            return Err((
                "403 Forbidden",
                String::from("faucet is disabled on this node"),
            ));
        }
        if amount_vylt == 0 || amount_vylt > self.max_faucet_vylt {
            return Err((
                "400 Bad Request",
                format!(
                    "faucet amount must be between 1 and {} VYLT",
                    self.max_faucet_vylt
                ),
            ));
        }
        self.faucet_inflight_requesters
            .retain(|_, ts| ts.elapsed() < FAUCET_INFLIGHT_NONCE_TTL);
        if self.faucet_inflight_requesters.contains_key(requester_key) {
            return Err((
                "429 Too Many Requests",
                String::from("faucet request already in progress for this client"),
            ));
        }
        let cooldown = self.faucet_cooldown_secs;
        if cooldown > 0 {
            self.faucet_last_claim
                .retain(|_, ts| ts.elapsed().as_secs() < cooldown);
            if let Some(prev) = self.faucet_last_claim.get(requester_key) {
                let elapsed = prev.elapsed().as_secs();
                if elapsed < cooldown {
                    let wait = cooldown - elapsed;
                    return Err((
                        "429 Too Many Requests",
                        format!("faucet rate limit: wait {wait}s before claiming again"),
                    ));
                }
            }
            if !self.faucet_last_claim.contains_key(requester_key)
                && self.faucet_last_claim.len() >= MAX_FAUCET_ENTRIES
            {
                if let Some(oldest_key) = self
                    .faucet_last_claim
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.faucet_last_claim.remove(&oldest_key);
                }
            }
        }

        let amount_motes = amount_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or_else(|| ("400 Bad Request", String::from("amount overflow")))?;
        let fee_motes = self.ledger.fee_market.base_fee_motes.max(DEFAULT_FEE_MOTES);
        let transparent_in = amount_motes
            .checked_add(fee_motes)
            .ok_or_else(|| ("400 Bad Request", String::from("amount + fee overflow")))?;

        if self.ledger.pq_only_mode {
            let trimmed = address_raw.trim();
            let to_pubkey = veylith_crypto::parse_transparent_address(trimmed)
                .ok()
                .or_else(|| decode_hex32(trimmed))
                .filter(veylith_crypto::is_pq_id)
                .ok_or_else(|| {
                    (
                        "400 Bad Request",
                        String::from(
                            "pq_only_mode faucet requires a suite-v2 PQ VYLTP address or 64-char PQ hex ID",
                        ),
                    )
                })?;
            let Some(pq_faucet_key) = self.pq_faucet_key.clone() else {
                return Err((
                    "403 Forbidden",
                    String::from("PQ faucet signing key is not configured on this node"),
                ));
            };
            let from_id = pq_faucet_key.account_id();
            let acct = self
                .ledger
                .transparent_accounts
                .get(&from_id)
                .copied()
                .unwrap_or_default();
            if acct.balance_motes < transparent_in {
                return Err((
                    "400 Bad Request",
                    String::from("insufficient PQ faucet balance"),
                ));
            }
            self.faucet_inflight_nonces
                .retain(|_, ts| ts.elapsed() < FAUCET_INFLIGHT_NONCE_TTL);
            let mut occupied_nonces: HashSet<u64> =
                self.faucet_inflight_nonces.keys().copied().collect();
            for (digest, vtx) in &self.pending_verified_txs {
                if self.applied_tx_digests.contains(digest)
                    || self.discarded_tx_digests.contains(digest)
                {
                    continue;
                }
                match vtx.tx() {
                    VeyTx::PqTransparent {
                        from_pubkey, nonce, ..
                    }
                    | VeyTx::PqShield {
                        from_pubkey, nonce, ..
                    } if from_pubkey.account_id() == from_id => {
                        occupied_nonces.insert(*nonce);
                    }
                    _ => {}
                }
            }
            if occupied_nonces.contains(&acct.nonce) {
                return Err((
                    "503 Service Unavailable",
                    String::from("PQ faucet transaction already pending finality; retry shortly"),
                ));
            }
            let nonce = acct.nonce;
            self.faucet_next_nonce = nonce;
            self.faucet_inflight_nonces.insert(nonce, Instant::now());
            self.faucet_inflight_requesters
                .insert(requester_key.to_owned(), Instant::now());
            return Ok(PreparedFaucetShield {
                requester_key: requester_key.to_owned(),
                amount_motes,
                fee_motes,
                used_nonce: Some(nonce),
                kind: PreparedFaucetKind::PqTransparent {
                    to_pubkey,
                    pq_faucet_key,
                    nonce,
                },
            });
        }

        let recipient =
            parse_stealth_address_hex(address_raw).map_err(|e| ("400 Bad Request", e))?;

        let (faucet_key, used_nonce) = match self.mode {
            NodeMode::Demo => {
                if self.ledger.transparent_pool_motes < transparent_in {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient demo transparent pool balance"),
                    ));
                }
                (None, None)
            }
            NodeMode::Testnet => {
                let Some(faucet_key) = self.faucet_key.clone() else {
                    return Err((
                        "403 Forbidden",
                        String::from("testnet faucet signing key is not configured on this node"),
                    ));
                };
                let from_pk = faucet_key.public_key();
                let acct = self
                    .ledger
                    .transparent_accounts
                    .get(&from_pk)
                    .copied()
                    .unwrap_or_default();
                if acct.balance_motes < transparent_in {
                    return Err((
                        "400 Bad Request",
                        String::from("insufficient testnet faucet balance"),
                    ));
                }
                self.faucet_inflight_nonces
                    .retain(|_, ts| ts.elapsed() < FAUCET_INFLIGHT_NONCE_TTL);
                let mut occupied_nonces: HashSet<u64> =
                    self.faucet_inflight_nonces.keys().copied().collect();
                for (digest, vtx) in &self.pending_verified_txs {
                    if self.applied_tx_digests.contains(digest)
                        || self.discarded_tx_digests.contains(digest)
                    {
                        continue;
                    }
                    match vtx.tx() {
                        VeyTx::Shield {
                            from_pubkey, nonce, ..
                        }
                        | VeyTx::Transparent {
                            from_pubkey, nonce, ..
                        } if *from_pubkey == from_pk => {
                            occupied_nonces.insert(*nonce);
                        }
                        _ => {}
                    }
                }
                if occupied_nonces.contains(&acct.nonce) {
                    return Err((
                        "503 Service Unavailable",
                        String::from(
                            "testnet faucet transaction already pending finality; retry shortly",
                        ),
                    ));
                }
                let nonce = acct.nonce;
                self.faucet_next_nonce = nonce;
                self.faucet_inflight_nonces.insert(nonce, Instant::now());
                (Some(faucet_key), Some(nonce))
            }
        };

        self.faucet_inflight_requesters
            .insert(requester_key.to_owned(), Instant::now());

        Ok(PreparedFaucetShield {
            requester_key: requester_key.to_owned(),
            amount_motes,
            fee_motes,
            used_nonce,
            kind: PreparedFaucetKind::Classical {
                mode: self.mode,
                recipient,
                transparent_in,
                anchor: self.ledger.accumulator.root(),
                faucet_key,
            },
        })
    }

    pub(crate) fn prove_faucet_shield(
        job: &PreparedFaucetShield,
    ) -> Result<VerifiedCryptoTx, (&'static str, String)> {
        let raw_tx = match &job.kind {
            PreparedFaucetKind::PqTransparent {
                to_pubkey,
                pq_faucet_key,
                nonce,
            } => {
                let from_id = pq_faucet_key.account_id();
                let outputs = vec![veylith_ledger::TransparentOutput {
                    to_pubkey: *to_pubkey,
                    amount_motes: job.amount_motes,
                    memo_tag: None,
                }];
                let binding = veylith_ledger::compute_pq_transparent_tx_binding(
                    &from_id,
                    *nonce,
                    &outputs,
                    job.fee_motes,
                );
                let signature = pq_faucet_key
                    .sign(
                        &mut OsRng,
                        veylith_crypto::MLDSA65_TRANSPARENT_TX_DOMAIN,
                        &binding,
                    )
                    .map_err(|e| {
                        (
                            "500 Internal Server Error",
                            format!("PQ faucet sign failed: {e}"),
                        )
                    })?;
                VeyTx::PqTransparent {
                    from_pubkey: Box::new(pq_faucet_key.public_key()),
                    nonce: *nonce,
                    outputs,
                    fee_motes: job.fee_motes,
                    signature: Box::new(signature),
                }
            }
            PreparedFaucetKind::Classical {
                mode,
                recipient,
                transparent_in,
                anchor,
                faucet_key,
            } => {
                let tx_sk = random_nonzero_scalar(&mut OsRng);
                let (stealth, shared) =
                    derive_stealth_output(recipient, tx_sk, 0).ok_or_else(|| {
                        ("400 Bad Request", String::from("failed stealth derivation"))
                    })?;
                let blind = random_scalar(&mut OsRng);
                let (commit, range_proof) =
                    RangeProof64::prove(&mut OsRng, job.amount_motes, blind);
                let memo =
                    encrypt_note_memo(shared, &stealth, job.amount_motes, blind, "testnet-faucet");
                let out = ShieldedOutput::new(stealth, commit, range_proof, memo);

                match mode {
                    NodeMode::Demo => {
                        let binding = compute_tx_binding(
                            1,
                            *anchor,
                            *transparent_in,
                            0,
                            job.fee_motes,
                            &[],
                            &[out.commitment_hash],
                        );
                        let excess_proof = prove_blinding_excess(&mut OsRng, blind, &binding);
                        VeyTx::Mixed {
                            anchor_root: *anchor,
                            transparent_in_motes: *transparent_in,
                            transparent_out_motes: 0,
                            shielded_inputs: vec![],
                            shielded_outputs: vec![out],
                            fee_motes: job.fee_motes,
                            excess_proof,
                        }
                    }
                    NodeMode::Testnet => {
                        let Some(faucet_key) = faucet_key.as_ref() else {
                            return Err((
                                "403 Forbidden",
                                String::from(
                                    "testnet faucet signing key is not configured on this node",
                                ),
                            ));
                        };
                        let Some(nonce) = job.used_nonce else {
                            return Err((
                                "500 Internal Server Error",
                                String::from("missing prepared faucet nonce"),
                            ));
                        };
                        let from_pk = faucet_key.public_key();
                        let binding = compute_shield_tx_binding(
                            *anchor,
                            &from_pk,
                            nonce,
                            *transparent_in,
                            &[out.commitment_hash],
                            job.fee_motes,
                        );
                        let (sig_r, sig_s) =
                            faucet_key.sign(&mut OsRng, SHIELD_TX_SIG_DOMAIN, &binding);
                        let excess_proof = prove_blinding_excess(&mut OsRng, blind, &binding);
                        VeyTx::Shield {
                            anchor_root: *anchor,
                            from_pubkey: from_pk,
                            nonce,
                            transparent_in_motes: *transparent_in,
                            outputs: vec![out],
                            fee_motes: job.fee_motes,
                            excess_proof,
                            sig_r,
                            sig_s,
                        }
                    }
                }
            }
        };
        VerifiedCryptoTx::verify(raw_tx)
            .map_err(|e| ("400 Bad Request", format!("faucet proof error: {e}")))
    }

    pub(crate) fn abort_faucet_shield(&mut self, job: &PreparedFaucetShield) {
        self.faucet_inflight_requesters.remove(&job.requester_key);
        if let Some(n) = job.used_nonce {
            self.faucet_inflight_nonces.remove(&n);
        }
    }

    pub(crate) fn commit_faucet_shield(
        &mut self,
        requester_key: &str,
        job: &PreparedFaucetShield,
        vtx: VerifiedCryptoTx,
    ) -> DeferredHttpTxOutcome {
        self.faucet_inflight_requesters.remove(&job.requester_key);
        if let Some(n) = job.used_nonce {
            self.faucet_inflight_nonces.remove(&n);
        }
        if !self.faucet_enabled {
            return Err((
                "403 Forbidden",
                String::from("faucet is disabled on this node"),
            ));
        }
        let cooldown = self.faucet_cooldown_secs;
        if cooldown > 0 {
            self.faucet_last_claim
                .retain(|_, ts| ts.elapsed().as_secs() < cooldown);
            if let Some(prev) = self.faucet_last_claim.get(requester_key) {
                let elapsed = prev.elapsed().as_secs();
                if elapsed < cooldown {
                    let wait = cooldown - elapsed;
                    return Err((
                        "429 Too Many Requests",
                        format!("faucet rate limit: wait {wait}s before claiming again"),
                    ));
                }
            }
        }

        let (resp, gossip) = self
            .submit_verified_tx_deferred(vtx, true)
            .map_err(|e| ("400 Bad Request", e))?;

        if let Some(n) = job.used_nonce {
            self.faucet_next_nonce = self.faucet_next_nonce.max(n.saturating_add(1));
            self.persist_consensus_checkpoint()
                .map_err(|e| ("500 Internal Server Error", e))?;
        }
        if cooldown > 0 {
            self.faucet_last_claim
                .insert(requester_key.to_owned(), Instant::now());
        }
        Ok((resp, gossip))
    }

    pub(crate) fn faucet_shield_with_status_deferred(
        &mut self,
        requester_key: &str,
        address_raw: &str,
        amount_vylt: u64,
    ) -> DeferredHttpTxOutcome {
        let job = self.prepare_faucet_shield(requester_key, address_raw, amount_vylt)?;
        let vtx = match Self::prove_faucet_shield(&job) {
            Ok(vtx) => vtx,
            Err(err) => {
                self.abort_faucet_shield(&job);
                return Err(err);
            }
        };
        self.commit_faucet_shield(requester_key, &job, vtx)
    }

    /// Records a P2P queue eviction gap detected by the sync loop so monitoring/sync clients can trigger checkpoint catch-up.
    pub fn record_p2p_sync_gap(
        &mut self,
        _tx_dropped: bool,
        _manifest_dropped: bool,
        _hdr_dropped: bool,
    ) {
        self.p2p_sync_gaps = self.p2p_sync_gaps.saturating_add(1);
        self.needs_state_sync = true;
    }

    /// Returns compact node health and connectivity metadata for `GET /api/health`.
    pub fn health_snapshot(&self) -> HealthResponse {
        HealthResponse {
            status: String::from("ok"),
            mode: self.mode,
            epoch: self.epoch,
            next_round: self.next_round,
            p2p_peers: self.p2p_peer_count(),
            faucet_enabled: self.faucet_enabled,
            onion_pubkey: Some(encode_hex(&self.onion_pubkey())),
            tcp_peer_pin: Some(encode_hex(&self.active_onion_keypair().peer_v4_pin())),
            onion_kem_pubkey: Some(encode_hex(
                &self.active_onion_keypair().kem_public().to_byte_array(),
            )),
            epoch_rounds: self.epoch_rounds,
            p2p_sync_gaps: self.p2p_sync_gaps,
            needs_state_sync: self.needs_state_sync,
        }
    }

    pub(crate) fn find_demo_wallet(&self, name: &str) -> Result<&StealthKeypair, String> {
        self.demo_wallets
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, kp)| kp)
            .ok_or_else(|| format!("unknown demo wallet '{name}'"))
    }

    fn wallet_unspent_notes(
        &self,
        kp: &StealthKeypair,
    ) -> Vec<(usize, ShieldedOutput, u64, Scalar, String)> {
        let mut owned = Vec::new();
        for item in &self.ledger.committed_outputs {
            if item.output.asset_id != AssetId::NATIVE_VYLT {
                continue;
            }
            if item.output.compute_commitment_for_output() != item.output.commitment_hash {
                continue;
            }
            let recovered = if let Some(ref kem_ct) = item.output.pq_kem_ct {
                kp.hybrid_kem_keypair().and_then(|kem_kp| {
                    recover_hybrid_stealth_secret(kp, kem_kp, &item.output.stealth, kem_ct)
                        .ok()
                        .map(|r| (r.one_time_spend_sk(), r.shared_scalar()))
                })
            } else {
                kp.recover_output(&item.output.stealth)
            };
            let Some((spend_sk, shared)) = recovered else {
                continue;
            };
            let nf = derive_key_image_nullifier(spend_sk, &item.output.commitment_hash);
            if self.ledger.spent_nullifiers.contains(&nf) {
                continue;
            }
            let Some(plain) = decrypt_note_memo(shared, &item.output.stealth, &item.output.memo)
            else {
                continue;
            };
            if plain.value_motes == 0 || plain.asset_id != AssetId::NATIVE_VYLT {
                continue;
            }
            if ValueCommitment::commit_asset(plain.asset_id, plain.value_motes, plain.blinding)
                != item.output.value_commit
            {
                continue;
            }
            owned.push((
                item.leaf_index,
                item.output.clone(),
                plain.value_motes,
                plain.blinding,
                plain.note_text.clone(),
            ));
        }
        owned
    }

    /// Shields `amount_vylt` from `OpsGasFloat` into a named demo wallet.
    pub fn demo_shield(
        &mut self,
        wallet_name: &str,
        amount_vylt: u64,
        memo_text: &str,
    ) -> Result<SubmitTxResponse, String> {
        if amount_vylt == 0 {
            return Err(String::from("amount_vylt must be greater than zero"));
        }
        let recipient_addr = self.find_demo_wallet(wallet_name)?.address();
        let amount_motes = amount_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or_else(|| String::from("amount overflow"))?;
        let fee_motes = self.ledger.fee_market.base_fee_motes.max(DEFAULT_FEE_MOTES);

        let tx_sk = random_scalar(&mut self.rng);
        let (stealth, shared) = derive_stealth_output(&recipient_addr, tx_sk, 0)
            .ok_or_else(|| String::from("failed stealth derivation"))?;
        let blind = random_scalar(&mut self.rng);
        let (commit, range_proof) = RangeProof64::prove(&mut self.rng, amount_motes, blind);
        let memo = encrypt_note_memo(shared, &stealth, amount_motes, blind, memo_text);
        let out = ShieldedOutput::new(stealth, commit, range_proof, memo);

        let anchor = self.ledger.accumulator.root();
        let transparent_in = amount_motes
            .checked_add(fee_motes)
            .ok_or_else(|| String::from("amount + fee overflow"))?;
        let binding = compute_tx_binding(
            1,
            anchor,
            transparent_in,
            0,
            fee_motes,
            &[],
            &[out.commitment_hash],
        );
        let excess_proof = prove_blinding_excess(&mut self.rng, blind, &binding);

        self.submit_tx(VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: transparent_in,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![out],
            fee_motes,
            excess_proof,
        })
    }

    /// Sends a real shielded transaction between two demo wallets with change and encrypted memos.
    pub fn demo_send(
        &mut self,
        from: &str,
        to: &str,
        amount_vylt: u64,
        memo_text: &str,
    ) -> Result<SubmitTxResponse, String> {
        if amount_vylt == 0 {
            return Err(String::from("amount_vylt must be greater than zero"));
        }
        let sender_kp = self.find_demo_wallet(from)?.clone();
        let recipient_addr = self.find_demo_wallet(to)?.address();

        let amount_motes = amount_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or_else(|| String::from("amount overflow"))?;
        let fee_motes = self.ledger.fee_market.base_fee_motes.max(DEFAULT_FEE_MOTES);
        let needed = amount_motes
            .checked_add(fee_motes)
            .ok_or_else(|| String::from("amount + fee overflow"))?;

        let unspent = self.wallet_unspent_notes(&sender_kp);
        let mut selected = Vec::new();
        let mut total_in = 0u64;
        for note in unspent {
            total_in = total_in
                .checked_add(note.2)
                .ok_or_else(|| String::from("balance overflow"))?;
            selected.push(note);
            if total_in >= needed {
                break;
            }
        }
        if total_in < needed {
            return Err(format!(
                "insufficient shielded balance for '{from}': have {} motes, need {} motes (includes {fee_motes} motes fee)",
                total_in, needed
            ));
        }

        let anchor = self.ledger.accumulator.root();
        let mut outputs = Vec::new();
        let mut out_blind_sum = Scalar::ZERO;

        let (out_recv_stealth, recv_shared) =
            derive_stealth_output(&recipient_addr, random_scalar(&mut self.rng), 0)
                .ok_or_else(|| String::from("failed recipient stealth derivation"))?;
        let blind_recv = random_scalar(&mut self.rng);
        out_blind_sum += blind_recv;
        let (commit_recv, range_recv) =
            RangeProof64::prove(&mut self.rng, amount_motes, blind_recv);
        let memo_recv = encrypt_note_memo(
            recv_shared,
            &out_recv_stealth,
            amount_motes,
            blind_recv,
            memo_text,
        );
        outputs.push(ShieldedOutput::new(
            out_recv_stealth,
            commit_recv,
            range_recv,
            memo_recv,
        ));

        let change_motes = total_in - needed;
        let chg_label = if change_motes > 0 { "change" } else { "dummy" };
        let (out_chg_stealth, chg_shared) =
            derive_stealth_output(&sender_kp.address(), random_scalar(&mut self.rng), 1)
                .ok_or_else(|| String::from("failed change stealth derivation"))?;
        let blind_chg = random_scalar(&mut self.rng);
        out_blind_sum += blind_chg;
        let (commit_chg, range_chg) = RangeProof64::prove(&mut self.rng, change_motes, blind_chg);
        let memo_chg = encrypt_note_memo(
            chg_shared,
            &out_chg_stealth,
            change_motes,
            blind_chg,
            chg_label,
        );
        outputs.push(ShieldedOutput::new(
            out_chg_stealth,
            commit_chg,
            range_chg,
            memo_chg,
        ));

        let mut in_blind_sum = Scalar::ZERO;
        let mut spend_pairs = Vec::with_capacity(selected.len());
        let mut spend_secrets = Vec::with_capacity(selected.len());

        for (leaf_idx, out, _, in_blind, _) in &selected {
            let recovered = if let Some(ref kem_ct) = out.pq_kem_ct {
                sender_kp.hybrid_kem_keypair().and_then(|kem_kp| {
                    recover_hybrid_stealth_secret(&sender_kp, kem_kp, &out.stealth, kem_ct)
                        .ok()
                        .map(|r| (r.one_time_spend_sk(), r.shared_scalar()))
                })
            } else {
                sender_kp.recover_output(&out.stealth)
            };
            let (spend_sk, _) =
                recovered.ok_or_else(|| String::from("failed recovering owned spend key"))?;
            let nf = derive_key_image_nullifier(spend_sk, &out.commitment_hash);
            let mem_proof = self
                .ledger
                .accumulator
                .prove(*leaf_idx)
                .ok_or_else(|| format!("missing Merkle proof for leaf {leaf_idx}"))?;
            in_blind_sum += *in_blind;
            spend_pairs.push((out.commitment_hash, nf));
            spend_secrets.push((out.clone(), nf, mem_proof, spend_sk));
        }

        let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
        let tx_binding = compute_tx_binding(0, anchor, 0, 0, fee_motes, &spend_pairs, &out_cms);

        let mut inputs = Vec::with_capacity(spend_secrets.len());
        for (out, nf, mem_proof, spend_sk) in spend_secrets {
            let (nf_check, spend_auth) =
                prove_spend_auth(&mut self.rng, spend_sk, &out.commitment_hash, &tx_binding);
            if nf_check != nf {
                return Err(String::from("nullifier derivation mismatch"));
            }
            inputs.push(ShieldedSpend {
                asset_id: out.asset_id,
                stealth: out.stealth,
                value_commit: out.value_commit,
                memo_digest: out.effective_memo_digest(),
                nullifier: nf,
                membership_proof: mem_proof,
                spend_auth,
            });
        }

        let excess_proof =
            prove_blinding_excess(&mut self.rng, out_blind_sum - in_blind_sum, &tx_binding);

        self.submit_tx(VeyTx::Shielded {
            anchor_root: anchor,
            inputs,
            outputs,
            fee_motes,
            excess_proof,
        })
    }

    /// Generates and verifies a scoped payment disclosure proof for a demo wallet's note.
    pub fn demo_disclose(
        &mut self,
        wallet_name: &str,
        leaf_index: usize,
        auditor: &str,
    ) -> Result<DemoDiscloseResponse, String> {
        let kp = self.find_demo_wallet(wallet_name)?.clone();
        let indexed = self
            .ledger
            .committed_outputs
            .get(leaf_index)
            .ok_or_else(|| format!("unknown note leaf index {leaf_index}"))?
            .clone();
        let (_, shared) = kp
            .recover_output(&indexed.output.stealth)
            .ok_or_else(|| format!("wallet '{wallet_name}' does not own leaf {leaf_index}"))?;
        let plain = decrypt_note_memo(shared, &indexed.output.stealth, &indexed.output.memo)
            .ok_or_else(|| String::from("failed decrypting note memo"))?;
        if plain.asset_id != indexed.output.asset_id
            || ValueCommitment::commit_asset(plain.asset_id, plain.value_motes, plain.blinding)
                != indexed.output.value_commit
        {
            return Err(String::from("note memo does not match on-chain commitment"));
        }

        let proof = prove_asset_payment_disclosure_as_recipient(
            &mut self.rng,
            &kp,
            indexed.output.asset_id,
            &indexed.output.stealth,
            &indexed.output.value_commit,
            plain.value_motes,
            plain.blinding,
            auditor.as_bytes(),
        )
        .ok_or_else(|| String::from("failed creating disclosure proof"))?;

        let verified = verify_payment_disclosure_details(
            &indexed.output.stealth,
            &indexed.output.value_commit,
            auditor.as_bytes(),
            &proof,
        )
        .is_some_and(|d| d.recipient == proof.recipient && d.amount_motes == proof.amount_motes);

        Ok(DemoDiscloseResponse {
            verified,
            shared_point_hex: encode_hex(&proof.shared_point),
            proof: ProofSummaryDto {
                recipient: StealthAddressDto {
                    view_pk: encode_hex(&proof.recipient.view_pk),
                    spend_pk: encode_hex(&proof.recipient.spend_pk),
                },
                amount_motes: proof.amount_motes,
            },
            raw_proof: proof,
        })
    }

    /// Verifies an external `PaymentDisclosureProof` using strictly public on-chain note data.
    pub fn verify_disclosure(
        &self,
        req: &VerifyDisclosureRequest,
    ) -> Result<VerifyDisclosureResponse, String> {
        let indexed = self
            .ledger
            .committed_outputs
            .get(req.leaf_index)
            .ok_or_else(|| format!("unknown note leaf index {}", req.leaf_index))?;
        let verified_details = (req.proof.asset_id == indexed.output.asset_id)
            .then(|| {
                verify_payment_disclosure_details(
                    &indexed.output.stealth,
                    &indexed.output.value_commit,
                    req.auditor.as_bytes(),
                    &req.proof,
                )
            })
            .flatten();
        if let Some(details) = verified_details {
            Ok(VerifyDisclosureResponse {
                verified: true,
                leaf_index: req.leaf_index,
                amount_motes: details.amount_motes,
                recipient_view_pk: encode_hex(&details.recipient.view_pk),
                recipient_spend_pk: encode_hex(&details.recipient.spend_pk),
                recipient_address: format_stealth_address(&details.recipient),
            })
        } else {
            Ok(VerifyDisclosureResponse {
                verified: false,
                leaf_index: req.leaf_index,
                amount_motes: 0,
                recipient_view_pk: String::new(),
                recipient_spend_pk: String::new(),
                recipient_address: String::new(),
            })
        }
    }

    /// Verifies a scoped `VeyNote v2` post-quantum payment disclosure opening against public
    /// `pq_committed_outputs` without requiring `spend_sk`.
    pub fn verify_pq_disclosure(
        &self,
        req: &VerifyPqDisclosureRequest,
    ) -> Result<VerifyPqDisclosureResponse, String> {
        let indexed = self
            .ledger
            .pq_committed_outputs
            .get(req.leaf_index)
            .ok_or_else(|| format!("unknown PQ note leaf index {}", req.leaf_index))?;
        let modulus = veylith_crypto::poseidon2::GOLDILOCKS_MODULUS;
        let canonical = req.owner_pk.iter().all(|&limb| limb < modulus)
            && req.rho < modulus
            && req.rcm < modulus
            && req.value_motes > 0
            && req.value_motes <= veylith_prover::MAX_NOTE_V2_VALUE;
        if canonical {
            let expected_cm = veylith_prover::compute_note_commitment(
                req.owner_pk,
                req.value_motes,
                0,
                req.rho,
                req.rcm,
            );
            if expected_cm == indexed.output.note_commitment {
                return Ok(VerifyPqDisclosureResponse {
                    verified: true,
                    leaf_index: req.leaf_index,
                    note_commitment: indexed.output.note_commitment,
                    owner_pk: req.owner_pk,
                    value_motes: req.value_motes,
                });
            }
        }
        Ok(VerifyPqDisclosureResponse {
            verified: false,
            leaf_index: req.leaf_index,
            note_commitment: indexed.output.note_commitment,
            owner_pk: [0u64; 4],
            value_motes: 0,
        })
    }

    /// Simulates a live Byzantine double-sign by an active validator and burns its confidential stake.
    pub fn trigger_equivocation(&mut self) -> Result<EquivocateResponse, String> {
        let active = self.active_validator_indices();
        if active.len() <= self.dag.quorum() {
            return Err(format!(
                "cannot slash another validator without dropping below 2f+1 quorum ({}/{})",
                active.len(),
                self.dag.quorum()
            ));
        }
        if self.next_round == 0 {
            self.advance_round(&[])?;
        }
        let target_round = self.next_round - 1;
        let idx = active[0];
        let conflict_root = hash32(
            b"veylith.equivocation.conflict.v1",
            &[&self.epoch.to_le_bytes(), &target_round.to_le_bytes()],
        );
        let evil = if self.dag.pq_only_mode {
            let pq_v = self
                .pq_validators
                .get(idx)
                .ok_or_else(|| String::from("missing PQ validator key"))?;
            let vid = pq_v.validator_id();
            let existing = self
                .dag
                .header_at(target_round, &vid)
                .ok_or_else(|| String::from("PQ validator has no header at latest round"))?
                .clone();
            let d_evil = DagHeader::compute_digest(
                veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA,
                self.epoch,
                target_round,
                &vid,
                &existing.parents,
                &conflict_root,
            );
            let payload =
                veylith_ledger::dag_header_mldsa_sign_payload(self.epoch, target_round, &d_evil);
            let pq_sig = pq_v
                .sign(
                    &mut OsRng,
                    veylith_crypto::MLDSA65_DAG_HEADER_DOMAIN,
                    &payload,
                )
                .map_err(|e| format!("failed signing PQ conflict header: {e}"))?;
            DagHeader::new_pq(
                self.epoch,
                target_round,
                vid,
                existing.parents,
                conflict_root,
                pq_v.public_key(),
                pq_sig,
            )
        } else {
            let v = &self.validators[idx];
            let sched = self.schedules[idx]
                .as_ref()
                .ok_or_else(|| String::from("missing epoch schedule"))?;
            let existing = self
                .dag
                .header_at(target_round, &v.burn_commitment)
                .ok_or_else(|| String::from("validator has no header at latest round"))?
                .clone();

            let placeholder = v
                .sign_round_header(sched, target_round, [0u8; 32])
                .ok_or_else(|| String::from("failed signing conflict header"))?;
            let mut evil = DagHeader::new(
                self.epoch,
                target_round,
                v.burn_commitment,
                existing.parents,
                conflict_root,
                placeholder,
            );
            let d_evil = evil.digest();
            evil.round_sig = v
                .sign_round_header(sched, target_round, d_evil)
                .ok_or_else(|| String::from("failed signing conflict header"))?;
            evil
        };

        let evidence = self
            .dag
            .insert_header(evil)
            .map_err(|e| format!("dag rejected conflict header: {e}"))?
            .ok_or_else(|| String::from("equivocation did not emit SlashEvidence"))?;

        let before_slashed = self.ledger.total_slashed_motes;
        let before_burned = self.ledger.slash_burned_motes;
        let before_bounty = self.ledger.slash_bounty_motes;
        self.ledger
            .apply_tx(&evidence.slash_tx)
            .map_err(|e| format!("ledger failed slash apply: {e}"))?;
        self.checkpoint_cache = None;
        self.sync_p2p_committee_keys();
        let slashed_motes = self.ledger.total_slashed_motes - before_slashed;
        let burned_motes = self.ledger.slash_burned_motes - before_burned;
        let bounty_motes = self.ledger.slash_bounty_motes - before_bounty;

        let digest = Self::tx_digest(&evidence.slash_tx)?;
        self.record_applied_digest(digest);
        self.push_tx_log_with_digest(
            digest,
            FinalizedTxRecord {
                kind: String::from("Validator Slashed"),
                epoch: self.epoch,
                committed_round: target_round,
                digest: encode_hex(&digest),
                summary: format!(
                    "Validator {} double-signed: {} VYLT slashed ({} VYLT burned, {} VYLT bounty)",
                    idx + 1,
                    slashed_motes / MOTES_PER_VYLT,
                    burned_motes / MOTES_PER_VYLT,
                    bounty_motes / MOTES_PER_VYLT
                ),
            },
            Some(&evidence.slash_tx),
        );

        if let Some(s) = &self.store {
            s.save_ledger(&self.ledger)
                .map_err(|e| format!("failed persisting ledger state: {e}"))?;
        }

        Ok(EquivocateResponse {
            validator_index: idx,
            burned_motes,
            bounty_motes,
            total_slashed_motes: self.ledger.total_slashed_motes,
        })
    }

    /// Returns a complete serializable snapshot of node, validator, and demo wallet state.
    pub fn state_snapshot(&self) -> NodeStateResponse {
        let mut latest_stakes: HashMap<[u8; 32], (u64, bool)> = HashMap::new();
        for s in &self.ledger.stakes {
            latest_stakes.insert(s.burn_commitment, (s.staked_motes, s.slashed));
        }

        let val_count = if self.dag.pq_only_mode {
            self.pq_genesis_committee.len()
        } else {
            self.validators.len()
        };
        let validators = (0..val_count)
            .filter_map(|index| {
                let burn = self.active_validator_burn_at(index)?;
                let (staked_motes, slashed) =
                    latest_stakes.get(&burn).copied().unwrap_or((0, false));
                Some(ValidatorSummary {
                    index,
                    burn_commitment: encode_hex(&burn),
                    staked_motes,
                    slashed,
                })
            })
            .collect();

        let wallets = self
            .demo_wallets
            .iter()
            .map(|(name, kp)| {
                let unspent = self.wallet_unspent_notes(kp);
                let balance_motes: u64 = unspent.iter().map(|n| n.2).sum();
                let addr = kp.address();
                WalletSummary {
                    name: name.clone(),
                    view_pk: encode_hex(&addr.view_pk),
                    spend_pk: encode_hex(&addr.spend_pk),
                    balance_motes,
                    unspent_count: unspent.len(),
                }
            })
            .collect();

        let valid_root_count = self.ledger.valid_roots.len();
        let spent_nullifiers = self
            .ledger
            .spent_nullifiers
            .iter()
            .map(|n| encode_hex(n))
            .collect();

        NodeStateResponse {
            epoch: self.epoch,
            next_round: self.next_round,
            quorum: self.dag.quorum(),
            committee_size: self.dag.committee.len(),
            accumulator_root: encode_hex(&self.ledger.accumulator.root()),
            poseidon2_root: encode_hex(&self.ledger.poseidon2_accumulator.root()),
            valid_root_count,
            spent_nullifiers,
            transparent_pool_motes: self.ledger.transparent_pool_motes,
            shielded_pool_motes: self.ledger.shielded_pool_motes,
            pq_shielded_pool_motes: self.ledger.pq_shielded_pool_motes,
            pq_only_mode: self.ledger.pq_only_mode,
            burned_fees_motes: self.ledger.burned_fees_motes,
            total_slashed_motes: self.ledger.total_slashed_motes,
            base_fee_motes: self.ledger.fee_market.base_fee_motes,
            total_minted_rewards_motes: self.ledger.total_minted_rewards_motes,
            validator_rewards_pool_motes: self.ledger.validator_rewards_pool_motes,
            validator_tips_motes: self.ledger.validator_tips_motes,
            slash_burned_motes: self.ledger.slash_burned_motes,
            slash_bounty_motes: self.ledger.slash_bounty_motes,
            transparent_accounts_total_motes: self.ledger.transparent_accounts_total_motes(),
            transparent_account_count: self.ledger.transparent_accounts.len(),
            committed_rounds: self.dag.committed_rounds.clone(),
            validators,
            wallets,
            recent_rounds: self.round_log.clone(),
            tx_log: self.tx_log.iter().cloned().collect(),
            last_wave_cert: self.last_wave_cert.clone(),
        }
    }

    /// Returns balance, nonce, and bounded recent public-lane history for `pubkey`.
    pub fn transparent_account_snapshot(&self, pubkey: &[u8; 32]) -> TransparentAccountResponse {
        let acct = self
            .ledger
            .transparent_accounts
            .get(pubkey)
            .copied()
            .unwrap_or_default();
        let recent_txs = self
            .transparent_history
            .get(pubkey)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();
        TransparentAccountResponse {
            address: format_transparent_address(pubkey),
            pubkey_hex: encode_hex(pubkey),
            balance_motes: acct.balance_motes,
            nonce: acct.nonce,
            recent_txs,
        }
    }

    /// Looks up a finalized transaction record by its 32-byte digest.
    pub fn tx_by_digest(&self, digest: &[u8; 32]) -> Option<FinalizedTxRecord> {
        self.tx_by_digest.get(digest).cloned()
    }

    /// Returns all committed shielded notes along with demo-wallet scan metadata.
    pub fn notes_snapshot(&self) -> NotesResponse {
        self.notes_snapshot_range(0, None)
    }

    /// Returns a paginated slice of committed `VeyNote v2` post-quantum shielded notes starting at `from_leaf`.
    pub fn pq_notes_snapshot_range(
        &self,
        from_leaf: usize,
        limit: Option<usize>,
    ) -> PqNotesResponse {
        let cap = limit
            .unwrap_or(DEFAULT_PQ_NOTES_PAGE_LIMIT)
            .clamp(1, MAX_PQ_NOTES_PAGE_LIMIT);
        let total_outputs = self.ledger.pq_committed_outputs.len();
        let start = from_leaf.min(total_outputs);
        let end = start.saturating_add(cap).min(total_outputs);
        let spent_pq_nullifiers = if start == 0 {
            let mut nfs: Vec<[u64; 4]> = self.ledger.spent_pq_nullifiers.iter().copied().collect();
            nfs.sort();
            nfs
        } else {
            Vec::new()
        };
        PqNotesResponse {
            fcmp_root: self.ledger.pq_note_tree.root(),
            spent_pq_nullifiers,
            outputs: self.ledger.pq_committed_outputs[start..end].to_vec(),
            from_leaf: start,
            total_outputs,
            has_more: end < total_outputs,
        }
    }

    /// Returns a bounded slice of committed `VeyNote v2` PQ outputs for P2P paginated sync.
    pub fn pq_notes_p2p_slice(&self, from_leaf: u64, limit: usize) -> (u64, Vec<IndexedPqOutput>) {
        let total = self.ledger.pq_committed_outputs.len();
        let cap = limit.clamp(1, veylith_net::MAX_P2P_PQ_NOTES_PAGE);
        let start = usize::try_from(from_leaf).unwrap_or(total).min(total);
        let end = start.saturating_add(cap).min(total);
        (
            total as u64,
            self.ledger.pq_committed_outputs[start..end].to_vec(),
        )
    }

    /// Returns a paginated slice of registered 66-char PQ shielded receive bundles starting at `from_index`.
    pub fn pq_keys_snapshot_range(
        &self,
        from_index: usize,
        limit: Option<usize>,
    ) -> PqKeysResponse {
        let cap = limit
            .unwrap_or(crate::DEFAULT_PQ_KEYS_PAGE_LIMIT)
            .clamp(1, crate::MAX_PQ_KEYS_PAGE_LIMIT);
        let total_entries = self.ledger.pq_address_directory.len();
        let start = from_index.min(total_entries);
        let end = start.saturating_add(cap).min(total_entries);
        PqKeysResponse {
            entries: self.ledger.pq_address_directory[start..end].to_vec(),
            from_index: start,
            total_entries,
            has_more: end < total_entries,
        }
    }

    /// Returns a paginated slice of committed shielded notes starting at `from_leaf` (`limit` defaults to `DEFAULT_NOTES_PAGE_LIMIT` and clamps to `1..=MAX_NOTES_PAGE_LIMIT`).
    pub fn notes_snapshot_range(&self, from_leaf: usize, limit: Option<usize>) -> NotesResponse {
        let cap = limit
            .unwrap_or(DEFAULT_NOTES_PAGE_LIMIT)
            .clamp(1, MAX_NOTES_PAGE_LIMIT);
        let total_outputs = self.ledger.committed_outputs.len();
        let start = from_leaf.min(total_outputs);
        let end = start.saturating_add(cap).min(total_outputs);
        let outputs = self.ledger.committed_outputs[start..end]
            .iter()
            .map(|item| {
                let mut demo_owner = None;
                let mut demo_value_motes = None;
                let mut demo_memo = None;
                let mut spent = false;

                if self.mode == NodeMode::Demo && !self.demo_wallets.is_empty() {
                    for (name, kp) in &self.demo_wallets {
                        let recovered = if let Some(ref kem_ct) = item.output.pq_kem_ct {
                            kp.hybrid_kem_keypair().and_then(|kem_kp| {
                                recover_hybrid_stealth_secret(
                                    kp,
                                    kem_kp,
                                    &item.output.stealth,
                                    kem_ct,
                                )
                                .ok()
                                .map(|r| (r.one_time_spend_sk(), r.shared_scalar()))
                            })
                        } else {
                            kp.recover_output(&item.output.stealth)
                        };
                        if let Some((spend_sk, shared)) = recovered {
                            let nf =
                                derive_key_image_nullifier(spend_sk, &item.output.commitment_hash);
                            spent = self.ledger.spent_nullifiers.contains(&nf);
                            if let Some(plain) =
                                decrypt_note_memo(shared, &item.output.stealth, &item.output.memo)
                            {
                                let valid_commit = plain.asset_id == AssetId::NATIVE_VYLT
                                    && item.output.asset_id == AssetId::NATIVE_VYLT
                                    && item.output.commitment_hash
                                        == item.output.compute_commitment_for_output()
                                    && ValueCommitment::commit_asset(
                                        plain.asset_id,
                                        plain.value_motes,
                                        plain.blinding,
                                    ) == item.output.value_commit;
                                if valid_commit && plain.value_motes > 0 {
                                    demo_owner = Some(name.clone());
                                    demo_value_motes = Some(plain.value_motes);
                                    demo_memo = Some(plain.note_text.clone());
                                }
                            }
                            break;
                        }
                    }
                }

                CommittedOutputDto {
                    leaf_index: item.leaf_index,
                    commitment_hash: encode_hex(&item.output.commitment_hash),
                    output_pubkey: encode_hex(&item.output.stealth.output_pubkey),
                    tx_pubkey: encode_hex(&item.output.stealth.tx_pubkey),
                    value_commit: encode_hex(&item.output.value_commit.0),
                    range_proof_bits: veylith_crypto::bulletproof::BITS,
                    memo_ciphertext_hex: encode_hex(&item.output.memo.ciphertext),
                    spent,
                    demo_owner,
                    demo_value_motes,
                    demo_memo,
                    output: item.output.clone(),
                }
            })
            .collect();

        NotesResponse {
            anchor_root: encode_hex(&self.ledger.accumulator.root()),
            spent_nullifiers: self
                .ledger
                .spent_nullifiers
                .iter()
                .map(|n| encode_hex(n))
                .collect(),
            outputs,
            from_leaf: start,
            total_outputs,
            has_more: end < total_outputs,
        }
    }

    /// Generates an accumulator Merkle proof for `leaf_index`.
    pub fn merkle_proof(&self, leaf_index: usize) -> Result<ProofResponse, String> {
        let proof = self
            .ledger
            .accumulator
            .prove(leaf_index)
            .ok_or_else(|| format!("leaf index {leaf_index} out of bounds"))?;
        Ok(ProofResponse {
            anchor_root: encode_hex(&self.ledger.accumulator.root()),
            leaf_index,
            proof,
        })
    }
}

fn persist_peer_book_if_changed(
    book_path: &Path,
    p2p: &P2pNode,
    last_saved: &mut Vec<std::net::SocketAddr>,
) {
    let mut peers = p2p.known_peers();
    peers.sort_unstable();
    peers.dedup();
    if peers == *last_saved {
        return;
    }
    let allow_loopback =
        p2p.local_addr().ip().is_loopback() || peers.iter().any(|addr| addr.ip().is_loopback());
    if let Err(err) = save_peer_book_filtered(book_path, &peers, None, allow_loopback) {
        eprintln!(
            "failed persisting peer book '{}': {err}",
            book_path.display()
        );
    } else {
        *last_saved = peers;
    }
}

/// Spawns a background polling loop that verifies P2P txs in parallel outside locks and syncs multi-operator DAG headers.
pub fn try_spawn_p2p_sync_loop(
    engine: Arc<RwLock<NodeEngine>>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(String::from("veylith-p2p-sync"))
        .spawn(move || p2p_sync_loop_body(engine, shutdown))
}

/// Spawns a background P2P sync loop (convenience wrapper over `try_spawn_p2p_sync_loop`).
pub fn spawn_p2p_sync_loop(
    engine: Arc<RwLock<NodeEngine>>,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || p2p_sync_loop_body(engine, shutdown))
}

fn p2p_sync_loop_body(engine: Arc<RwLock<NodeEngine>>, shutdown: Arc<AtomicBool>) {
    let mut tx_cursor = 0usize;
    let mut manifest_cursor = 0usize;
    let mut hdr_cursor = 0usize;
    let mut ckpt_cursor = 0usize;
    let mut last_rebroadcast = Instant::now() - Duration::from_secs(1);
    let mut last_peer_check = Instant::now() - Duration::from_secs(5);
    let mut last_pull_sync = Instant::now();
    let booted_from_persisted = engine.read().map(|e| e.next_round > 0).unwrap_or(false);
    let mut initial_pull_done = false;
    let mut pull_peer_cursor = 0usize;
    let pull_inflight = Arc::new(AtomicBool::new(false));
    let (pull_tx, pull_rx) =
        std::sync::mpsc::channel::<(veylith_net::PullSyncOutcome, Vec<IndexedPqOutput>)>();
    let mut responder_registered = false;
    let mut last_saved_peers: Vec<std::net::SocketAddr> = Vec::new();
    while !shutdown.load(Ordering::Acquire) {
        let (p2p_opt, book_path_opt, sync_status, quiescent_full_quorum) = engine
            .read()
            .ok()
            .map(|e| {
                let (att_cnt, comm_len) = e.checkpoint_quorum_progress();
                let quiet = !e.has_unapplied_local_work() && comm_len > 0 && att_cnt >= comm_len;
                (
                    e.p2p_node(),
                    e.peer_book_path().map(Path::to_path_buf),
                    e.p2p_sync_status(),
                    quiet,
                )
            })
            .unwrap_or((None, None, (1, 0, false, false), false));
        if let Some(p2p) = p2p_opt {
            if !responder_registered {
                let eng_ref = Arc::clone(&engine);
                p2p.set_sync_responder(Arc::new(move |req_epoch, req_from_round| {
                    eng_ref
                        .read()
                        .ok()
                        .map(|g| g.build_p2p_sync_response(req_epoch, req_from_round))
                        .unwrap_or_default()
                }));
                let eng_pq_ref = Arc::clone(&engine);
                p2p.set_pq_notes_responder(Arc::new(move |from_leaf, limit| {
                    eng_pq_ref
                        .read()
                        .ok()
                        .map(|g| g.pq_notes_p2p_slice(from_leaf, limit))
                        .unwrap_or((0, Vec::new()))
                }));
                responder_registered = true;
            }

            let (cur_epoch, cur_round, is_observer, needs_pull) = sync_status;
            let should_pull = (!initial_pull_done
                && (is_observer || booted_from_persisted)
                && last_pull_sync.elapsed() >= Duration::from_millis(500))
                || (is_observer && last_pull_sync.elapsed() >= Duration::from_secs(2))
                || (needs_pull && last_pull_sync.elapsed() >= Duration::from_millis(750));
            if should_pull && p2p.peer_count() > 0 && !pull_inflight.swap(true, Ordering::AcqRel) {
                last_pull_sync = Instant::now();
                initial_pull_done = true;
                let p2p_bg = Arc::clone(&p2p);
                let eng_bg = Arc::clone(&engine);
                let inflight_bg = Arc::clone(&pull_inflight);
                let tx_bg = pull_tx.clone();
                let mut cursor_bg = pull_peer_cursor;
                pull_peer_cursor = pull_peer_cursor.wrapping_add(1);
                if std::thread::Builder::new()
                    .name(String::from("veylith-p2p-pull"))
                    .spawn(move || {
                        if let Some((peer, Ok(outcome))) =
                            p2p_bg.pull_sync_from_any_peer(cur_epoch, cur_round, &mut cursor_bg)
                        {
                            let mut pulled_pq_outputs = Vec::new();
                            if let Some(ref raw_bundle) = outcome.checkpoint_bundle {
                                if let Ok(bundle) =
                                    serde_json::from_slice::<CheckpointSyncBundle>(raw_bundle)
                                {
                                    if bundle.pq_outputs_detached {
                                        let precheck = eng_bg.read().ok().and_then(|g| {
                                            g.verify_checkpoint_quorum_for_detached_fetch(&bundle)
                                                .ok()
                                                .map(|meta| {
                                                    let prefix =
                                                        if g.ledger.pq_committed_outputs.len()
                                                            <= meta.0
                                                        {
                                                            g.ledger.pq_committed_outputs.clone()
                                                        } else {
                                                            Vec::new()
                                                        };
                                                    (meta, prefix)
                                                })
                                        });
                                        if let Some(((target_count, _, expected_digest), mut assembled)) =
                                            precheck
                                        {
                                            let prefix_len = assembled.len();
                                            let tail_ok = if prefix_len < target_count {
                                                match p2p_bg.pull_pq_notes_range(
                                                    peer,
                                                    prefix_len as u64,
                                                    target_count,
                                                ) {
                                                    Ok(tail) => {
                                                        assembled.extend(tail);
                                                        true
                                                    }
                                                    Err(_) => false,
                                                }
                                            } else {
                                                true
                                            };
                                            if tail_ok
                                                && assembled.len() == target_count
                                                && veylith_ledger::compute_pq_outputs_digest(
                                                    &assembled,
                                                ) == expected_digest
                                            {
                                                pulled_pq_outputs = assembled;
                                            } else if prefix_len > 0 {
                                                if let Ok(full) = p2p_bg.pull_pq_notes_range(
                                                    peer,
                                                    0,
                                                    target_count,
                                                ) {
                                                    if full.len() == target_count
                                                        && veylith_ledger::compute_pq_outputs_digest(
                                                            &full,
                                                        ) == expected_digest
                                                    {
                                                        pulled_pq_outputs = full;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let _ = tx_bg.send((outcome, pulled_pq_outputs));
                        }
                        inflight_bg.store(false, Ordering::Release);
                    })
                    .is_err()
                {
                    pull_inflight.store(false, Ordering::Release);
                }
            }

            let mut pulled_manifests = Vec::new();
            let mut pulled_txs = Vec::new();
            let mut pulled_hdrs = Vec::new();
            let mut pulled_atts = Vec::new();
            while let Ok((outcome, pulled_pq_outputs)) = pull_rx.try_recv() {
                if let Some(raw_bundle) = outcome.checkpoint_bundle {
                    if let Ok(bundle) = serde_json::from_slice::<CheckpointSyncBundle>(&raw_bundle)
                    {
                        if let Ok(mut guard) = engine.write() {
                            let _ = guard.import_verified_checkpoint_with_pq_outputs(
                                bundle,
                                pulled_pq_outputs,
                            );
                        }
                    }
                }
                pulled_manifests.extend(outcome.manifests);
                pulled_txs.extend(outcome.txs);
                pulled_hdrs.extend(outcome.headers);
                pulled_atts.extend(outcome.attestations);
            }

            let (mut raw_txs, next_tx_cursor, tx_dropped) =
                p2p.received_txs_since_with_cursor(tx_cursor);
            let (mut raw_manifests, next_manifest_cursor, manifest_dropped) =
                p2p.received_manifests_since_with_cursor(manifest_cursor);
            let (mut raw_hdrs, next_hdr_cursor, hdr_dropped) =
                p2p.received_headers_since_with_cursor(hdr_cursor);
            let (mut raw_atts, next_ckpt_cursor, _ckpt_dropped) =
                p2p.received_checkpoint_attestations_since_with_cursor(ckpt_cursor);
            tx_cursor = next_tx_cursor;
            manifest_cursor = next_manifest_cursor;
            hdr_cursor = next_hdr_cursor;
            ckpt_cursor = next_ckpt_cursor;
            raw_manifests.extend(pulled_manifests);
            raw_txs.extend(pulled_txs);
            raw_hdrs.extend(pulled_hdrs);
            raw_atts.extend(pulled_atts);
            let gap_detected = tx_dropped || manifest_dropped || hdr_dropped;
            if gap_detected {
                eprintln!(
                        "p2p sync cursor eviction gap detected (tx_dropped={tx_dropped}, manifest_dropped={manifest_dropped}, hdr_dropped={hdr_dropped}); checkpoint sync required to recover missed history"
                    );
            }

            let pending_raw = if raw_txs.is_empty() {
                Vec::new()
            } else if let Ok(guard) = engine.read() {
                guard.filter_unseen_raw_txs(raw_txs)
            } else {
                raw_txs
            };
            let verified_txs: Vec<VerifiedCryptoTx> = if pending_raw.is_empty() {
                Vec::new()
            } else {
                VerifiedCryptoTx::verify_batch_parallel(pending_raw)
                    .into_iter()
                    .filter_map(Result::ok)
                    .collect()
            };

            let rebroadcast_interval = if quiescent_full_quorum {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(500)
            };
            let should_rebroadcast =
                gap_detected || last_rebroadcast.elapsed() >= rebroadcast_interval;
            let mut rebroadcast_hdrs = Vec::new();
            let mut rebroadcast_manifests = Vec::new();
            let mut rebroadcast_txs = Vec::new();
            let mut rebroadcast_atts = Vec::new();
            let mut outgoing_txs = Vec::new();
            let mut outgoing_manifests = Vec::new();
            let mut outgoing_hdrs = Vec::new();
            let mut outgoing_atts = Vec::new();

            if !verified_txs.is_empty()
                || !raw_manifests.is_empty()
                || !raw_hdrs.is_empty()
                || !raw_atts.is_empty()
                || should_rebroadcast
            {
                if let Ok(mut guard) = engine.write() {
                    if gap_detected {
                        guard.record_p2p_sync_gap(tx_dropped, manifest_dropped, hdr_dropped);
                    }
                    let received_manifests_or_txs =
                        !raw_manifests.is_empty() || !verified_txs.is_empty();
                    if !raw_manifests.is_empty() {
                        guard.apply_remote_manifests(raw_manifests);
                    }
                    if !verified_txs.is_empty() {
                        let (_, gossip) = guard.apply_external_verified_batch(verified_txs);
                        outgoing_manifests.extend(gossip.manifests);
                        outgoing_hdrs.extend(gossip.headers);
                    }
                    if !raw_hdrs.is_empty()
                        || received_manifests_or_txs
                        || (should_rebroadcast && guard.has_unapplied_local_work())
                    {
                        let (_, hdrs, manifests, slash_txs) = guard.apply_remote_headers(raw_hdrs);
                        outgoing_manifests.extend(manifests);
                        outgoing_hdrs.extend(hdrs);
                        outgoing_txs.extend(slash_txs);
                    }
                    if let Ok((local_atts, changed)) = guard.collect_local_checkpoint_attestations()
                    {
                        if changed {
                            outgoing_atts = local_atts;
                        } else if should_rebroadcast {
                            rebroadcast_atts = local_atts;
                        }
                    }
                    if !raw_atts.is_empty() {
                        guard.ingest_remote_checkpoint_attestations(raw_atts);
                    }
                    if should_rebroadcast {
                        rebroadcast_hdrs = guard.uncertified_local_headers();
                        let (uncommitted_manifests, uncommitted_txs) =
                            guard.uncommitted_manifests_and_txs();
                        rebroadcast_manifests = uncommitted_manifests;
                        rebroadcast_txs = uncommitted_txs;
                        last_rebroadcast = Instant::now();
                    }
                }
            }

            p2p.rebroadcast_consensus_bundle(
                &rebroadcast_manifests,
                &rebroadcast_txs,
                &rebroadcast_hdrs,
                &rebroadcast_atts,
            );
            if !outgoing_txs.is_empty() {
                // Broadcast slash proofs directly as well as registering them locally so
                // Dandelion stem embargo cannot delay equivocation punishment.
                p2p.rebroadcast_txs(&outgoing_txs);
                for tx in outgoing_txs {
                    let _ = p2p.submit_local_tx(tx);
                }
            }
            p2p.broadcast_consensus_batch(outgoing_manifests, outgoing_hdrs, outgoing_atts);
            if let Some(ref book_path) = book_path_opt {
                if last_peer_check.elapsed() >= Duration::from_millis(500) {
                    persist_peer_book_if_changed(book_path, &p2p, &mut last_saved_peers);
                    last_peer_check = Instant::now();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Ok(guard) = engine.read() {
        if let (Some(p2p), Some(book_path)) = (guard.p2p_node(), guard.peer_book_path()) {
            persist_peer_book_if_changed(book_path, &p2p, &mut last_saved_peers);
        }
    }
}
