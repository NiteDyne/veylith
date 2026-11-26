//! Core stateful VeyDAG + Ledger validator node engine and persistence helpers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use veylith_consensus::{ConsensusError, DagHeader, EpochValidator, VeyDag};
use veylith_crypto::onion::OnionKeypair;
use veylith_crypto::{
    decode_hex32, decrypt_note_memo, derive_key_image_nullifier, derive_stealth_output, encode_hex,
    encrypt_note_memo, format_transparent_address, hash32,
    prove_asset_payment_disclosure_as_recipient, prove_blinding_excess, prove_spend_auth,
    random_nonzero_scalar, random_scalar, verify_payment_disclosure, AssetId, DeterministicRng,
    EpochTrapdoorSchedule, MerkleAccumulator, RangeProof64, StealthKeypair, TrapdoorValidatorKey,
    ValueCommitment,
};
use veylith_ledger::{
    compute_tx_binding, LedgerState, RestitutionVault, ShieldedOutput, ShieldedSpend,
    VerifiedCryptoTx, VeyTx, MOTES_PER_VYLT,
};
use veylith_net::{current_unix_secs, BridgeDirectory, BridgeTicket, P2pNode};
use veylith_storage::{FileLedgerStore, LedgerStore};
use zeroize::{Zeroize, Zeroizing};

use crate::types::*;
use crate::{
    BRIDGE_ANNOUNCE_MAX_REQS, BRIDGE_ANNOUNCE_WINDOW_SECS, DEFAULT_FEE_MOTES, EPOCH_ROUNDS,
    MAX_APPLIED_TX_DIGESTS, MAX_BATCH_TXS, MAX_FAUCET_ENTRIES, MAX_PENDING_REMOTE_HEADERS,
    MAX_RATE_LIMIT_IPS, MAX_TRANSPARENT_HISTORY, MAX_TX_LOG, MAX_TX_LOOKUP, ONION_RATE_MAX_REQS,
    ONION_RATE_WINDOW_SECS, VALIDATOR_STAKE_VYLT,
};

struct BootstrappedChain {
    ledger: LedgerState,
    dag: VeyDag,
    epoch: u64,
    schedules: Vec<Option<EpochTrapdoorSchedule>>,
    loaded_persisted: bool,
}

impl BootstrappedChain {
    fn from_persisted(
        persisted_ledger: LedgerState,
        validators: &[TrapdoorValidatorKey],
    ) -> Result<Self, String> {
        let last_epoch = persisted_ledger
            .stakes
            .iter()
            .map(|s| s.epoch)
            .max()
            .unwrap_or(1);
        let dummy_committee: Vec<EpochValidator> = validators
            .iter()
            .map(|v| EpochValidator {
                burn_commitment: v.burn_commitment,
                epoch_slope_root: [0u8; 32],
            })
            .collect();
        let dummy_dag = VeyDag::new(last_epoch, EPOCH_ROUNDS, dummy_committee)
            .map_err(|e| format!("dag init failed: {e}"))?;
        Ok(Self {
            ledger: persisted_ledger,
            dag: dummy_dag,
            epoch: last_epoch,
            schedules: vec![None; validators.len()],
            loaded_persisted: true,
        })
    }

    fn fresh_genesis(validators: &[TrapdoorValidatorKey]) -> Result<Self, String> {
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

        let epoch = 1u64;
        let mut schedules = Vec::with_capacity(validators.len());
        let mut committee = Vec::with_capacity(validators.len());
        for v in validators {
            let sched = v
                .prepare_epoch(epoch, EPOCH_ROUNDS)
                .ok_or_else(|| String::from("invalid epoch schedule"))?;
            ledger
                .register_stake(
                    epoch,
                    EPOCH_ROUNDS,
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
        let dag = VeyDag::new(epoch, EPOCH_ROUNDS, committee)
            .map_err(|e| format!("dag init failed: {e}"))?;
        Ok(Self {
            ledger,
            dag,
            epoch,
            schedules,
            loaded_persisted: false,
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
        self.entries
            .retain(|_, (started, _)| started.elapsed() < self.window);
        if let Some((started, count)) = self.entries.get_mut(key) {
            if *count >= self.max_reqs {
                let wait = self
                    .window
                    .saturating_sub(started.elapsed())
                    .as_secs()
                    .max(1);
                return Err(wait);
            }
            *count += 1;
            return Ok(());
        }
        if self.entries.len() >= MAX_RATE_LIMIT_IPS {
            return Err(self.window.as_secs().max(1));
        }
        self.entries.insert(key.to_owned(), (Instant::now(), 1));
        Ok(())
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
            let raw = fs::read_to_string(&key_path)
                .map_err(|e| format!("failed reading validator_keys.secret.json: {e}"))?;
            let records: Vec<PersistedValidatorKeyRecord> = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid validator_keys.secret.json: {e}"))?;
            if records.len() != 4 {
                return Err(String::from(
                    "validator_keys.secret.json must contain 4 validators",
                ));
            }
            let mut out = Vec::with_capacity(4);
            for rec in records {
                let mut sk_bytes = decode_hex32(&rec.burn_secret_hex)
                    .ok_or_else(|| String::from("invalid validator burn_secret_hex"))?;
                let nf_burn_opt = Scalar::from_canonical_bytes(sk_bytes).into_option();
                sk_bytes.zeroize();
                let nf_burn_secret = nf_burn_opt
                    .ok_or_else(|| String::from("non-canonical validator burn_secret"))?;
                if nf_burn_secret == Scalar::ZERO {
                    return Err(String::from("zero validator burn_secret"));
                }
                let round_seed = decode_hex32(&rec.round_seed_hex)
                    .ok_or_else(|| String::from("invalid validator round_seed_hex"))?;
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
                    round_seed,
                });
            }
            return Ok(out);
        }
    }

    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut OsRng))
        .collect();
    if let Some(dir) = data_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating validator key directory: {e}"))?;
        let key_path = dir.join("validator_keys.secret.json");
        let tmp_path = dir.join("validator_keys.secret.json.tmp");
        let records: Vec<PersistedValidatorKeyRecord> = validators
            .iter()
            .map(|v| PersistedValidatorKeyRecord {
                burn_secret_hex: encode_hex(&v.nf_burn_secret.to_bytes()),
                round_seed_hex: encode_hex(&v.round_seed),
                burn_commitment_hex: encode_hex(&v.burn_commitment),
            })
            .collect();
        let encoded = serde_json::to_vec_pretty(&records)
            .map_err(|e| format!("failed serializing validator keys: {e}"))?;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating validator_keys.secret.json.tmp: {e}"))?;
        if let Err(e) = f.write_all(&encoded).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed writing validator_keys.secret.json.tmp: {e}"
            ));
        }
        fs::rename(&tmp_path, &key_path)
            .map_err(|e| format!("failed committing validator_keys.secret.json: {e}"))?;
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
            return OnionKeypair::from_secret_bytes(&bytes)
                .map_err(|e| format!("invalid scalar in onion_key.secret.hex: {e}"));
        }
    }

    let key = OnionKeypair::generate(&mut OsRng);
    if let Some(dir) = data_dir {
        fs::create_dir_all(dir).map_err(|e| format!("failed creating onion key directory: {e}"))?;
        let key_path = dir.join("onion_key.secret.hex");
        let tmp_path = dir.join("onion_key.secret.hex.tmp");
        let secret_bytes = key.to_secret_bytes();
        let secret_hex = Zeroizing::new(encode_hex(&*secret_bytes));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating onion_key.secret.hex.tmp: {e}"))?;
        if let Err(e) = f
            .write_all(secret_hex.as_bytes())
            .and_then(|_| f.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed writing onion_key.secret.hex.tmp: {e}"));
        }
        fs::rename(&tmp_path, &key_path)
            .map_err(|e| format!("failed committing onion_key.secret.hex: {e}"))?;
    }
    Ok(key)
}

/// Stateful 4-validator VeyDAG + Ledger devnet/testnet engine.
pub struct NodeEngine {
    rng: DeterministicRng,
    mode: NodeMode,
    faucet_enabled: bool,
    faucet_cooldown_secs: u64,
    max_faucet_vylt: u64,
    faucet_last_claim: HashMap<String, Instant>,
    last_p2p_shield: Option<Instant>,
    pub ledger: LedgerState,
    pub dag: VeyDag,
    pub epoch: u64,
    pub epoch_rounds: u64,
    pub next_round: u64,
    confirm_until_round: u64,
    pub(crate) validator_slots: Option<Vec<usize>>,
    pending_remote_headers: VecDeque<DagHeader>,
    pub(crate) validators: Vec<TrapdoorValidatorKey>,
    schedules: Vec<Option<EpochTrapdoorSchedule>>,
    demo_wallets: Vec<(String, StealthKeypair)>,
    tx_log: VecDeque<FinalizedTxRecord>,
    tx_by_digest: HashMap<[u8; 32], FinalizedTxRecord>,
    tx_by_digest_order: VecDeque<[u8; 32]>,
    transparent_history: HashMap<[u8; 32], VecDeque<TransparentTxRecord>>,
    applied_tx_order: VecDeque<[u8; 32]>,
    applied_tx_digests: HashSet<[u8; 32]>,
    onion_key: OnionKeypair,
    onion_tag_order: VecDeque<[u8; 32]>,
    onion_tags: HashSet<[u8; 32]>,
    onion_limiter: IpRateLimiter,
    bridge_limiter: IpRateLimiter,
    bridge_dir: BridgeDirectory,
    round_log: Vec<RoundRecord>,
    pub(crate) store: Option<Arc<dyn LedgerStore>>,
    p2p: Option<Arc<P2pNode>>,
}

/// Outbound transactions and DAG headers produced under lock to flush after releasing `Mutex<NodeEngine>`.
#[derive(Clone, Default)]
pub struct PendingGossipBatch {
    pub p2p: Option<Arc<P2pNode>>,
    pub txs: Vec<VeyTx>,
    pub headers: Vec<DagHeader>,
}

impl PendingGossipBatch {
    /// Broadcasts queued transactions and DAG headers over P2P outside the engine lock.
    pub fn flush(self) {
        let Some(p2p) = self.p2p else {
            return;
        };
        for tx in self.txs {
            let _ = p2p.submit_local_tx(tx);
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
        if validators.is_empty() {
            return Err(String::from("node requires at least one validator"));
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
        let persisted = match &store {
            Some(s) => s
                .load_ledger()
                .map_err(|e| format!("failed loading persisted ledger: {e}"))?,
            None => None,
        };
        let chain = match persisted {
            Some(persisted_ledger) => {
                BootstrappedChain::from_persisted(persisted_ledger, &validators)?
            }
            None => BootstrappedChain::fresh_genesis(&validators)?,
        };
        Self::assemble_and_warmup(config, validators, store, chain)
    }

    fn assemble_and_warmup(
        config: NodeConfig,
        validators: Vec<TrapdoorValidatorKey>,
        store: Option<Arc<dyn LedgerStore>>,
        chain: BootstrappedChain,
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
        let mut engine = Self {
            rng,
            mode: config.mode,
            faucet_enabled: config.enable_faucet,
            faucet_cooldown_secs: config.faucet_cooldown_secs,
            max_faucet_vylt: config.max_faucet_vylt.max(1),
            faucet_last_claim: HashMap::new(),
            last_p2p_shield: None,
            ledger: chain.ledger,
            dag: chain.dag,
            epoch: chain.epoch,
            epoch_rounds: EPOCH_ROUNDS,
            next_round: 0,
            confirm_until_round: 0,
            validator_slots: config.validator_slots,
            pending_remote_headers: VecDeque::new(),
            validators,
            schedules: chain.schedules,
            demo_wallets,
            tx_log: VecDeque::new(),
            tx_by_digest: HashMap::new(),
            tx_by_digest_order: VecDeque::new(),
            transparent_history: HashMap::new(),
            applied_tx_order: VecDeque::new(),
            applied_tx_digests: HashSet::new(),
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
            bridge_dir: BridgeDirectory::default(),
            round_log: Vec::new(),
            store,
            p2p: None,
        };
        if chain.loaded_persisted {
            engine.rollover_epoch()?;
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
        Ok(engine)
    }
    /// Returns the runtime mode (`Demo` or `Testnet`).
    pub fn mode(&self) -> NodeMode {
        self.mode
    }

    /// Attaches a live `veylith-net` P2P node for Dandelion++ transaction gossip.
    pub fn attach_p2p(&mut self, p2p: Arc<P2pNode>) {
        self.p2p = Some(p2p);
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

    /// Returns currently valid non-expired `BridgeTicket`s registered with this node.
    pub fn list_bridges(&mut self) -> BridgesResponse {
        BridgesResponse {
            bridges: self.bridge_dir.active_tickets(current_unix_secs()),
        }
    }

    /// Verifies and registers a signed `BridgeTicket`, enforcing per-IP announcement rate limits.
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
        let active_bridges = self
            .bridge_dir
            .announce(ticket, current_unix_secs())
            .map_err(|e| ("400 Bad Request", format!("bridge ticket rejected: {e}")))?;
        Ok(BridgeAnnounceResponse {
            accepted: true,
            active_bridges,
        })
    }

    fn active_validator_indices(&self) -> Vec<usize> {
        self.validators
            .iter()
            .enumerate()
            .filter_map(|(idx, v)| {
                let is_slashed = self
                    .ledger
                    .stakes
                    .iter()
                    .any(|s| s.burn_commitment == v.burn_commitment && s.slashed);
                (!is_slashed).then_some(idx)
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

    fn round_parent_digests(&self, round: u64) -> Vec<[u8; 32]> {
        self.dag
            .headers
            .iter()
            .filter_map(|((r, _), h)| (*r == round).then_some(h.digest()))
            .collect()
    }

    /// Returns locally authored headers for recent rounds that still lack full committee observations.
    pub fn uncertified_local_headers(&self) -> Vec<DagHeader> {
        if self.validator_slots.is_none() || self.next_round == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let committee_len = self.dag.committee.len();
        let start = self.next_round.saturating_sub(3);
        let local_burn: HashSet<[u8; 32]> = self
            .local_signer_indices()
            .into_iter()
            .map(|i| self.validators[i].burn_commitment)
            .collect();
        for r in start..self.next_round {
            let round_count = self.dag.headers.keys().filter(|(hr, _)| *hr == r).count();
            if round_count < committee_len {
                for ((hr, author), hdr) in &self.dag.headers {
                    if *hr == r && local_burn.contains(author) {
                        out.push(hdr.clone());
                    }
                }
            }
        }
        out
    }

    fn rollover_epoch(&mut self) -> Result<(), String> {
        self.epoch += 1;
        self.next_round = 0;
        self.confirm_until_round = 0;
        self.pending_remote_headers.clear();
        let mut committee = Vec::new();
        let mut next_schedules = Vec::with_capacity(self.validators.len());
        let active: HashSet<usize> = self.active_validator_indices().into_iter().collect();

        for (idx, v) in self.validators.iter().enumerate() {
            if active.contains(&idx) {
                let sched = v
                    .prepare_epoch(self.epoch, self.epoch_rounds)
                    .ok_or_else(|| String::from("failed to prepare rollover epoch"))?;
                self.ledger
                    .register_stake(
                        self.epoch,
                        self.epoch_rounds,
                        v.burn_commitment,
                        sched.epoch_slope_root,
                        VALIDATOR_STAKE_VYLT * MOTES_PER_VYLT,
                    )
                    .map_err(|e| format!("rollover stake registration failed: {e}"))?;
                committee.push(EpochValidator {
                    burn_commitment: v.burn_commitment,
                    epoch_slope_root: sched.epoch_slope_root,
                });
                next_schedules.push(Some(sched));
            } else {
                next_schedules.push(None);
            }
        }

        self.schedules = next_schedules;
        self.dag = VeyDag::new(self.epoch, self.epoch_rounds, committee)
            .map_err(|e| format!("rollover dag init failed: {e}"))?;
        Ok(())
    }

    /// Advances the local VeyDAG committee by one round and returns newly signed headers.
    pub fn advance_round_collect_headers(
        &mut self,
        batch_tx_digests: &[[u8; 32]],
    ) -> Result<(u64, Vec<DagHeader>), String> {
        if self.next_round >= self.epoch_rounds {
            self.rollover_epoch()?;
        }

        let round = self.next_round;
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

        let batch_root = if batch_tx_digests.is_empty() {
            hash32(
                b"veylith.batch.empty.v1",
                &[&self.epoch.to_le_bytes(), &round.to_le_bytes()],
            )
        } else {
            let refs: Vec<&[u8]> = batch_tx_digests.iter().map(|d| d.as_slice()).collect();
            hash32(b"veylith.batch.txs.v1", &refs)
        };

        let signers = self.local_signer_indices();
        let before_commits = self.dag.committed_rounds.len();
        let mut emitted = Vec::with_capacity(signers.len());

        for idx in signers {
            let v = &self.validators[idx];
            if self.dag.headers.contains_key(&(round, v.burn_commitment)) {
                continue;
            }
            let Some(sched) = self.schedules[idx].as_ref() else {
                continue;
            };
            let placeholder = v
                .sign_round_header(sched, round, [0u8; 32])
                .ok_or_else(|| String::from("round out of epoch bounds"))?;
            let mut header = DagHeader {
                epoch: self.epoch,
                round,
                author_burn_commitment: v.burn_commitment,
                parents: parents.clone(),
                tx_batch_root: batch_root,
                round_sig: placeholder,
            };
            let d = header.digest();
            header.round_sig = v
                .sign_round_header(sched, round, d)
                .ok_or_else(|| String::from("header sign failed"))?;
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
            tx_count: batch_tx_digests.len(),
            committed_anchor,
        });
        if self.round_log.len() > 64 {
            let drop_n = self.round_log.len() - 64;
            self.round_log.drain(0..drop_n);
        }

        Ok((round, emitted))
    }

    /// Advances the local VeyDAG committee by one round, rolling epoch cleanly when needed.
    pub fn advance_round(&mut self, batch_tx_digests: &[[u8; 32]]) -> Result<u64, String> {
        let (round, _) = self.advance_round_collect_headers(batch_tx_digests)?;
        Ok(round)
    }

    fn propose_next_round_if_ready(
        &mut self,
        batch_tx_digests: &[[u8; 32]],
    ) -> Result<Option<(u64, Vec<DagHeader>)>, String> {
        if self.next_round >= self.epoch_rounds {
            self.rollover_epoch()?;
        }
        if self.next_round > 0 {
            let parent_count = self
                .dag
                .headers
                .keys()
                .filter(|(r, _)| *r == self.next_round - 1)
                .count();
            if parent_count < self.dag.quorum() {
                return Ok(None);
            }
        }
        self.advance_round_collect_headers(batch_tx_digests)
            .map(Some)
    }

    fn commit_dag_wave_for_batch(
        &mut self,
        batch_digests: &[[u8; 32]],
    ) -> Result<(u64, Vec<DagHeader>), String> {
        if self.validator_slots.is_none() {
            if self.next_round + 3 > self.epoch_rounds {
                self.rollover_epoch()?;
            }
            let mut emitted = Vec::new();
            let (_, h0) = self.advance_round_collect_headers(batch_digests)?;
            let (_, h1) = self.advance_round_collect_headers(&[])?;
            let (final_round, h2) = self.advance_round_collect_headers(&[])?;
            emitted.extend(h0);
            emitted.extend(h1);
            emitted.extend(h2);
            self.confirm_until_round = final_round;
            Ok((final_round, emitted))
        } else {
            if self.next_round >= self.epoch_rounds {
                self.rollover_epoch()?;
            }
            match self.propose_next_round_if_ready(batch_digests)? {
                Some((round, hdrs)) => {
                    let cap = self.epoch_rounds.saturating_sub(1);
                    self.confirm_until_round = self.confirm_until_round.max((round + 2).min(cap));
                    Ok((round, hdrs))
                }
                None => {
                    let cap = self.epoch_rounds.saturating_sub(1);
                    self.confirm_until_round =
                        self.confirm_until_round.max((self.next_round + 2).min(cap));
                    Ok((self.next_round.saturating_sub(1), Vec::new()))
                }
            }
        }
    }

    /// Inserts remote peer `DagHeader`s (retrying out-of-order parents), catches equivocators, and proposes ready confirmation rounds.
    pub fn apply_remote_headers(
        &mut self,
        incoming: Vec<DagHeader>,
    ) -> (usize, Vec<DagHeader>, Vec<VeyTx>) {
        let mut queue: Vec<DagHeader> = self.pending_remote_headers.drain(..).collect();
        queue.extend(incoming);
        queue.sort_by_key(|h| h.round);

        let mut inserted = 0usize;
        let mut max_seen_round: Option<u64> = None;
        let mut slash_txs = Vec::new();

        loop {
            let mut made_progress = false;
            let mut next_deferred = Vec::new();
            for hdr in queue {
                if hdr.epoch != self.epoch || hdr.round >= self.epoch_rounds {
                    continue;
                }
                let round = hdr.round;
                match self.dag.insert_header(hdr.clone()) {
                    Ok(None) => {
                        inserted += 1;
                        made_progress = true;
                        max_seen_round = Some(max_seen_round.map_or(round, |m| m.max(round)));
                    }
                    Ok(Some(evidence)) => {
                        made_progress = true;
                        if self.ledger.apply_tx(&evidence.slash_tx).is_ok() {
                            if let Ok(digest) = Self::tx_digest(&evidence.slash_tx) {
                                self.record_applied_digest(digest);
                                self.push_tx_log_with_digest(
                                    digest,
                                    FinalizedTxRecord {
                                        kind: String::from("Validator Slashed"),
                                        epoch: self.epoch,
                                        committed_round: round,
                                        digest: encode_hex(&digest),
                                        summary: String::from(
                                            "Double-sign detected across peers — stake burned",
                                        ),
                                    },
                                    Some(&evidence.slash_tx),
                                );
                            }
                            if let Some(s) = &self.store {
                                let _ = s.persist_batch(
                                    &self.ledger,
                                    std::slice::from_ref(&evidence.slash_tx),
                                );
                            }
                            slash_txs.push(evidence.slash_tx);
                        }
                    }
                    Err(ConsensusError::InvalidParent) => {
                        if next_deferred.len() < MAX_PENDING_REMOTE_HEADERS {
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
            if self.pending_remote_headers.len() >= MAX_PENDING_REMOTE_HEADERS {
                self.pending_remote_headers.pop_front();
            }
            self.pending_remote_headers.push_back(hdr);
        }

        if let Some(r) = max_seen_round {
            if r > 0 {
                let cap = self.epoch_rounds.saturating_sub(1);
                self.confirm_until_round = self.confirm_until_round.max((r + 2).min(cap));
            }
        }

        let mut emitted = Vec::new();
        if self.validator_slots.is_some() {
            while self.next_round <= self.confirm_until_round && self.next_round < self.epoch_rounds
            {
                match self.propose_next_round_if_ready(&[]) {
                    Ok(Some((_, hdrs))) => emitted.extend(hdrs),
                    _ => break,
                }
            }
        }

        (inserted, emitted, slash_txs)
    }

    fn record_applied_digest(&mut self, digest: [u8; 32]) {
        if self.applied_tx_digests.insert(digest) {
            if self.applied_tx_order.len() >= MAX_APPLIED_TX_DIGESTS {
                if let Some(oldest) = self.applied_tx_order.pop_front() {
                    self.applied_tx_digests.remove(&oldest);
                }
            }
            self.applied_tx_order.push_back(digest);
        }
    }

    fn push_tx_log(&mut self, record: FinalizedTxRecord) {
        if self.tx_log.len() >= MAX_TX_LOG {
            self.tx_log.pop_front();
        }
        self.tx_log.push_back(record);
    }

    fn push_transparent_history_entry(&mut self, account: [u8; 32], item: TransparentTxRecord) {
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
            VeyTx::Mixed { .. }
            | VeyTx::Shielded { .. }
            | VeyTx::RingShielded { .. }
            | VeyTx::Slash { .. } => {}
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

    fn tx_digest(tx: &VeyTx) -> Result<[u8; 32], String> {
        let raw = tx.encode_binary();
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
                transparent_outputs,
                ..
            } => {
                let total: u64 = transparent_outputs
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.amount_motes));
                (
                    String::from("Unshield"),
                    format!(
                        "{} VYLT moved to {} public output(s)",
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
                String::from("Double-sign detected — stake burned"),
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

    /// Commits a pre-verified public transaction under lock (`POST /api/tx`), enforcing Testnet `OpsGasFloat` prohibition.
    pub fn submit_public_tx_verified_deferred(
        &mut self,
        vtx: VerifiedCryptoTx,
    ) -> DeferredHttpTxOutcome {
        if self.mode == NodeMode::Testnet {
            if let VeyTx::Mixed {
                transparent_in_motes,
                ..
            } = vtx.tx()
            {
                if *transparent_in_motes > 0 {
                    return Err((
                        "403 Forbidden",
                        String::from(
                            "transparent OpsGasFloat spends are disabled on /api/tx in testnet mode; use POST /api/faucet",
                        ),
                    ));
                }
            }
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
        let digest = Self::tx_digest(vtx.tx())?;
        if self.applied_tx_digests.contains(&digest) {
            return Err(String::from("transaction already applied"));
        }
        if matches!(vtx.tx(), VeyTx::Slash { .. }) && self.active_validator_indices().len() <= 1 {
            return Err(String::from(
                "cannot slash last active validator without emptying committee",
            ));
        }
        self.ledger
            .validate_tx_fee(vtx.tx())
            .map_err(|e| format!("ledger rejected fee: {e}"))?;
        self.ledger
            .apply_verified_tx(&vtx)
            .map_err(|e| format!("ledger rejected transaction: {e}"))?;

        let tx = vtx.into_tx();
        let (final_round, emitted_headers) = self.commit_dag_wave_for_batch(&[digest])?;
        self.ledger.fee_market.update_after_block(1);
        let (kind, summary) = Self::summarize_tx(&tx);

        self.record_applied_digest(digest);
        self.push_tx_log_with_digest(
            digest,
            FinalizedTxRecord {
                kind,
                epoch: self.epoch,
                committed_round: final_round,
                digest: encode_hex(&digest),
                summary,
            },
            Some(&tx),
        );

        if let Some(s) = &self.store {
            s.persist_batch(&self.ledger, std::slice::from_ref(&tx))
                .map_err(|e| format!("failed persisting ledger state: {e}"))?;
        }

        let gossip = PendingGossipBatch {
            p2p: self.p2p.clone(),
            txs: if broadcast_p2p { vec![tx] } else { Vec::new() },
            headers: emitted_headers,
        };

        Ok((
            SubmitTxResponse {
                tx_digest: encode_hex(&digest),
                epoch: self.epoch,
                committed_round: final_round,
                accumulator_root: encode_hex(&self.ledger.accumulator.root()),
            },
            gossip,
        ))
    }

    /// Applies a pre-verified batch of transactions in a single DAG wave and a single WAL append.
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
        let mut applied_txs = Vec::with_capacity(batch.len());
        let mut applied_digests = Vec::with_capacity(batch.len());
        let mut accepted_hex = Vec::with_capacity(batch.len());
        let mut rejected = 0usize;
        let mut forbidden_count = 0usize;

        for vtx in batch {
            if enforce_testnet_ops_guard && self.mode == NodeMode::Testnet {
                if let VeyTx::Mixed {
                    transparent_in_motes,
                    ..
                } = vtx.tx()
                {
                    if *transparent_in_motes > 0 {
                        rejected += 1;
                        forbidden_count += 1;
                        continue;
                    }
                }
            }
            let Ok(digest) = Self::tx_digest(vtx.tx()) else {
                rejected += 1;
                continue;
            };
            if self.applied_tx_digests.contains(&digest) {
                rejected += 1;
                continue;
            }
            if matches!(vtx.tx(), VeyTx::Slash { .. }) && self.active_validator_indices().len() <= 1
            {
                rejected += 1;
                continue;
            }
            if self.ledger.validate_tx_fee(vtx.tx()).is_err() {
                rejected += 1;
                continue;
            }
            if self.ledger.apply_verified_tx(&vtx).is_err() {
                rejected += 1;
                continue;
            }
            applied_txs.push(vtx.into_tx());
            applied_digests.push(digest);
            accepted_hex.push(encode_hex(&digest));
        }

        if applied_txs.is_empty() {
            if forbidden_count > 0 && forbidden_count == rejected {
                return Err((
                    "403 Forbidden",
                    String::from(
                        "transparent OpsGasFloat spends are disabled on /api/tx in testnet mode; use POST /api/faucet",
                    ),
                ));
            }
            return Err((
                "400 Bad Request",
                String::from("no transactions in batch could be applied"),
            ));
        }

        let (committed_round, emitted_headers) = self
            .commit_dag_wave_for_batch(&applied_digests)
            .map_err(|e| ("400 Bad Request", e))?;
        self.ledger.fee_market.update_after_block(applied_txs.len());

        for (tx, digest) in applied_txs.iter().zip(applied_digests.iter()) {
            let (kind, summary) = Self::summarize_tx(tx);
            self.record_applied_digest(*digest);
            self.push_tx_log_with_digest(
                *digest,
                FinalizedTxRecord {
                    kind,
                    epoch: self.epoch,
                    committed_round,
                    digest: encode_hex(digest),
                    summary,
                },
                Some(tx),
            );
        }

        if let Some(s) = &self.store {
            s.persist_batch(&self.ledger, &applied_txs).map_err(|e| {
                (
                    "500 Internal Server Error",
                    format!("failed persisting batch: {e}"),
                )
            })?;
        }

        let gossip = PendingGossipBatch {
            p2p: self.p2p.clone(),
            txs: if broadcast_txs {
                applied_txs
            } else {
                Vec::new()
            },
            headers: emitted_headers,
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

    fn allow_external_gossip_tx(&mut self, tx: &VeyTx) -> bool {
        if self.mode != NodeMode::Testnet {
            return true;
        }
        if let VeyTx::Mixed {
            transparent_in_motes,
            ..
        } = tx
        {
            if *transparent_in_motes > 0 {
                let max_allowed = self
                    .max_faucet_vylt
                    .saturating_mul(MOTES_PER_VYLT)
                    .saturating_add(self.ledger.fee_market.base_fee_motes.max(DEFAULT_FEE_MOTES));
                if *transparent_in_motes > max_allowed {
                    return false;
                }
                if self.faucet_cooldown_secs > 0 {
                    if let Some(prev) = self.last_p2p_shield {
                        if prev.elapsed().as_secs() < self.faucet_cooldown_secs {
                            return false;
                        }
                    }
                    self.last_p2p_shield = Some(Instant::now());
                }
            }
        }
        true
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

    /// Applies pre-verified gossiped transactions in one batch under lock, returning headers to gossip.
    pub fn apply_external_verified_batch(
        &mut self,
        verified: Vec<VerifiedCryptoTx>,
    ) -> (usize, PendingGossipBatch) {
        let mut allowed = Vec::with_capacity(verified.len());
        for vtx in verified {
            let Ok(digest) = Self::tx_digest(vtx.tx()) else {
                continue;
            };
            if self.applied_tx_digests.contains(&digest) || !self.allow_external_gossip_tx(vtx.tx())
            {
                continue;
            }
            allowed.push(vtx);
        }
        if allowed.is_empty() {
            return (0, PendingGossipBatch::default());
        }
        match self.submit_verified_batch_deferred(allowed, false, false) {
            Ok((resp, gossip)) => (resp.accepted, gossip),
            Err(_) => (0, PendingGossipBatch::default()),
        }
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

    pub(crate) fn faucet_shield_with_status_deferred(
        &mut self,
        requester_key: &str,
        address_raw: &str,
        amount_vylt: u64,
    ) -> DeferredHttpTxOutcome {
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
                return Err((
                    "429 Too Many Requests",
                    String::from("faucet rate-limit table full; retry shortly"),
                ));
            }
        }

        let recipient =
            parse_stealth_address_hex(address_raw).map_err(|e| ("400 Bad Request", e))?;
        let amount_motes = amount_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or_else(|| ("400 Bad Request", String::from("amount overflow")))?;
        let fee_motes = self.ledger.fee_market.base_fee_motes.max(DEFAULT_FEE_MOTES);
        let transparent_in = amount_motes
            .checked_add(fee_motes)
            .ok_or_else(|| ("400 Bad Request", String::from("amount + fee overflow")))?;

        let tx_sk = random_nonzero_scalar(&mut OsRng);
        let (stealth, shared) = derive_stealth_output(&recipient, tx_sk, 0)
            .ok_or_else(|| ("400 Bad Request", String::from("failed stealth derivation")))?;
        let blind = random_scalar(&mut OsRng);
        let (commit, range_proof) = RangeProof64::prove(&mut OsRng, amount_motes, blind);
        let memo = encrypt_note_memo(shared, &stealth, amount_motes, blind, "testnet-faucet");
        let out = ShieldedOutput::new(stealth, commit, range_proof, memo);

        let anchor = self.ledger.accumulator.root();
        let binding = compute_tx_binding(
            1,
            anchor,
            transparent_in,
            0,
            fee_motes,
            &[],
            &[out.commitment_hash],
        );
        let excess_proof = prove_blinding_excess(&mut OsRng, blind, &binding);

        let raw_tx = VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: transparent_in,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![out],
            fee_motes,
            excess_proof,
        };
        let vtx = VerifiedCryptoTx::verify(raw_tx)
            .map_err(|e| ("400 Bad Request", format!("faucet proof error: {e}")))?;

        let (resp, gossip) = self
            .submit_verified_tx_deferred(vtx, true)
            .map_err(|e| ("400 Bad Request", e))?;

        if cooldown > 0 {
            self.faucet_last_claim
                .insert(requester_key.to_owned(), Instant::now());
        }
        Ok((resp, gossip))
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
            let expected_cm = ShieldedOutput::compute_commitment(
                item.output.asset_id,
                &item.output.stealth,
                &item.output.value_commit,
                &item.output.memo,
            );
            if expected_cm != item.output.commitment_hash {
                continue;
            }
            let Some((spend_sk, shared)) = kp.recover_output(&item.output.stealth) else {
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
                plain.note_text,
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
            let (spend_sk, _) = sender_kp
                .recover_output(&out.stealth)
                .ok_or_else(|| String::from("failed recovering owned spend key"))?;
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
                memo_digest: out.memo.digest(),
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

        let verified = verify_payment_disclosure(
            &indexed.output.stealth,
            &indexed.output.value_commit,
            auditor.as_bytes(),
            &proof,
        );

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
        let verified = req.proof.asset_id == indexed.output.asset_id
            && verify_payment_disclosure(
                &indexed.output.stealth,
                &indexed.output.value_commit,
                req.auditor.as_bytes(),
                &req.proof,
            );
        Ok(VerifyDisclosureResponse {
            verified,
            leaf_index: req.leaf_index,
            amount_motes: req.proof.amount_motes,
            recipient_view_pk: encode_hex(&req.proof.recipient.view_pk),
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
        let v = &self.validators[idx];
        let sched = self.schedules[idx]
            .as_ref()
            .ok_or_else(|| String::from("missing epoch schedule"))?;
        let existing = self
            .dag
            .headers
            .get(&(target_round, v.burn_commitment))
            .ok_or_else(|| String::from("validator has no header at latest round"))?
            .clone();

        let conflict_root = hash32(
            b"veylith.equivocation.conflict.v1",
            &[&self.epoch.to_le_bytes(), &target_round.to_le_bytes()],
        );
        let placeholder = v
            .sign_round_header(sched, target_round, [0u8; 32])
            .ok_or_else(|| String::from("failed signing conflict header"))?;
        let mut evil = DagHeader {
            epoch: self.epoch,
            round: target_round,
            author_burn_commitment: v.burn_commitment,
            parents: existing.parents,
            tx_batch_root: conflict_root,
            round_sig: placeholder,
        };
        let d_evil = evil.digest();
        evil.round_sig = v
            .sign_round_header(sched, target_round, d_evil)
            .ok_or_else(|| String::from("failed signing conflict header"))?;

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
                    "Validator {} double-signed — {} VYLT slashed ({} VYLT burned, {} VYLT bounty)",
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

        let validators = self
            .validators
            .iter()
            .enumerate()
            .map(|(index, v)| {
                let (staked_motes, slashed) = latest_stakes
                    .get(&v.burn_commitment)
                    .copied()
                    .unwrap_or((0, false));
                ValidatorSummary {
                    index,
                    burn_commitment: encode_hex(&v.burn_commitment),
                    staked_motes,
                    slashed,
                }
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

        let valid_roots = self
            .ledger
            .valid_roots
            .iter()
            .map(|r| encode_hex(r))
            .collect();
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
            valid_roots,
            spent_nullifiers,
            transparent_pool_motes: self.ledger.transparent_pool_motes,
            shielded_pool_motes: self.ledger.shielded_pool_motes,
            burned_fees_motes: self.ledger.burned_fees_motes,
            total_slashed_motes: self.ledger.total_slashed_motes,
            base_fee_motes: self.ledger.fee_market.base_fee_motes,
            total_minted_rewards_motes: self.ledger.total_minted_rewards_motes,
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
        let outputs = self
            .ledger
            .committed_outputs
            .iter()
            .map(|item| {
                let mut demo_owner = None;
                let mut demo_value_motes = None;
                let mut demo_memo = None;
                let mut spent = false;

                for (name, kp) in &self.demo_wallets {
                    if let Some((spend_sk, shared)) = kp.recover_output(&item.output.stealth) {
                        let nf = derive_key_image_nullifier(spend_sk, &item.output.commitment_hash);
                        spent = self.ledger.spent_nullifiers.contains(&nf);
                        if let Some(plain) =
                            decrypt_note_memo(shared, &item.output.stealth, &item.output.memo)
                        {
                            let valid_commit = plain.asset_id == AssetId::NATIVE_VYLT
                                && item.output.asset_id == AssetId::NATIVE_VYLT
                                && item.output.commitment_hash
                                    == ShieldedOutput::compute_commitment(
                                        item.output.asset_id,
                                        &item.output.stealth,
                                        &item.output.value_commit,
                                        &item.output.memo,
                                    )
                                && ValueCommitment::commit_asset(
                                    plain.asset_id,
                                    plain.value_motes,
                                    plain.blinding,
                                ) == item.output.value_commit;
                            if valid_commit && plain.value_motes > 0 {
                                demo_owner = Some(name.clone());
                                demo_value_motes = Some(plain.value_motes);
                                demo_memo = Some(plain.note_text);
                            }
                        }
                        break;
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

/// Spawns a background polling loop that verifies P2P txs in parallel outside locks and syncs multi-operator DAG headers.
pub fn spawn_p2p_sync_loop(
    engine: Arc<Mutex<NodeEngine>>,
    shutdown: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut tx_cursor = 0usize;
        let mut hdr_cursor = 0usize;
        let mut last_rebroadcast = Instant::now() - Duration::from_secs(1);
        while !shutdown.load(Ordering::Acquire) {
            let p2p_opt = engine.lock().ok().and_then(|e| e.p2p_node());
            if let Some(p2p) = p2p_opt {
                let raw_txs = p2p.received_txs_since(tx_cursor);
                let raw_hdrs = p2p.received_headers_since(hdr_cursor);
                tx_cursor = tx_cursor.saturating_add(raw_txs.len());
                hdr_cursor = hdr_cursor.saturating_add(raw_hdrs.len());

                let verified_txs: Vec<VerifiedCryptoTx> = if raw_txs.is_empty() {
                    Vec::new()
                } else {
                    VerifiedCryptoTx::verify_batch_parallel(raw_txs)
                        .into_iter()
                        .filter_map(Result::ok)
                        .collect()
                };

                let should_rebroadcast = last_rebroadcast.elapsed() >= Duration::from_millis(250);
                let mut rebroadcast_hdrs = Vec::new();
                let mut outgoing_txs = Vec::new();
                let mut outgoing_hdrs = Vec::new();

                if !verified_txs.is_empty() || !raw_hdrs.is_empty() || should_rebroadcast {
                    if let Ok(mut guard) = engine.lock() {
                        if !verified_txs.is_empty() {
                            let (_, gossip) = guard.apply_external_verified_batch(verified_txs);
                            outgoing_hdrs.extend(gossip.headers);
                        }
                        if !raw_hdrs.is_empty() {
                            let (_, hdrs, slash_txs) = guard.apply_remote_headers(raw_hdrs);
                            outgoing_hdrs.extend(hdrs);
                            outgoing_txs.extend(slash_txs);
                        }
                        if should_rebroadcast {
                            rebroadcast_hdrs = guard.uncertified_local_headers();
                            last_rebroadcast = Instant::now();
                        }
                    }
                }

                if !rebroadcast_hdrs.is_empty() {
                    p2p.rebroadcast_headers(&rebroadcast_hdrs);
                }
                for tx in outgoing_txs {
                    let _ = p2p.submit_local_tx(tx);
                }
                for hdr in outgoing_hdrs {
                    let _ = p2p.broadcast_header(hdr);
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
}
