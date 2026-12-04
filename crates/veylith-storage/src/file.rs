use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use veylith_crypto::{encode_hex, hash32};
use veylith_ledger::{LedgerSnapshot, LedgerState, VeyTx};

use crate::{ct_eq_32, LedgerStore, StorageError, DEFAULT_WAL_CHECKPOINT_TXS};

const STATE_FILE_NAME: &str = "ledger_state.json";
const WAL_FILE_NAME: &str = "ledger.wal";
const SIGNED_ROUNDS_FILE_NAME: &str = "signed_rounds.json";
const CONSENSUS_STATE_FILE_NAME: &str = "consensus_state.bin";
const ENVELOPE_VERSION: u32 = 1;
const WAL_VERSION: u8 = 1;
const MAX_WAL_BATCH_TXS: usize = 16_384;
const MAX_LEDGER_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
struct SignedRoundRecord {
    epoch: u64,
    round: u64,
    author: [u8; 32],
    header_digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct SignedRoundsEnvelope {
    version: u32,
    mac: [u8; 32],
    entries: Vec<SignedRoundRecord>,
}

#[derive(Serialize, Deserialize)]
struct PersistedEnvelope {
    version: u32,
    blake3_hex: String,
    accumulator_root_hex: String,
    poseidon2_root_hex: String,
    snapshot_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cleared_wal_blake3_hex: Option<String>,
}

/// Crash-safe JSON checkpoint + BLAKE3-authenticated binary WAL persistence store.
#[derive(Clone, Debug)]
pub struct FileLedgerStore {
    dir: PathBuf,
    wal_checkpoint_interval: usize,
    wal_txs_since_checkpoint: Arc<AtomicUsize>,
    ledger_lock: Arc<Mutex<()>>,
    signed_rounds_lock: Arc<Mutex<()>>,
    consensus_lock: Arc<Mutex<()>>,
}

impl FileLedgerStore {
    /// Creates a store rooted at `dir` with default WAL checkpoint interval (`64` txs).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_checkpoint_interval(dir, DEFAULT_WAL_CHECKPOINT_TXS)
    }

    /// Creates a store rooted at `dir`, compacting the binary WAL every `interval.max(1)` txs.
    pub fn with_checkpoint_interval(dir: impl Into<PathBuf>, interval: usize) -> Self {
        Self {
            dir: dir.into(),
            wal_checkpoint_interval: interval.max(1),
            wal_txs_since_checkpoint: Arc::new(AtomicUsize::new(0)),
            ledger_lock: Arc::new(Mutex::new(())),
            signed_rounds_lock: Arc::new(Mutex::new(())),
            consensus_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Returns the path of the persisted ledger snapshot file.
    pub fn state_file_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE_NAME)
    }

    /// Returns the path of the binary write-ahead log file.
    pub fn wal_file_path(&self) -> PathBuf {
        self.dir.join(WAL_FILE_NAME)
    }

    pub(crate) fn backup_file_path(&self) -> PathBuf {
        self.dir.join("ledger_state.json.bak")
    }

    fn signed_rounds_file_path(&self) -> PathBuf {
        self.dir.join(SIGNED_ROUNDS_FILE_NAME)
    }

    pub(crate) fn signed_rounds_backup_file_path(&self) -> PathBuf {
        self.dir.join("signed_rounds.json.bak")
    }

    fn consensus_state_file_path(&self) -> PathBuf {
        self.dir.join(CONSENSUS_STATE_FILE_NAME)
    }

    #[cfg(unix)]
    fn sync_dir(&self) -> Result<(), StorageError> {
        let dir = fs::File::open(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;
        dir.sync_all().map_err(|e| StorageError::Io(e.to_string()))
    }

    #[cfg(not(unix))]
    fn sync_dir(&self) -> Result<(), StorageError> {
        Ok(())
    }

    fn write_atomic_private(
        &self,
        final_path: &Path,
        tmp_name: &str,
        bak_name: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        fs::create_dir_all(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;
        let tmp_path = self.dir.join(tmp_name);
        #[cfg(not(unix))]
        let bak_path = self.dir.join(bak_name);
        #[cfg(unix)]
        let _ = bak_name;

        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut tmp = opts
                .open(&tmp_path)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            if let Err(err) = tmp.write_all(bytes).and_then(|_| tmp.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StorageError::Io(err.to_string()));
            }
        }

        #[cfg(unix)]
        {
            fs::rename(&tmp_path, final_path).map_err(|e| StorageError::Io(e.to_string()))?;
            self.sync_dir()?;
        }

        #[cfg(not(unix))]
        {
            if final_path.exists() {
                if bak_path.exists() {
                    fs::remove_file(&bak_path).map_err(|e| StorageError::Io(e.to_string()))?;
                }
                fs::rename(final_path, &bak_path).map_err(|e| StorageError::Io(e.to_string()))?;
            }
            if let Err(err) = fs::rename(&tmp_path, final_path) {
                if bak_path.exists() {
                    let _ = fs::rename(&bak_path, final_path);
                }
                return Err(StorageError::Io(err.to_string()));
            }
            if bak_path.exists() {
                let _ = fs::remove_file(&bak_path);
            }
        }
        Ok(())
    }

    fn load_signed_round_records_from(
        &self,
        path: &Path,
    ) -> Result<Vec<SignedRoundRecord>, StorageError> {
        let meta = fs::metadata(path).map_err(|e| StorageError::Io(e.to_string()))?;
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "signed rounds file exceeds {MAX_LEDGER_FILE_BYTES} bytes"
            )));
        }
        let raw = fs::read_to_string(path).map_err(|e| StorageError::Io(e.to_string()))?;
        let env: SignedRoundsEnvelope =
            serde_json::from_str(&raw).map_err(|e| StorageError::Serialization(e.to_string()))?;
        if env.version != ENVELOPE_VERSION {
            return Err(StorageError::InvalidSnapshot(format!(
                "unsupported signed rounds envelope version {}",
                env.version
            )));
        }
        let entries_bytes = serde_json::to_vec(&env.entries)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let expected_mac = hash32(b"veylith.storage.file.signed_rounds.v1", &[&entries_bytes]);
        if !ct_eq_32(&expected_mac, &env.mac) {
            return Err(StorageError::ChecksumMismatch);
        }
        Ok(env.entries)
    }

    fn load_signed_round_records(&self) -> Result<Vec<SignedRoundRecord>, StorageError> {
        let final_path = self.signed_rounds_file_path();
        if final_path.exists() {
            return self.load_signed_round_records_from(&final_path);
        }
        let bak_path = self.signed_rounds_backup_file_path();
        if bak_path.exists() {
            let recovered = self.load_signed_round_records_from(&bak_path)?;
            fs::rename(&bak_path, &final_path).map_err(|e| StorageError::Io(e.to_string()))?;
            return Ok(recovered);
        }
        Ok(Vec::new())
    }

    fn acquire_process_lock(&self, lock_name: &str) -> Result<fs::File, StorageError> {
        fs::create_dir_all(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(self.dir.join(lock_name))
            .map_err(|e| StorageError::Io(e.to_string()))?;
        file.lock().map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(file)
    }

    /// Returns the root directory of this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Appends a verified transaction batch to `ledger.wal` in $O(1)$ per tx, compacting when threshold is hit.
    pub fn persist_batch(&self, ledger: &LedgerState, txs: &[VeyTx]) -> Result<(), StorageError> {
        let _guard = self
            .ledger_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("ledger store lock poisoned")))?;
        let _proc_lock = self.acquire_process_lock(".ledger.lock")?;
        if !self.state_file_path().exists() {
            return self.save_ledger_locked(ledger);
        }
        fs::create_dir_all(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;

        let payload_bytes = VeyTx::encode_batch_binary(txs)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let acc_root = ledger.accumulator.root();
        let p2_root = ledger.poseidon2_accumulator.root();
        let wal_mac = hash32(
            b"veylith.storage.wal.v1",
            &[&[WAL_VERSION], &acc_root, &p2_root, &payload_bytes],
        );

        let body_len = 1usize
            .checked_add(32 + 32 + 32)
            .and_then(|v| v.checked_add(payload_bytes.len()))
            .ok_or_else(|| StorageError::Serialization(String::from("WAL record overflow")))?;
        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| StorageError::Serialization(String::from("WAL record exceeds u32")))?;

        let mut frame = Vec::with_capacity(4 + body_len);
        frame.extend_from_slice(&body_len_u32.to_be_bytes());
        frame.push(WAL_VERSION);
        frame.extend_from_slice(&wal_mac);
        frame.extend_from_slice(&acc_root);
        frame.extend_from_slice(&p2_root);
        frame.extend_from_slice(&payload_bytes);

        let wal_path = self.wal_file_path();
        let wal_existed = wal_path.exists();
        {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut wal = opts
                .open(&wal_path)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            wal.write_all(&frame)
                .and_then(|_| wal.sync_data())
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        if !wal_existed {
            self.sync_dir()?;
        }

        let wal_weight = txs.len().max(1);
        let prev = self
            .wal_txs_since_checkpoint
            .fetch_add(wal_weight, Ordering::AcqRel);
        if prev.saturating_add(wal_weight) >= self.wal_checkpoint_interval {
            self.save_ledger_locked(ledger)?;
        }
        Ok(())
    }

    fn read_bounded_wal(wal_path: &Path) -> Result<Vec<u8>, StorageError> {
        let meta = fs::metadata(wal_path).map_err(|e| StorageError::Io(e.to_string()))?;
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "WAL file exceeds {MAX_LEDGER_FILE_BYTES} bytes"
            )));
        }
        fs::read(wal_path).map_err(|e| StorageError::Io(e.to_string()))
    }

    fn replay_wal(&self, ledger: &mut LedgerState) -> Result<usize, StorageError> {
        let wal_path = self.wal_file_path();
        if !wal_path.exists() {
            return Ok(0);
        }
        let raw = Self::read_bounded_wal(&wal_path)?;
        let mut pos = 0usize;
        let mut replayed = 0usize;
        let mut truncated_at: Option<usize> = None;
        while pos < raw.len() {
            let record_start = pos;
            if pos + 4 > raw.len() {
                truncated_at = Some(record_start);
                break;
            }
            let body_len =
                u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            if body_len < 1 + 32 + 32 + 32 + 4 {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "invalid WAL record length",
                )));
            }
            if body_len > MAX_LEDGER_FILE_BYTES as usize {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "WAL record exceeds maximum size",
                )));
            }
            if pos.checked_add(body_len).is_none_or(|end| end > raw.len()) {
                truncated_at = Some(record_start);
                break;
            }
            let body = &raw[pos..pos + body_len];
            pos += body_len;

            if body[0] != WAL_VERSION {
                return Err(StorageError::InvalidSnapshot(format!(
                    "unsupported WAL version {}",
                    body[0]
                )));
            }
            let mut mac = [0u8; 32];
            mac.copy_from_slice(&body[1..33]);
            let mut acc_root = [0u8; 32];
            acc_root.copy_from_slice(&body[33..65]);
            let mut p2_root = [0u8; 32];
            p2_root.copy_from_slice(&body[65..97]);
            let payload = &body[97..];

            let expected_mac = hash32(
                b"veylith.storage.wal.v1",
                &[&[body[0]], &acc_root, &p2_root, payload],
            );
            if !ct_eq_32(&expected_mac, &mac) {
                return Err(StorageError::ChecksumMismatch);
            }

            let txs = VeyTx::decode_batch_binary(payload, MAX_WAL_BATCH_TXS)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            for tx in &txs {
                ledger.apply_tx(tx).map_err(|e| {
                    StorageError::InvalidSnapshot(format!("WAL tx replay failed: {e}"))
                })?;
            }
            ledger.fee_market.update_after_block(txs.len());
            if ledger.accumulator.root() != acc_root
                || ledger.poseidon2_accumulator.root() != p2_root
            {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "WAL accumulator root mismatch",
                )));
            }
            replayed = replayed.saturating_add(txs.len().max(1));
        }
        if let Some(valid_len) = truncated_at {
            let wal_file = OpenOptions::new()
                .write(true)
                .open(&wal_path)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            wal_file
                .set_len(valid_len as u64)
                .and_then(|_| wal_file.sync_all())
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        Ok(replayed)
    }

    fn load_and_verify_path(
        &self,
        path: &Path,
    ) -> Result<(LedgerState, Option<String>), StorageError> {
        let meta = fs::metadata(path).map_err(|e| StorageError::Io(e.to_string()))?;
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "persisted ledger file exceeds {MAX_LEDGER_FILE_BYTES} bytes"
            )));
        }
        let raw = fs::read_to_string(path).map_err(|e| StorageError::Io(e.to_string()))?;
        let envelope: PersistedEnvelope =
            serde_json::from_str(&raw).map_err(|e| StorageError::Serialization(e.to_string()))?;
        if envelope.version != ENVELOPE_VERSION {
            return Err(StorageError::InvalidSnapshot(format!(
                "unsupported envelope version {}",
                envelope.version
            )));
        }

        let expected = match &envelope.cleared_wal_blake3_hex {
            Some(wal_hex) => hash32(
                b"veylith.storage.envelope.v1",
                &[envelope.snapshot_json.as_bytes(), wal_hex.as_bytes()],
            ),
            None => hash32(
                b"veylith.storage.envelope.v1",
                &[envelope.snapshot_json.as_bytes()],
            ),
        };
        if encode_hex(&expected) != envelope.blake3_hex {
            return Err(StorageError::ChecksumMismatch);
        }

        let snapshot: LedgerSnapshot = serde_json::from_str(&envelope.snapshot_json)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let ledger = LedgerState::from_snapshot(snapshot)
            .map_err(|e| StorageError::InvalidSnapshot(e.to_string()))?;

        if encode_hex(&ledger.accumulator.root()) != envelope.accumulator_root_hex
            || encode_hex(&ledger.poseidon2_accumulator.root()) != envelope.poseidon2_root_hex
        {
            return Err(StorageError::InvalidSnapshot(String::from(
                "rebuilt accumulator root mismatch",
            )));
        }

        Ok((ledger, envelope.cleared_wal_blake3_hex))
    }
    fn clear_wal_file(wal_path: &Path) -> Result<(), StorageError> {
        if !wal_path.exists() {
            return Ok(());
        }
        match fs::remove_file(wal_path) {
            Ok(()) => Ok(()),
            Err(_) => {
                let f = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(wal_path)
                    .map_err(|e| StorageError::Io(e.to_string()))?;
                f.sync_all().map_err(|e| StorageError::Io(e.to_string()))
            }
        }
    }

    fn save_ledger_locked(&self, ledger: &LedgerState) -> Result<(), StorageError> {
        fs::create_dir_all(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;

        let wal_path = self.wal_file_path();
        let cleared_wal_blake3_hex = if wal_path.exists() {
            let wal_bytes = Self::read_bounded_wal(&wal_path)?;
            let wal_digest = hash32(b"veylith.storage.wal.cleared.v1", &[&wal_bytes]);
            Some(encode_hex(&wal_digest))
        } else {
            None
        };

        let snapshot = ledger.to_snapshot();
        let snapshot_json = serde_json::to_string(&snapshot)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let digest = match &cleared_wal_blake3_hex {
            Some(wal_hex) => hash32(
                b"veylith.storage.envelope.v1",
                &[snapshot_json.as_bytes(), wal_hex.as_bytes()],
            ),
            None => hash32(b"veylith.storage.envelope.v1", &[snapshot_json.as_bytes()]),
        };

        let envelope = PersistedEnvelope {
            version: ENVELOPE_VERSION,
            blake3_hex: encode_hex(&digest),
            accumulator_root_hex: encode_hex(&ledger.accumulator.root()),
            poseidon2_root_hex: encode_hex(&ledger.poseidon2_accumulator.root()),
            snapshot_json,
            cleared_wal_blake3_hex,
        };
        let encoded = serde_json::to_vec(&envelope)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        if (encoded.len() as u64) > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "serialized ledger_state.json ({} bytes) exceeds MAX_LEDGER_FILE_BYTES ({MAX_LEDGER_FILE_BYTES}); migrate to --storage redb",
                encoded.len()
            )));
        }
        let final_path = self.state_file_path();
        self.write_atomic_private(
            &final_path,
            "ledger_state.json.tmp",
            "ledger_state.json.bak",
            &encoded,
        )?;
        Self::clear_wal_file(&wal_path)?;
        self.wal_txs_since_checkpoint.store(0, Ordering::Release);

        Ok(())
    }
}

impl LedgerStore for FileLedgerStore {
    fn save_ledger(&self, ledger: &LedgerState) -> Result<(), StorageError> {
        let _guard = self
            .ledger_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("ledger store lock poisoned")))?;
        let _proc_lock = self.acquire_process_lock(".ledger.lock")?;
        self.save_ledger_locked(ledger)
    }

    fn persist_batch(&self, ledger: &LedgerState, txs: &[VeyTx]) -> Result<(), StorageError> {
        FileLedgerStore::persist_batch(self, ledger, txs)
    }

    fn load_ledger(&self) -> Result<Option<LedgerState>, StorageError> {
        let _guard = self
            .ledger_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("ledger store lock poisoned")))?;
        if !self.dir.exists() {
            self.wal_txs_since_checkpoint.store(0, Ordering::Release);
            return Ok(None);
        }
        let _proc_lock = self.acquire_process_lock(".ledger.lock")?;
        let final_path = self.state_file_path();
        let (mut ledger, cleared_wal_blake3_hex) = if final_path.exists() {
            self.load_and_verify_path(&final_path)?
        } else {
            let bak_path = self.backup_file_path();
            if bak_path.exists() {
                let recovered = self.load_and_verify_path(&bak_path)?;
                fs::rename(&bak_path, &final_path).map_err(|e| StorageError::Io(e.to_string()))?;
                recovered
            } else {
                if self.wal_file_path().exists() {
                    return Err(StorageError::InvalidSnapshot(String::from(
                        "WAL file exists without base ledger checkpoint",
                    )));
                }
                self.wal_txs_since_checkpoint.store(0, Ordering::Release);
                return Ok(None);
            }
        };
        let wal_path = self.wal_file_path();
        if let Some(expected_wal_hex) = cleared_wal_blake3_hex {
            if wal_path.exists() {
                let wal_bytes = Self::read_bounded_wal(&wal_path)?;
                let actual_wal_hex =
                    encode_hex(&hash32(b"veylith.storage.wal.cleared.v1", &[&wal_bytes]));
                if actual_wal_hex == expected_wal_hex {
                    Self::clear_wal_file(&wal_path)?;
                    self.wal_txs_since_checkpoint.store(0, Ordering::Release);
                    return Ok(Some(ledger));
                }
            }
        }
        let replayed = self.replay_wal(&mut ledger)?;
        self.wal_txs_since_checkpoint
            .store(replayed, Ordering::Release);
        Ok(Some(ledger))
    }

    fn record_signed_round(
        &self,
        epoch: u64,
        round: u64,
        author: [u8; 32],
        header_digest: [u8; 32],
    ) -> Result<(), StorageError> {
        let _guard = self
            .signed_rounds_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("signed rounds lock poisoned")))?;
        let _proc_lock = self.acquire_process_lock(".signed_rounds.lock")?;
        let mut records = self.load_signed_round_records()?;
        if let Some(existing) = records
            .iter()
            .find(|r| r.epoch == epoch && r.round == round && r.author == author)
        {
            if ct_eq_32(&existing.header_digest, &header_digest) {
                return Ok(());
            }
            return Err(StorageError::EquivocationBlocked { epoch, round });
        }
        records.push(SignedRoundRecord {
            epoch,
            round,
            author,
            header_digest,
        });
        let entries_bytes =
            serde_json::to_vec(&records).map_err(|e| StorageError::Serialization(e.to_string()))?;
        let mac = hash32(b"veylith.storage.file.signed_rounds.v1", &[&entries_bytes]);
        let env = SignedRoundsEnvelope {
            version: ENVELOPE_VERSION,
            mac,
            entries: records,
        };
        let encoded =
            serde_json::to_vec(&env).map_err(|e| StorageError::Serialization(e.to_string()))?;
        let final_path = self.signed_rounds_file_path();
        self.write_atomic_private(
            &final_path,
            "signed_rounds.json.tmp",
            "signed_rounds.json.bak",
            &encoded,
        )
    }

    fn load_signed_rounds(&self, epoch: u64) -> Result<Vec<crate::SignedRoundEntry>, StorageError> {
        let _guard = self
            .signed_rounds_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("signed rounds lock poisoned")))?;
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let _proc_lock = self.acquire_process_lock(".signed_rounds.lock")?;
        let records = self.load_signed_round_records()?;
        Ok(records
            .into_iter()
            .filter(|r| r.epoch == epoch)
            .map(|r| (r.round, r.author, r.header_digest))
            .collect())
    }

    fn save_consensus_state(&self, bytes: &[u8]) -> Result<(), StorageError> {
        let _guard = self
            .consensus_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("consensus store lock poisoned")))?;
        let _proc_lock = self.acquire_process_lock(".consensus.lock")?;
        let mac = hash32(b"veylith.storage.file.consensus_state.v1", &[bytes]);
        let mut framed = Vec::with_capacity(32 + bytes.len());
        framed.extend_from_slice(&mac);
        framed.extend_from_slice(bytes);
        let final_path = self.consensus_state_file_path();
        self.write_atomic_private(
            &final_path,
            "consensus_state.bin.tmp",
            "consensus_state.bin.bak",
            &framed,
        )
    }

    fn load_consensus_state(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let _guard = self
            .consensus_lock
            .lock()
            .map_err(|_| StorageError::Io(String::from("consensus store lock poisoned")))?;
        if !self.dir.exists() {
            return Ok(None);
        }
        let _proc_lock = self.acquire_process_lock(".consensus.lock")?;
        let final_path = self.consensus_state_file_path();
        let bak_path = self.dir.join("consensus_state.bin.bak");
        let (path, recovered_from_bak) = if final_path.exists() {
            (final_path.clone(), false)
        } else if bak_path.exists() {
            (bak_path.clone(), true)
        } else {
            return Ok(None);
        };
        let meta = fs::metadata(&path).map_err(|e| StorageError::Io(e.to_string()))?;
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "consensus state exceeds {MAX_LEDGER_FILE_BYTES} bytes"
            )));
        }
        let raw = fs::read(&path).map_err(|e| StorageError::Io(e.to_string()))?;
        if raw.len() < 32 {
            return Err(StorageError::ChecksumMismatch);
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[..32]);
        let payload = &raw[32..];
        let expected = hash32(b"veylith.storage.file.consensus_state.v1", &[payload]);
        if !ct_eq_32(&expected, &mac) {
            return Err(StorageError::ChecksumMismatch);
        }
        if recovered_from_bak {
            fs::rename(&bak_path, &final_path).map_err(|e| StorageError::Io(e.to_string()))?;
        }
        Ok(Some(payload.to_vec()))
    }
}
