use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use veylith_crypto::{encode_hex, hash32};
use veylith_ledger::{LedgerSnapshot, LedgerState, VeyTx};

use crate::{LedgerStore, StorageError, DEFAULT_WAL_CHECKPOINT_TXS};

const STATE_FILE_NAME: &str = "ledger_state.json";
const WAL_FILE_NAME: &str = "ledger.wal";
const ENVELOPE_VERSION: u32 = 1;
const WAL_VERSION: u8 = 1;
const MAX_WAL_BATCH_TXS: usize = 1024;
const MAX_LEDGER_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct PersistedEnvelope {
    version: u32,
    blake3_hex: String,
    accumulator_root_hex: String,
    poseidon2_root_hex: String,
    snapshot_json: String,
}

/// Crash-safe JSON checkpoint + BLAKE3-authenticated binary WAL persistence store.
#[derive(Clone, Debug)]
pub struct FileLedgerStore {
    dir: PathBuf,
    wal_checkpoint_interval: usize,
    wal_txs_since_checkpoint: Arc<AtomicUsize>,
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

    /// Returns the root directory of this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Appends a verified transaction batch to `ledger.wal` in $O(1)$ per tx, compacting when threshold is hit.
    pub fn persist_batch(&self, ledger: &LedgerState, txs: &[VeyTx]) -> Result<(), StorageError> {
        if txs.is_empty() {
            return Ok(());
        }
        if !self.state_file_path().exists() {
            return self.save_ledger(ledger);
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

        {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut wal = opts
                .open(self.wal_file_path())
                .map_err(|e| StorageError::Io(e.to_string()))?;
            wal.write_all(&frame)
                .and_then(|_| wal.sync_data())
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }

        let prev = self
            .wal_txs_since_checkpoint
            .fetch_add(txs.len(), Ordering::AcqRel);
        if prev.saturating_add(txs.len()) >= self.wal_checkpoint_interval {
            self.save_ledger(ledger)?;
        }
        Ok(())
    }

    fn replay_wal(&self, ledger: &mut LedgerState) -> Result<usize, StorageError> {
        let wal_path = self.wal_file_path();
        if !wal_path.exists() {
            return Ok(0);
        }
        let meta = fs::metadata(&wal_path).map_err(|e| StorageError::Io(e.to_string()))?;
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(StorageError::InvalidSnapshot(format!(
                "WAL file exceeds {MAX_LEDGER_FILE_BYTES} bytes"
            )));
        }
        let raw = fs::read(&wal_path).map_err(|e| StorageError::Io(e.to_string()))?;
        let mut pos = 0usize;
        let mut replayed = 0usize;
        while pos < raw.len() {
            if pos + 4 > raw.len() {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "truncated WAL record header",
                )));
            }
            let body_len =
                u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            if body_len < 1 + 32 + 32 + 32 + 4
                || pos.checked_add(body_len).is_none_or(|end| end > raw.len())
            {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "truncated WAL record body",
                )));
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
            if expected_mac != mac {
                return Err(StorageError::ChecksumMismatch);
            }

            let txs = VeyTx::decode_batch_binary(payload, MAX_WAL_BATCH_TXS)
                .map_err(|e| StorageError::Serialization(e.to_string()))?;
            for tx in &txs {
                ledger.apply_tx(tx).map_err(|e| {
                    StorageError::InvalidSnapshot(format!("WAL tx replay failed: {e}"))
                })?;
            }
            if ledger.accumulator.root() != acc_root
                || ledger.poseidon2_accumulator.root() != p2_root
            {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "WAL accumulator root mismatch",
                )));
            }
            replayed = replayed.saturating_add(txs.len());
        }
        Ok(replayed)
    }

    fn load_and_verify_path(&self, path: &Path) -> Result<LedgerState, StorageError> {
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

        let expected = hash32(
            b"veylith.storage.envelope.v1",
            &[envelope.snapshot_json.as_bytes()],
        );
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

        Ok(ledger)
    }
}

impl LedgerStore for FileLedgerStore {
    fn save_ledger(&self, ledger: &LedgerState) -> Result<(), StorageError> {
        fs::create_dir_all(&self.dir).map_err(|e| StorageError::Io(e.to_string()))?;

        let snapshot = ledger.to_snapshot();
        let snapshot_json = serde_json::to_string(&snapshot)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        let digest = hash32(b"veylith.storage.envelope.v1", &[snapshot_json.as_bytes()]);

        let envelope = PersistedEnvelope {
            version: ENVELOPE_VERSION,
            blake3_hex: encode_hex(&digest),
            accumulator_root_hex: encode_hex(&ledger.accumulator.root()),
            poseidon2_root_hex: encode_hex(&ledger.poseidon2_accumulator.root()),
            snapshot_json,
        };
        let encoded = serde_json::to_vec(&envelope)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        let tmp_path = self.dir.join("ledger_state.json.tmp");
        let bak_path = self.backup_file_path();
        let final_path = self.state_file_path();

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
            if let Err(err) = tmp.write_all(&encoded).and_then(|_| tmp.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StorageError::Io(err.to_string()));
            }
        }

        if final_path.exists() {
            if bak_path.exists() {
                fs::remove_file(&bak_path).map_err(|e| StorageError::Io(e.to_string()))?;
            }
            fs::rename(&final_path, &bak_path).map_err(|e| StorageError::Io(e.to_string()))?;
        }
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            if bak_path.exists() {
                let _ = fs::rename(&bak_path, &final_path);
            }
            return Err(StorageError::Io(err.to_string()));
        }
        if bak_path.exists() {
            let _ = fs::remove_file(&bak_path);
        }
        let wal_path = self.wal_file_path();
        if wal_path.exists() {
            let _ = fs::remove_file(&wal_path);
        }
        self.wal_txs_since_checkpoint.store(0, Ordering::Release);

        Ok(())
    }

    fn persist_batch(&self, ledger: &LedgerState, txs: &[VeyTx]) -> Result<(), StorageError> {
        FileLedgerStore::persist_batch(self, ledger, txs)
    }

    fn load_ledger(&self) -> Result<Option<LedgerState>, StorageError> {
        let final_path = self.state_file_path();
        let mut ledger = if final_path.exists() {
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
        let replayed = self.replay_wal(&mut ledger)?;
        self.wal_txs_since_checkpoint
            .store(replayed, Ordering::Release);
        Ok(Some(ledger))
    }
}
