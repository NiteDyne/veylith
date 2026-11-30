//! Crash-safe ledger state persistence: JSON+WAL (`FileLedgerStore`) and ACID B-tree (`RedbLedgerStore`).

use std::fmt;

use veylith_ledger::{LedgerState, VeyTx};

mod file;
mod redb;
#[cfg(test)]
mod tests;

pub use file::FileLedgerStore;
pub use redb::RedbLedgerStore;

pub const DEFAULT_WAL_CHECKPOINT_TXS: usize = 64;

/// Typed errors enforcing atomic persistence and tamper/corruption checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    Io(String),
    Serialization(String),
    ChecksumMismatch,
    InvalidSnapshot(String),
    EquivocationBlocked { epoch: u64, round: u64 },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "storage I/O error: {msg}"),
            Self::Serialization(msg) => write!(f, "storage serialization error: {msg}"),
            Self::ChecksumMismatch => f.write_str("persisted state checksum mismatch"),
            Self::InvalidSnapshot(msg) => write!(f, "invalid persisted ledger snapshot: {msg}"),
            Self::EquivocationBlocked { epoch, round } => write!(
                f,
                "anti-equivocation WAL blocked conflicting signature at epoch {epoch} round {round}"
            ),
        }
    }
}

impl std::error::Error for StorageError {}

pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Tuple `(round, author_pubkey, header_digest)` persisted by the anti-equivocation WAL.
pub type SignedRoundEntry = (u64, [u8; 32], [u8; 32]);

/// Abstract ledger persistence interface (`FileLedgerStore` and ACID `RedbLedgerStore`).
pub trait LedgerStore: Send + Sync {
    /// Atomically persists the full ledger state.
    fn save_ledger(&self, ledger: &LedgerState) -> Result<(), StorageError>;

    /// Persists an incremental verified transaction batch.
    fn persist_batch(&self, ledger: &LedgerState, _txs: &[VeyTx]) -> Result<(), StorageError> {
        self.save_ledger(ledger)
    }

    /// Loads and verifies persisted ledger state if present.
    fn load_ledger(&self) -> Result<Option<LedgerState>, StorageError>;

    /// Atomically records `(epoch, round, author) -> header_digest`, rejecting conflicting digests.
    fn record_signed_round(
        &self,
        _epoch: u64,
        _round: u64,
        _author: [u8; 32],
        _header_digest: [u8; 32],
    ) -> Result<(), StorageError> {
        Ok(())
    }

    /// Loads all persisted signed round digests for `epoch`.
    fn load_signed_rounds(&self, _epoch: u64) -> Result<Vec<SignedRoundEntry>, StorageError> {
        Ok(Vec::new())
    }

    /// Atomically persists authenticated consensus/DAG/history checkpoint bytes.
    fn save_consensus_state(&self, _bytes: &[u8]) -> Result<(), StorageError> {
        Ok(())
    }

    /// Loads and verifies authenticated consensus/DAG/history checkpoint bytes if present.
    fn load_consensus_state(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(None)
    }
}
