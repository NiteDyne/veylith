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
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "storage I/O error: {msg}"),
            Self::Serialization(msg) => write!(f, "storage serialization error: {msg}"),
            Self::ChecksumMismatch => f.write_str("persisted state checksum mismatch"),
            Self::InvalidSnapshot(msg) => write!(f, "invalid persisted ledger snapshot: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Abstract ledger persistence interface (`FileLedgerStore` and ACID `RedbLedgerStore`).
pub trait LedgerStore: Send + Sync {
    /// Atomically persists the full ledger state.
    fn save_ledger(&self, ledger: &LedgerState) -> Result<(), StorageError>;

    /// Persists an incremental verified transaction batch cleanly.
    fn persist_batch(&self, ledger: &LedgerState, _txs: &[VeyTx]) -> Result<(), StorageError> {
        self.save_ledger(ledger)
    }

    /// Loads and verifies persisted ledger state if present.
    fn load_ledger(&self) -> Result<Option<LedgerState>, StorageError>;
}
