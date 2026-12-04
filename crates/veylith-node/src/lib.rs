//! Offline & P2P VeyDAG + VeilStake node engine, JSON-RPC API, and embedded devnet UI.

pub mod http;

mod engine;
mod rpc;
mod types;

#[cfg(test)]
mod tests;

pub use engine::*;
pub use rpc::*;
pub use types::*;
pub use veylith_net::pq_tls_crypto_provider;

/// Default transaction fee in motes (0.00001 VYLT) for local devnet wallet transfers.
pub const DEFAULT_FEE_MOTES: u64 = 10_000;
/// Maximum number of transactions accepted in one batched RPC or DAG wave.
pub const MAX_BATCH_TXS: usize = 256;
/// Default number of committed shielded notes returned per `/api/notes` query.
pub const DEFAULT_NOTES_PAGE_LIMIT: usize = 512;
/// Maximum number of committed shielded notes returned per paginated `/api/notes` query.
pub const MAX_NOTES_PAGE_LIMIT: usize = 1_024;
/// Default number of committed `VeyNote v2` PQ notes returned per `/api/pq_notes` query.
pub const DEFAULT_PQ_NOTES_PAGE_LIMIT: usize = 128;
/// Maximum number of committed `VeyNote v2` PQ notes returned per `/api/pq_notes` query.
pub const MAX_PQ_NOTES_PAGE_LIMIT: usize = 256;
/// Default number of registered PQ private address bundles returned per `/api/pq_keys` query.
pub const DEFAULT_PQ_KEYS_PAGE_LIMIT: usize = 64;
/// Maximum number of registered PQ private address bundles returned per `/api/pq_keys` query.
pub const MAX_PQ_KEYS_PAGE_LIMIT: usize = 128;
/// Default number of consensus rounds per epoch in `NodeMode::Demo`.
pub const DEFAULT_DEMO_EPOCH_ROUNDS: u64 = 64;
/// Default number of consensus rounds per epoch in `NodeMode::Testnet`.
pub const DEFAULT_TESTNET_EPOCH_ROUNDS: u64 = 1_024;
/// Minimum allowed epoch length in consensus rounds.
pub const MIN_EPOCH_ROUNDS: u64 = 4;
/// Maximum allowed epoch length in consensus rounds.
pub const MAX_EPOCH_ROUNDS: u64 = 65_536;

pub(crate) const VALIDATOR_STAKE_VYLT: u64 = 50_000;
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_APPLIED_TX_DIGESTS: usize = 16_384;
pub(crate) const MAX_TX_LOG: usize = 2_048;
pub(crate) const MAX_TRANSPARENT_HISTORY: usize = 64;
pub(crate) const MAX_TX_LOOKUP: usize = 4_096;
pub(crate) const MAX_FAUCET_ENTRIES: usize = 10_000;
pub(crate) const MAX_RATE_LIMIT_IPS: usize = 4_096;
pub(crate) const ONION_RATE_WINDOW_SECS: u64 = 60;
pub(crate) const ONION_RATE_MAX_REQS: usize = 120;
pub(crate) const BRIDGE_ANNOUNCE_WINDOW_SECS: u64 = 60;
pub(crate) const BRIDGE_ANNOUNCE_MAX_REQS: usize = 8;
pub(crate) const MAX_BRIDGES_PER_IP: usize = 4;
pub(crate) const CHECKPOINT_RATE_WINDOW_SECS: u64 = 60;
pub(crate) const CHECKPOINT_RATE_MAX_REQS: usize = 12;
pub(crate) const DISCLOSURE_RATE_WINDOW_SECS: u64 = 60;
pub(crate) const DISCLOSURE_RATE_MAX_REQS: usize = 60;
pub(crate) const HEAVY_READ_RATE_WINDOW_SECS: u64 = 60;
pub(crate) const HEAVY_READ_RATE_MAX_REQS: usize = 120;
pub(crate) const TX_VERIFY_WINDOW_SECS: u64 = 60;
pub(crate) const TX_VERIFY_MAX_UNITS: usize = 512;
pub(crate) const TX_VERIFY_INVALID_PENALTY: usize = 3;
pub(crate) const MAX_REMOTE_CHECKPOINT_DIGESTS: usize = 32;
pub(crate) const MAX_PENDING_REMOTE_HEADERS: usize = 512;
pub const MAX_PENDING_TXS: usize = 4_096;
pub const MAX_BATCH_MANIFESTS: usize = 4_096;
