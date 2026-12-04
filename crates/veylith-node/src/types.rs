//! Public configuration and JSON-RPC DTO types for `veylith-node`.

use crate::{
    DEFAULT_DEMO_EPOCH_ROUNDS, DEFAULT_TESTNET_EPOCH_ROUNDS, MAX_EPOCH_ROUNDS, MIN_EPOCH_ROUNDS,
};
use serde::{Deserialize, Serialize};
use veylith_consensus::DagHeader;
use veylith_crypto::{parse_stealth_address, MerkleProof, PaymentDisclosureProof, StealthAddress};
use veylith_ledger::{IndexedPqOutput, LedgerSnapshot, PqAddressRecord, ShieldedOutput};
use veylith_net::BridgeTicket;
/// Runtime mode controlling whether demo key-holding endpoints are exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeMode {
    Demo,
    Testnet,
}

/// Configuration for booting `NodeEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub seed: u64,
    pub mode: NodeMode,
    pub enable_faucet: bool,
    pub faucet_cooldown_secs: u64,
    pub max_faucet_vylt: u64,
    pub validator_slots: Option<Vec<usize>>,
    pub epoch_rounds: Option<u64>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            seed: 20261125,
            mode: NodeMode::Demo,
            enable_faucet: true,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: None,
        }
    }
}

impl NodeConfig {
    /// Resolves and validates configured consensus rounds per epoch for `self.mode`.
    pub fn resolved_epoch_rounds(&self) -> Result<u64, String> {
        let rounds = match self.epoch_rounds {
            Some(n) => n,
            None => match self.mode {
                NodeMode::Demo => DEFAULT_DEMO_EPOCH_ROUNDS,
                NodeMode::Testnet => DEFAULT_TESTNET_EPOCH_ROUNDS,
            },
        };
        if !(MIN_EPOCH_ROUNDS..=MAX_EPOCH_ROUNDS).contains(&rounds) {
            return Err(format!(
                "invalid epoch_rounds {rounds}: must be within {MIN_EPOCH_ROUNDS}..={MAX_EPOCH_ROUNDS}"
            ));
        }
        Ok(rounds)
    }
}

/// Public request payload for `POST /api/faucet`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetRequest {
    pub address: String,
    pub amount_vylt: Option<u64>,
}

/// Health and runtime summary returned by `GET /api/health`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub mode: NodeMode,
    pub epoch: u64,
    pub next_round: u64,
    pub p2p_peers: usize,
    pub faucet_enabled: bool,
    #[serde(default)]
    pub onion_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_kem_pubkey: Option<String>,
    #[serde(default)]
    pub epoch_rounds: u64,
    #[serde(default)]
    pub p2p_sync_gaps: u64,
    #[serde(default)]
    pub needs_state_sync: bool,
}

/// Parses native (`VYLTZ...`/`VYTZ...`) or transitional hex stealth addresses into a validated `StealthAddress`.
pub fn parse_stealth_address_hex(raw: &str) -> Result<StealthAddress, String> {
    parse_stealth_address(raw).map_err(str::to_owned)
}

/// Summary of an active demo wallet on the local node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletSummary {
    pub name: String,
    pub view_pk: String,
    pub spend_pk: String,
    pub balance_motes: u64,
    pub unspent_count: usize,
}

/// Summary of a VeilStake validator in the current epoch committee.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorSummary {
    pub index: usize,
    pub burn_commitment: String,
    pub staked_motes: u64,
    pub slashed: bool,
}

/// Summary of a processed VeyDAG round.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoundRecord {
    pub epoch: u64,
    pub round: u64,
    pub header_count: usize,
    pub tx_count: usize,
    pub committed_anchor: bool,
}

/// Summary of a finalized transaction recorded by the devnet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinalizedTxRecord {
    pub kind: String,
    pub epoch: u64,
    pub committed_round: u64,
    pub digest: String,
    pub summary: String,
}

/// Compact public-lane transfer record for exchange deposit/withdrawal and custody reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentTxRecord {
    pub digest: String,
    pub kind: String,
    pub committed_round: u64,
    #[serde(default)]
    pub from_address: Option<String>,
    #[serde(default)]
    pub nonce: Option<u64>,
    pub to_address: String,
    pub amount_motes: u64,
    #[serde(default)]
    pub memo_tag: Option<u64>,
    pub fee_motes: u64,
}

/// Public unshielded account snapshot returned by `GET /api/account?address=VYLTP...`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransparentAccountResponse {
    pub address: String,
    pub pubkey_hex: String,
    pub balance_motes: u64,
    pub nonce: u64,
    pub recent_txs: Vec<TransparentTxRecord>,
}

/// Full devnet state returned by `GET /api/state`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStateResponse {
    pub epoch: u64,
    pub next_round: u64,
    pub quorum: usize,
    pub committee_size: usize,
    pub accumulator_root: String,
    pub poseidon2_root: String,
    pub valid_root_count: usize,
    pub spent_nullifiers: Vec<String>,
    pub transparent_pool_motes: u64,
    pub shielded_pool_motes: u64,
    #[serde(default)]
    pub pq_shielded_pool_motes: u64,
    #[serde(default)]
    pub pq_only_mode: bool,
    pub burned_fees_motes: u64,
    pub total_slashed_motes: u64,
    #[serde(default)]
    pub base_fee_motes: u64,
    #[serde(default)]
    pub total_minted_rewards_motes: u64,
    #[serde(default)]
    pub validator_tips_motes: u64,
    #[serde(default)]
    pub slash_burned_motes: u64,
    #[serde(default)]
    pub slash_bounty_motes: u64,
    #[serde(default)]
    pub transparent_accounts_total_motes: u64,
    #[serde(default)]
    pub transparent_account_count: usize,
    pub committed_rounds: Vec<u64>,
    pub validators: Vec<ValidatorSummary>,
    pub wallets: Vec<WalletSummary>,
    pub recent_rounds: Vec<RoundRecord>,
    pub tx_log: Vec<FinalizedTxRecord>,
    #[serde(default)]
    pub last_wave_cert: Option<WaveCertSummary>,
}

/// Compact 128-bit FRI-STARK wave certification summary returned by `GET /api/state`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveCertSummary {
    pub committed_round: u64,
    pub tx_count: usize,
    pub soundness_bits: usize,
    pub final_acc1: u64,
    pub final_acc2: u64,
    #[serde(default)]
    pub final_digest: [u64; 4],
    pub proof_bytes: usize,
    pub proof_digest: String,
    pub verified: bool,
}

/// Current checkpoint bundle format version.
pub const CHECKPOINT_BUNDLE_VERSION: u32 = 1;
/// Maximum serialized byte size permitted for `CheckpointSyncBundle` responses and imports (8 MiB).
pub const MAX_CHECKPOINT_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

/// Authenticated chain summary included in `CheckpointSyncBundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointStateSummary {
    pub epoch: u64,
    pub next_round: u64,
    pub epoch_rounds: u64,
    pub accumulator_root: [u8; 32],
    pub poseidon2_root: [u8; 32],
    pub committed_output_count: usize,
    pub spent_nullifier_count: usize,
    pub shielded_pool_motes: u64,
    pub transparent_pool_motes: u64,
    pub burned_fees_motes: u64,
    #[serde(default)]
    pub executed_headers_root: [u8; 32],
    #[serde(default)]
    pub executed_anchor_count: usize,
    #[serde(default)]
    pub last_wave_cert: Option<WaveCertSummary>,
}

/// Validator attestation (classical Schnorr or post-quantum `ML-DSA-65`) binding a
/// `CheckpointSyncBundle` digest to a committee member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointAttestation {
    pub validator_burn_commitment: [u8; 32],
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig: Option<(
        Box<veylith_crypto::MlDsa65PublicKey>,
        Box<veylith_crypto::MlDsa65Signature>,
    )>,
}

/// Authenticated state snapshot bundle served by `GET /api/checkpoint` for bounded catch-up sync.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSyncBundle {
    pub version: u32,
    pub summary: CheckpointStateSummary,
    pub snapshot: LedgerSnapshot,
    #[serde(default)]
    pub dag_headers: Vec<DagHeader>,
    pub bundle_digest: [u8; 32],
    #[serde(default)]
    pub attestations: Vec<CheckpointAttestation>,
}

/// Public and demo-scanned representation of a committed shielded note.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommittedOutputDto {
    pub leaf_index: usize,
    pub commitment_hash: String,
    pub output_pubkey: String,
    pub tx_pubkey: String,
    pub value_commit: String,
    pub range_proof_bits: usize,
    pub memo_ciphertext_hex: String,
    pub spent: bool,
    pub demo_owner: Option<String>,
    pub demo_value_motes: Option<u64>,
    pub demo_memo: Option<String>,
    pub output: ShieldedOutput,
}

/// Response returned by `GET /api/notes`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotesResponse {
    pub anchor_root: String,
    pub spent_nullifiers: Vec<String>,
    pub outputs: Vec<CommittedOutputDto>,
    #[serde(default)]
    pub from_leaf: usize,
    #[serde(default)]
    pub total_outputs: usize,
    #[serde(default)]
    pub has_more: bool,
}

/// Paginated response returned by `GET /api/pq_notes` for `VeyNote v2` wallet scanning and FCMP syncing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqNotesResponse {
    pub fcmp_root: [u64; 4],
    pub spent_pq_nullifiers: Vec<[u64; 4]>,
    pub outputs: Vec<IndexedPqOutput>,
    #[serde(default)]
    pub from_leaf: usize,
    #[serde(default)]
    pub total_outputs: usize,
    #[serde(default)]
    pub has_more: bool,
}

/// Paginated bulk response returned by `GET /api/pq_keys` for privacy-preserving local resolution
/// of compact 66-char suite-v2 `VYLTZ...` PQ shielded addresses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PqKeysResponse {
    pub entries: Vec<PqAddressRecord>,
    #[serde(default)]
    pub from_index: usize,
    #[serde(default)]
    pub total_entries: usize,
    #[serde(default)]
    pub has_more: bool,
}

/// Response returned by `GET /api/proof?leaf_index=N`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofResponse {
    pub anchor_root: String,
    pub leaf_index: usize,
    pub proof: MerkleProof,
}

/// Response returned when a transaction is accepted and finalized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub tx_digest: String,
    pub epoch: u64,
    pub committed_round: u64,
    pub accumulator_root: String,
}

/// Typed response returned by `POST /api/onion`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum OnionSubmitResponse {
    /// Entry/intermediate relay forwarded the inner constant-size Sphinx packet to the next hop.
    Relayed,
    /// Exit node peeled, verified, and committed the inner shielded transaction.
    Committed(SubmitTxResponse),
}

/// Response returned when a batch of verified transactions is committed in one DAG wave.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchSubmitResponse {
    pub accepted: usize,
    pub rejected: usize,
    pub epoch: u64,
    pub committed_round: u64,
    pub accumulator_root: String,
    pub tx_digests: Vec<String>,
}

/// Request payload for `POST /api/demo/shield`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DemoShieldRequest {
    pub wallet: String,
    pub amount_vylt: u64,
    pub memo: Option<String>,
}

/// Request payload for `POST /api/demo/send`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DemoSendRequest {
    pub from: String,
    pub to: String,
    pub amount_vylt: u64,
    pub memo: Option<String>,
}

/// Request payload for `POST /api/demo/disclose`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DemoDiscloseRequest {
    pub wallet: String,
    pub leaf_index: usize,
    pub auditor: String,
}

/// Hex-encoded recipient stealth address included in UI disclosure responses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StealthAddressDto {
    pub view_pk: String,
    pub spend_pk: String,
}

/// Serialized disclosure proof view for the embedded dashboard.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofSummaryDto {
    pub recipient: StealthAddressDto,
    pub amount_motes: u64,
}

/// Response payload for `POST /api/demo/disclose`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DemoDiscloseResponse {
    pub verified: bool,
    pub shared_point_hex: String,
    pub proof: ProofSummaryDto,
    pub raw_proof: PaymentDisclosureProof,
}

/// Request payload for `POST /api/demo/verify_disclosure`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyDisclosureRequest {
    pub leaf_index: usize,
    pub auditor: String,
    pub proof: PaymentDisclosureProof,
}

/// Response payload for `POST /api/demo/verify_disclosure`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifyDisclosureResponse {
    pub verified: bool,
    pub leaf_index: usize,
    pub amount_motes: u64,
    pub recipient_view_pk: String,
    #[serde(default)]
    pub recipient_spend_pk: String,
    #[serde(default)]
    pub recipient_address: String,
}

/// Response payload for `POST /api/demo/equivocate`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EquivocateResponse {
    pub validator_index: usize,
    pub burned_motes: u64,
    #[serde(default)]
    pub bounty_motes: u64,
    pub total_slashed_motes: u64,
}

/// Response payload for `GET /api/bridges` listing verified active bridge tickets.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgesResponse {
    pub bridges: Vec<BridgeTicket>,
}

/// Response payload for `POST /api/bridges/announce`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeAnnounceResponse {
    pub accepted: bool,
    pub active_bridges: usize,
}
