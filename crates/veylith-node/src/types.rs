//! Public configuration and JSON-RPC DTO types for `veylith-node`.

use crate::{
    DEFAULT_DEMO_EPOCH_ROUNDS, DEFAULT_TESTNET_EPOCH_ROUNDS, MAX_EPOCH_ROUNDS, MIN_EPOCH_ROUNDS,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use veylith_consensus::{DagHeader, EpochValidator};
use veylith_crypto::{
    decode_hex32, is_pq_id, parse_stealth_address, parse_transparent_address, MerkleProof,
    PaymentDisclosureProof, StealthAddress,
};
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
    pub tcp_peer_pin: Option<String>,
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
    pub validator_rewards_pool_motes: u64,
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
/// Maximum committed PQ notes embedded inline in `CheckpointSyncBundle`; beyond this threshold
/// checkpoints omit `snapshot.pq_committed_outputs` and commit to them via `pq_outputs_digest`.
pub const CHECKPOINT_INLINE_PQ_OUTPUTS_CAP: usize = 32;
/// Number of trailing DAG rounds retained in pruned frontier checkpoints (2 full 3-round waves).
pub const CHECKPOINT_FRONTIER_ROUNDS: u64 = 6;

fn is_false(v: &bool) -> bool {
    !*v
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub epoch_participation: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub pq_output_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_fcmp_root: Option<[u64; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_outputs_digest: Option<[u8; 32]>,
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
    pub frontier_start_round: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_anchor_rounds: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_header_digests: Vec<String>,
    #[serde(default)]
    pub dag_headers: Vec<DagHeader>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frontier_manifests: Vec<veylith_consensus::BatchManifestEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frontier_txs: Vec<veylith_ledger::VeyTx>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq_outputs_detached: bool,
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

/// Request payload for `POST /api/verify_pq_disclosure` proving ownership and value of a
/// `VeyNote v2` PQ shielded note without exposing `spend_sk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPqDisclosureRequest {
    pub leaf_index: usize,
    pub owner_pk: [u64; 4],
    pub value_motes: u64,
    pub rho: u64,
    pub rcm: u64,
}

/// Response payload for `POST /api/verify_pq_disclosure`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPqDisclosureResponse {
    pub verified: bool,
    pub leaf_index: usize,
    pub note_commitment: [u64; 4],
    pub owner_pk: [u64; 4],
    pub value_motes: u64,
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

/// Maximum number of genesis validators permitted in a public PQ genesis committee file.
pub const MAX_PQ_GENESIS_COMMITTEE: usize = 64;
/// Maximum byte length accepted when reading a `--genesis-committee` JSON file.
pub const MAX_PQ_GENESIS_COMMITTEE_FILE_BYTES: u64 = 64 * 1024;

/// Public-only validator commitment entry in a `PqGenesisCommitteeConfig` file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisCommitteeMemberDto {
    pub validator_id: String,
    pub pk_commitment: String,
}

/// Public-only genesis committee configuration for booting permissionless PQ observer/sync nodes
/// without holding any validator secret keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqGenesisCommitteeConfig {
    pub version: u32,
    #[serde(default)]
    pub epoch_rounds: Option<u64>,
    #[serde(default)]
    pub faucet_pubkey: Option<String>,
    pub committee: Vec<GenesisCommitteeMemberDto>,
}

/// Validated genesis committee tuple: `(committee, optional_faucet_pubkey, optional_epoch_rounds)`.
pub type ValidatedPqGenesisCommittee = (Vec<EpochValidator>, Option<[u8; 32]>, Option<u64>);

impl PqGenesisCommitteeConfig {
    /// Parses and validates public-only PQ genesis committee commitments, optional faucet ID, and epoch length.
    pub fn parse_and_validate(&self) -> Result<ValidatedPqGenesisCommittee, String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported genesis committee version {}; expected 1",
                self.version
            ));
        }
        if self.committee.is_empty() || self.committee.len() > MAX_PQ_GENESIS_COMMITTEE {
            return Err(format!(
                "genesis committee size {} out of range 1..={MAX_PQ_GENESIS_COMMITTEE}",
                self.committee.len()
            ));
        }
        if let Some(rounds) = self.epoch_rounds {
            if !(MIN_EPOCH_ROUNDS..=MAX_EPOCH_ROUNDS).contains(&rounds) {
                return Err(format!(
                    "genesis committee epoch_rounds {rounds} out of range {MIN_EPOCH_ROUNDS}..={MAX_EPOCH_ROUNDS}"
                ));
            }
        }
        let mut out = Vec::with_capacity(self.committee.len());
        let mut seen = HashSet::with_capacity(self.committee.len());
        for (idx, entry) in self.committee.iter().enumerate() {
            let vid = decode_hex32(entry.validator_id.trim()).ok_or_else(|| {
                format!("genesis committee[{idx}].validator_id is not 32-byte hex")
            })?;
            if !is_pq_id(&vid) {
                return Err(format!(
                    "genesis committee[{idx}].validator_id is not a suite-v2 PQ validator ID"
                ));
            }
            if !seen.insert(vid) {
                return Err(format!(
                    "duplicate validator_id at genesis committee[{idx}]"
                ));
            }
            let pk_commit = decode_hex32(entry.pk_commitment.trim()).ok_or_else(|| {
                format!("genesis committee[{idx}].pk_commitment is not 32-byte hex")
            })?;
            if pk_commit == [0u8; 32] {
                return Err(format!(
                    "genesis committee[{idx}].pk_commitment cannot be all-zero"
                ));
            }
            out.push(EpochValidator {
                burn_commitment: vid,
                epoch_slope_root: pk_commit,
            });
        }
        let faucet_pk = match self.faucet_pubkey.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                let pk = parse_transparent_address(trimmed)
                    .ok()
                    .or_else(|| decode_hex32(trimmed))
                    .ok_or_else(|| {
                        String::from(
                            "genesis committee faucet_pubkey must be VYLTP... or 32-byte hex",
                        )
                    })?;
                if !is_pq_id(&pk) {
                    return Err(String::from(
                        "genesis committee faucet_pubkey must be a suite-v2 PQ account ID",
                    ));
                }
                Some(pk)
            }
            _ => None,
        };
        Ok((out, faucet_pk, self.epoch_rounds))
    }
}

/// Loads and validates a bounded `--genesis-committee` JSON file from disk.
pub fn load_pq_genesis_committee_file(path: &Path) -> Result<ValidatedPqGenesisCommittee, String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        format!(
            "failed reading genesis committee metadata '{}': {e}",
            path.display()
        )
    })?;
    if meta.len() > MAX_PQ_GENESIS_COMMITTEE_FILE_BYTES {
        return Err(format!(
            "genesis committee file '{}' exceeds {} bytes",
            path.display(),
            MAX_PQ_GENESIS_COMMITTEE_FILE_BYTES
        ));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed reading genesis committee '{}': {e}", path.display()))?;
    let parsed: PqGenesisCommitteeConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid genesis committee JSON '{}': {e}", path.display()))?;
    parsed.parse_and_validate()
}
