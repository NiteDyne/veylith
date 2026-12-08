use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use veylith_crypto::{hash32, AssetId, DomainHasher};
use veylith_ledger::codec::{
    read_pq_address_record, read_pq_output, write_pq_address_record, write_pq_output, BinReader,
    BinWriter,
};
use veylith_ledger::{
    ConfidentialStake, FeeMarketState, GenesisAllocation, IndexedOutput, IndexedPqOutput,
    LedgerSnapshot, LedgerState, PoolFreezeState, PqAddressRecord, RestitutionVault,
    ShieldedOutput, TransparentAccount, ValidatorBondRecord, VeyTx, BPS_DENOMINATOR,
    MAX_PQ_ADDRESS_DIRECTORY_ENTRIES, MAX_VALID_ROOTS, SLASH_BOUNTY_BPS,
};

use crate::{ct_eq_32, LedgerStore, StorageError};

const REDB_FILE_NAME: &str = "ledger.redb";
pub(crate) const REDB_HEADER_KEY: &str = "header";
pub(crate) const REDB_VALID_ROOTS_ORDER_KEY: &str = "valid_roots_order";
pub(crate) const REDB_VALID_FCMP_ROOTS_ORDER_KEY: &str = "valid_fcmp_roots_order";
const REDB_CONSENSUS_STATE_KEY: &str = "state";
const REDB_CONSENSUS_MAC_KEY: &str = "state_mac";
pub(crate) const REDB_ANTI_EQUIVOCATION_MAC_KEY: &str = "anti_equivocation_mac";
pub(crate) const MAX_CONSENSUS_STATE_BYTES: usize = 64 * 1024 * 1024;
const REDB_HEADER_VERSION: u32 = 3;
pub(crate) const REDB_HEADER_VERSION_V2: u32 = 2;
pub(crate) const REDB_META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub(crate) const REDB_OUTPUTS: TableDefinition<u64, &[u8]> = TableDefinition::new("outputs");
pub(crate) const REDB_NULLIFIERS: TableDefinition<&[u8], u8> = TableDefinition::new("nullifiers");
pub(crate) const REDB_VALID_ROOTS: TableDefinition<&[u8], u8> = TableDefinition::new("valid_roots");
pub(crate) const REDB_PQ_OUTPUTS: TableDefinition<u64, &[u8]> = TableDefinition::new("pq_outputs");
pub(crate) const REDB_PQ_NULLIFIERS: TableDefinition<&[u8], u8> =
    TableDefinition::new("pq_nullifiers");
pub(crate) const REDB_PQ_ADDR_DIR: TableDefinition<u64, &[u8]> =
    TableDefinition::new("pq_addr_dir");
pub(crate) const REDB_ANTI_EQUIVOCATION: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("anti_equivocation");
pub(crate) const REDB_CONSENSUS_META: TableDefinition<&str, &[u8]> =
    TableDefinition::new("consensus_meta");
/// Bounded in-process `redb` page cache (`64 MiB`), replacing the `1 GiB` library default.
pub const REDB_PAGE_CACHE_BYTES: usize = 64 * 1024 * 1024;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedbPqStateMeta {
    pub(crate) fcmp_root: [u64; 4],
    pub(crate) pq_output_count: u64,
    pub(crate) pq_nullifier_count: u64,
    pub(crate) fcmp_root_count: u64,
    pub(crate) pq_nullifiers_hash: [u8; 32],
    pub(crate) valid_fcmp_roots_order_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub(crate) pq_addr_dir_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pq_addr_dir_hash: Option<[u8; 32]>,
}

fn hash_pq_addr_dir(records: &[PqAddressRecord]) -> [u8; 32] {
    let count_le = (records.len() as u64).to_le_bytes();
    let mut hasher = DomainHasher::new(b"veylith.storage.redb.pq_addr_dir.v1", 1 + records.len());
    hasher.update_part(&count_le);
    for rec in records {
        let mut w = BinWriter::with_capacity(1_300);
        write_pq_address_record(&mut w, rec);
        hasher.update_part(&w.into_vec());
    }
    hasher.finalize32()
}

fn encode_fcmp_digest_bytes(d: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &limb) in d.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn decode_fcmp_digest_bytes(raw: &[u8]) -> Result<[u64; 4], StorageError> {
    if raw.len() != 32 {
        return Err(StorageError::InvalidSnapshot(String::from(
            "invalid 32-byte FCMP digest length in redb",
        )));
    }
    let mut out = [0u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&raw[i * 8..(i + 1) * 8]);
        let v = u64::from_le_bytes(arr);
        if v >= veylith_crypto::poseidon2::GOLDILOCKS_MODULUS {
            return Err(StorageError::InvalidSnapshot(String::from(
                "non-canonical Goldilocks limb in redb FCMP digest",
            )));
        }
        *slot = v;
    }
    Ok(out)
}

fn encode_fcmp_roots_order(roots: &[[u64; 4]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(roots.len() * 32);
    for r in roots {
        out.extend_from_slice(&encode_fcmp_digest_bytes(r));
    }
    out
}

fn hash_fcmp_roots_order(encoded: &[u8]) -> [u8; 32] {
    hash32(
        b"veylith.storage.redb.valid_fcmp_roots_order.v1",
        &[encoded],
    )
}

fn hash_sorted_pq_nullifiers(items: &HashSet<[u64; 4]>) -> [u8; 32] {
    let encoded: HashSet<[u8; 32]> = items.iter().map(encode_fcmp_digest_bytes).collect();
    hash_sorted_hashes(b"veylith.storage.redb.pq_nullifiers.v1", &encoded)
}

#[derive(Serialize, Deserialize)]
pub(crate) struct GenesisAllocationV2 {
    pub(crate) total_motes: u64,
    pub(crate) victim_vault_motes: u64,
    pub(crate) post_mainnet_bootstrap_motes: u64,
    pub(crate) dev_stream_motes: u64,
    pub(crate) ops_gas_float_motes: u64,
    pub(crate) security_audit_vault_motes: u64,
}

impl From<GenesisAllocationV2> for GenesisAllocation {
    fn from(v2: GenesisAllocationV2) -> Self {
        Self {
            total_motes: v2.total_motes,
            victim_vault_motes: v2.victim_vault_motes,
            post_mainnet_bootstrap_motes: v2.post_mainnet_bootstrap_motes,
            dev_stream_motes: v2.dev_stream_motes,
            ecosystem_infra_motes: 0,
            ops_gas_float_motes: v2.ops_gas_float_motes,
            security_audit_vault_motes: v2.security_audit_vault_motes,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RestitutionVaultV2 {
    pub(crate) merkle_root: [u8; 32],
    pub(crate) remaining_motes: u64,
    pub(crate) claimed_motes: u64,
    pub(crate) burned_motes: u64,
    pub(crate) closed: bool,
    pub(crate) claimed_leaves: HashSet<[u8; 32]>,
}

impl From<RestitutionVaultV2> for RestitutionVault {
    fn from(v2: RestitutionVaultV2) -> Self {
        Self {
            merkle_root: v2.merkle_root,
            remaining_motes: v2.remaining_motes,
            claimed_motes: v2.claimed_motes,
            burned_motes: v2.burned_motes,
            closed: v2.closed,
            claimed_leaves: v2.claimed_leaves,
            vesting_claims: std::collections::BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfidentialStakeV2 {
    pub(crate) epoch: u64,
    pub(crate) epoch_rounds: u64,
    pub(crate) burn_commitment: [u8; 32],
    pub(crate) epoch_slope_root: [u8; 32],
    pub(crate) staked_motes: u64,
    pub(crate) slashed: bool,
}

impl From<ConfidentialStakeV2> for ConfidentialStake {
    fn from(v2: ConfidentialStakeV2) -> Self {
        Self {
            epoch: v2.epoch,
            epoch_rounds: v2.epoch_rounds,
            burn_commitment: v2.burn_commitment,
            epoch_slope_root: v2.epoch_slope_root,
            staked_motes: v2.staked_motes,
            slashed: v2.slashed,
            retired: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedbHeaderBodyV2 {
    pub(crate) version: u32,
    pub(crate) genesis: GenesisAllocationV2,
    pub(crate) restitution: RestitutionVaultV2,
    pub(crate) transparent_pool_motes: u64,
    pub(crate) shielded_pool_motes: u64,
    pub(crate) burned_fees_motes: u64,
    pub(crate) shielded_asset_pools: Vec<(AssetId, u64)>,
    pub(crate) stakes: Vec<ConfidentialStakeV2>,
    pub(crate) total_slashed_motes: u64,
    pub(crate) accumulator_root: [u8; 32],
    pub(crate) poseidon2_root: [u8; 32],
    pub(crate) output_count: u64,
    pub(crate) nullifier_count: u64,
    pub(crate) root_count: u64,
    pub(crate) nullifiers_hash: [u8; 32],
    pub(crate) valid_roots_hash: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedbSignedHeaderV2 {
    pub(crate) body: RedbHeaderBodyV2,
    pub(crate) mac: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedbHeaderBody {
    version: u32,
    genesis: GenesisAllocation,
    restitution: RestitutionVault,
    transparent_pool_motes: u64,
    shielded_pool_motes: u64,
    burned_fees_motes: u64,
    shielded_asset_pools: Vec<(AssetId, u64)>,
    stakes: Vec<ConfidentialStake>,
    total_slashed_motes: u64,
    #[serde(default)]
    slash_burned_motes: u64,
    #[serde(default)]
    slash_bounty_motes: u64,
    #[serde(default)]
    total_minted_rewards_motes: u64,
    #[serde(default)]
    validator_rewards_pool_motes: u64,
    #[serde(default)]
    validator_tips_motes: u64,
    #[serde(default)]
    fee_market: FeeMarketState,
    #[serde(default)]
    validator_rewards_motes: Vec<([u8; 32], u64)>,
    #[serde(default)]
    settled_reward_epochs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transparent_accounts: Vec<([u8; 32], TransparentAccount)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    validator_bonds: Vec<ValidatorBondRecord>,
    #[serde(default)]
    ecosystem_infra_remaining_motes: u64,
    #[serde(default)]
    ecosystem_infra_vested_released_motes: u64,
    #[serde(default)]
    pool_freeze: PoolFreezeState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_burn_commitments: Vec<[u8; 32]>,
    accumulator_root: [u8; 32],
    poseidon2_root: [u8; 32],
    output_count: u64,
    nullifier_count: u64,
    root_count: u64,
    nullifiers_hash: [u8; 32],
    valid_roots_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) valid_roots_order_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pq_shielded_pool_motes: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pq_only_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_state_meta: Option<RedbPqStateMeta>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RedbSignedHeader {
    pub(crate) body: RedbHeaderBody,
    pub(crate) mac: [u8; 32],
}

fn map_redb_err<E: fmt::Display>(err: E) -> StorageError {
    StorageError::Io(err.to_string())
}

pub(crate) fn hash_sorted_hashes(domain: &[u8], items: &HashSet<[u8; 32]>) -> [u8; 32] {
    let mut sorted: Vec<[u8; 32]> = items.iter().copied().collect();
    sorted.sort();
    let count_le = (sorted.len() as u64).to_le_bytes();
    let mut hasher = DomainHasher::new(domain, 1 + sorted.len());
    hasher.update_part(&count_le);
    for item in &sorted {
        hasher.update_part(item);
    }
    hasher.finalize32()
}

pub(crate) fn compute_redb_header_mac(body: &RedbHeaderBody) -> Result<[u8; 32], StorageError> {
    let body_bytes =
        serde_json::to_vec(body).map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok(hash32(b"veylith.storage.redb.header.v1", &[&body_bytes]))
}

pub(crate) fn compute_redb_header_mac_v2(
    body: &RedbHeaderBodyV2,
) -> Result<[u8; 32], StorageError> {
    let body_bytes =
        serde_json::to_vec(body).map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok(hash32(b"veylith.storage.redb.header.v1", &[&body_bytes]))
}

fn encode_valid_roots_order(roots: &[[u8; 32]]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(roots.len() * 32);
    for root in roots {
        encoded.extend_from_slice(root);
    }
    encoded
}

fn hash_valid_roots_order(encoded: &[u8]) -> [u8; 32] {
    hash32(b"veylith.storage.redb.valid_roots_order.v1", &[encoded])
}

type SignedRedbHeaderParts = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

fn build_signed_redb_header(ledger: &LedgerState) -> Result<SignedRedbHeaderParts, StorageError> {
    let asset_pools: Vec<(AssetId, u64)> = ledger
        .shielded_asset_pools
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect();
    let validator_rewards_motes: Vec<([u8; 32], u64)> = ledger
        .validator_rewards_motes
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect();
    let settled_reward_epochs: Vec<u64> = ledger.settled_reward_epochs.iter().copied().collect();
    let transparent_accounts: Vec<([u8; 32], TransparentAccount)> = ledger
        .transparent_accounts
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect();
    let validator_bonds: Vec<ValidatorBondRecord> =
        ledger.validator_bonds.values().cloned().collect();
    let ordered_roots = ledger.valid_roots_ordered();
    let valid_roots_order_bytes = encode_valid_roots_order(&ordered_roots);
    let has_pq_state = !ledger.pq_committed_outputs.is_empty()
        || !ledger.spent_pq_nullifiers.is_empty()
        || !ledger.pq_address_directory.is_empty()
        || ledger.pq_shielded_pool_motes > 0
        || ledger.pq_only_mode;
    let (pq_state_meta, fcmp_order_bytes) = if has_pq_state {
        let ordered_fcmp = ledger.valid_fcmp_roots_ordered();
        let encoded_fcmp = encode_fcmp_roots_order(&ordered_fcmp);
        let pq_addr_dir_count = ledger.pq_address_directory.len() as u64;
        let pq_addr_dir_hash = if ledger.pq_address_directory.is_empty() {
            None
        } else {
            Some(hash_pq_addr_dir(&ledger.pq_address_directory))
        };
        let meta = RedbPqStateMeta {
            fcmp_root: ledger.pq_note_tree.root(),
            pq_output_count: ledger.pq_committed_outputs.len() as u64,
            pq_nullifier_count: ledger.spent_pq_nullifiers.len() as u64,
            fcmp_root_count: ordered_fcmp.len() as u64,
            pq_nullifiers_hash: hash_sorted_pq_nullifiers(&ledger.spent_pq_nullifiers),
            valid_fcmp_roots_order_hash: hash_fcmp_roots_order(&encoded_fcmp),
            pq_addr_dir_count,
            pq_addr_dir_hash,
        };
        (Some(meta), Some(encoded_fcmp))
    } else {
        (None, None)
    };
    let body = RedbHeaderBody {
        version: REDB_HEADER_VERSION,
        genesis: ledger.genesis.clone(),
        restitution: ledger.restitution.clone(),
        transparent_pool_motes: ledger.transparent_pool_motes,
        shielded_pool_motes: ledger.shielded_pool_motes,
        burned_fees_motes: ledger.burned_fees_motes,
        shielded_asset_pools: asset_pools,
        stakes: ledger.stakes.clone(),
        total_slashed_motes: ledger.total_slashed_motes,
        slash_burned_motes: ledger.slash_burned_motes,
        slash_bounty_motes: ledger.slash_bounty_motes,
        total_minted_rewards_motes: ledger.total_minted_rewards_motes,
        validator_rewards_pool_motes: ledger.validator_rewards_pool_motes,
        validator_tips_motes: ledger.validator_tips_motes,
        fee_market: ledger.fee_market.clone(),
        validator_rewards_motes,
        settled_reward_epochs,
        transparent_accounts,
        validator_bonds,
        ecosystem_infra_remaining_motes: ledger.ecosystem_infra_remaining_motes,
        ecosystem_infra_vested_released_motes: ledger.ecosystem_infra_vested_released_motes,
        pool_freeze: ledger.pool_freeze.clone(),
        retired_burn_commitments: ledger.retired_burn_commitments.iter().copied().collect(),
        accumulator_root: ledger.accumulator.root(),
        poseidon2_root: ledger.poseidon2_accumulator.root(),
        output_count: ledger.committed_outputs.len() as u64,
        nullifier_count: ledger.spent_nullifiers.len() as u64,
        root_count: ledger.valid_roots.len() as u64,
        nullifiers_hash: hash_sorted_hashes(
            b"veylith.storage.redb.nullifiers.v1",
            &ledger.spent_nullifiers,
        ),
        valid_roots_hash: hash_sorted_hashes(
            b"veylith.storage.redb.valid_roots.v1",
            &ledger.valid_roots,
        ),
        valid_roots_order_hash: Some(hash_valid_roots_order(&valid_roots_order_bytes)),
        pq_shielded_pool_motes: ledger.pq_shielded_pool_motes,
        pq_only_mode: ledger.pq_only_mode,
        pq_state_meta,
    };
    let mac = compute_redb_header_mac(&body)?;
    let signed = RedbSignedHeader { body, mac };
    let header_bytes =
        serde_json::to_vec(&signed).map_err(|e| StorageError::Serialization(e.to_string()))?;
    Ok((header_bytes, valid_roots_order_bytes, fcmp_order_bytes))
}

fn verify_signed_redb_header(raw: &[u8]) -> Result<RedbHeaderBody, StorageError> {
    let signed: RedbSignedHeader =
        serde_json::from_slice(raw).map_err(|e| StorageError::Serialization(e.to_string()))?;
    if signed.body.version == REDB_HEADER_VERSION {
        let expected_mac = compute_redb_header_mac(&signed.body)?;
        if !ct_eq_32(&expected_mac, &signed.mac) {
            return Err(StorageError::ChecksumMismatch);
        }
        let canonical =
            serde_json::to_vec(&signed).map_err(|e| StorageError::Serialization(e.to_string()))?;
        if canonical != raw {
            return Err(StorageError::ChecksumMismatch);
        }
        return Ok(signed.body);
    }
    if signed.body.version == REDB_HEADER_VERSION_V2 {
        let v2: RedbSignedHeaderV2 =
            serde_json::from_slice(raw).map_err(|e| StorageError::Serialization(e.to_string()))?;
        let expected_mac = compute_redb_header_mac_v2(&v2.body)?;
        if !ct_eq_32(&expected_mac, &v2.mac) {
            return Err(StorageError::ChecksumMismatch);
        }
        let slash_bounty_motes = ((u128::from(v2.body.total_slashed_motes)
            * u128::from(SLASH_BOUNTY_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let slash_burned_motes = v2
            .body
            .total_slashed_motes
            .saturating_sub(slash_bounty_motes);
        return Ok(RedbHeaderBody {
            version: REDB_HEADER_VERSION,
            genesis: v2.body.genesis.into(),
            restitution: v2.body.restitution.into(),
            transparent_pool_motes: v2.body.transparent_pool_motes,
            shielded_pool_motes: v2.body.shielded_pool_motes,
            burned_fees_motes: v2.body.burned_fees_motes,
            shielded_asset_pools: v2.body.shielded_asset_pools,
            stakes: v2.body.stakes.into_iter().map(Into::into).collect(),
            total_slashed_motes: v2.body.total_slashed_motes,
            slash_burned_motes,
            slash_bounty_motes,
            total_minted_rewards_motes: 0,
            validator_rewards_pool_motes: 0,
            validator_tips_motes: 0,
            fee_market: FeeMarketState::default(),
            validator_rewards_motes: Vec::new(),
            settled_reward_epochs: Vec::new(),
            transparent_accounts: Vec::new(),
            validator_bonds: Vec::new(),
            ecosystem_infra_remaining_motes: 0,
            ecosystem_infra_vested_released_motes: 0,
            pool_freeze: PoolFreezeState::default(),
            retired_burn_commitments: Vec::new(),
            accumulator_root: v2.body.accumulator_root,
            poseidon2_root: v2.body.poseidon2_root,
            output_count: v2.body.output_count,
            nullifier_count: v2.body.nullifier_count,
            root_count: v2.body.root_count,
            nullifiers_hash: v2.body.nullifiers_hash,
            valid_roots_hash: v2.body.valid_roots_hash,
            valid_roots_order_hash: None,
            pq_shielded_pool_motes: 0,
            pq_only_mode: false,
            pq_state_meta: None,
        });
    }
    Err(StorageError::InvalidSnapshot(format!(
        "unsupported redb header version {}",
        signed.body.version
    )))
}

/// Pure-Rust ACID B-tree persistence backend (`redb`) supporting incremental commits.
pub struct RedbLedgerStore {
    dir: PathBuf,
    pub(crate) db: Database,
}

impl RedbLedgerStore {
    /// Opens or creates `<dir>/ledger.redb` and initializes all ledger tables.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| StorageError::Io(e.to_string()))?;
        let db_path = dir.join(REDB_FILE_NAME);
        let db = Database::builder()
            .set_cache_size(REDB_PAGE_CACHE_BYTES)
            .create(&db_path)
            .map_err(map_redb_err)?;
        {
            let write_txn = db.begin_write().map_err(map_redb_err)?;
            {
                let mut meta_tbl = write_txn.open_table(REDB_META).map_err(map_redb_err)?;
                let _ = write_txn.open_table(REDB_OUTPUTS).map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(REDB_NULLIFIERS)
                    .map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(REDB_VALID_ROOTS)
                    .map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(REDB_PQ_OUTPUTS)
                    .map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(REDB_PQ_NULLIFIERS)
                    .map_err(map_redb_err)?;
                let _ = write_txn
                    .open_table(REDB_PQ_ADDR_DIR)
                    .map_err(map_redb_err)?;
                let anti_tbl = write_txn
                    .open_table(REDB_ANTI_EQUIVOCATION)
                    .map_err(map_redb_err)?;
                if anti_tbl.is_empty().map_err(map_redb_err)?
                    && meta_tbl
                        .get(REDB_ANTI_EQUIVOCATION_MAC_KEY)
                        .map_err(map_redb_err)?
                        .is_none()
                {
                    let empty_mac = compute_anti_equivocation_mac(&[]);
                    meta_tbl
                        .insert(REDB_ANTI_EQUIVOCATION_MAC_KEY, empty_mac.as_slice())
                        .map_err(map_redb_err)?;
                }
                let _ = write_txn
                    .open_table(REDB_CONSENSUS_META)
                    .map_err(map_redb_err)?;
            }
            write_txn.commit().map_err(map_redb_err)?;
        }
        Ok(Self { dir, db })
    }

    /// Returns the path to the underlying `ledger.redb` file.
    pub fn db_file_path(&self) -> PathBuf {
        self.dir.join(REDB_FILE_NAME)
    }

    /// Returns the root storage directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn write_full_state(&self, ledger: &LedgerState) -> Result<(), StorageError> {
        let (header_bytes, order_bytes, fcmp_order_bytes) = build_signed_redb_header(ledger)?;
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut outputs_tbl = write_txn.open_table(REDB_OUTPUTS).map_err(map_redb_err)?;
            outputs_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for item in &ledger.committed_outputs {
                let encoded = item.output.encode_binary();
                outputs_tbl
                    .insert(item.leaf_index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut nf_tbl = write_txn
                .open_table(REDB_NULLIFIERS)
                .map_err(map_redb_err)?;
            nf_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for nf in &ledger.spent_nullifiers {
                nf_tbl.insert(nf.as_slice(), 1u8).map_err(map_redb_err)?;
            }

            let mut roots_tbl = write_txn
                .open_table(REDB_VALID_ROOTS)
                .map_err(map_redb_err)?;
            roots_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for root in &ledger.valid_roots {
                roots_tbl
                    .insert(root.as_slice(), 1u8)
                    .map_err(map_redb_err)?;
            }

            let mut pq_outputs_tbl = write_txn
                .open_table(REDB_PQ_OUTPUTS)
                .map_err(map_redb_err)?;
            pq_outputs_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for item in &ledger.pq_committed_outputs {
                let mut w = BinWriter::with_capacity(1_350);
                write_pq_output(&mut w, &item.output);
                let encoded = w.into_vec();
                pq_outputs_tbl
                    .insert(item.leaf_index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut pq_nf_tbl = write_txn
                .open_table(REDB_PQ_NULLIFIERS)
                .map_err(map_redb_err)?;
            pq_nf_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for nf in &ledger.spent_pq_nullifiers {
                let encoded = encode_fcmp_digest_bytes(nf);
                pq_nf_tbl
                    .insert(encoded.as_slice(), 1u8)
                    .map_err(map_redb_err)?;
            }

            let mut pq_dir_tbl = write_txn
                .open_table(REDB_PQ_ADDR_DIR)
                .map_err(map_redb_err)?;
            pq_dir_tbl.retain(|_, _| false).map_err(map_redb_err)?;
            for rec in &ledger.pq_address_directory {
                let mut w = BinWriter::with_capacity(1_300);
                write_pq_address_record(&mut w, rec);
                let encoded = w.into_vec();
                pq_dir_tbl
                    .insert(rec.index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut meta_tbl = write_txn.open_table(REDB_META).map_err(map_redb_err)?;
            meta_tbl
                .insert(REDB_HEADER_KEY, header_bytes.as_slice())
                .map_err(map_redb_err)?;
            meta_tbl
                .insert(REDB_VALID_ROOTS_ORDER_KEY, order_bytes.as_slice())
                .map_err(map_redb_err)?;
            if let Some(ref fcmp_bytes) = fcmp_order_bytes {
                meta_tbl
                    .insert(REDB_VALID_FCMP_ROOTS_ORDER_KEY, fcmp_bytes.as_slice())
                    .map_err(map_redb_err)?;
            } else {
                let _ = meta_tbl
                    .remove(REDB_VALID_FCMP_ROOTS_ORDER_KEY)
                    .map_err(map_redb_err)?;
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }
}

impl LedgerStore for RedbLedgerStore {
    fn save_ledger(&self, ledger: &LedgerState) -> Result<(), StorageError> {
        self.write_full_state(ledger)
    }

    fn persist_batch(&self, ledger: &LedgerState, txs: &[VeyTx]) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let prev_header_opt = {
            let meta_tbl = write_txn.open_table(REDB_META).map_err(map_redb_err)?;
            let raw = meta_tbl
                .get(REDB_HEADER_KEY)
                .map_err(map_redb_err)?
                .map(|g| g.value().to_vec());
            raw
        };
        let Some(prev_raw) = prev_header_opt else {
            drop(write_txn);
            return self.write_full_state(ledger);
        };
        let (header_bytes, order_bytes, fcmp_order_bytes) = build_signed_redb_header(ledger)?;

        let prev_header = verify_signed_redb_header(&prev_raw)?;
        let prev_out_count = usize::try_from(prev_header.output_count)
            .map_err(|_| StorageError::InvalidSnapshot(String::from("output count overflow")))?;
        if ledger.committed_outputs.len() < prev_out_count {
            return Err(StorageError::InvalidSnapshot(String::from(
                "ledger output count regressed relative to persisted redb state",
            )));
        }
        let prev_pq_out_count = prev_header
            .pq_state_meta
            .as_ref()
            .map(|m| usize::try_from(m.pq_output_count))
            .transpose()
            .map_err(|_| StorageError::InvalidSnapshot(String::from("pq output count overflow")))?
            .unwrap_or(0);
        if ledger.pq_committed_outputs.len() < prev_pq_out_count {
            return Err(StorageError::InvalidSnapshot(String::from(
                "ledger PQ output count regressed relative to persisted redb state",
            )));
        }
        let prev_pq_dir_count = prev_header
            .pq_state_meta
            .as_ref()
            .map(|m| usize::try_from(m.pq_addr_dir_count))
            .transpose()
            .map_err(|_| StorageError::InvalidSnapshot(String::from("pq addr dir count overflow")))?
            .unwrap_or(0);
        if ledger.pq_address_directory.len() < prev_pq_dir_count {
            return Err(StorageError::InvalidSnapshot(String::from(
                "ledger PQ address directory regressed relative to persisted redb state",
            )));
        }

        {
            let mut outputs_tbl = write_txn.open_table(REDB_OUTPUTS).map_err(map_redb_err)?;
            for item in &ledger.committed_outputs[prev_out_count..] {
                let encoded = item.output.encode_binary();
                outputs_tbl
                    .insert(item.leaf_index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut nf_tbl = write_txn
                .open_table(REDB_NULLIFIERS)
                .map_err(map_redb_err)?;
            for tx in txs {
                match tx {
                    VeyTx::Shielded { inputs, .. } => {
                        for sp in inputs {
                            nf_tbl
                                .insert(sp.nullifier.as_slice(), 1u8)
                                .map_err(map_redb_err)?;
                        }
                    }
                    VeyTx::Mixed {
                        shielded_inputs, ..
                    } => {
                        for sp in shielded_inputs {
                            nf_tbl
                                .insert(sp.nullifier.as_slice(), 1u8)
                                .map_err(map_redb_err)?;
                        }
                    }
                    VeyTx::RingShielded { inputs, .. } | VeyTx::Unshield { inputs, .. } => {
                        for sp in inputs {
                            nf_tbl
                                .insert(sp.nullifier.as_slice(), 1u8)
                                .map_err(map_redb_err)?;
                        }
                    }
                    VeyTx::Transparent { .. }
                    | VeyTx::Shield { .. }
                    | VeyTx::Slash { .. }
                    | VeyTx::PqTransparent { .. }
                    | VeyTx::PqShield { .. }
                    | VeyTx::PqShielded { .. }
                    | VeyTx::PqUnshield { .. }
                    | VeyTx::PqSlash { .. }
                    | VeyTx::RegisterPqAddress { .. } => {}
                }
            }
            if nf_tbl.len().map_err(map_redb_err)? != ledger.spent_nullifiers.len() as u64 {
                nf_tbl.retain(|_, _| false).map_err(map_redb_err)?;
                for nf in &ledger.spent_nullifiers {
                    nf_tbl.insert(nf.as_slice(), 1u8).map_err(map_redb_err)?;
                }
            }

            let mut roots_tbl = write_txn
                .open_table(REDB_VALID_ROOTS)
                .map_err(map_redb_err)?;
            let cur_root = ledger.accumulator.root();
            let multi_or_window_full = cur_root != prev_header.accumulator_root
                && (txs.len() > 1 || ledger.valid_roots.len() >= MAX_VALID_ROOTS);
            if multi_or_window_full {
                roots_tbl.retain(|_, _| false).map_err(map_redb_err)?;
                for root in &ledger.valid_roots {
                    roots_tbl
                        .insert(root.as_slice(), 1u8)
                        .map_err(map_redb_err)?;
                }
            } else {
                roots_tbl
                    .insert(cur_root.as_slice(), 1u8)
                    .map_err(map_redb_err)?;
                if roots_tbl.len().map_err(map_redb_err)? != ledger.valid_roots.len() as u64 {
                    roots_tbl.retain(|_, _| false).map_err(map_redb_err)?;
                    for root in &ledger.valid_roots {
                        roots_tbl
                            .insert(root.as_slice(), 1u8)
                            .map_err(map_redb_err)?;
                    }
                }
            }

            let mut pq_outputs_tbl = write_txn
                .open_table(REDB_PQ_OUTPUTS)
                .map_err(map_redb_err)?;
            for item in &ledger.pq_committed_outputs[prev_pq_out_count..] {
                let mut w = BinWriter::with_capacity(1_350);
                write_pq_output(&mut w, &item.output);
                let encoded = w.into_vec();
                pq_outputs_tbl
                    .insert(item.leaf_index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut pq_nf_tbl = write_txn
                .open_table(REDB_PQ_NULLIFIERS)
                .map_err(map_redb_err)?;
            for tx in txs {
                if let VeyTx::PqShielded { proof, .. } | VeyTx::PqUnshield { proof, .. } = tx {
                    for nf in &proof.nullifiers {
                        let encoded = encode_fcmp_digest_bytes(nf);
                        pq_nf_tbl
                            .insert(encoded.as_slice(), 1u8)
                            .map_err(map_redb_err)?;
                    }
                }
            }
            if pq_nf_tbl.len().map_err(map_redb_err)? != ledger.spent_pq_nullifiers.len() as u64 {
                pq_nf_tbl.retain(|_, _| false).map_err(map_redb_err)?;
                for nf in &ledger.spent_pq_nullifiers {
                    let encoded = encode_fcmp_digest_bytes(nf);
                    pq_nf_tbl
                        .insert(encoded.as_slice(), 1u8)
                        .map_err(map_redb_err)?;
                }
            }

            let mut pq_dir_tbl = write_txn
                .open_table(REDB_PQ_ADDR_DIR)
                .map_err(map_redb_err)?;
            for rec in &ledger.pq_address_directory[prev_pq_dir_count..] {
                let mut w = BinWriter::with_capacity(1_300);
                write_pq_address_record(&mut w, rec);
                let encoded = w.into_vec();
                pq_dir_tbl
                    .insert(rec.index as u64, encoded.as_slice())
                    .map_err(map_redb_err)?;
            }

            let mut meta_tbl = write_txn.open_table(REDB_META).map_err(map_redb_err)?;
            meta_tbl
                .insert(REDB_HEADER_KEY, header_bytes.as_slice())
                .map_err(map_redb_err)?;
            meta_tbl
                .insert(REDB_VALID_ROOTS_ORDER_KEY, order_bytes.as_slice())
                .map_err(map_redb_err)?;
            if let Some(ref fcmp_bytes) = fcmp_order_bytes {
                meta_tbl
                    .insert(REDB_VALID_FCMP_ROOTS_ORDER_KEY, fcmp_bytes.as_slice())
                    .map_err(map_redb_err)?;
            }
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    fn load_ledger(&self) -> Result<Option<LedgerState>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta_tbl = read_txn.open_table(REDB_META).map_err(map_redb_err)?;
        let Some(header_guard) = meta_tbl.get(REDB_HEADER_KEY).map_err(map_redb_err)? else {
            return Ok(None);
        };
        let header = verify_signed_redb_header(header_guard.value())?;

        let out_count = usize::try_from(header.output_count)
            .map_err(|_| StorageError::InvalidSnapshot(String::from("output count overflow")))?;
        let nf_count = usize::try_from(header.nullifier_count)
            .map_err(|_| StorageError::InvalidSnapshot(String::from("nullifier count overflow")))?;
        let root_count = usize::try_from(header.root_count)
            .map_err(|_| StorageError::InvalidSnapshot(String::from("root count overflow")))?;

        let outputs_tbl = read_txn.open_table(REDB_OUTPUTS).map_err(map_redb_err)?;
        if outputs_tbl.len().map_err(map_redb_err)? != header.output_count {
            return Err(StorageError::ChecksumMismatch);
        }
        let mut committed_outputs = Vec::with_capacity(out_count);
        for item_res in outputs_tbl.iter().map_err(map_redb_err)? {
            let (k_guard, v_guard) = item_res.map_err(map_redb_err)?;
            let idx = usize::try_from(k_guard.value())
                .map_err(|_| StorageError::InvalidSnapshot(String::from("leaf index overflow")))?;
            if idx != committed_outputs.len() {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "non-contiguous leaf_index in redb outputs table",
                )));
            }
            let output = ShieldedOutput::decode_binary_compat(v_guard.value())
                .map_err(|e| StorageError::InvalidSnapshot(e.to_string()))?;
            committed_outputs.push(IndexedOutput {
                leaf_index: idx,
                output,
            });
        }
        if committed_outputs.len() != out_count {
            return Err(StorageError::ChecksumMismatch);
        }

        let nf_tbl = read_txn.open_table(REDB_NULLIFIERS).map_err(map_redb_err)?;
        if nf_tbl.len().map_err(map_redb_err)? != header.nullifier_count {
            return Err(StorageError::ChecksumMismatch);
        }
        let mut spent_set: HashSet<[u8; 32]> = HashSet::with_capacity(nf_count);
        for item_res in nf_tbl.iter().map_err(map_redb_err)? {
            let (k_guard, _) = item_res.map_err(map_redb_err)?;
            let slice = k_guard.value();
            if slice.len() != 32 {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "invalid nullifier key length in redb",
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(slice);
            spent_set.insert(arr);
        }
        let mut spent_nullifiers: Vec<[u8; 32]> = spent_set.iter().copied().collect();
        spent_nullifiers.sort();
        let actual_nf_hash = hash_sorted_hashes(b"veylith.storage.redb.nullifiers.v1", &spent_set);
        if !ct_eq_32(&actual_nf_hash, &header.nullifiers_hash) {
            return Err(StorageError::ChecksumMismatch);
        }

        let roots_tbl = read_txn
            .open_table(REDB_VALID_ROOTS)
            .map_err(map_redb_err)?;
        if roots_tbl.len().map_err(map_redb_err)? != header.root_count {
            return Err(StorageError::ChecksumMismatch);
        }
        let mut root_set: HashSet<[u8; 32]> = HashSet::with_capacity(root_count);
        for item_res in roots_tbl.iter().map_err(map_redb_err)? {
            let (k_guard, _) = item_res.map_err(map_redb_err)?;
            let slice = k_guard.value();
            if slice.len() != 32 {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "invalid root key length in redb",
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(slice);
            root_set.insert(arr);
        }
        let actual_roots_hash =
            hash_sorted_hashes(b"veylith.storage.redb.valid_roots.v1", &root_set);
        if !ct_eq_32(&actual_roots_hash, &header.valid_roots_hash) {
            return Err(StorageError::ChecksumMismatch);
        }
        let valid_roots = match header.valid_roots_order_hash {
            Some(expected_order_hash) => {
                let Some(order_guard) = meta_tbl
                    .get(REDB_VALID_ROOTS_ORDER_KEY)
                    .map_err(map_redb_err)?
                else {
                    return Err(StorageError::ChecksumMismatch);
                };
                let order_bytes = order_guard.value();
                let expected_len = root_count.checked_mul(32).ok_or_else(|| {
                    StorageError::InvalidSnapshot(String::from("root order byte length overflow"))
                })?;
                if order_bytes.len() != expected_len {
                    return Err(StorageError::ChecksumMismatch);
                }
                let actual_order_hash = hash_valid_roots_order(order_bytes);
                if !ct_eq_32(&actual_order_hash, &expected_order_hash) {
                    return Err(StorageError::ChecksumMismatch);
                }
                let mut ordered = Vec::with_capacity(root_count);
                let mut seen = HashSet::with_capacity(root_count);
                for chunk in order_bytes.chunks_exact(32) {
                    let mut root = [0u8; 32];
                    root.copy_from_slice(chunk);
                    if !root_set.contains(&root) || !seen.insert(root) {
                        return Err(StorageError::ChecksumMismatch);
                    }
                    ordered.push(root);
                }
                if seen.len() != root_set.len() {
                    return Err(StorageError::ChecksumMismatch);
                }
                ordered
            }
            None => {
                // Legacy V2 stores lacked valid_roots_order; reconstruct strict chronological order
                // by replaying committed_outputs through MerkleAccumulator.
                let mut acc = veylith_crypto::MerkleAccumulator::default();
                let mut produced_counts: std::collections::HashMap<[u8; 32], usize> =
                    std::collections::HashMap::with_capacity(
                        committed_outputs.len().saturating_add(1),
                    );
                produced_counts.insert(acc.root(), 0);
                for (idx, item) in committed_outputs.iter().enumerate() {
                    acc.append(item.output.commitment_hash);
                    produced_counts.insert(acc.root(), idx + 1);
                }
                let mut ordered_with_count: Vec<(usize, [u8; 32])> =
                    Vec::with_capacity(root_set.len());
                for root in &root_set {
                    let Some(&count) = produced_counts.get(root) else {
                        return Err(StorageError::ChecksumMismatch);
                    };
                    ordered_with_count.push((count, *root));
                }
                ordered_with_count.sort_by_key(|(count, _)| *count);
                ordered_with_count
                    .into_iter()
                    .map(|(_, root)| root)
                    .collect()
            }
        };

        let (
            pq_committed_outputs,
            valid_fcmp_roots,
            spent_pq_nullifiers,
            pq_address_directory,
            expected_fcmp_root,
        ) = if let Some(meta) = header.pq_state_meta.as_ref() {
            let pq_out_count = usize::try_from(meta.pq_output_count).map_err(|_| {
                StorageError::InvalidSnapshot(String::from("pq output count overflow"))
            })?;
            let pq_nf_count = usize::try_from(meta.pq_nullifier_count).map_err(|_| {
                StorageError::InvalidSnapshot(String::from("pq nullifier count overflow"))
            })?;
            let fcmp_root_count = usize::try_from(meta.fcmp_root_count).map_err(|_| {
                StorageError::InvalidSnapshot(String::from("fcmp root count overflow"))
            })?;
            let pq_dir_count = usize::try_from(meta.pq_addr_dir_count).map_err(|_| {
                StorageError::InvalidSnapshot(String::from("pq addr dir count overflow"))
            })?;
            if pq_dir_count > MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
                return Err(StorageError::InvalidSnapshot(String::from(
                    "pq_addr_dir_count exceeds MAX_PQ_ADDRESS_DIRECTORY_ENTRIES",
                )));
            }
            let pq_outputs_tbl = read_txn.open_table(REDB_PQ_OUTPUTS).map_err(map_redb_err)?;
            if pq_outputs_tbl.len().map_err(map_redb_err)? != meta.pq_output_count {
                return Err(StorageError::ChecksumMismatch);
            }
            let mut pq_outs = Vec::with_capacity(pq_out_count);
            for item_res in pq_outputs_tbl.iter().map_err(map_redb_err)? {
                let (k_guard, v_guard) = item_res.map_err(map_redb_err)?;
                let idx = usize::try_from(k_guard.value()).map_err(|_| {
                    StorageError::InvalidSnapshot(String::from("pq leaf index overflow"))
                })?;
                if idx != pq_outs.len() {
                    return Err(StorageError::InvalidSnapshot(String::from(
                        "non-contiguous leaf_index in redb pq_outputs table",
                    )));
                }
                let mut r = BinReader::new(v_guard.value());
                let output = read_pq_output(&mut r)
                    .and_then(|o| r.finish().map(|()| o))
                    .map_err(|e| StorageError::InvalidSnapshot(e.to_string()))?;
                pq_outs.push(IndexedPqOutput {
                    leaf_index: idx,
                    output,
                });
            }
            if pq_outs.len() != pq_out_count {
                return Err(StorageError::ChecksumMismatch);
            }

            let pq_nf_tbl = read_txn
                .open_table(REDB_PQ_NULLIFIERS)
                .map_err(map_redb_err)?;
            if pq_nf_tbl.len().map_err(map_redb_err)? != meta.pq_nullifier_count {
                return Err(StorageError::ChecksumMismatch);
            }
            let mut pq_nf_set: HashSet<[u64; 4]> = HashSet::with_capacity(pq_nf_count);
            for item_res in pq_nf_tbl.iter().map_err(map_redb_err)? {
                let (k_guard, _) = item_res.map_err(map_redb_err)?;
                let nf = decode_fcmp_digest_bytes(k_guard.value())?;
                pq_nf_set.insert(nf);
            }
            let actual_pq_nf_hash = hash_sorted_pq_nullifiers(&pq_nf_set);
            if !ct_eq_32(&actual_pq_nf_hash, &meta.pq_nullifiers_hash) {
                return Err(StorageError::ChecksumMismatch);
            }
            let mut pq_nfs: Vec<[u64; 4]> = pq_nf_set.into_iter().collect();
            pq_nfs.sort();

            let Some(fcmp_guard) = meta_tbl
                .get(REDB_VALID_FCMP_ROOTS_ORDER_KEY)
                .map_err(map_redb_err)?
            else {
                return Err(StorageError::ChecksumMismatch);
            };
            let fcmp_bytes = fcmp_guard.value();
            let expected_len = fcmp_root_count.checked_mul(32).ok_or_else(|| {
                StorageError::InvalidSnapshot(String::from("fcmp order byte length overflow"))
            })?;
            if fcmp_bytes.len() != expected_len {
                return Err(StorageError::ChecksumMismatch);
            }
            if !ct_eq_32(
                &hash_fcmp_roots_order(fcmp_bytes),
                &meta.valid_fcmp_roots_order_hash,
            ) {
                return Err(StorageError::ChecksumMismatch);
            }
            let mut fcmp_roots = Vec::with_capacity(fcmp_root_count);
            for chunk in fcmp_bytes.chunks_exact(32) {
                fcmp_roots.push(decode_fcmp_digest_bytes(chunk)?);
            }

            let pq_dir = if pq_dir_count > 0 {
                let Some(expected_dir_hash) = meta.pq_addr_dir_hash else {
                    return Err(StorageError::ChecksumMismatch);
                };
                let pq_dir_tbl = read_txn
                    .open_table(REDB_PQ_ADDR_DIR)
                    .map_err(map_redb_err)?;
                if pq_dir_tbl.len().map_err(map_redb_err)? != meta.pq_addr_dir_count {
                    return Err(StorageError::ChecksumMismatch);
                }
                let mut recs = Vec::with_capacity(pq_dir_count);
                for item_res in pq_dir_tbl.iter().map_err(map_redb_err)? {
                    let (k_guard, v_guard) = item_res.map_err(map_redb_err)?;
                    let idx = usize::try_from(k_guard.value()).map_err(|_| {
                        StorageError::InvalidSnapshot(String::from("pq addr dir index overflow"))
                    })?;
                    if idx != recs.len() {
                        return Err(StorageError::InvalidSnapshot(String::from(
                            "non-contiguous index in redb pq_addr_dir table",
                        )));
                    }
                    let mut r = BinReader::new(v_guard.value());
                    let rec = read_pq_address_record(&mut r, idx)
                        .and_then(|rec| r.finish().map(|()| rec))
                        .map_err(|e| StorageError::InvalidSnapshot(e.to_string()))?;
                    recs.push(rec);
                }
                if recs.len() != pq_dir_count
                    || !ct_eq_32(&hash_pq_addr_dir(&recs), &expected_dir_hash)
                {
                    return Err(StorageError::ChecksumMismatch);
                }
                recs
            } else {
                if meta.pq_addr_dir_hash.is_some() {
                    return Err(StorageError::ChecksumMismatch);
                }
                if let Ok(pq_dir_tbl) = read_txn.open_table(REDB_PQ_ADDR_DIR) {
                    if pq_dir_tbl.len().map_err(map_redb_err)? != 0 {
                        return Err(StorageError::ChecksumMismatch);
                    }
                }
                Vec::new()
            };
            (pq_outs, fcmp_roots, pq_nfs, pq_dir, Some(meta.fcmp_root))
        } else {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), None)
        };

        let snap = LedgerSnapshot {
            genesis: header.genesis,
            restitution: header.restitution,
            committed_outputs,
            valid_roots,
            spent_nullifiers,
            transparent_pool_motes: header.transparent_pool_motes,
            shielded_pool_motes: header.shielded_pool_motes,
            burned_fees_motes: header.burned_fees_motes,
            shielded_asset_pools: header.shielded_asset_pools,
            stakes: header.stakes,
            total_slashed_motes: header.total_slashed_motes,
            slash_burned_motes: header.slash_burned_motes,
            slash_bounty_motes: header.slash_bounty_motes,
            total_minted_rewards_motes: header.total_minted_rewards_motes,
            validator_rewards_pool_motes: header.validator_rewards_pool_motes,
            validator_tips_motes: header.validator_tips_motes,
            fee_market: header.fee_market,
            validator_rewards_motes: header.validator_rewards_motes,
            settled_reward_epochs: header.settled_reward_epochs,
            transparent_accounts: header.transparent_accounts,
            validator_bonds: header.validator_bonds,
            ecosystem_infra_remaining_motes: header.ecosystem_infra_remaining_motes,
            ecosystem_infra_vested_released_motes: header.ecosystem_infra_vested_released_motes,
            pool_freeze: header.pool_freeze,
            retired_burn_commitments: header.retired_burn_commitments.into_iter().collect(),
            pq_committed_outputs,
            valid_fcmp_roots,
            spent_pq_nullifiers,
            pq_shielded_pool_motes: header.pq_shielded_pool_motes,
            pq_only_mode: header.pq_only_mode,
            pq_address_directory,
        };
        let ledger = LedgerState::from_snapshot(snap)
            .map_err(|e| StorageError::InvalidSnapshot(e.to_string()))?;
        if ledger.accumulator.root() != header.accumulator_root
            || ledger.poseidon2_accumulator.root() != header.poseidon2_root
            || expected_fcmp_root.is_some_and(|exp| ledger.pq_note_tree.root() != exp)
        {
            return Err(StorageError::InvalidSnapshot(String::from(
                "redb rebuilt accumulator root mismatch",
            )));
        }
        Ok(Some(ledger))
    }

    fn record_signed_round(
        &self,
        epoch: u64,
        round: u64,
        author: [u8; 32],
        header_digest: [u8; 32],
    ) -> Result<(), StorageError> {
        let key = encode_anti_equivocation_key(epoch, round, &author);
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut tbl = write_txn
                .open_table(REDB_ANTI_EQUIVOCATION)
                .map_err(map_redb_err)?;
            let mut meta_tbl = write_txn.open_table(REDB_META).map_err(map_redb_err)?;
            let mac_bytes = meta_tbl
                .get(REDB_ANTI_EQUIVOCATION_MAC_KEY)
                .map_err(map_redb_err)?
                .map(|g| g.value().to_vec());
            let mut entries = collect_and_verify_anti_equivocation(&tbl, mac_bytes.as_deref())?;

            if let Some(existing) = tbl.get(key.as_slice()).map_err(map_redb_err)? {
                let slice = existing.value();
                if slice.len() != 32 {
                    return Err(StorageError::InvalidSnapshot(String::from(
                        "corrupt anti-equivocation digest length in redb",
                    )));
                }
                let mut prev = [0u8; 32];
                prev.copy_from_slice(slice);
                if ct_eq_32(&prev, &header_digest) {
                    return Ok(());
                }
                return Err(StorageError::EquivocationBlocked { epoch, round });
            }
            tbl.insert(key.as_slice(), header_digest.as_slice())
                .map_err(map_redb_err)?;
            entries.push((key, header_digest));
            entries.sort_by_key(|(a, _)| *a);
            let new_mac = compute_anti_equivocation_mac(&entries);
            meta_tbl
                .insert(REDB_ANTI_EQUIVOCATION_MAC_KEY, new_mac.as_slice())
                .map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    fn load_signed_rounds(&self, epoch: u64) -> Result<Vec<crate::SignedRoundEntry>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn
            .open_table(REDB_ANTI_EQUIVOCATION)
            .map_err(map_redb_err)?;
        let meta_tbl = read_txn.open_table(REDB_META).map_err(map_redb_err)?;
        let mac_bytes = meta_tbl
            .get(REDB_ANTI_EQUIVOCATION_MAC_KEY)
            .map_err(map_redb_err)?
            .map(|g| g.value().to_vec());
        let entries = collect_and_verify_anti_equivocation(&tbl, mac_bytes.as_deref())?;
        let epoch_be = epoch.to_be_bytes();
        let mut out = Vec::new();
        for (k, digest) in entries {
            if k[..8] != epoch_be {
                continue;
            }
            let round = u64::from_be_bytes([k[8], k[9], k[10], k[11], k[12], k[13], k[14], k[15]]);
            let mut author = [0u8; 32];
            author.copy_from_slice(&k[16..48]);
            out.push((round, author, digest));
        }
        Ok(out)
    }

    fn save_consensus_state(&self, bytes: &[u8]) -> Result<(), StorageError> {
        validate_consensus_state_len(bytes.len())?;
        let mac = hash_consensus_state(bytes);
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut tbl = write_txn
                .open_table(REDB_CONSENSUS_META)
                .map_err(map_redb_err)?;
            tbl.insert(REDB_CONSENSUS_STATE_KEY, bytes)
                .map_err(map_redb_err)?;
            tbl.insert(REDB_CONSENSUS_MAC_KEY, mac.as_slice())
                .map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    fn load_consensus_state(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn
            .open_table(REDB_CONSENSUS_META)
            .map_err(map_redb_err)?;
        let state_opt = tbl.get(REDB_CONSENSUS_STATE_KEY).map_err(map_redb_err)?;
        let mac_opt = tbl.get(REDB_CONSENSUS_MAC_KEY).map_err(map_redb_err)?;
        let result = match (state_opt, mac_opt) {
            (None, None) => Ok(None),
            (Some(state_guard), Some(mac_guard)) => {
                let bytes = state_guard.value();
                validate_consensus_state_len(bytes.len())?;
                let mac_slice = mac_guard.value();
                if mac_slice.len() != 32 {
                    return Err(StorageError::ChecksumMismatch);
                }
                let mut mac = [0u8; 32];
                mac.copy_from_slice(mac_slice);
                let expected = hash_consensus_state(bytes);
                if !ct_eq_32(&expected, &mac) {
                    return Err(StorageError::ChecksumMismatch);
                }
                Ok(Some(bytes.to_vec()))
            }
            _ => Err(StorageError::ChecksumMismatch),
        };
        result
    }
}

fn encode_anti_equivocation_key(epoch: u64, round: u64, author: &[u8; 32]) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[..8].copy_from_slice(&epoch.to_be_bytes());
    key[8..16].copy_from_slice(&round.to_be_bytes());
    key[16..48].copy_from_slice(author);
    key
}

pub(crate) fn validate_consensus_state_len(len: usize) -> Result<(), StorageError> {
    if len > MAX_CONSENSUS_STATE_BYTES {
        return Err(StorageError::InvalidSnapshot(format!(
            "consensus state exceeds {MAX_CONSENSUS_STATE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn hash_consensus_state(bytes: &[u8]) -> [u8; 32] {
    hash32(b"veylith.storage.redb.consensus_state.v1", &[bytes])
}

type AntiEquivocationEntry = ([u8; 48], [u8; 32]);

fn compute_anti_equivocation_mac(entries: &[AntiEquivocationEntry]) -> [u8; 32] {
    let mut hasher = DomainHasher::new(
        b"veylith.storage.redb.anti_equivocation.v1",
        1 + entries.len().saturating_mul(2),
    );
    hasher.update_part(&(entries.len() as u64).to_le_bytes());
    for (k, v) in entries {
        hasher.update_part(k);
        hasher.update_part(v);
    }
    hasher.finalize32()
}

fn collect_and_verify_anti_equivocation(
    tbl: &impl ReadableTable<&'static [u8], &'static [u8]>,
    expected_mac_bytes: Option<&[u8]>,
) -> Result<Vec<AntiEquivocationEntry>, StorageError> {
    let mut entries = Vec::new();
    for item_res in tbl.iter().map_err(map_redb_err)? {
        let (k_guard, v_guard) = item_res.map_err(map_redb_err)?;
        let k = k_guard.value();
        let v = v_guard.value();
        if k.len() != 48 || v.len() != 32 {
            return Err(StorageError::InvalidSnapshot(String::from(
                "corrupt anti-equivocation entry in redb",
            )));
        }
        let mut key_arr = [0u8; 48];
        key_arr.copy_from_slice(k);
        let mut digest_arr = [0u8; 32];
        digest_arr.copy_from_slice(v);
        entries.push((key_arr, digest_arr));
    }
    entries.sort_by_key(|(a, _)| *a);
    let Some(mac_slice) = expected_mac_bytes else {
        return Err(StorageError::ChecksumMismatch);
    };
    if mac_slice.len() != 32 {
        return Err(StorageError::ChecksumMismatch);
    }
    let mut mac = [0u8; 32];
    mac.copy_from_slice(mac_slice);
    let actual = compute_anti_equivocation_mac(&entries);
    if !ct_eq_32(&actual, &mac) {
        return Err(StorageError::ChecksumMismatch);
    }
    Ok(entries)
}
