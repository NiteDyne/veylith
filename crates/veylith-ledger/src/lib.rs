//! Veylith ledger accounting, Multi-Asset Shielded Pool (MASP),
//! genesis vault split, encrypted memos, mixed turnstile enforcement, and blind slashing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use curve25519_dalek::scalar::Scalar;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use veylith_crypto::poseidon2::{Poseidon2Accumulator, GOLDILOCKS_MODULUS};
use veylith_crypto::pq_kem::HybridKemPublicKey;
use veylith_crypto::pq_sig::{
    is_pq_id, is_valid_account_or_validator_id, MLDSA65_DAG_HEADER_DOMAIN,
    MLDSA65_REGISTER_PQ_ADDR_DOMAIN, MLDSA65_SHIELD_TX_DOMAIN, MLDSA65_TRANSPARENT_TX_DOMAIN,
};
use veylith_crypto::{
    compute_pq_shielded_address_id, extract_burn_secret, hash32, is_valid_non_identity_point,
    prove_asset_pedersen_opening, prove_spend_auth, verify_asset_pedersen_opening,
    verify_mixed_pedersen_balance, verify_spend_auth, verify_transparent_sig, AssetId,
    DomainHasher, ExcessSchnorrProof, MerkleAccumulator, MerkleProof, RangeProof64, RingBatchItem,
    RingMember, RingSpendProof, ValueCommitment,
};
use veylith_prover::{FcmpDigest, FcmpTree, MAX_NOTE_V2_OUTPUTS, MAX_NOTE_V2_SPENDS};

pub mod codec;
mod error;
mod monetary;
#[cfg(test)]
mod tests;
mod tx;
mod verify;

pub use error::*;
pub use monetary::*;
pub use tx::*;
pub use verify::*;

/// 1 VYLT = 1,000,000,000 motes.
pub const MOTES_PER_VYLT: u64 = 1_000_000_000;
/// Open community claim period in days after Mainnet Genesis boots.
pub const CLAIM_WINDOW_DAYS: u64 = 365;
/// Maximum shielded inputs permitted in a single transaction to bound verification cost.
pub const MAX_TX_INPUTS: usize = 256;
/// Maximum shielded outputs permitted in a single transaction to bound verification cost.
pub const MAX_TX_OUTPUTS: usize = 256;
/// Minimum anonymity ring size permitted for hidden-index `RingShielded` inputs.
pub const MIN_RING_SIZE: usize = 1 << (veylith_crypto::triptych::MIN_RING_LOG2 as usize);
/// Maximum anonymity ring size permitted for hidden-index `RingShielded` inputs.
pub const MAX_RING_SIZE: usize = veylith_crypto::triptych::MAX_RING_SIZE;
/// Canonical epochs per calendar year (`1 epoch = 1 day`).
pub const EPOCHS_PER_YEAR: u64 = 365;
/// Basis-points denominator (`10,000 bps = 100.00%`).
pub const BPS_DENOMINATOR: u64 = 10_000;
/// Minimum validator round participation required to receive epoch staking rewards (`80.00%`).
pub const MIN_VALIDATOR_LIVENESS_BPS: u64 = 8_000;
/// Minimum validator operator self-bond required for active VeilStake committee eligibility (`10,000 VYLT`).
pub const MIN_VALIDATOR_SELF_BOND_VYLT: u64 = 10_000;
/// Minimum validator operator self-bond in motes.
pub const MIN_VALIDATOR_SELF_BOND_MOTES: u64 = MIN_VALIDATOR_SELF_BOND_VYLT * MOTES_PER_VYLT;
/// Maximum delegated stake multiple relative to validator self-bond (`10x`).
pub const MAX_DELEGATION_MULTIPLE: u64 = 10;
/// Mandatory validator unbonding delay in epochs (`14` epochs).
pub const UNBONDING_EPOCHS: u64 = 14;
/// Number of sustained `>= 80%`-liveness epochs required to fully vest an ecosystem grant bond (`180` epochs).
pub const ECOSYSTEM_GRANT_VESTING_EPOCHS: u64 = 180;
/// Annual validator emission schedule in whole VYLT (Years 1-4 + permanent Year 5+ flat tail).
pub const YEAR_1_EMISSION_VYLT: u64 = 4_000_000;
pub const YEAR_2_EMISSION_VYLT: u64 = 3_000_000;
pub const YEAR_3_EMISSION_VYLT: u64 = 2_250_000;
pub const YEAR_4_EMISSION_VYLT: u64 = 1_500_000;
pub const TAIL_EMISSION_VYLT: u64 = 1_000_000;
/// Equivocation slash split: `10%` whistleblower/finder bounty, `90%` permanently burned.
pub const SLASH_BOUNTY_BPS: u64 = 1_000;
pub const SLASH_BURN_BPS: u64 = 9_000;
/// Victim restitution unlock schedule: `10%` liquid at claim + `90%` linear over `540` days (18 months).
pub const RESTITUTION_IMMEDIATE_BPS: u64 = 1_000;
pub const RESTITUTION_VESTING_DAYS: u64 = 540;
/// EIP-1559 dynamic base-fee floor (`0.00001 VYLT`) and batch utilization target (`50%` of `256` tx).
pub const DEFAULT_MIN_BASE_FEE_MOTES: u64 = 10_000;
pub const DEFAULT_TARGET_BATCH_TXS: usize = 128;
/// Maximum dynamic base fee aligned with `veylith-prover` `FEE_VALUE_BITS = 40`.
pub const MAX_BASE_FEE_MOTES: u64 = (1u64 << 40) - 1;
/// Maximum recent accumulator roots retained in the sliding anchor window.
pub const MAX_VALID_ROOTS: usize = 512;

/// Cryptographic proof binding a PQ recovery commitment to an unspent native VYLT shielded note
/// and its exact Pedersen value opening.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRecoveryRegistrationProof {
    pub anchor_root: [u8; 32],
    pub spend: ShieldedSpend,
    pub value_opening_proof: ExcessSchnorrProof,
}

/// Computes the domain-separated binding digest signed by `PqRecoveryRegistrationProof`.
pub fn compute_pq_recovery_registration_binding(
    anchor_root: [u8; 32],
    commitment: [u8; 32],
    amount_motes: u64,
    leaf_index: usize,
    note_commitment: [u8; 32],
    nullifier: [u8; 32],
) -> [u8; 32] {
    hash32(
        b"veylith.ledger.pq_recovery_reg.v1",
        &[
            &anchor_root,
            &commitment,
            &amount_motes.to_le_bytes(),
            &(leaf_index as u64).to_le_bytes(),
            &note_commitment,
            &nullifier,
        ],
    )
}

impl PqRecoveryRegistrationProof {
    /// Generates an authenticated PQ recovery registration proof for an owned native VYLT note.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        rng: &mut impl CryptoRngCore,
        anchor_root: [u8; 32],
        leaf_index: usize,
        output: &ShieldedOutput,
        note_sk: Scalar,
        note_blinding: Scalar,
        membership_proof: MerkleProof,
        commitment: [u8; 32],
        amount_motes: u64,
    ) -> Self {
        let nullifier = veylith_crypto::derive_key_image(note_sk);
        let binding = compute_pq_recovery_registration_binding(
            anchor_root,
            commitment,
            amount_motes,
            leaf_index,
            output.commitment_hash,
            nullifier,
        );
        let (derived_nf, spend_auth) =
            prove_spend_auth(rng, note_sk, &output.commitment_hash, &binding);
        debug_assert_eq!(derived_nf, nullifier);
        let value_opening_proof = prove_asset_pedersen_opening(
            rng,
            AssetId::NATIVE_VYLT,
            &output.value_commit,
            amount_motes,
            note_blinding,
            &binding,
        );
        Self {
            anchor_root,
            spend: ShieldedSpend {
                asset_id: output.asset_id,
                stealth: output.stealth,
                value_commit: output.value_commit,
                memo_digest: output.effective_memo_digest(),
                nullifier,
                membership_proof,
                spend_auth,
            },
            value_opening_proof,
        }
    }
}

/// Canonical serializable snapshot of `LedgerState` for crash-safe persistence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    pub genesis: GenesisAllocation,
    pub restitution: RestitutionVault,
    pub committed_outputs: Vec<IndexedOutput>,
    pub valid_roots: Vec<[u8; 32]>,
    pub spent_nullifiers: Vec<[u8; 32]>,
    pub transparent_pool_motes: u64,
    pub shielded_pool_motes: u64,
    pub burned_fees_motes: u64,
    pub shielded_asset_pools: Vec<(AssetId, u64)>,
    pub stakes: Vec<ConfidentialStake>,
    pub total_slashed_motes: u64,
    #[serde(default)]
    pub slash_burned_motes: u64,
    #[serde(default)]
    pub slash_bounty_motes: u64,
    #[serde(default)]
    pub total_minted_rewards_motes: u64,
    #[serde(default)]
    pub validator_rewards_pool_motes: u64,
    #[serde(default)]
    pub validator_tips_motes: u64,
    #[serde(default)]
    pub fee_market: FeeMarketState,
    #[serde(default)]
    pub validator_rewards_motes: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub settled_reward_epochs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transparent_accounts: Vec<([u8; 32], TransparentAccount)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validator_bonds: Vec<ValidatorBondRecord>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_burn_commitments: BTreeSet<[u8; 32]>,
    #[serde(default)]
    pub ecosystem_infra_remaining_motes: u64,
    #[serde(default)]
    pub ecosystem_infra_vested_released_motes: u64,
    #[serde(default)]
    pub pool_freeze: PoolFreezeState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_committed_outputs: Vec<IndexedPqOutput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub valid_fcmp_roots: Vec<FcmpDigest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spent_pq_nullifiers: Vec<FcmpDigest>,
    #[serde(default)]
    pub pq_shielded_pool_motes: u64,
    #[serde(default)]
    pub pq_only_mode: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_address_directory: Vec<PqAddressRecord>,
}

/// Computes a canonical 256-bit BLAKE3 commitment over all `IndexedPqOutput` entries
/// (`leaf_index`, `note_commitment`, `kem_ct`, and `memo`) so decoupled paginated PQ note sync
/// cannot tamper with encrypted memos or KEM ciphertexts while preserving the FCMP tree root.
pub fn compute_pq_outputs_digest(outputs: &[IndexedPqOutput]) -> [u8; 32] {
    let count_le = (outputs.len() as u64).to_le_bytes();
    let mut hasher = DomainHasher::new(b"veylith.ledger.pq_outputs.v1", 1 + outputs.len());
    hasher.update_part(&count_le);
    for item in outputs {
        let mut w = codec::BinWriter::with_capacity(1_500);
        w.write_u64(item.leaf_index as u64);
        codec::write_pq_output(&mut w, &item.output);
        hasher.update_part(&w.into_vec());
    }
    hasher.finalize32()
}

/// Stateful MASP ledger engine for simulation, devnet execution, and storage persistence.
#[derive(Clone, Debug)]
pub struct LedgerState {
    pub genesis: GenesisAllocation,
    pub restitution: RestitutionVault,
    pub accumulator: MerkleAccumulator,
    pub poseidon2_accumulator: Poseidon2Accumulator,
    pub committed_outputs: Vec<IndexedOutput>,
    pub valid_roots: HashSet<[u8; 32]>,
    valid_roots_order: VecDeque<[u8; 32]>,
    valid_root_output_counts: HashMap<[u8; 32], usize>,
    pub spent_nullifiers: HashSet<[u8; 32]>,
    committed_commitments: HashSet<[u8; 32]>,
    committed_output_pubkeys: HashSet<[u8; 32]>,
    pub pq_note_tree: FcmpTree,
    pub pq_committed_outputs: Vec<IndexedPqOutput>,
    pub valid_fcmp_roots: HashSet<FcmpDigest>,
    valid_fcmp_roots_order: VecDeque<FcmpDigest>,
    pub spent_pq_nullifiers: HashSet<FcmpDigest>,
    pq_committed_commitments: HashSet<FcmpDigest>,
    pub pq_shielded_pool_motes: u64,
    pub pq_only_mode: bool,
    pub pq_address_directory: Vec<PqAddressRecord>,
    pq_address_index: HashMap<[u8; 32], usize>,
    pub transparent_pool_motes: u64,
    pub transparent_accounts: BTreeMap<[u8; 32], TransparentAccount>,
    pub shielded_pool_motes: u64,
    pub burned_fees_motes: u64,
    pub shielded_asset_pools: BTreeMap<AssetId, u64>,
    pub stakes: Vec<ConfidentialStake>,
    pub validator_bonds: BTreeMap<[u8; 32], ValidatorBondRecord>,
    pub retired_burn_commitments: BTreeSet<[u8; 32]>,
    pub ecosystem_infra_remaining_motes: u64,
    pub ecosystem_infra_vested_released_motes: u64,
    pub pool_freeze: PoolFreezeState,
    pub total_slashed_motes: u64,
    pub slash_burned_motes: u64,
    pub slash_bounty_motes: u64,
    pub total_minted_rewards_motes: u64,
    pub validator_rewards_pool_motes: u64,
    pub validator_tips_motes: u64,
    pub fee_market: FeeMarketState,
    pub validator_rewards_motes: BTreeMap<[u8; 32], u64>,
    pub settled_reward_epochs: BTreeSet<u64>,
}

impl LedgerState {
    /// Boots Genesis state with the locked RestitutionVault and transparent OpsGasFloat.
    pub fn bootstrap(total_vylt: u64, victim_merkle_root: [u8; 32]) -> Result<Self, LedgerError> {
        let genesis = GenesisAllocation::from_total_vylt(total_vylt)?;
        let restitution = RestitutionVault::new(victim_merkle_root, genesis.victim_vault_motes);
        let accumulator = MerkleAccumulator::default();
        let poseidon2_accumulator = Poseidon2Accumulator::default();
        let mut valid_roots = HashSet::new();
        let initial_root = accumulator.root();
        valid_roots.insert(initial_root);
        let mut valid_roots_order = VecDeque::new();
        valid_roots_order.push_back(initial_root);
        let mut valid_root_output_counts = HashMap::new();
        valid_root_output_counts.insert(initial_root, 0);
        let pq_note_tree = FcmpTree::default();
        let initial_fcmp_root = pq_note_tree.root();
        let mut valid_fcmp_roots = HashSet::new();
        valid_fcmp_roots.insert(initial_fcmp_root);
        let mut valid_fcmp_roots_order = VecDeque::new();
        valid_fcmp_roots_order.push_back(initial_fcmp_root);
        let ecosystem_infra_remaining_motes = genesis.ecosystem_infra_motes;
        Ok(Self {
            transparent_pool_motes: genesis.ops_gas_float_motes,
            transparent_accounts: BTreeMap::new(),
            shielded_pool_motes: 0,
            burned_fees_motes: 0,
            shielded_asset_pools: BTreeMap::new(),
            genesis,
            restitution,
            accumulator,
            poseidon2_accumulator,
            committed_outputs: Vec::new(),
            valid_roots,
            valid_roots_order,
            valid_root_output_counts,
            spent_nullifiers: HashSet::new(),
            committed_commitments: HashSet::new(),
            committed_output_pubkeys: HashSet::new(),
            pq_note_tree,
            pq_committed_outputs: Vec::new(),
            valid_fcmp_roots,
            valid_fcmp_roots_order,
            spent_pq_nullifiers: HashSet::new(),
            pq_committed_commitments: HashSet::new(),
            pq_shielded_pool_motes: 0,
            pq_only_mode: false,
            pq_address_directory: Vec::new(),
            pq_address_index: HashMap::new(),
            stakes: Vec::new(),
            validator_bonds: BTreeMap::new(),
            retired_burn_commitments: BTreeSet::new(),
            ecosystem_infra_remaining_motes,
            ecosystem_infra_vested_released_motes: 0,
            pool_freeze: PoolFreezeState::default(),
            total_slashed_motes: 0,
            slash_burned_motes: 0,
            slash_bounty_motes: 0,
            total_minted_rewards_motes: 0,
            validator_rewards_pool_motes: 0,
            validator_tips_motes: 0,
            fee_market: FeeMarketState::default(),
            validator_rewards_motes: BTreeMap::new(),
            settled_reward_epochs: BTreeSet::new(),
        })
    }

    /// Returns total VYLT held across all per-address transparent / exchange accounts (`vylt_t...`).
    pub fn transparent_accounts_total_motes(&self) -> u64 {
        self.transparent_accounts
            .values()
            .fold(0u64, |acc, a| acc.saturating_add(a.balance_motes))
    }

    /// Assigns genesis `ops_gas_float_motes` into a named transparent account prior to any shielded state transitions.
    pub fn assign_ops_gas_float_to_account(&mut self, pubkey: [u8; 32]) -> Result<(), LedgerError> {
        if !is_valid_account_or_validator_id(&pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if !self.committed_outputs.is_empty()
            || !self.pq_committed_outputs.is_empty()
            || !self.transparent_accounts.is_empty()
            || self.transparent_pool_motes != self.genesis.ops_gas_float_motes
        {
            return Err(LedgerError::CorruptSnapshot(
                "ops_gas_float already allocated",
            ));
        }
        let amount = self.transparent_pool_motes;
        self.transparent_pool_motes = 0;
        self.transparent_accounts.insert(
            pubkey,
            TransparentAccount {
                balance_motes: amount,
                nonce: 0,
            },
        );
        Ok(())
    }

    /// Enables irreversible `pq_only_mode` sunsetting all classical v1 (`TX_CRYPTO_SUITE_V1`) transactions.
    pub fn enable_pq_only_mode(&mut self) {
        self.pq_only_mode = true;
    }

    /// Returns `valid_fcmp_roots` in exact chronological FIFO insertion order.
    pub fn valid_fcmp_roots_ordered(&self) -> Vec<FcmpDigest> {
        self.valid_fcmp_roots_order.iter().copied().collect()
    }

    fn record_valid_fcmp_root(&mut self, root: FcmpDigest) {
        if self.valid_fcmp_roots.insert(root) {
            self.valid_fcmp_roots_order.push_back(root);
            while self.valid_fcmp_roots_order.len() > MAX_VALID_ROOTS {
                if let Some(evicted) = self.valid_fcmp_roots_order.pop_front() {
                    self.valid_fcmp_roots.remove(&evicted);
                }
            }
        }
    }

    /// Returns `valid_roots` in exact chronological FIFO insertion order.
    pub fn valid_roots_ordered(&self) -> Vec<[u8; 32]> {
        self.valid_roots_order.iter().copied().collect()
    }

    fn record_valid_root(&mut self, root: [u8; 32]) {
        if self.valid_roots.insert(root) {
            self.valid_roots_order.push_back(root);
            self.valid_root_output_counts
                .insert(root, self.committed_outputs.len());
            while self.valid_roots_order.len() > MAX_VALID_ROOTS {
                if let Some(evicted) = self.valid_roots_order.pop_front() {
                    self.valid_roots.remove(&evicted);
                    self.valid_root_output_counts.remove(&evicted);
                }
            }
        }
    }

    /// Exports a deterministic `LedgerSnapshot` (chronological roots, sorted nullifiers, and asset map).
    pub fn to_snapshot(&self) -> LedgerSnapshot {
        self.to_snapshot_inner(true)
    }

    /// Exports a deterministic `LedgerSnapshot` omitting `pq_committed_outputs` so checkpoints
    /// stay constant-size while committing to the omitted outputs via `compute_pq_outputs_digest`.
    pub fn to_snapshot_without_pq_outputs(&self) -> LedgerSnapshot {
        self.to_snapshot_inner(false)
    }

    fn to_snapshot_inner(&self, include_pq_outputs: bool) -> LedgerSnapshot {
        let valid_roots = self.valid_roots_ordered();
        let mut spent_nullifiers: Vec<[u8; 32]> = self.spent_nullifiers.iter().copied().collect();
        spent_nullifiers.sort();
        let shielded_asset_pools: Vec<(AssetId, u64)> = self
            .shielded_asset_pools
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let validator_rewards_motes: Vec<([u8; 32], u64)> = self
            .validator_rewards_motes
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let settled_reward_epochs: Vec<u64> = self.settled_reward_epochs.iter().copied().collect();
        let transparent_accounts: Vec<([u8; 32], TransparentAccount)> = self
            .transparent_accounts
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let validator_bonds: Vec<ValidatorBondRecord> =
            self.validator_bonds.values().cloned().collect();
        let valid_fcmp_roots = self.valid_fcmp_roots_ordered();
        let mut spent_pq_nullifiers: Vec<FcmpDigest> =
            self.spent_pq_nullifiers.iter().copied().collect();
        spent_pq_nullifiers.sort();

        LedgerSnapshot {
            genesis: self.genesis.clone(),
            restitution: self.restitution.clone(),
            committed_outputs: self.committed_outputs.clone(),
            valid_roots,
            spent_nullifiers,
            transparent_pool_motes: self.transparent_pool_motes,
            shielded_pool_motes: self.shielded_pool_motes,
            burned_fees_motes: self.burned_fees_motes,
            shielded_asset_pools,
            stakes: self.stakes.clone(),
            total_slashed_motes: self.total_slashed_motes,
            slash_burned_motes: self.slash_burned_motes,
            slash_bounty_motes: self.slash_bounty_motes,
            total_minted_rewards_motes: self.total_minted_rewards_motes,
            validator_rewards_pool_motes: self.validator_rewards_pool_motes,
            validator_tips_motes: self.validator_tips_motes,
            fee_market: self.fee_market.clone(),
            validator_rewards_motes,
            settled_reward_epochs,
            transparent_accounts,
            validator_bonds,
            retired_burn_commitments: self.retired_burn_commitments.clone(),
            ecosystem_infra_remaining_motes: self.ecosystem_infra_remaining_motes,
            ecosystem_infra_vested_released_motes: self.ecosystem_infra_vested_released_motes,
            pool_freeze: self.pool_freeze.clone(),
            pq_committed_outputs: if include_pq_outputs {
                self.pq_committed_outputs.clone()
            } else {
                Vec::new()
            },
            valid_fcmp_roots,
            spent_pq_nullifiers,
            pq_shielded_pool_motes: self.pq_shielded_pool_motes,
            pq_only_mode: self.pq_only_mode,
            pq_address_directory: self.pq_address_directory.clone(),
        }
    }

    /// Reconstructs and verifies `LedgerState` from a persisted `LedgerSnapshot`.
    pub fn from_snapshot(snap: LedgerSnapshot) -> Result<Self, LedgerError> {
        validate_snapshot_monetary(&snap.genesis, &snap.restitution, &snap.fee_market)?;
        let transparent_acct_total = snap
            .transparent_accounts
            .iter()
            .fold(0u128, |acc, (_, acct)| acc + u128::from(acct.balance_motes));
        let (
            validator_bonds,
            active_user_bonded_motes,
            active_eco_bonded_motes,
            slashed_eco_bonded_motes,
            slashed_bond_motes,
            slashed_bond_burns,
            bond_burns,
        ) = validate_snapshot_bonds(&snap.validator_bonds)?;
        let eco_tracked = u128::from(snap.ecosystem_infra_remaining_motes)
            + active_eco_bonded_motes
            + slashed_eco_bonded_motes
            + u128::from(snap.ecosystem_infra_vested_released_motes);
        if eco_tracked > u128::from(snap.genesis.ecosystem_infra_motes) {
            return Err(LedgerError::CorruptSnapshot(
                "ecosystem infra state exceeds genesis allocation",
            ));
        }
        validate_snapshot_pools(
            &snap,
            transparent_acct_total,
            active_user_bonded_motes,
            active_eco_bonded_motes,
            slashed_bond_motes,
        )?;
        let mut spent_nullifiers = HashSet::with_capacity(snap.spent_nullifiers.len());
        for nf in snap.spent_nullifiers {
            if !is_valid_non_identity_point(&nf) {
                return Err(LedgerError::CorruptSnapshot(
                    "invalid or identity point in spent_nullifiers",
                ));
            }
            if !spent_nullifiers.insert(nf) {
                return Err(LedgerError::CorruptSnapshot(
                    "duplicate nullifier in spent_nullifiers",
                ));
            }
        }
        let max_total_supply = u128::from(snap.genesis.total_motes)
            .checked_add(u128::from(snap.total_minted_rewards_motes))
            .ok_or(LedgerError::CorruptSnapshot("total supply overflow"))?;
        validate_snapshot_pool_freeze(
            &snap.pool_freeze,
            &spent_nullifiers,
            snap.shielded_pool_motes,
            max_total_supply,
        )?;
        let (transparent_accounts, _) = rebuild_transparent_accounts(snap.transparent_accounts)?;

        let (
            accumulator,
            poseidon2_accumulator,
            committed_commitments,
            committed_output_pubkeys,
            valid_roots,
            valid_roots_order,
            valid_root_output_counts,
        ) = rebuild_snapshot_accumulators(&snap.committed_outputs, snap.valid_roots)?;
        let (
            pq_note_tree,
            pq_committed_commitments,
            valid_fcmp_roots,
            valid_fcmp_roots_order,
            spent_pq_nullifiers,
        ) = rebuild_snapshot_pq_accumulators(
            &snap.pq_committed_outputs,
            snap.valid_fcmp_roots,
            snap.spent_pq_nullifiers,
        )?;

        let shielded_asset_pools = validate_snapshot_asset_pools(snap.shielded_asset_pools)?;
        validate_snapshot_stakes(
            &snap.stakes,
            snap.total_slashed_motes,
            snap.slash_burned_motes,
            snap.slash_bounty_motes,
            &bond_burns,
            &slashed_bond_burns,
            slashed_bond_motes,
            &snap.retired_burn_commitments,
        )?;
        let validator_rewards_motes = validate_snapshot_rewards(
            snap.validator_rewards_motes,
            snap.validator_rewards_pool_motes,
        )?;
        let settled_reward_epochs = validate_settled_epochs(snap.settled_reward_epochs)?;
        if snap.pq_address_directory.len() > MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
            return Err(LedgerError::CorruptSnapshot(
                "pq_address_directory exceeds MAX_PQ_ADDRESS_DIRECTORY_ENTRIES",
            ));
        }
        let mut pq_address_index = HashMap::with_capacity(snap.pq_address_directory.len());
        for (idx, rec) in snap.pq_address_directory.iter().enumerate() {
            if rec.index != idx {
                return Err(LedgerError::CorruptSnapshot(
                    "non-contiguous index in pq_address_directory",
                ));
            }
            validate_pq_owner_pk(&rec.owner_pk).map_err(|_| {
                LedgerError::CorruptSnapshot("invalid owner_pk in pq_address_directory")
            })?;
            let kem_bytes = rec.kem_pubkey.to_byte_array();
            if HybridKemPublicKey::from_bytes(&kem_bytes).is_err() {
                return Err(LedgerError::CorruptSnapshot(
                    "invalid hybrid KEM pubkey in pq_address_directory",
                ));
            }
            let expected_id =
                compute_pq_shielded_address_id(&owner_pk_to_bytes(&rec.owner_pk), &kem_bytes);
            if rec.address_id != expected_id {
                return Err(LedgerError::CorruptSnapshot(
                    "pq_address_directory address_id mismatches bundle hash",
                ));
            }
            if pq_address_index.insert(rec.address_id, idx).is_some() {
                return Err(LedgerError::CorruptSnapshot(
                    "duplicate address_id in pq_address_directory",
                ));
            }
        }

        Ok(Self {
            genesis: snap.genesis,
            restitution: snap.restitution,
            accumulator,
            poseidon2_accumulator,
            committed_outputs: snap.committed_outputs,
            valid_roots,
            valid_roots_order,
            valid_root_output_counts,
            spent_nullifiers,
            committed_commitments,
            committed_output_pubkeys,
            pq_note_tree,
            pq_committed_outputs: snap.pq_committed_outputs,
            valid_fcmp_roots,
            valid_fcmp_roots_order,
            spent_pq_nullifiers,
            pq_committed_commitments,
            pq_shielded_pool_motes: snap.pq_shielded_pool_motes,
            pq_only_mode: snap.pq_only_mode,
            pq_address_directory: snap.pq_address_directory,
            pq_address_index,
            transparent_pool_motes: snap.transparent_pool_motes,
            transparent_accounts,
            shielded_pool_motes: snap.shielded_pool_motes,
            burned_fees_motes: snap.burned_fees_motes,
            shielded_asset_pools,
            stakes: snap.stakes,
            validator_bonds,
            retired_burn_commitments: snap.retired_burn_commitments,
            ecosystem_infra_remaining_motes: snap.ecosystem_infra_remaining_motes,
            ecosystem_infra_vested_released_motes: snap.ecosystem_infra_vested_released_motes,
            pool_freeze: snap.pool_freeze,
            total_slashed_motes: snap.total_slashed_motes,
            slash_burned_motes: snap.slash_burned_motes,
            slash_bounty_motes: snap.slash_bounty_motes,
            total_minted_rewards_motes: snap.total_minted_rewards_motes,
            validator_rewards_pool_motes: snap.validator_rewards_pool_motes,
            validator_tips_motes: snap.validator_tips_motes,
            fee_market: snap.fee_market,
            validator_rewards_motes,
            settled_reward_epochs,
        })
    }

    /// Seeds an initial shielded note after verifying its integrity and uniqueness.
    pub fn insert_shielded_note(&mut self, output: ShieldedOutput) -> Result<usize, LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        self.verify_outputs(std::slice::from_ref(&output))?;
        let leaf_index = self.accumulator.append(output.commitment_hash);
        self.poseidon2_accumulator.append(output.commitment_hash);
        self.committed_commitments.insert(output.commitment_hash);
        self.committed_output_pubkeys
            .insert(output.stealth.output_pubkey);
        self.committed_outputs
            .push(IndexedOutput { leaf_index, output });
        self.record_valid_root(self.accumulator.root());
        Ok(leaf_index)
    }

    /// Computes the canonical binding digest for a bridged non-native MASP mint opening proof.
    pub fn compute_bridge_mint_binding(output: &ShieldedOutput, amount_units: u64) -> [u8; 32] {
        hash32(
            b"veylith.ledger.bridge_mint.v1",
            &[
                &output.asset_id.0,
                &output.commitment_hash,
                &amount_units.to_le_bytes(),
            ],
        )
    }

    /// Mints a shielded non-native MASP asset note (e.g., bridged `vBTC` / `vUSD`) after verifying
    /// `opening_proof` binds `output.value_commit` to `amount_units * H_asset`, and updates its pool tracker.
    pub fn mint_bridged_asset_note(
        &mut self,
        output: ShieldedOutput,
        amount_units: u64,
        opening_proof: &ExcessSchnorrProof,
    ) -> Result<usize, LedgerError> {
        if output.asset_id == AssetId::NATIVE_VYLT {
            return Err(LedgerError::InvalidAssetId);
        }
        if amount_units == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let binding = Self::compute_bridge_mint_binding(&output, amount_units);
        if !verify_asset_pedersen_opening(
            output.asset_id,
            &output.value_commit,
            amount_units,
            &binding,
            opening_proof,
        ) {
            return Err(LedgerError::InvalidBalanceProof);
        }
        let current = self
            .shielded_asset_pools
            .get(&output.asset_id)
            .copied()
            .unwrap_or(0);
        let updated = current
            .checked_add(amount_units)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let asset_id = output.asset_id;
        let leaf_index = self.insert_shielded_note(output)?;
        self.shielded_asset_pools.insert(asset_id, updated);
        Ok(leaf_index)
    }

    /// Registers a confidential validator stake bound to an epoch slope commitment root.
    pub fn register_stake(
        &mut self,
        epoch: u64,
        epoch_rounds: u64,
        burn_commitment: [u8; 32],
        epoch_slope_root: [u8; 32],
        staked_motes: u64,
    ) -> Result<(), LedgerError> {
        if epoch_rounds == 0 {
            return Err(LedgerError::InvalidEpochSchedule);
        }
        if staked_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if !is_valid_account_or_validator_id(&burn_commitment) {
            return Err(LedgerError::InvalidBurnCommitment);
        }
        if self.is_burn_commitment_slashed(&burn_commitment) {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if self.retired_burn_commitments.contains(&burn_commitment) {
            return Err(LedgerError::ValidatorAlreadyRegistered);
        }
        if self
            .stakes
            .iter()
            .any(|s| s.epoch == epoch && s.burn_commitment == burn_commitment)
        {
            return Err(LedgerError::StakeAlreadyRegistered);
        }
        self.stakes.push(ConfidentialStake {
            epoch,
            epoch_rounds,
            burn_commitment,
            epoch_slope_root,
            staked_motes,
            slashed: false,
            retired: false,
        });
        Ok(())
    }

    fn is_burn_commitment_slashed(&self, burn_commitment: &[u8; 32]) -> bool {
        self.validator_bonds
            .values()
            .any(|b| b.burn_commitment == *burn_commitment && b.slashed)
            || self
                .stakes
                .iter()
                .any(|s| s.burn_commitment == *burn_commitment && s.slashed)
    }

    /// Registers an operator self-bonded VeilStake validator, debiting `self_bond_motes` from `validator_id`.
    pub fn register_validator_bond(
        &mut self,
        validator_id: [u8; 32],
        burn_commitment: [u8; 32],
        self_bond_motes: u64,
    ) -> Result<(), LedgerError> {
        if !is_valid_account_or_validator_id(&validator_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if !is_valid_account_or_validator_id(&burn_commitment) {
            return Err(LedgerError::InvalidBurnCommitment);
        }
        if self_bond_motes < MIN_VALIDATOR_SELF_BOND_MOTES {
            return Err(LedgerError::InsufficientValidatorSelfBond);
        }
        if self.is_burn_commitment_slashed(&burn_commitment) {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if self.retired_burn_commitments.contains(&burn_commitment)
            || self.validator_bonds.contains_key(&validator_id)
            || self
                .validator_bonds
                .values()
                .any(|b| b.burn_commitment == burn_commitment)
        {
            return Err(LedgerError::ValidatorAlreadyRegistered);
        }
        let bond = ValidatorBondRecord {
            validator_id,
            burn_commitment,
            vrf_pubkey: [0u8; 32],
            self_bond_motes,
            ecosystem_grant_bond_motes: 0,
            vested_ecosystem_motes: 0,
            ecosystem_live_epochs: 0,
            delegated_motes: 0,
            delegations: Vec::new(),
            slashed: false,
            unbonding_unlock_epoch: None,
        };
        let _ = bond.max_delegation_motes()?;
        let _ = bond.total_bond_motes()?;
        let mut acct = self
            .transparent_accounts
            .get(&validator_id)
            .copied()
            .unwrap_or_default();
        acct.balance_motes = acct
            .balance_motes
            .checked_sub(self_bond_motes)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        self.transparent_accounts.insert(validator_id, acct);
        self.validator_bonds.insert(validator_id, bond);
        Ok(())
    }

    /// Allocates a non-transferable, slashable ecosystem self-bond strictly from `ecosystem_infra_remaining_motes`.
    pub fn grant_ecosystem_validator_bond(
        &mut self,
        validator_id: [u8; 32],
        burn_commitment: [u8; 32],
        grant_motes: u64,
    ) -> Result<(), LedgerError> {
        if !is_valid_account_or_validator_id(&validator_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if !is_valid_account_or_validator_id(&burn_commitment) {
            return Err(LedgerError::InvalidBurnCommitment);
        }
        if grant_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if self.is_burn_commitment_slashed(&burn_commitment) {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if self.retired_burn_commitments.contains(&burn_commitment) {
            return Err(LedgerError::ValidatorAlreadyRegistered);
        }
        let next_eco_remaining = self
            .ecosystem_infra_remaining_motes
            .checked_sub(grant_motes)
            .ok_or(LedgerError::ExceedsEcosystemInfraVault)?;

        if let Some(existing) = self.validator_bonds.get(&validator_id) {
            if existing.slashed {
                return Err(LedgerError::StakeAlreadySlashed);
            }
            if existing.unbonding_unlock_epoch.is_some() {
                return Err(LedgerError::ValidatorUnbonding);
            }
            if existing.burn_commitment != burn_commitment
                || existing.ecosystem_grant_bond_motes > 0
                || existing.ecosystem_live_epochs > 0
            {
                return Err(LedgerError::ValidatorAlreadyRegistered);
            }
            let next_self = existing
                .self_bond_motes
                .checked_add(grant_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            if next_self < MIN_VALIDATOR_SELF_BOND_MOTES {
                return Err(LedgerError::InsufficientValidatorSelfBond);
            }
            let mut updated = existing.clone();
            updated.ecosystem_grant_bond_motes = grant_motes;
            let _ = updated.max_delegation_motes()?;
            let _ = updated.total_bond_motes()?;
            self.ecosystem_infra_remaining_motes = next_eco_remaining;
            self.validator_bonds.insert(validator_id, updated);
            return Ok(());
        }

        if self
            .validator_bonds
            .values()
            .any(|b| b.burn_commitment == burn_commitment)
        {
            return Err(LedgerError::ValidatorAlreadyRegistered);
        }
        if grant_motes < MIN_VALIDATOR_SELF_BOND_MOTES {
            return Err(LedgerError::InsufficientValidatorSelfBond);
        }

        let bond = ValidatorBondRecord {
            validator_id,
            burn_commitment,
            vrf_pubkey: [0u8; 32],
            self_bond_motes: 0,
            ecosystem_grant_bond_motes: grant_motes,
            vested_ecosystem_motes: 0,
            ecosystem_live_epochs: 0,
            delegated_motes: 0,
            delegations: Vec::new(),
            slashed: false,
            unbonding_unlock_epoch: None,
        };
        let _ = bond.max_delegation_motes()?;
        let _ = bond.total_bond_motes()?;
        self.ecosystem_infra_remaining_motes = next_eco_remaining;
        self.validator_bonds.insert(validator_id, bond);
        Ok(())
    }

    /// Delegates liquid motes from `delegator_id` to `validator_id`, enforcing `delegated <= self_bond * MAX_DELEGATION_MULTIPLE`.
    pub fn delegate_to_validator(
        &mut self,
        delegator_id: [u8; 32],
        validator_id: [u8; 32],
        amount_motes: u64,
    ) -> Result<(), LedgerError> {
        if !is_valid_account_or_validator_id(&delegator_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let bond = self
            .validator_bonds
            .get(&validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if bond.unbonding_unlock_epoch.is_some() {
            return Err(LedgerError::ValidatorUnbonding);
        }
        let max_delegation = bond.max_delegation_motes()?;
        let new_delegated = bond
            .delegated_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        if new_delegated > max_delegation {
            return Err(LedgerError::DelegationCapExceeded);
        }

        let mut delegator_acct = self
            .transparent_accounts
            .get(&delegator_id)
            .copied()
            .unwrap_or_default();
        delegator_acct.balance_motes = delegator_acct
            .balance_motes
            .checked_sub(amount_motes)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;

        let mut updated_bond = bond.clone();
        updated_bond.add_delegation(delegator_id, amount_motes)?;
        let _ = updated_bond.total_bond_motes()?;

        self.transparent_accounts
            .insert(delegator_id, delegator_acct);
        self.validator_bonds.insert(validator_id, updated_bond);
        Ok(())
    }

    /// Initiates validator unbonding at `epoch`, locking bond withdrawal until `epoch + UNBONDING_EPOCHS`.
    pub fn request_validator_unbond(
        &mut self,
        validator_id: [u8; 32],
        epoch: u64,
    ) -> Result<u64, LedgerError> {
        let bond = self
            .validator_bonds
            .get_mut(&validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if bond.unbonding_unlock_epoch.is_some() {
            return Err(LedgerError::ValidatorUnbonding);
        }
        let unlock_epoch = epoch
            .checked_add(UNBONDING_EPOCHS)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        bond.unbonding_unlock_epoch = Some(unlock_epoch);
        Ok(unlock_epoch)
    }

    /// Finalizes validator unbonding once `current_epoch >= unlock_epoch` and the validator has not been slashed.
    pub fn finalize_validator_unbond(
        &mut self,
        validator_id: [u8; 32],
        current_epoch: u64,
    ) -> Result<ValidatorUnbondOutcome, LedgerError> {
        let bond = self
            .validator_bonds
            .get(&validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        let Some(unlock_epoch) = bond.unbonding_unlock_epoch else {
            return Err(LedgerError::ValidatorNotUnbonding);
        };
        if current_epoch < unlock_epoch {
            return Err(LedgerError::UnbondingPeriodNotElapsed {
                unlock_epoch,
                current_epoch,
            });
        }

        let validator_credit = bond
            .self_bond_motes
            .checked_add(bond.vested_ecosystem_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let unvested_eco = bond
            .ecosystem_grant_bond_motes
            .checked_sub(bond.vested_ecosystem_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_eco_remaining = self
            .ecosystem_infra_remaining_motes
            .checked_add(unvested_eco)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_eco_released = self
            .ecosystem_infra_vested_released_motes
            .checked_add(bond.vested_ecosystem_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let mut deltas: BTreeMap<[u8; 32], TransparentAccount> = BTreeMap::new();
        let val_entry = deltas.entry(validator_id).or_insert_with(|| {
            self.transparent_accounts
                .get(&validator_id)
                .copied()
                .unwrap_or_default()
        });
        val_entry.balance_motes = val_entry
            .balance_motes
            .checked_add(validator_credit)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        for (delegator_id, amount) in &bond.delegations {
            let del_entry = deltas.entry(*delegator_id).or_insert_with(|| {
                self.transparent_accounts
                    .get(delegator_id)
                    .copied()
                    .unwrap_or_default()
            });
            del_entry.balance_motes = del_entry
                .balance_motes
                .checked_add(*amount)
                .ok_or(LedgerError::ArithmeticOverflow)?;
        }

        let outcome = ValidatorUnbondOutcome {
            validator_id,
            self_bond_returned_motes: bond.self_bond_motes,
            vested_ecosystem_released_motes: bond.vested_ecosystem_motes,
            unvested_ecosystem_returned_motes: unvested_eco,
            delegated_returned_motes: bond.delegated_motes,
        };

        let retired_burn = bond.burn_commitment;
        self.validator_bonds.remove(&validator_id);
        self.retired_burn_commitments.insert(retired_burn);
        for stake in &mut self.stakes {
            if stake.burn_commitment == retired_burn {
                stake.retired = true;
            }
        }
        for (pk, acct) in deltas {
            self.transparent_accounts.insert(pk, acct);
        }
        self.ecosystem_infra_remaining_motes = next_eco_remaining;
        self.ecosystem_infra_vested_released_motes = next_eco_released;
        Ok(outcome)
    }

    /// Binds a canonical non-identity ECVRF public key to an active unslashed validator bond.
    pub fn set_validator_vrf_pubkey(
        &mut self,
        validator_id: [u8; 32],
        vrf_pubkey: [u8; 32],
    ) -> Result<(), LedgerError> {
        if !is_valid_non_identity_point(&vrf_pubkey) {
            return Err(LedgerError::InvalidBurnCommitment);
        }
        if self
            .validator_bonds
            .iter()
            .any(|(id, b)| *id != validator_id && b.vrf_pubkey == vrf_pubkey)
        {
            return Err(LedgerError::ValidatorAlreadyRegistered);
        }
        let bond = self
            .validator_bonds
            .get_mut(&validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        bond.vrf_pubkey = vrf_pubkey;
        Ok(())
    }

    /// Registers an epoch `ConfidentialStake` snapshot backed by an active, unslashed `ValidatorBondRecord`.
    pub fn register_validator_epoch_stake(
        &mut self,
        epoch: u64,
        epoch_rounds: u64,
        validator_id: &[u8; 32],
        epoch_slope_root: [u8; 32],
    ) -> Result<(), LedgerError> {
        let bond = self
            .validator_bonds
            .get(validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if bond.unbonding_unlock_epoch.is_some() {
            return Err(LedgerError::ValidatorUnbonding);
        }
        if bond.total_self_bond_motes()? < MIN_VALIDATOR_SELF_BOND_MOTES {
            return Err(LedgerError::InsufficientValidatorSelfBond);
        }
        let total_bond = bond.total_bond_motes()?;
        let burn_commitment = bond.burn_commitment;
        self.register_stake(
            epoch,
            epoch_rounds,
            burn_commitment,
            epoch_slope_root,
            total_bond,
        )
    }

    /// Slashes a bonded validator directly (`90%` burn / `10%` whistleblower bounty) across
    /// operator self-bond, ecosystem grant bond, and delegated stake.
    pub fn slash_validator_bond(&mut self, validator_id: &[u8; 32]) -> Result<u64, LedgerError> {
        let bond = self
            .validator_bonds
            .get(validator_id)
            .ok_or(LedgerError::UnknownValidatorBond)?;
        if bond.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        let slash_amount = bond.total_bond_motes()?;
        let burn_commitment = bond.burn_commitment;
        let bounty = ((u128::from(slash_amount) * u128::from(SLASH_BOUNTY_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let burned = slash_amount.saturating_sub(bounty);

        let next_slashed = self
            .total_slashed_motes
            .checked_add(slash_amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_burned = self
            .slash_burned_motes
            .checked_add(burned)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_bounty = self
            .slash_bounty_motes
            .checked_add(bounty)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        self.total_slashed_motes = next_slashed;
        self.slash_burned_motes = next_burned;
        self.slash_bounty_motes = next_bounty;
        if let Some(b) = self.validator_bonds.get_mut(validator_id) {
            b.slashed = true;
        }
        for stake in &mut self.stakes {
            if stake.burn_commitment == burn_commitment {
                stake.slashed = true;
            }
        }
        Ok(slash_amount)
    }

    /// Activates the emergency quantum guardrail freezing all Ristretto shielded pool spends and capping recovery.
    pub fn freeze_shielded_pool(&mut self, epoch: u64) -> Result<(), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        if self.pool_freeze.total_committed_recovery_motes > self.shielded_pool_motes {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }
        self.pool_freeze.frozen = true;
        self.pool_freeze.frozen_epoch = Some(epoch);
        self.pool_freeze.frozen_pool_cap_motes = self.shielded_pool_motes;
        Ok(())
    }

    /// Pre-freeze registration of a PQ recovery commitment cryptographically bound 1-to-1
    /// to an unspent native VYLT shielded note (`proof.spend.nullifier`) and its exact opening value.
    /// Spending that note pre-freeze automatically revokes the commitment and releases its reservation.
    pub fn register_pq_recovery_commitment(
        &mut self,
        commitment: [u8; 32],
        amount_motes: u64,
        proof: &PqRecoveryRegistrationProof,
    ) -> Result<(), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        if commitment == [0u8; 32] {
            return Err(LedgerError::InvalidRecoveryCommitment);
        }
        if amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if !self.valid_roots.contains(&proof.anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        let max_leaf_count = self
            .valid_root_output_counts
            .get(&proof.anchor_root)
            .copied()
            .unwrap_or(self.committed_outputs.len());
        let leaf_index = proof.spend.membership_proof.leaf_index;
        if leaf_index >= max_leaf_count || leaf_index >= self.committed_outputs.len() {
            return Err(LedgerError::InvalidMembershipProof);
        }
        let committed = &self.committed_outputs[leaf_index].output;
        if committed.asset_id != AssetId::NATIVE_VYLT
            || proof.spend.asset_id != AssetId::NATIVE_VYLT
        {
            return Err(LedgerError::InvalidAssetId);
        }
        if proof.spend.stealth != committed.stealth
            || proof.spend.value_commit != committed.value_commit
            || proof.spend.memo_digest != committed.effective_memo_digest()
            || proof.spend.commitment_hash() != committed.commitment_hash
        {
            return Err(LedgerError::InvalidMembershipProof);
        }
        let bound_nullifier = proof.spend.nullifier;
        if !is_valid_non_identity_point(&bound_nullifier) {
            return Err(LedgerError::InvalidSpendAuthorization);
        }
        if self.spent_nullifiers.contains(&bound_nullifier) {
            return Err(LedgerError::DuplicateNullifier);
        }
        if !MerkleAccumulator::verify(
            proof.anchor_root,
            committed.commitment_hash,
            &proof.spend.membership_proof,
        ) {
            return Err(LedgerError::InvalidMembershipProof);
        }
        let binding = compute_pq_recovery_registration_binding(
            proof.anchor_root,
            commitment,
            amount_motes,
            leaf_index,
            committed.commitment_hash,
            bound_nullifier,
        );
        if !verify_spend_auth(
            &committed.stealth.output_pubkey,
            &committed.commitment_hash,
            &bound_nullifier,
            &binding,
            &proof.spend.spend_auth,
        ) {
            return Err(LedgerError::InvalidSpendAuthorization);
        }
        if !verify_asset_pedersen_opening(
            AssetId::NATIVE_VYLT,
            &committed.value_commit,
            amount_motes,
            &binding,
            &proof.value_opening_proof,
        ) {
            return Err(LedgerError::InvalidBalanceProof);
        }
        if self
            .pool_freeze
            .spent_recovery_commitments
            .contains(&commitment)
        {
            return Err(LedgerError::RecoveryCommitmentAlreadyClaimed);
        }
        if self.pool_freeze.commitment_amount(&commitment).is_some() {
            return Err(LedgerError::DuplicateRecoveryCommitment);
        }
        let next_total = self
            .pool_freeze
            .total_committed_recovery_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        if next_total > self.shielded_pool_motes {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }
        self.pool_freeze
            .insert_commitment(commitment, bound_nullifier, amount_motes)
    }

    /// Post-freeze single-claim recovery of a pre-registered PQ note commitment into a `TransparentAccount`.
    pub fn recover_frozen_shielded_note(
        &mut self,
        pq_seed: &[u8; 32],
        to_pubkey: [u8; 32],
        amount_motes: u64,
    ) -> Result<(), LedgerError> {
        if !self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolNotFrozen);
        }
        if amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if !is_valid_account_or_validator_id(&to_pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        let commitment = compute_pq_recovery_commitment(pq_seed, &to_pubkey, amount_motes);
        if self
            .pool_freeze
            .spent_recovery_commitments
            .contains(&commitment)
        {
            return Err(LedgerError::RecoveryCommitmentAlreadyClaimed);
        }
        let Some(registered_amount) = self.pool_freeze.commitment_amount(&commitment) else {
            return Err(LedgerError::UnknownRecoveryCommitment);
        };
        if registered_amount != amount_motes {
            return Err(LedgerError::UnknownRecoveryCommitment);
        }
        let Some(bound_nf) = self.pool_freeze.bound_nullifier_for_commitment(&commitment) else {
            return Err(LedgerError::UnknownRecoveryCommitment);
        };
        if self.spent_nullifiers.contains(&bound_nf) {
            return Err(LedgerError::DuplicateNullifier);
        }

        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_sub(amount_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let new_frozen_cap = self
            .pool_freeze
            .frozen_pool_cap_motes
            .checked_sub(amount_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;

        let mut acct = self
            .transparent_accounts
            .get(&to_pubkey)
            .copied()
            .unwrap_or_default();
        acct.balance_motes = acct
            .balance_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        self.shielded_pool_motes = new_shielded_pool;
        self.pool_freeze.frozen_pool_cap_motes = new_frozen_cap;
        self.pool_freeze
            .spent_recovery_commitments
            .insert(commitment);
        self.transparent_accounts.insert(to_pubkey, acct);
        Ok(())
    }

    /// Enforces active EIP-1559 `fee_market.base_fee_motes` on value transfers (`Slash`/`PqSlash` are fee-exempt).
    pub fn validate_tx_fee(&self, tx: &VeyTx) -> Result<(), LedgerError> {
        let paid_motes = match tx {
            VeyTx::Shielded { fee_motes, .. }
            | VeyTx::Mixed { fee_motes, .. }
            | VeyTx::RingShielded { fee_motes, .. }
            | VeyTx::Transparent { fee_motes, .. }
            | VeyTx::Unshield { fee_motes, .. }
            | VeyTx::Shield { fee_motes, .. }
            | VeyTx::PqTransparent { fee_motes, .. }
            | VeyTx::PqShield { fee_motes, .. }
            | VeyTx::PqShielded { fee_motes, .. }
            | VeyTx::PqUnshield { fee_motes, .. }
            | VeyTx::RegisterPqAddress { fee_motes, .. } => *fee_motes,
            VeyTx::Slash { .. } | VeyTx::PqSlash { .. } => return Ok(()),
        };
        if paid_motes > MAX_BASE_FEE_MOTES {
            return Err(LedgerError::ArithmeticOverflow);
        }
        let required_fee = if matches!(tx, VeyTx::RegisterPqAddress { .. }) {
            self.fee_market
                .base_fee_motes
                .max(PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES)
        } else {
            self.fee_market.base_fee_motes
        };
        if paid_motes < required_fee {
            return Err(LedgerError::FeeBelowBaseFee {
                paid_motes,
                required_base_fee_motes: required_fee,
            });
        }
        Ok(())
    }

    /// Settles validator staking emission and accrued priority tips for `epoch`.
    ///
    /// Validators failing the `>= 80%` (`MIN_VALIDATOR_LIVENESS_BPS`) participation gate forfeit
    /// their scheduled emission (remaining unminted) and earn no tip share.
    pub fn settle_epoch_rewards(
        &mut self,
        epoch: u64,
        participation: &[ValidatorEpochParticipation],
    ) -> Result<EpochRewardSummary, LedgerError> {
        if self.settled_reward_epochs.contains(&epoch) {
            return Err(LedgerError::EpochAlreadySettled);
        }
        let mut participation_map = BTreeMap::new();
        for item in participation {
            if participation_map
                .insert(item.burn_commitment, item.participated_rounds)
                .is_some()
            {
                return Err(LedgerError::DuplicateParticipationEntry);
            }
        }

        let scheduled_emission_motes = EpochEmissionSchedule::epoch_emission_motes(epoch);
        let active_stakes: Vec<&ConfidentialStake> = self
            .stakes
            .iter()
            .filter(|s| {
                s.epoch == epoch
                    && !s.slashed
                    && !self.is_burn_commitment_slashed(&s.burn_commitment)
            })
            .collect();

        let mut total_active_stake = 0u128;
        let mut eligible: Vec<([u8; 32], u64, u64)> = Vec::new();
        let mut eligible_stake_sum = 0u128;

        for stake in active_stakes {
            let participated = participation_map
                .get(&stake.burn_commitment)
                .copied()
                .unwrap_or(0);
            if participated > stake.epoch_rounds {
                return Err(LedgerError::InvalidParticipationRounds);
            }
            total_active_stake = total_active_stake
                .checked_add(u128::from(stake.staked_motes))
                .ok_or(LedgerError::ArithmeticOverflow)?;
            let liveness_bps = ((u128::from(participated) * u128::from(BPS_DENOMINATOR))
                / u128::from(stake.epoch_rounds)) as u64;
            if liveness_bps >= MIN_VALIDATOR_LIVENESS_BPS {
                eligible.push((stake.burn_commitment, stake.staked_motes, liveness_bps));
                eligible_stake_sum = eligible_stake_sum
                    .checked_add(u128::from(stake.staked_motes))
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
        }

        let mut payouts = Vec::with_capacity(eligible.len());
        let mut minted_emission_motes = 0u64;
        let mut distributed_tips_motes = 0u64;
        let available_tips = self.validator_tips_motes;

        for (burn_commitment, staked_motes, liveness_bps) in eligible {
            let emission_motes = (u128::from(scheduled_emission_motes) * u128::from(staked_motes))
                .checked_div(total_active_stake)
                .map(u64::try_from)
                .transpose()
                .map_err(|_| LedgerError::ArithmeticOverflow)?
                .unwrap_or(0);
            let tip_motes = if available_tips > 0 {
                (u128::from(available_tips) * u128::from(staked_motes))
                    .checked_div(eligible_stake_sum)
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| LedgerError::ArithmeticOverflow)?
                    .unwrap_or(0)
            } else {
                0
            };
            let total_motes = emission_motes
                .checked_add(tip_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            minted_emission_motes = minted_emission_motes
                .checked_add(emission_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            distributed_tips_motes = distributed_tips_motes
                .checked_add(tip_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            payouts.push(ValidatorEpochPayout {
                burn_commitment,
                emission_motes,
                tip_motes,
                total_motes,
                liveness_bps,
            });
        }

        let new_total_minted = self
            .total_minted_rewards_motes
            .checked_add(minted_emission_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let pool_delta = minted_emission_motes
            .checked_add(distributed_tips_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_rewards_pool = self
            .validator_rewards_pool_motes
            .checked_add(pool_delta)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_tips_pool = self
            .validator_tips_motes
            .checked_sub(distributed_tips_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let mut next_reward_balances = Vec::with_capacity(payouts.len());
        for payout in &payouts {
            let cur = self
                .validator_rewards_motes
                .get(&payout.burn_commitment)
                .copied()
                .unwrap_or(0);
            let next_bal = cur
                .checked_add(payout.total_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            next_reward_balances.push((payout.burn_commitment, next_bal));
        }

        for (burn_commitment, next_bal) in next_reward_balances {
            self.validator_rewards_motes
                .insert(burn_commitment, next_bal);
            if let Some(bond) = self.validator_bonds.values_mut().find(|b| {
                b.burn_commitment == burn_commitment
                    && !b.slashed
                    && b.unbonding_unlock_epoch.is_none()
                    && b.ecosystem_grant_bond_motes > 0
            }) {
                if bond.ecosystem_live_epochs < ECOSYSTEM_GRANT_VESTING_EPOCHS {
                    bond.ecosystem_live_epochs += 1;
                    bond.vested_ecosystem_motes = ((u128::from(bond.ecosystem_grant_bond_motes)
                        * u128::from(bond.ecosystem_live_epochs))
                        / u128::from(ECOSYSTEM_GRANT_VESTING_EPOCHS))
                        as u64;
                }
            }
        }

        self.settled_reward_epochs.insert(epoch);
        self.total_minted_rewards_motes = new_total_minted;
        self.validator_rewards_pool_motes = new_rewards_pool;
        self.validator_tips_motes = new_tips_pool;

        let forfeited_emission_motes =
            scheduled_emission_motes.saturating_sub(minted_emission_motes);
        Ok(EpochRewardSummary {
            epoch,
            scheduled_emission_motes,
            minted_emission_motes,
            forfeited_emission_motes,
            distributed_tips_motes,
            payouts,
        })
    }

    /// Validates fee and read-only stateful admissibility of a `VerifiedCryptoTx` against current
    /// `LedgerState` without mutating any state or cloning the ledger.
    pub fn check_verified_tx_admissible(&self, vtx: &VerifiedCryptoTx) -> Result<(), LedgerError> {
        let tx = vtx.tx();
        tx.validate_suite()?;
        if self.pq_only_mode && tx.tx_suite_version() < TX_CRYPTO_SUITE_V2_PQ {
            return Err(LedgerError::ClassicalSuiteSunset);
        }
        self.validate_tx_fee(tx)?;
        match tx {
            VeyTx::Shielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                ..
            } => {
                if self.pool_freeze.frozen {
                    return Err(LedgerError::ShieldedPoolFrozen);
                }
                if inputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                let new_shielded_pool = self
                    .shielded_pool_motes
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
                let remaining_pq_committed = self
                    .pool_freeze
                    .committed_motes_after_spending(inputs.iter().map(|i| &i.nullifier));
                if new_shielded_pool < remaining_pq_committed {
                    return Err(LedgerError::ShieldedPoolUnderflow);
                }
                self.next_fee_totals(*fee_motes)?;
                self.check_spends_stateful(*anchor_root, inputs)?;
                self.check_outputs_unique(outputs)?;
                Ok(())
            }
            VeyTx::Mixed {
                anchor_root,
                transparent_in_motes,
                transparent_out_motes,
                shielded_inputs,
                shielded_outputs,
                fee_motes,
                ..
            } => {
                if self.pool_freeze.frozen {
                    return Err(LedgerError::ShieldedPoolFrozen);
                }
                if *transparent_in_motes > 0 && *transparent_out_motes > 0 {
                    return Err(LedgerError::MixedPassthroughForbidden);
                }
                if shielded_inputs.len() > MAX_TX_INPUTS || shielded_outputs.len() > MAX_TX_OUTPUTS
                {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                if *transparent_in_motes == 0
                    && *transparent_out_motes == 0
                    && shielded_inputs.is_empty()
                    && shielded_outputs.is_empty()
                    && *fee_motes == 0
                {
                    return Err(LedgerError::EmptyInputs);
                }
                if !self.valid_roots.contains(anchor_root) {
                    return Err(LedgerError::UnknownAnchorRoot);
                }
                if !shielded_inputs.is_empty() {
                    self.check_spends_stateful(*anchor_root, shielded_inputs)?;
                }
                self.check_outputs_unique(shielded_outputs)?;
                if *transparent_in_motes > self.transparent_pool_motes {
                    return Err(LedgerError::InsufficientTransparentPool);
                }
                self.transparent_pool_motes
                    .checked_sub(*transparent_in_motes)
                    .and_then(|v| v.checked_add(*transparent_out_motes))
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                let new_shielded_pool = self
                    .shielded_pool_motes
                    .checked_add(*transparent_in_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?
                    .checked_sub(*transparent_out_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
                let remaining_pq_committed = self
                    .pool_freeze
                    .committed_motes_after_spending(shielded_inputs.iter().map(|i| &i.nullifier));
                if new_shielded_pool < remaining_pq_committed {
                    return Err(LedgerError::ShieldedPoolUnderflow);
                }
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::RingShielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                ..
            } => {
                let _ = self.prepare_ring_shielded_stateful(
                    tx,
                    *anchor_root,
                    inputs,
                    outputs,
                    *fee_motes,
                )?;
                Ok(())
            }
            VeyTx::Slash { .. } => {
                let _ = self.validate_slash_stateful(tx)?;
                Ok(())
            }
            VeyTx::Transparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => {
                if outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                if !is_valid_non_identity_point(from_pubkey) {
                    return Err(LedgerError::InvalidTransparentAddress);
                }
                let total_out = sum_transparent_outputs(outputs)?;
                let total_debit = total_out
                    .checked_add(*fee_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                let sender = self
                    .transparent_accounts
                    .get(from_pubkey)
                    .copied()
                    .unwrap_or_default();
                if sender.nonce != *nonce {
                    return Err(LedgerError::InvalidTransparentNonce {
                        expected: sender.nonce,
                        got: *nonce,
                    });
                }
                let remaining_sender = sender
                    .balance_motes
                    .checked_sub(total_debit)
                    .ok_or(LedgerError::InsufficientTransparentBalance)?;
                let next_nonce = sender
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                let mut deltas = BTreeMap::new();
                deltas.insert(
                    *from_pubkey,
                    TransparentAccount {
                        balance_motes: remaining_sender,
                        nonce: next_nonce,
                    },
                );
                self.credit_transparent_outputs(&mut deltas, outputs)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::Unshield {
                anchor_root,
                inputs,
                shielded_change,
                transparent_outputs,
                fee_motes,
                ..
            } => {
                let _ = self.prepare_unshield_stateful(
                    tx,
                    *anchor_root,
                    inputs,
                    shielded_change,
                    transparent_outputs,
                    *fee_motes,
                )?;
                Ok(())
            }
            VeyTx::Shield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                ..
            } => {
                if self.pool_freeze.frozen {
                    return Err(LedgerError::ShieldedPoolFrozen);
                }
                if outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                if outputs.iter().any(|o| o.asset_id != AssetId::NATIVE_VYLT) {
                    return Err(LedgerError::InvalidAssetId);
                }
                if !is_valid_non_identity_point(from_pubkey) {
                    return Err(LedgerError::InvalidTransparentAddress);
                }
                let net_shielded = transparent_in_motes
                    .checked_sub(*fee_motes)
                    .filter(|&v| v > 0)
                    .ok_or(LedgerError::ZeroAmount)?;
                self.check_outputs_unique(outputs)?;
                if !self.valid_roots.contains(anchor_root) {
                    return Err(LedgerError::UnknownAnchorRoot);
                }
                let sender = self
                    .transparent_accounts
                    .get(from_pubkey)
                    .copied()
                    .unwrap_or_default();
                if sender.nonce != *nonce {
                    return Err(LedgerError::InvalidTransparentNonce {
                        expected: sender.nonce,
                        got: *nonce,
                    });
                }
                sender
                    .balance_motes
                    .checked_sub(*transparent_in_motes)
                    .ok_or(LedgerError::InsufficientTransparentBalance)?;
                sender
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.shielded_pool_motes
                    .checked_add(net_shielded)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::PqTransparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => {
                if outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                let from_id = from_pubkey.account_id();
                if !is_pq_id(&from_id) {
                    return Err(LedgerError::InvalidTransparentAddress);
                }
                if self.pq_only_mode && outputs.iter().any(|o| !is_pq_id(&o.to_pubkey)) {
                    return Err(LedgerError::ClassicalSuiteSunset);
                }
                let total_out = sum_transparent_outputs(outputs)?;
                let total_debit = total_out
                    .checked_add(*fee_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                let sender = self
                    .transparent_accounts
                    .get(&from_id)
                    .copied()
                    .unwrap_or_default();
                if sender.nonce != *nonce {
                    return Err(LedgerError::InvalidTransparentNonce {
                        expected: sender.nonce,
                        got: *nonce,
                    });
                }
                let remaining_sender = sender
                    .balance_motes
                    .checked_sub(total_debit)
                    .ok_or(LedgerError::InsufficientTransparentBalance)?;
                let next_nonce = sender
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                let mut deltas = BTreeMap::new();
                deltas.insert(
                    from_id,
                    TransparentAccount {
                        balance_motes: remaining_sender,
                        nonce: next_nonce,
                    },
                );
                self.credit_transparent_outputs(&mut deltas, outputs)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::PqShield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                ..
            } => {
                if outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if outputs.len() > MAX_NOTE_V2_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                let from_id = from_pubkey.account_id();
                if !is_pq_id(&from_id) {
                    return Err(LedgerError::InvalidTransparentAddress);
                }
                let net_shielded = transparent_in_motes
                    .checked_sub(*fee_motes)
                    .filter(|&v| v > 0)
                    .ok_or(LedgerError::ZeroAmount)?;
                if !self.valid_fcmp_roots.contains(anchor_root) {
                    return Err(LedgerError::UnknownAnchorRoot);
                }
                self.check_pq_outputs_unique(outputs)?;
                let sender = self
                    .transparent_accounts
                    .get(&from_id)
                    .copied()
                    .unwrap_or_default();
                if sender.nonce != *nonce {
                    return Err(LedgerError::InvalidTransparentNonce {
                        expected: sender.nonce,
                        got: *nonce,
                    });
                }
                sender
                    .balance_motes
                    .checked_sub(*transparent_in_motes)
                    .ok_or(LedgerError::InsufficientTransparentBalance)?;
                sender
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.pq_shielded_pool_motes
                    .checked_add(net_shielded)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::PqShielded {
                anchor_root,
                outputs,
                fee_motes,
                proof,
            } => {
                if proof.nullifiers.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if proof.nullifiers.len() > MAX_NOTE_V2_SPENDS
                    || outputs.len() > MAX_NOTE_V2_OUTPUTS
                {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                self.check_pq_spends_stateful(*anchor_root, &proof.nullifiers)?;
                self.check_pq_outputs_unique(outputs)?;
                self.pq_shielded_pool_motes
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::PqUnshield {
                anchor_root,
                shielded_change,
                transparent_outputs,
                fee_motes,
                proof,
            } => {
                if proof.nullifiers.is_empty() || transparent_outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if proof.nullifiers.len() > MAX_NOTE_V2_SPENDS
                    || shielded_change.len() > MAX_NOTE_V2_OUTPUTS
                    || transparent_outputs.len() > MAX_TX_OUTPUTS
                {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                self.check_pq_spends_stateful(*anchor_root, &proof.nullifiers)?;
                self.check_pq_outputs_unique(shielded_change)?;
                if self.pq_only_mode && transparent_outputs.iter().any(|o| !is_pq_id(&o.to_pubkey))
                {
                    return Err(LedgerError::ClassicalSuiteSunset);
                }
                let total_t_out = sum_transparent_outputs(transparent_outputs)?;
                let total_exit = total_t_out
                    .checked_add(*fee_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.pq_shielded_pool_motes
                    .checked_sub(total_exit)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
                let mut deltas = BTreeMap::new();
                self.credit_transparent_outputs(&mut deltas, transparent_outputs)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
            VeyTx::PqSlash { .. } => {
                let _ = self.validate_pq_slash_stateful(tx, false)?;
                Ok(())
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
                if !is_pq_id(&from_id) {
                    return Err(LedgerError::InvalidTransparentAddress);
                }
                validate_pq_owner_pk(owner_pk)?;
                let kem_bytes = kem_pubkey.to_byte_array();
                if HybridKemPublicKey::from_bytes(&kem_bytes).is_err() {
                    return Err(LedgerError::InvalidPqAddressBundle);
                }
                let address_id =
                    compute_pq_shielded_address_id(&owner_pk_to_bytes(owner_pk), &kem_bytes);
                if self.pq_address_index.contains_key(&address_id) {
                    return Err(LedgerError::DuplicatePqAddress);
                }
                if self.pq_address_directory.len() >= MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
                    return Err(LedgerError::PqAddressDirectoryFull);
                }
                let sender = self
                    .transparent_accounts
                    .get(&from_id)
                    .copied()
                    .unwrap_or_default();
                if sender.nonce != *nonce {
                    return Err(LedgerError::InvalidTransparentNonce {
                        expected: sender.nonce,
                        got: *nonce,
                    });
                }
                sender
                    .balance_motes
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::InsufficientTransparentBalance)?;
                sender
                    .nonce
                    .checked_add(1)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                self.next_fee_totals(*fee_motes)?;
                Ok(())
            }
        }
    }

    /// Applies a previously `VerifiedCryptoTx` atomically using fast stateful checks only.
    pub fn apply_verified_tx(&mut self, vtx: &VerifiedCryptoTx) -> Result<(), LedgerError> {
        self.apply_tx_inner(vtx.tx(), false)
    }

    /// Applies and verifies a `VeyTx` atomically.
    pub fn apply_tx(&mut self, tx: &VeyTx) -> Result<(), LedgerError> {
        self.apply_tx_inner(tx, true)
    }

    fn next_fee_totals(&self, fee_motes: u64) -> Result<(u64, u64), LedgerError> {
        let (fee_burned, fee_tip) = self.fee_market.split_fee(fee_motes);
        let new_burned = self
            .burned_fees_motes
            .checked_add(fee_burned)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_tips = self
            .validator_tips_motes
            .checked_add(fee_tip)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        Ok((new_burned, new_tips))
    }

    fn credit_transparent_outputs(
        &self,
        deltas: &mut BTreeMap<[u8; 32], TransparentAccount>,
        outputs: &[TransparentOutput],
    ) -> Result<(), LedgerError> {
        for out in outputs {
            let entry = deltas.entry(out.to_pubkey).or_insert_with(|| {
                self.transparent_accounts
                    .get(&out.to_pubkey)
                    .copied()
                    .unwrap_or_default()
            });
            entry.balance_motes = entry
                .balance_motes
                .checked_add(out.amount_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
        }
        Ok(())
    }

    fn apply_tx_inner(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        tx.validate_suite()?;
        if self.pq_only_mode && tx.tx_suite_version() < TX_CRYPTO_SUITE_V2_PQ {
            return Err(LedgerError::ClassicalSuiteSunset);
        }
        match tx {
            VeyTx::Shielded { fee_motes, .. }
            | VeyTx::Mixed { fee_motes, .. }
            | VeyTx::RingShielded { fee_motes, .. }
            | VeyTx::Transparent { fee_motes, .. }
            | VeyTx::Unshield { fee_motes, .. }
            | VeyTx::Shield { fee_motes, .. }
            | VeyTx::PqTransparent { fee_motes, .. }
            | VeyTx::PqShield { fee_motes, .. }
            | VeyTx::PqShielded { fee_motes, .. }
            | VeyTx::PqUnshield { fee_motes, .. }
            | VeyTx::RegisterPqAddress { fee_motes, .. }
                if *fee_motes > MAX_BASE_FEE_MOTES =>
            {
                return Err(LedgerError::ArithmeticOverflow);
            }
            _ => {}
        }
        match tx {
            VeyTx::Shielded { .. } => self.apply_shielded(tx, verify_crypto),
            VeyTx::Mixed { .. } => self.apply_mixed(tx, verify_crypto),
            VeyTx::RingShielded { .. } => self.apply_ring_shielded(tx, verify_crypto),
            VeyTx::Slash { .. } => self.apply_slash(tx),
            VeyTx::Transparent { .. } => self.apply_transparent(tx, verify_crypto),
            VeyTx::Unshield { .. } => self.apply_unshield(tx, verify_crypto),
            VeyTx::Shield { .. } => self.apply_shield(tx, verify_crypto),
            VeyTx::PqTransparent { .. } => self.apply_pq_transparent(tx, verify_crypto),
            VeyTx::PqShield { .. } => self.apply_pq_shield(tx, verify_crypto),
            VeyTx::PqShielded { .. } => self.apply_pq_shielded(tx, verify_crypto),
            VeyTx::PqUnshield { .. } => self.apply_pq_unshield(tx, verify_crypto),
            VeyTx::PqSlash { .. } => self.apply_pq_slash(tx, verify_crypto),
            VeyTx::RegisterPqAddress { .. } => self.apply_register_pq_address(tx, verify_crypto),
        }
    }

    fn apply_shielded(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        let VeyTx::Shielded {
            anchor_root,
            inputs,
            outputs,
            fee_motes,
            excess_proof,
        } = tx
        else {
            return Err(LedgerError::InvalidBalanceProof);
        };
        if inputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_sub(*fee_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let remaining_pq_committed = self
            .pool_freeze
            .committed_motes_after_spending(inputs.iter().map(|i| &i.nullifier));
        if new_shielded_pool < remaining_pq_committed {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidBalanceProof)?;
            self.verify_spends(*anchor_root, inputs, &binding)?;
            self.verify_outputs(outputs)?;
            let in_commits: Vec<ValueCommitment> = inputs.iter().map(|i| i.value_commit).collect();
            let out_commits: Vec<ValueCommitment> =
                outputs.iter().map(|o| o.value_commit).collect();
            if !verify_mixed_pedersen_balance(
                0,
                0,
                &in_commits,
                &out_commits,
                *fee_motes,
                &binding,
                excess_proof,
            ) {
                return Err(LedgerError::InvalidBalanceProof);
            }
        } else {
            self.check_spends_stateful(*anchor_root, inputs)?;
            self.check_outputs_unique(outputs)?;
        }

        self.shielded_pool_motes = new_shielded_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        self.commit_spends_and_outputs(inputs, outputs);
        Ok(())
    }

    fn apply_mixed(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        let VeyTx::Mixed {
            anchor_root,
            transparent_in_motes,
            transparent_out_motes,
            shielded_inputs,
            shielded_outputs,
            fee_motes,
            excess_proof,
        } = tx
        else {
            return Err(LedgerError::InvalidBalanceProof);
        };
        if *transparent_in_motes > 0 && *transparent_out_motes > 0 {
            return Err(LedgerError::MixedPassthroughForbidden);
        }
        if shielded_inputs.len() > MAX_TX_INPUTS || shielded_outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        if *transparent_in_motes == 0
            && *transparent_out_motes == 0
            && shielded_inputs.is_empty()
            && shielded_outputs.is_empty()
            && *fee_motes == 0
        {
            return Err(LedgerError::EmptyInputs);
        }

        if !self.valid_roots.contains(anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        let binding = if verify_crypto {
            let b = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidBalanceProof)?;
            if !shielded_inputs.is_empty() {
                self.verify_spends(*anchor_root, shielded_inputs, &b)?;
            }
            self.verify_outputs(shielded_outputs)?;
            Some(b)
        } else {
            if !shielded_inputs.is_empty() {
                self.check_spends_stateful(*anchor_root, shielded_inputs)?;
            }
            self.check_outputs_unique(shielded_outputs)?;
            None
        };

        if *transparent_in_motes > self.transparent_pool_motes {
            return Err(LedgerError::InsufficientTransparentPool);
        }
        let new_pool = self
            .transparent_pool_motes
            .checked_sub(*transparent_in_motes)
            .and_then(|v| v.checked_add(*transparent_out_motes))
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_add(*transparent_in_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?
            .checked_sub(*transparent_out_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?
            .checked_sub(*fee_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let remaining_pq_committed = self
            .pool_freeze
            .committed_motes_after_spending(shielded_inputs.iter().map(|i| &i.nullifier));
        if new_shielded_pool < remaining_pq_committed {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        if let Some(binding) = binding {
            let in_commits: Vec<ValueCommitment> =
                shielded_inputs.iter().map(|i| i.value_commit).collect();
            let out_commits: Vec<ValueCommitment> =
                shielded_outputs.iter().map(|o| o.value_commit).collect();
            if !verify_mixed_pedersen_balance(
                *transparent_in_motes,
                *transparent_out_motes,
                &in_commits,
                &out_commits,
                *fee_motes,
                &binding,
                excess_proof,
            ) {
                return Err(LedgerError::InvalidBalanceProof);
            }
        }

        self.transparent_pool_motes = new_pool;
        self.shielded_pool_motes = new_shielded_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        self.commit_spends_and_outputs(shielded_inputs, shielded_outputs);
        Ok(())
    }

    fn check_ring_spends_stateful(
        &self,
        anchor_root: [u8; 32],
        inputs: &[RingSpend],
    ) -> Result<(), LedgerError> {
        let anchor_output_count = *self
            .valid_root_output_counts
            .get(&anchor_root)
            .ok_or(LedgerError::UnknownAnchorRoot)?;
        let mut seen_nf = HashSet::with_capacity(inputs.len());
        for sp in inputs {
            if self.spent_nullifiers.contains(&sp.nullifier) || !seen_nf.insert(sp.nullifier) {
                return Err(LedgerError::DuplicateNullifier);
            }
            validate_ring_spend_shape(sp)?;
            for &raw_idx in &sp.ring_indices {
                let idx =
                    usize::try_from(raw_idx).map_err(|_| LedgerError::InvalidMembershipProof)?;
                if idx >= anchor_output_count {
                    return Err(LedgerError::InvalidMembershipProof);
                }
            }
        }
        Ok(())
    }

    fn verify_ring_spends_stateful(
        &self,
        inputs: &[RingSpend],
        binding: &[u8; 32],
    ) -> Result<(), LedgerError> {
        let mut rings: Vec<Vec<RingMember>> = Vec::with_capacity(inputs.len());
        for sp in inputs {
            let mut ring = Vec::with_capacity(sp.ring_indices.len());
            for &raw_idx in &sp.ring_indices {
                let idx =
                    usize::try_from(raw_idx).map_err(|_| LedgerError::InvalidMembershipProof)?;
                let item = self
                    .committed_outputs
                    .get(idx)
                    .ok_or(LedgerError::InvalidMembershipProof)?;
                ring.push(RingMember {
                    output_pubkey: item.output.stealth.output_pubkey,
                    value_commit: item.output.value_commit,
                });
            }
            rings.push(ring);
        }
        let batch_items: Vec<RingBatchItem<'_>> = inputs
            .iter()
            .zip(rings.iter())
            .map(|(sp, ring)| {
                (
                    ring.as_slice(),
                    sp.nullifier,
                    sp.pseudo_commit,
                    binding.as_slice(),
                    &sp.proof,
                )
            })
            .collect();
        if !RingSpendProof::verify_batch(&batch_items) {
            return Err(LedgerError::InvalidSpendAuthorization);
        }
        Ok(())
    }

    fn prepare_ring_shielded_stateful(
        &self,
        tx: &VeyTx,
        anchor_root: [u8; 32],
        inputs: &[RingSpend],
        outputs: &[ShieldedOutput],
        fee_motes: u64,
    ) -> Result<(u64, u64, u64, [u8; 32]), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        if inputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        self.check_ring_spends_stateful(anchor_root, inputs)?;

        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_sub(fee_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let remaining_pq_committed = self
            .pool_freeze
            .committed_motes_after_spending(inputs.iter().map(|i| &i.nullifier));
        if new_shielded_pool < remaining_pq_committed {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }
        let (new_burned_fees, new_tips) = self.next_fee_totals(fee_motes)?;
        self.check_outputs_unique(outputs)?;

        let binding = tx
            .binding_digest()
            .ok_or(LedgerError::InvalidBalanceProof)?;
        self.verify_ring_spends_stateful(inputs, &binding)?;
        Ok((new_shielded_pool, new_burned_fees, new_tips, binding))
    }

    #[allow(clippy::type_complexity)]
    fn prepare_unshield_stateful(
        &self,
        tx: &VeyTx,
        anchor_root: [u8; 32],
        inputs: &[RingSpend],
        shielded_change: &[ShieldedOutput],
        transparent_outputs: &[TransparentOutput],
        fee_motes: u64,
    ) -> Result<
        (
            u64,
            u64,
            u64,
            u64,
            BTreeMap<[u8; 32], TransparentAccount>,
            [u8; 32],
        ),
        LedgerError,
    > {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        if inputs.is_empty() || transparent_outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if inputs.len() > MAX_TX_INPUTS
            || shielded_change.len() > MAX_TX_OUTPUTS
            || transparent_outputs.len() > MAX_TX_OUTPUTS
        {
            return Err(LedgerError::TxBatchTooLarge);
        }
        self.check_ring_spends_stateful(anchor_root, inputs)?;

        let total_t_out = sum_transparent_outputs(transparent_outputs)?;
        let total_pool_debit = total_t_out
            .checked_add(fee_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_sub(total_pool_debit)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let remaining_pq_committed = self
            .pool_freeze
            .committed_motes_after_spending(inputs.iter().map(|i| &i.nullifier));
        if new_shielded_pool < remaining_pq_committed {
            return Err(LedgerError::ShieldedPoolUnderflow);
        }

        let mut deltas = BTreeMap::new();
        self.credit_transparent_outputs(&mut deltas, transparent_outputs)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(fee_motes)?;
        self.check_outputs_unique(shielded_change)?;

        let binding = tx
            .binding_digest()
            .ok_or(LedgerError::InvalidBalanceProof)?;
        self.verify_ring_spends_stateful(inputs, &binding)?;
        Ok((
            total_t_out,
            new_shielded_pool,
            new_burned_fees,
            new_tips,
            deltas,
            binding,
        ))
    }

    fn apply_ring_shielded(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::RingShielded {
            anchor_root,
            inputs,
            outputs,
            fee_motes,
            excess_proof,
        } = tx
        else {
            return Err(LedgerError::InvalidBalanceProof);
        };
        let (new_shielded_pool, new_burned_fees, new_tips, binding) =
            self.prepare_ring_shielded_stateful(tx, *anchor_root, inputs, outputs, *fee_motes)?;

        if verify_crypto {
            self.verify_outputs(outputs)?;
            let in_commits: Vec<ValueCommitment> = inputs.iter().map(|i| i.pseudo_commit).collect();
            let out_commits: Vec<ValueCommitment> =
                outputs.iter().map(|o| o.value_commit).collect();
            if !verify_mixed_pedersen_balance(
                0,
                0,
                &in_commits,
                &out_commits,
                *fee_motes,
                &binding,
                excess_proof,
            ) {
                return Err(LedgerError::InvalidBalanceProof);
            }
        }

        self.shielded_pool_motes = new_shielded_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for sp in inputs {
            self.spent_nullifiers.insert(sp.nullifier);
            self.pool_freeze.revoke_for_nullifier(&sp.nullifier);
        }
        self.commit_outputs(outputs);
        Ok(())
    }

    fn validate_slash_stateful(&self, tx: &VeyTx) -> Result<SlashValidation, LedgerError> {
        let VeyTx::Slash {
            burn_commitment,
            digest_a,
            sig_a,
            digest_b,
            sig_b,
        } = tx
        else {
            return Err(LedgerError::InvalidSlashProof);
        };
        if *digest_a >= *digest_b {
            return Err(LedgerError::InvalidSlashProof);
        }
        if self.is_burn_commitment_slashed(burn_commitment) {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        let (stake_idx, stake) = self
            .stakes
            .iter()
            .enumerate()
            .find(|(_, s)| s.burn_commitment == *burn_commitment && s.epoch == sig_a.epoch)
            .ok_or(LedgerError::UnknownStake)?;
        if stake.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if stake.retired || self.retired_burn_commitments.contains(burn_commitment) {
            return Err(LedgerError::UnknownStake);
        }
        let bond_match = self
            .validator_bonds
            .iter()
            .find(|(_, b)| b.burn_commitment == *burn_commitment);
        let slash_amount = if let Some((_, bond)) = bond_match {
            if bond.slashed {
                return Err(LedgerError::StakeAlreadySlashed);
            }
            bond.total_bond_motes()?
        } else {
            stake.staked_motes
        };
        let _extracted = extract_burn_secret(
            *burn_commitment,
            stake.epoch_slope_root,
            stake.epoch_rounds,
            *digest_a,
            sig_a,
            *digest_b,
            sig_b,
        )
        .ok_or(LedgerError::InvalidSlashProof)?;
        let bounty = ((u128::from(slash_amount) * u128::from(SLASH_BOUNTY_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let burned = slash_amount.saturating_sub(bounty);
        let next_slashed = self
            .total_slashed_motes
            .checked_add(slash_amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_burned = self
            .slash_burned_motes
            .checked_add(burned)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_bounty = self
            .slash_bounty_motes
            .checked_add(bounty)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        Ok(SlashValidation {
            stake_idx,
            validator_id: bond_match.map(|(id, _)| *id),
            next_slashed,
            next_burned,
            next_bounty,
        })
    }

    fn apply_slash(&mut self, tx: &VeyTx) -> Result<(), LedgerError> {
        let validation = self.validate_slash_stateful(tx)?;
        let burn_commitment = self.stakes[validation.stake_idx].burn_commitment;
        self.total_slashed_motes = validation.next_slashed;
        self.slash_burned_motes = validation.next_burned;
        self.slash_bounty_motes = validation.next_bounty;
        for stake in &mut self.stakes {
            if stake.burn_commitment == burn_commitment {
                stake.slashed = true;
            }
        }
        if let Some(validator_id) = validation.validator_id {
            if let Some(bond) = self.validator_bonds.get_mut(&validator_id) {
                bond.slashed = true;
            }
        }
        Ok(())
    }

    fn apply_transparent(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::Transparent {
            from_pubkey,
            nonce,
            outputs,
            fee_motes,
            sig_r,
            sig_s,
        } = tx
        else {
            return Err(LedgerError::InvalidTransparentSignature);
        };
        if outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        if !is_valid_non_identity_point(from_pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        let total_out = sum_transparent_outputs(outputs)?;
        let total_debit = total_out
            .checked_add(*fee_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidTransparentSignature)?;
            if !verify_transparent_sig(
                from_pubkey,
                TRANSPARENT_TX_SIG_DOMAIN,
                &binding,
                sig_r,
                sig_s,
            ) {
                return Err(LedgerError::InvalidTransparentSignature);
            }
        }
        let sender = self
            .transparent_accounts
            .get(from_pubkey)
            .copied()
            .unwrap_or_default();
        if sender.nonce != *nonce {
            return Err(LedgerError::InvalidTransparentNonce {
                expected: sender.nonce,
                got: *nonce,
            });
        }
        let remaining_sender = sender
            .balance_motes
            .checked_sub(total_debit)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let mut deltas = BTreeMap::new();
        deltas.insert(
            *from_pubkey,
            TransparentAccount {
                balance_motes: remaining_sender,
                nonce: next_nonce,
            },
        );
        self.credit_transparent_outputs(&mut deltas, outputs)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for (pk, acct) in deltas {
            self.transparent_accounts.insert(pk, acct);
        }
        Ok(())
    }

    fn apply_unshield(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::Unshield {
            anchor_root,
            inputs,
            shielded_change,
            transparent_outputs,
            fee_motes,
            excess_proof,
        } = tx
        else {
            return Err(LedgerError::InvalidBalanceProof);
        };
        let (total_t_out, new_shielded_pool, new_burned_fees, new_tips, deltas, binding) = self
            .prepare_unshield_stateful(
                tx,
                *anchor_root,
                inputs,
                shielded_change,
                transparent_outputs,
                *fee_motes,
            )?;

        if verify_crypto {
            self.verify_outputs(shielded_change)?;
            let in_commits: Vec<ValueCommitment> = inputs.iter().map(|i| i.pseudo_commit).collect();
            let out_commits: Vec<ValueCommitment> =
                shielded_change.iter().map(|o| o.value_commit).collect();
            if !verify_mixed_pedersen_balance(
                0,
                total_t_out,
                &in_commits,
                &out_commits,
                *fee_motes,
                &binding,
                excess_proof,
            ) {
                return Err(LedgerError::InvalidBalanceProof);
            }
        }

        self.shielded_pool_motes = new_shielded_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for (pk, acct) in deltas {
            self.transparent_accounts.insert(pk, acct);
        }
        for sp in inputs {
            self.spent_nullifiers.insert(sp.nullifier);
            self.pool_freeze.revoke_for_nullifier(&sp.nullifier);
        }
        self.commit_outputs(shielded_change);
        Ok(())
    }

    fn apply_shield(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        if self.pool_freeze.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        let VeyTx::Shield {
            anchor_root,
            from_pubkey,
            nonce,
            transparent_in_motes,
            outputs,
            fee_motes,
            excess_proof,
            sig_r,
            sig_s,
        } = tx
        else {
            return Err(LedgerError::InvalidTransparentSignature);
        };
        if outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        if outputs.iter().any(|o| o.asset_id != AssetId::NATIVE_VYLT) {
            return Err(LedgerError::InvalidAssetId);
        }
        if !is_valid_non_identity_point(from_pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        let net_shielded = transparent_in_motes
            .checked_sub(*fee_motes)
            .filter(|&v| v > 0)
            .ok_or(LedgerError::ZeroAmount)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidTransparentSignature)?;
            if !verify_transparent_sig(from_pubkey, SHIELD_TX_SIG_DOMAIN, &binding, sig_r, sig_s) {
                return Err(LedgerError::InvalidTransparentSignature);
            }
            self.verify_outputs(outputs)?;
            let out_commits: Vec<ValueCommitment> =
                outputs.iter().map(|o| o.value_commit).collect();
            if !verify_mixed_pedersen_balance(
                *transparent_in_motes,
                0,
                &[],
                &out_commits,
                *fee_motes,
                &binding,
                excess_proof,
            ) {
                return Err(LedgerError::InvalidBalanceProof);
            }
        } else {
            self.check_outputs_unique(outputs)?;
        }
        if !self.valid_roots.contains(anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }

        let sender = self
            .transparent_accounts
            .get(from_pubkey)
            .copied()
            .unwrap_or_default();
        if sender.nonce != *nonce {
            return Err(LedgerError::InvalidTransparentNonce {
                expected: sender.nonce,
                got: *nonce,
            });
        }
        let remaining_sender = sender
            .balance_motes
            .checked_sub(*transparent_in_motes)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_shielded_pool = self
            .shielded_pool_motes
            .checked_add(net_shielded)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        self.transparent_accounts.insert(
            *from_pubkey,
            TransparentAccount {
                balance_motes: remaining_sender,
                nonce: next_nonce,
            },
        );
        self.shielded_pool_motes = new_shielded_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        self.commit_outputs(outputs);
        Ok(())
    }

    fn check_outputs_unique(&self, outputs: &[ShieldedOutput]) -> Result<(), LedgerError> {
        if outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        let mut seen_cms = HashSet::with_capacity(outputs.len());
        let mut seen_pks = HashSet::with_capacity(outputs.len());
        for out in outputs {
            if self.committed_commitments.contains(&out.commitment_hash)
                || self
                    .committed_output_pubkeys
                    .contains(&out.stealth.output_pubkey)
                || !seen_cms.insert(out.commitment_hash)
                || !seen_pks.insert(out.stealth.output_pubkey)
            {
                return Err(LedgerError::DuplicateNoteOutput);
            }
        }
        Ok(())
    }

    fn check_spends_stateful(
        &self,
        anchor_root: [u8; 32],
        inputs: &[ShieldedSpend],
    ) -> Result<(), LedgerError> {
        if !self.valid_roots.contains(&anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        let mut seen = HashSet::with_capacity(inputs.len());
        for sp in inputs {
            if self.spent_nullifiers.contains(&sp.nullifier) || !seen.insert(sp.nullifier) {
                return Err(LedgerError::DuplicateNullifier);
            }
        }
        Ok(())
    }

    fn verify_outputs(&self, outputs: &[ShieldedOutput]) -> Result<(), LedgerError> {
        self.check_outputs_unique(outputs)?;
        for out in outputs {
            out.verify_integrity()?;
        }
        Ok(())
    }

    fn verify_spends(
        &self,
        anchor_root: [u8; 32],
        inputs: &[ShieldedSpend],
        tx_binding: &[u8],
    ) -> Result<(), LedgerError> {
        self.check_spends_stateful(anchor_root, inputs)?;
        for sp in inputs {
            verify_spend_stateless(anchor_root, sp, tx_binding)?;
        }
        Ok(())
    }

    fn commit_spends_and_outputs(&mut self, inputs: &[ShieldedSpend], outputs: &[ShieldedOutput]) {
        for sp in inputs {
            self.spent_nullifiers.insert(sp.nullifier);
            self.pool_freeze.revoke_for_nullifier(&sp.nullifier);
        }
        self.commit_outputs(outputs);
    }

    fn commit_outputs(&mut self, outputs: &[ShieldedOutput]) {
        for out in outputs {
            let leaf_index = self.accumulator.append(out.commitment_hash);
            self.poseidon2_accumulator.append(out.commitment_hash);
            self.committed_commitments.insert(out.commitment_hash);
            self.committed_output_pubkeys
                .insert(out.stealth.output_pubkey);
            self.committed_outputs.push(IndexedOutput {
                leaf_index,
                output: out.clone(),
            });
        }
        if !outputs.is_empty() {
            self.record_valid_root(self.accumulator.root());
        }
    }

    fn check_pq_outputs_unique(&self, outputs: &[PqShieldedOutput]) -> Result<(), LedgerError> {
        if outputs.len() > MAX_NOTE_V2_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        if self
            .pq_committed_outputs
            .len()
            .checked_add(outputs.len())
            .and_then(|n| u32::try_from(n).ok())
            .is_none()
        {
            return Err(LedgerError::ArithmeticOverflow);
        }
        let mut seen = HashSet::with_capacity(outputs.len());
        for out in outputs {
            out.verify_integrity()?;
            if self.pq_committed_commitments.contains(&out.note_commitment)
                || !seen.insert(out.note_commitment)
            {
                return Err(LedgerError::DuplicateNoteOutput);
            }
        }
        Ok(())
    }

    fn check_pq_spends_stateful(
        &self,
        anchor_root: FcmpDigest,
        nullifiers: &[FcmpDigest],
    ) -> Result<(), LedgerError> {
        if !self.valid_fcmp_roots.contains(&anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        let mut seen = HashSet::with_capacity(nullifiers.len());
        for &nf in nullifiers {
            if self.spent_pq_nullifiers.contains(&nf) || !seen.insert(nf) {
                return Err(LedgerError::DuplicateNullifier);
            }
        }
        Ok(())
    }

    fn commit_pq_outputs(&mut self, outputs: &[PqShieldedOutput]) {
        for out in outputs {
            if let Ok(leaf_idx) = self.pq_note_tree.append(out.note_commitment) {
                self.pq_committed_commitments.insert(out.note_commitment);
                self.pq_committed_outputs.push(IndexedPqOutput {
                    leaf_index: leaf_idx as usize,
                    output: out.clone(),
                });
            }
        }
        if !outputs.is_empty() {
            self.record_valid_fcmp_root(self.pq_note_tree.root());
        }
    }

    fn apply_pq_transparent(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::PqTransparent {
            from_pubkey,
            nonce,
            outputs,
            fee_motes,
            signature,
        } = tx
        else {
            return Err(LedgerError::InvalidTransparentSignature);
        };
        if outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if outputs.len() > MAX_TX_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        let from_id = from_pubkey.account_id();
        if !is_pq_id(&from_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if self.pq_only_mode && outputs.iter().any(|o| !is_pq_id(&o.to_pubkey)) {
            return Err(LedgerError::ClassicalSuiteSunset);
        }
        let total_out = sum_transparent_outputs(outputs)?;
        let total_debit = total_out
            .checked_add(*fee_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidTransparentSignature)?;
            if !from_pubkey.verify(MLDSA65_TRANSPARENT_TX_DOMAIN, &binding, signature) {
                return Err(LedgerError::InvalidTransparentSignature);
            }
        }
        let sender = self
            .transparent_accounts
            .get(&from_id)
            .copied()
            .unwrap_or_default();
        if sender.nonce != *nonce {
            return Err(LedgerError::InvalidTransparentNonce {
                expected: sender.nonce,
                got: *nonce,
            });
        }
        let remaining_sender = sender
            .balance_motes
            .checked_sub(total_debit)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let mut deltas = BTreeMap::new();
        deltas.insert(
            from_id,
            TransparentAccount {
                balance_motes: remaining_sender,
                nonce: next_nonce,
            },
        );
        self.credit_transparent_outputs(&mut deltas, outputs)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for (pk, acct) in deltas {
            self.transparent_accounts.insert(pk, acct);
        }
        Ok(())
    }

    fn apply_pq_shield(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::PqShield {
            anchor_root,
            from_pubkey,
            nonce,
            transparent_in_motes,
            outputs,
            fee_motes,
            proof,
            signature,
        } = tx
        else {
            return Err(LedgerError::InvalidTransparentSignature);
        };
        if outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if outputs.len() > MAX_NOTE_V2_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        let from_id = from_pubkey.account_id();
        if !is_pq_id(&from_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        let net_shielded = transparent_in_motes
            .checked_sub(*fee_motes)
            .filter(|&v| v > 0)
            .ok_or(LedgerError::ZeroAmount)?;
        if !self.valid_fcmp_roots.contains(anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        self.check_pq_outputs_unique(outputs)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidTransparentSignature)?;
            if !from_pubkey.verify(MLDSA65_SHIELD_TX_DOMAIN, &binding, signature) {
                return Err(LedgerError::InvalidTransparentSignature);
            }
            verify_pq_note_v2_statement(
                anchor_root,
                outputs,
                *transparent_in_motes,
                0,
                *fee_motes,
                &binding,
                proof,
                false,
            )?;
        }
        let sender = self
            .transparent_accounts
            .get(&from_id)
            .copied()
            .unwrap_or_default();
        if sender.nonce != *nonce {
            return Err(LedgerError::InvalidTransparentNonce {
                expected: sender.nonce,
                got: *nonce,
            });
        }
        let remaining_sender = sender
            .balance_motes
            .checked_sub(*transparent_in_motes)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_pq_pool = self
            .pq_shielded_pool_motes
            .checked_add(net_shielded)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        self.transparent_accounts.insert(
            from_id,
            TransparentAccount {
                balance_motes: remaining_sender,
                nonce: next_nonce,
            },
        );
        self.pq_shielded_pool_motes = new_pq_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        self.commit_pq_outputs(outputs);
        Ok(())
    }

    fn apply_pq_shielded(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::PqShielded {
            anchor_root,
            outputs,
            fee_motes,
            proof,
        } = tx
        else {
            return Err(LedgerError::InvalidPqProof("expected PqShielded"));
        };
        if proof.nullifiers.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if proof.nullifiers.len() > MAX_NOTE_V2_SPENDS || outputs.len() > MAX_NOTE_V2_OUTPUTS {
            return Err(LedgerError::TxBatchTooLarge);
        }
        self.check_pq_spends_stateful(*anchor_root, &proof.nullifiers)?;
        self.check_pq_outputs_unique(outputs)?;
        let new_pq_pool = self
            .pq_shielded_pool_motes
            .checked_sub(*fee_motes)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidPqProof("missing PqShielded binding"))?;
            verify_pq_note_v2_statement(
                anchor_root,
                outputs,
                0,
                0,
                *fee_motes,
                &binding,
                proof,
                true,
            )?;
        }

        self.pq_shielded_pool_motes = new_pq_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for &nf in &proof.nullifiers {
            self.spent_pq_nullifiers.insert(nf);
        }
        self.commit_pq_outputs(outputs);
        Ok(())
    }

    fn apply_pq_unshield(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let VeyTx::PqUnshield {
            anchor_root,
            shielded_change,
            transparent_outputs,
            fee_motes,
            proof,
        } = tx
        else {
            return Err(LedgerError::InvalidPqProof("expected PqUnshield"));
        };
        if proof.nullifiers.is_empty() || transparent_outputs.is_empty() {
            return Err(LedgerError::EmptyInputs);
        }
        if proof.nullifiers.len() > MAX_NOTE_V2_SPENDS
            || shielded_change.len() > MAX_NOTE_V2_OUTPUTS
            || transparent_outputs.len() > MAX_TX_OUTPUTS
        {
            return Err(LedgerError::TxBatchTooLarge);
        }
        self.check_pq_spends_stateful(*anchor_root, &proof.nullifiers)?;
        self.check_pq_outputs_unique(shielded_change)?;
        if self.pq_only_mode && transparent_outputs.iter().any(|o| !is_pq_id(&o.to_pubkey)) {
            return Err(LedgerError::ClassicalSuiteSunset);
        }
        let total_t_out = sum_transparent_outputs(transparent_outputs)?;
        let total_exit = total_t_out
            .checked_add(*fee_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let new_pq_pool = self
            .pq_shielded_pool_motes
            .checked_sub(total_exit)
            .ok_or(LedgerError::ShieldedPoolUnderflow)?;
        let mut deltas = BTreeMap::new();
        self.credit_transparent_outputs(&mut deltas, transparent_outputs)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidPqProof("missing PqUnshield binding"))?;
            verify_pq_note_v2_statement(
                anchor_root,
                shielded_change,
                0,
                total_t_out,
                *fee_motes,
                &binding,
                proof,
                true,
            )?;
        }

        self.pq_shielded_pool_motes = new_pq_pool;
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        for (pk, acct) in deltas {
            self.transparent_accounts.insert(pk, acct);
        }
        for &nf in &proof.nullifiers {
            self.spent_pq_nullifiers.insert(nf);
        }
        self.commit_pq_outputs(shielded_change);
        Ok(())
    }

    fn validate_pq_slash_stateful(
        &self,
        tx: &VeyTx,
        verify_crypto: bool,
    ) -> Result<SlashValidation, LedgerError> {
        let VeyTx::PqSlash {
            validator_id,
            pq_pubkey,
            epoch,
            round,
            digest_a,
            sig_a,
            digest_b,
            sig_b,
        } = tx
        else {
            return Err(LedgerError::InvalidSlashProof);
        };
        if !is_pq_id(validator_id)
            || pq_pubkey.validator_id() != *validator_id
            || digest_a >= digest_b
        {
            return Err(LedgerError::InvalidSlashProof);
        }
        if verify_crypto {
            let payload_a = dag_header_mldsa_sign_payload(*epoch, *round, digest_a);
            let payload_b = dag_header_mldsa_sign_payload(*epoch, *round, digest_b);
            if !pq_pubkey.verify(MLDSA65_DAG_HEADER_DOMAIN, &payload_a, sig_a)
                || !pq_pubkey.verify(MLDSA65_DAG_HEADER_DOMAIN, &payload_b, sig_b)
            {
                return Err(LedgerError::InvalidSlashProof);
            }
        }
        let pk_commit = pq_pubkey.pk_commitment();
        let stake_idx = self
            .stakes
            .iter()
            .position(|s| {
                s.burn_commitment == *validator_id
                    && s.epoch == *epoch
                    && s.epoch_slope_root == pk_commit
            })
            .ok_or(LedgerError::UnknownStake)?;
        let stake = &self.stakes[stake_idx];
        if stake.retired || self.retired_burn_commitments.contains(validator_id) {
            return Err(LedgerError::UnknownStake);
        }
        if stake.slashed || self.is_burn_commitment_slashed(validator_id) {
            return Err(LedgerError::StakeAlreadySlashed);
        }
        if *round >= stake.epoch_rounds {
            return Err(LedgerError::InvalidSlashProof);
        }
        let bond_match = self
            .validator_bonds
            .iter()
            .find(|(_, b)| b.burn_commitment == *validator_id);
        let slash_amount = match bond_match {
            Some((_, bond)) => {
                if bond.slashed {
                    return Err(LedgerError::StakeAlreadySlashed);
                }
                bond.total_bond_motes()?
            }
            None => stake.staked_motes,
        };
        let bounty = ((u128::from(slash_amount) * u128::from(SLASH_BOUNTY_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let burned = slash_amount.saturating_sub(bounty);
        let next_slashed = self
            .total_slashed_motes
            .checked_add(slash_amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_burned = self
            .slash_burned_motes
            .checked_add(burned)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_bounty = self
            .slash_bounty_motes
            .checked_add(bounty)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        Ok(SlashValidation {
            stake_idx,
            validator_id: bond_match.map(|(id, _)| *id),
            next_slashed,
            next_burned,
            next_bounty,
        })
    }

    fn apply_pq_slash(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
        let validation = self.validate_pq_slash_stateful(tx, verify_crypto)?;
        let validator_id = self.stakes[validation.stake_idx].burn_commitment;
        self.total_slashed_motes = validation.next_slashed;
        self.slash_burned_motes = validation.next_burned;
        self.slash_bounty_motes = validation.next_bounty;
        for stake in &mut self.stakes {
            if stake.burn_commitment == validator_id {
                stake.slashed = true;
            }
        }
        if let Some(vid) = validation.validator_id {
            if let Some(bond) = self.validator_bonds.get_mut(&vid) {
                bond.slashed = true;
            }
        }
        Ok(())
    }

    /// Looks up a registered on-chain PQ private receive bundle by its 32-byte `address_id`.
    pub fn lookup_pq_address(&self, address_id: &[u8; 32]) -> Option<&PqAddressRecord> {
        let &idx = self.pq_address_index.get(address_id)?;
        self.pq_address_directory.get(idx)
    }

    fn apply_register_pq_address(
        &mut self,
        tx: &VeyTx,
        verify_crypto: bool,
    ) -> Result<(), LedgerError> {
        let VeyTx::RegisterPqAddress {
            from_pubkey,
            nonce,
            owner_pk,
            kem_pubkey,
            fee_motes,
            signature,
        } = tx
        else {
            return Err(LedgerError::InvalidTransparentSignature);
        };
        if *fee_motes < PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES {
            return Err(LedgerError::FeeBelowBaseFee {
                paid_motes: *fee_motes,
                required_base_fee_motes: PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES,
            });
        }
        let from_id = from_pubkey.account_id();
        if !is_pq_id(&from_id) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        validate_pq_owner_pk(owner_pk)?;
        let kem_bytes = kem_pubkey.to_byte_array();
        if HybridKemPublicKey::from_bytes(&kem_bytes).is_err() {
            return Err(LedgerError::InvalidPqAddressBundle);
        }
        let address_id = compute_pq_shielded_address_id(&owner_pk_to_bytes(owner_pk), &kem_bytes);
        if self.pq_address_index.contains_key(&address_id) {
            return Err(LedgerError::DuplicatePqAddress);
        }
        if self.pq_address_directory.len() >= MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
            return Err(LedgerError::PqAddressDirectoryFull);
        }
        if verify_crypto {
            let binding = tx
                .binding_digest()
                .ok_or(LedgerError::InvalidTransparentSignature)?;
            if !from_pubkey.verify(MLDSA65_REGISTER_PQ_ADDR_DOMAIN, &binding, signature) {
                return Err(LedgerError::InvalidTransparentSignature);
            }
        }
        let sender = self
            .transparent_accounts
            .get(&from_id)
            .copied()
            .unwrap_or_default();
        if sender.nonce != *nonce {
            return Err(LedgerError::InvalidTransparentNonce {
                expected: sender.nonce,
                got: *nonce,
            });
        }
        let remaining_sender = sender
            .balance_motes
            .checked_sub(*fee_motes)
            .ok_or(LedgerError::InsufficientTransparentBalance)?;
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let (new_burned_fees, new_tips) = self.next_fee_totals(*fee_motes)?;

        let index = self.pq_address_directory.len();
        self.burned_fees_motes = new_burned_fees;
        self.validator_tips_motes = new_tips;
        self.transparent_accounts.insert(
            from_id,
            TransparentAccount {
                balance_motes: remaining_sender,
                nonce: next_nonce,
            },
        );
        self.pq_address_directory.push(PqAddressRecord {
            index,
            address_id,
            owner_pk: *owner_pk,
            kem_pubkey: (**kem_pubkey).clone(),
        });
        self.pq_address_index.insert(address_id, index);
        Ok(())
    }
}

fn validate_snapshot_monetary(
    genesis: &GenesisAllocation,
    restitution: &RestitutionVault,
    fee_market: &FeeMarketState,
) -> Result<(), LedgerError> {
    if genesis.total_motes == 0 {
        return Err(LedgerError::CorruptSnapshot("zero genesis supply"));
    }
    fee_market.validate()?;
    let genesis_sum = genesis
        .victim_vault_motes
        .checked_add(genesis.post_mainnet_bootstrap_motes)
        .and_then(|v| v.checked_add(genesis.dev_stream_motes))
        .and_then(|v| v.checked_add(genesis.ecosystem_infra_motes))
        .and_then(|v| v.checked_add(genesis.ops_gas_float_motes))
        .and_then(|v| v.checked_add(genesis.security_audit_vault_motes))
        .ok_or(LedgerError::CorruptSnapshot("genesis allocation overflow"))?;
    if genesis_sum != genesis.total_motes {
        return Err(LedgerError::CorruptSnapshot(
            "genesis allocation does not conserve total_motes",
        ));
    }

    let vault_sum = restitution
        .claimed_motes
        .checked_add(restitution.remaining_motes)
        .and_then(|v| v.checked_add(restitution.burned_motes))
        .ok_or(LedgerError::CorruptSnapshot("restitution vault overflow"))?;
    if vault_sum != genesis.victim_vault_motes {
        return Err(LedgerError::CorruptSnapshot(
            "restitution vault does not conserve victim allocation",
        ));
    }
    if restitution.closed && restitution.remaining_motes != 0 {
        return Err(LedgerError::CorruptSnapshot(
            "closed restitution vault still has remaining_motes",
        ));
    }
    if restitution.claimed_motes > 0 && restitution.claimed_leaves.is_empty() {
        return Err(LedgerError::CorruptSnapshot(
            "restitution claimed_motes > 0 with empty claimed_leaves",
        ));
    }
    if restitution.claimed_motes == 0 && !restitution.claimed_leaves.is_empty() {
        return Err(LedgerError::CorruptSnapshot(
            "restitution claimed_leaves non-empty while claimed_motes == 0",
        ));
    }
    if !restitution.vesting_claims.is_empty() {
        if restitution.vesting_claims.len() != restitution.claimed_leaves.len() {
            return Err(LedgerError::CorruptSnapshot(
                "restitution vesting_claims count mismatch against claimed_leaves",
            ));
        }
        let mut vested_total = 0u64;
        for (leaf, vc) in &restitution.vesting_claims {
            if *leaf != vc.leaf || !restitution.claimed_leaves.contains(leaf) {
                return Err(LedgerError::CorruptSnapshot(
                    "restitution vesting claim leaf mismatch",
                ));
            }
            if vc.total_motes == 0 || vc.claim_day >= CLAIM_WINDOW_DAYS {
                return Err(LedgerError::CorruptSnapshot(
                    "restitution vesting claim has zero amount or out-of-window claim_day",
                ));
            }
            let expected_immediate = ((u128::from(vc.total_motes)
                * u128::from(RESTITUTION_IMMEDIATE_BPS))
                / u128::from(BPS_DENOMINATOR)) as u64;
            if vc.immediate_liquid_motes != expected_immediate
                || vc.immediate_liquid_motes.checked_add(vc.vesting_motes) != Some(vc.total_motes)
            {
                return Err(LedgerError::CorruptSnapshot(
                    "restitution vesting split mismatches 10%/90% schedule",
                ));
            }
            vested_total =
                vested_total
                    .checked_add(vc.total_motes)
                    .ok_or(LedgerError::CorruptSnapshot(
                        "restitution vesting sum overflow",
                    ))?;
        }
        if vested_total != restitution.claimed_motes {
            return Err(LedgerError::CorruptSnapshot(
                "restitution vesting sum mismatch against claimed_motes",
            ));
        }
    }
    Ok(())
}

fn rebuild_transparent_accounts(
    entries: Vec<([u8; 32], TransparentAccount)>,
) -> Result<(BTreeMap<[u8; 32], TransparentAccount>, u128), LedgerError> {
    let mut transparent_accounts = BTreeMap::new();
    let mut transparent_acct_total = 0u128;
    for (pk, acct) in entries {
        if !is_valid_account_or_validator_id(&pk) {
            return Err(LedgerError::CorruptSnapshot(
                "invalid or identity pubkey in transparent_accounts",
            ));
        }
        if transparent_accounts.insert(pk, acct).is_some() {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate pubkey in transparent_accounts",
            ));
        }
        transparent_acct_total += u128::from(acct.balance_motes);
    }
    Ok((transparent_accounts, transparent_acct_total))
}

fn validate_snapshot_pools(
    snap: &LedgerSnapshot,
    transparent_acct_total: u128,
    active_user_bonded_motes: u128,
    active_eco_bonded_motes: u128,
    slashed_bond_motes: u128,
) -> Result<(), LedgerError> {
    if snap.validator_rewards_pool_motes < snap.total_minted_rewards_motes {
        return Err(LedgerError::CorruptSnapshot(
            "validator_rewards_pool_motes cannot be less than total_minted_rewards_motes",
        ));
    }
    let max_minted_for_epochs: u128 = snap
        .settled_reward_epochs
        .iter()
        .map(|&ep| u128::from(EpochEmissionSchedule::epoch_emission_motes(ep)))
        .sum();
    if u128::from(snap.total_minted_rewards_motes) > max_minted_for_epochs {
        return Err(LedgerError::CorruptSnapshot(
            "total_minted_rewards_motes exceeds settled epoch emission schedule ceiling",
        ));
    }
    if snap.pq_committed_outputs.is_empty() && snap.pq_shielded_pool_motes > 0 {
        return Err(LedgerError::CorruptSnapshot(
            "pq_shielded_pool_motes is non-zero with empty pq_committed_outputs",
        ));
    }
    let tracked_vylt = u128::from(snap.transparent_pool_motes)
        + transparent_acct_total
        + u128::from(snap.shielded_pool_motes)
        + u128::from(snap.pq_shielded_pool_motes)
        + u128::from(snap.burned_fees_motes)
        + u128::from(snap.validator_tips_motes)
        + u128::from(snap.validator_rewards_pool_motes)
        + active_user_bonded_motes
        + active_eco_bonded_motes
        + slashed_bond_motes
        + u128::from(snap.ecosystem_infra_remaining_motes);
    let min_vylt = u128::from(snap.genesis.ops_gas_float_motes);
    if tracked_vylt < min_vylt {
        return Err(LedgerError::CorruptSnapshot(
            "tracked native pools below genesis ops_gas_float_motes",
        ));
    }
    let non_restitution_genesis = snap
        .genesis
        .total_motes
        .checked_sub(snap.genesis.victim_vault_motes)
        .ok_or(LedgerError::CorruptSnapshot(
            "genesis victim_vault_motes exceeds total_motes",
        ))?;
    let max_vylt = u128::from(non_restitution_genesis)
        + u128::from(snap.restitution.claimed_motes)
        + u128::from(snap.total_minted_rewards_motes);
    if tracked_vylt > max_vylt {
        return Err(LedgerError::CorruptSnapshot(
            "tracked native pools exceed non-restitution genesis plus restitution and minted rewards",
        ));
    }
    Ok(())
}

type RebuiltValidatorBonds = (
    BTreeMap<[u8; 32], ValidatorBondRecord>,
    u128,
    u128,
    u128,
    u128,
    HashSet<[u8; 32]>,
    BTreeMap<[u8; 32], bool>,
);

struct SlashValidation {
    stake_idx: usize,
    validator_id: Option<[u8; 32]>,
    next_slashed: u64,
    next_burned: u64,
    next_bounty: u64,
}

fn validate_snapshot_bonds(
    bonds: &[ValidatorBondRecord],
) -> Result<RebuiltValidatorBonds, LedgerError> {
    let mut map = BTreeMap::new();
    let mut burn_map = BTreeMap::new();
    let mut vrf_keys = HashSet::new();
    let mut slashed_burns = HashSet::new();
    let mut active_user_bonded = 0u128;
    let mut active_eco_bonded = 0u128;
    let mut slashed_eco_bonded = 0u128;
    let mut slashed_total = 0u128;

    for bond in bonds {
        if !is_valid_account_or_validator_id(&bond.validator_id)
            || !is_valid_account_or_validator_id(&bond.burn_commitment)
        {
            return Err(LedgerError::CorruptSnapshot(
                "validator bond has invalid or identity key",
            ));
        }
        if bond.vrf_pubkey != [0u8; 32] {
            if !is_valid_non_identity_point(&bond.vrf_pubkey) {
                return Err(LedgerError::CorruptSnapshot(
                    "validator bond has invalid or identity vrf_pubkey",
                ));
            }
            if !vrf_keys.insert(bond.vrf_pubkey) {
                return Err(LedgerError::CorruptSnapshot(
                    "duplicate vrf_pubkey in validator_bonds",
                ));
            }
        }
        if map.insert(bond.validator_id, bond.clone()).is_some() {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate validator_id in validator_bonds",
            ));
        }
        if burn_map
            .insert(bond.burn_commitment, bond.slashed)
            .is_some()
        {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate burn_commitment in validator_bonds",
            ));
        }
        let self_total = bond
            .total_self_bond_motes()
            .map_err(|_| LedgerError::CorruptSnapshot("validator self-bond overflow"))?;
        if self_total < MIN_VALIDATOR_SELF_BOND_MOTES {
            return Err(LedgerError::CorruptSnapshot(
                "validator bond self-bond below minimum",
            ));
        }
        let max_del = bond
            .max_delegation_motes()
            .map_err(|_| LedgerError::CorruptSnapshot("validator max delegation overflow"))?;
        if bond.delegated_motes > max_del {
            return Err(LedgerError::CorruptSnapshot(
                "validator delegated_motes exceeds delegation cap",
            ));
        }
        if bond.vested_ecosystem_motes > bond.ecosystem_grant_bond_motes {
            return Err(LedgerError::CorruptSnapshot(
                "vested_ecosystem_motes exceeds ecosystem_grant_bond_motes",
            ));
        }
        if bond.ecosystem_live_epochs > ECOSYSTEM_GRANT_VESTING_EPOCHS {
            return Err(LedgerError::CorruptSnapshot(
                "ecosystem_live_epochs exceeds vesting window",
            ));
        }
        if bond.ecosystem_grant_bond_motes == 0 && bond.ecosystem_live_epochs > 0 {
            return Err(LedgerError::CorruptSnapshot(
                "ecosystem_live_epochs non-zero without ecosystem grant",
            ));
        }
        let expected_vested = ((u128::from(bond.ecosystem_grant_bond_motes)
            * u128::from(bond.ecosystem_live_epochs))
            / u128::from(ECOSYSTEM_GRANT_VESTING_EPOCHS)) as u64;
        if bond.vested_ecosystem_motes != expected_vested {
            return Err(LedgerError::CorruptSnapshot(
                "vested_ecosystem_motes mismatches ecosystem vesting schedule",
            ));
        }
        let mut del_sum = 0u64;
        let mut prev_del: Option<[u8; 32]> = None;
        for (delegator_id, amt) in &bond.delegations {
            if !is_valid_account_or_validator_id(delegator_id) || *amt == 0 {
                return Err(LedgerError::CorruptSnapshot(
                    "invalid delegator address or zero delegation in bond",
                ));
            }
            if let Some(p) = prev_del {
                if *delegator_id <= p {
                    return Err(LedgerError::CorruptSnapshot(
                        "validator delegations must be strictly sorted and unique",
                    ));
                }
            }
            prev_del = Some(*delegator_id);
            del_sum = del_sum
                .checked_add(*amt)
                .ok_or(LedgerError::CorruptSnapshot("delegation sum overflow"))?;
        }
        if del_sum != bond.delegated_motes {
            return Err(LedgerError::CorruptSnapshot(
                "delegated_motes mismatch against delegations entries",
            ));
        }
        let bond_total = bond
            .total_bond_motes()
            .map_err(|_| LedgerError::CorruptSnapshot("validator total bond overflow"))?;
        if bond.slashed {
            slashed_burns.insert(bond.burn_commitment);
            slashed_eco_bonded += u128::from(bond.ecosystem_grant_bond_motes);
            slashed_total += u128::from(bond_total);
        } else {
            active_user_bonded +=
                u128::from(bond.self_bond_motes) + u128::from(bond.delegated_motes);
            active_eco_bonded += u128::from(bond.ecosystem_grant_bond_motes);
        }
    }

    Ok((
        map,
        active_user_bonded,
        active_eco_bonded,
        slashed_eco_bonded,
        slashed_total,
        slashed_burns,
        burn_map,
    ))
}

fn validate_snapshot_pool_freeze(
    pf: &PoolFreezeState,
    spent_nullifiers: &HashSet<[u8; 32]>,
    shielded_pool_motes: u64,
    max_total_supply_motes: u128,
) -> Result<(), LedgerError> {
    let mut sum = 0u64;
    let mut prev: Option<[u8; 32]> = None;
    let mut keys = HashSet::with_capacity(pf.recovery_commitments.len());
    for (cm, amt) in &pf.recovery_commitments {
        if *cm == [0u8; 32] || *amt == 0 {
            return Err(LedgerError::CorruptSnapshot(
                "invalid zero PQ recovery commitment or amount",
            ));
        }
        if let Some(p) = prev {
            if *cm <= p {
                return Err(LedgerError::CorruptSnapshot(
                    "PQ recovery commitments must be strictly sorted and unique",
                ));
            }
        }
        prev = Some(*cm);
        keys.insert(*cm);
        sum = sum.checked_add(*amt).ok_or(LedgerError::CorruptSnapshot(
            "PQ recovery commitment sum overflow",
        ))?;
    }
    if pf.recovery_nullifier_bindings.len() != pf.recovery_commitments.len() {
        return Err(LedgerError::CorruptSnapshot(
            "PQ recovery nullifier bindings count mismatch against recovery_commitments",
        ));
    }
    let mut prev_nf: Option<[u8; 32]> = None;
    let mut bound_cms = HashSet::with_capacity(pf.recovery_nullifier_bindings.len());
    for (nf, cm) in &pf.recovery_nullifier_bindings {
        if !is_valid_non_identity_point(nf) || !keys.contains(cm) {
            return Err(LedgerError::CorruptSnapshot(
                "invalid or unknown PQ recovery nullifier binding",
            ));
        }
        if spent_nullifiers.contains(nf) {
            return Err(LedgerError::CorruptSnapshot(
                "active PQ recovery commitment bound to an already-spent nullifier",
            ));
        }
        if let Some(p) = prev_nf {
            if *nf <= p {
                return Err(LedgerError::CorruptSnapshot(
                    "PQ recovery nullifier bindings must be strictly sorted and unique",
                ));
            }
        }
        if !bound_cms.insert(*cm) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate recovery commitment in nullifier bindings",
            ));
        }
        prev_nf = Some(*nf);
    }
    if sum != pf.total_committed_recovery_motes {
        return Err(LedgerError::CorruptSnapshot(
            "total_committed_recovery_motes mismatch against recovery_commitments",
        ));
    }
    if u128::from(pf.total_committed_recovery_motes) > max_total_supply_motes {
        return Err(LedgerError::CorruptSnapshot(
            "total_committed_recovery_motes exceeds total supply",
        ));
    }
    let mut spent_sum = 0u64;
    for spent in &pf.spent_recovery_commitments {
        if *spent == [0u8; 32] || !keys.contains(spent) {
            return Err(LedgerError::CorruptSnapshot(
                "spent PQ recovery commitment missing from registered commitments",
            ));
        }
        let amt = pf
            .commitment_amount(spent)
            .ok_or(LedgerError::CorruptSnapshot(
                "spent PQ recovery commitment missing from registered commitments",
            ))?;
        spent_sum = spent_sum
            .checked_add(amt)
            .ok_or(LedgerError::CorruptSnapshot(
                "spent PQ recovery commitment sum overflow",
            ))?;
    }
    let unspent_committed = pf
        .total_committed_recovery_motes
        .checked_sub(spent_sum)
        .ok_or(LedgerError::CorruptSnapshot(
            "spent PQ recovery commitments exceed total committed",
        ))?;
    if pf.frozen {
        if pf.frozen_epoch.is_none() {
            return Err(LedgerError::CorruptSnapshot(
                "frozen pool missing frozen_epoch",
            ));
        }
        if unspent_committed > pf.frozen_pool_cap_motes
            || pf.frozen_pool_cap_motes > shielded_pool_motes
        {
            return Err(LedgerError::CorruptSnapshot(
                "frozen pool cap or unspent recovery commitments exceed shielded_pool_motes",
            ));
        }
    } else if pf.frozen_epoch.is_some()
        || pf.frozen_pool_cap_motes != 0
        || !pf.spent_recovery_commitments.is_empty()
        || pf.total_committed_recovery_motes > shielded_pool_motes
    {
        return Err(LedgerError::CorruptSnapshot(
            "unfrozen pool has invalid freeze state or commitments exceeding shielded_pool_motes",
        ));
    }
    Ok(())
}

type RebuiltAccumulators = (
    MerkleAccumulator,
    Poseidon2Accumulator,
    HashSet<[u8; 32]>,
    HashSet<[u8; 32]>,
    HashSet<[u8; 32]>,
    VecDeque<[u8; 32]>,
    HashMap<[u8; 32], usize>,
);

fn rebuild_snapshot_accumulators(
    committed_outputs: &[IndexedOutput],
    valid_roots_raw: Vec<[u8; 32]>,
) -> Result<RebuiltAccumulators, LedgerError> {
    let mut accumulator = MerkleAccumulator::default();
    let mut poseidon2_accumulator = Poseidon2Accumulator::default();
    let mut committed_commitments = HashSet::with_capacity(committed_outputs.len());
    let mut committed_output_pubkeys = HashSet::with_capacity(committed_outputs.len());
    let mut produced_roots = HashMap::with_capacity(committed_outputs.len().saturating_add(1));
    produced_roots.insert(accumulator.root(), 0usize);

    for (expected_idx, indexed) in committed_outputs.iter().enumerate() {
        if indexed.leaf_index != expected_idx {
            return Err(LedgerError::CorruptSnapshot(
                "non-contiguous committed output index",
            ));
        }
        if !committed_commitments.insert(indexed.output.commitment_hash)
            || !committed_output_pubkeys.insert(indexed.output.stealth.output_pubkey)
        {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate note commitment or output_pubkey in snapshot",
            ));
        }
        indexed.output.verify_integrity_without_range()?;
        accumulator.append(indexed.output.commitment_hash);
        poseidon2_accumulator.append(indexed.output.commitment_hash);
        produced_roots.insert(accumulator.root(), expected_idx + 1);
    }

    if !committed_outputs.is_empty() {
        let range_items: Vec<(AssetId, ValueCommitment, &RangeProof64)> = committed_outputs
            .iter()
            .map(|item| {
                (
                    item.output.asset_id,
                    item.output.value_commit,
                    &item.output.range_proof,
                )
            })
            .collect();
        let all_valid = if range_items.len() < 4 {
            RangeProof64::verify_batch(&range_items)
        } else {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(range_items.len() / 2)
                .clamp(1, 32);
            let chunk_size = range_items.len().div_ceil(workers);
            let mut ok = true;
            std::thread::scope(|scope| {
                let handles: Vec<_> = range_items
                    .chunks(chunk_size)
                    .map(|chunk| scope.spawn(move || RangeProof64::verify_batch(chunk)))
                    .collect();
                for h in handles {
                    if !h.join().unwrap_or(false) {
                        ok = false;
                    }
                }
            });
            ok
        };
        if !all_valid {
            return Err(LedgerError::InvalidRangeProof);
        }
    }

    if valid_roots_raw.len() > MAX_VALID_ROOTS
        || valid_roots_raw.len() > committed_outputs.len().saturating_add(1)
    {
        return Err(LedgerError::CorruptSnapshot(
            "valid_roots count exceeds committed note history or window limit",
        ));
    }
    let mut valid_roots = HashSet::with_capacity(valid_roots_raw.len());
    let mut valid_roots_order = VecDeque::with_capacity(valid_roots_raw.len());
    let mut valid_root_output_counts = HashMap::with_capacity(valid_roots_raw.len());
    let mut prev_output_count: Option<usize> = None;
    for root in valid_roots_raw {
        let Some(&output_count) = produced_roots.get(&root) else {
            return Err(LedgerError::CorruptSnapshot(
                "valid_roots contains root not produced by committed_outputs",
            ));
        };
        if let Some(prev) = prev_output_count {
            if output_count <= prev {
                return Err(LedgerError::CorruptSnapshot(
                    "valid_roots must be strictly ordered by note output count",
                ));
            }
        }
        prev_output_count = Some(output_count);
        if !valid_roots.insert(root) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate entry in valid_roots",
            ));
        }
        valid_roots_order.push_back(root);
        valid_root_output_counts.insert(root, output_count);
    }
    let tip_root = accumulator.root();
    if !valid_roots.contains(&tip_root) || valid_roots_order.back() != Some(&tip_root) {
        return Err(LedgerError::CorruptSnapshot(
            "rebuilt accumulator root absent from valid_roots tail",
        ));
    }

    Ok((
        accumulator,
        poseidon2_accumulator,
        committed_commitments,
        committed_output_pubkeys,
        valid_roots,
        valid_roots_order,
        valid_root_output_counts,
    ))
}

type RebuiltPqAccumulators = (
    FcmpTree,
    HashSet<FcmpDigest>,
    HashSet<FcmpDigest>,
    VecDeque<FcmpDigest>,
    HashSet<FcmpDigest>,
);

fn rebuild_snapshot_pq_accumulators(
    pq_committed_outputs: &[IndexedPqOutput],
    valid_fcmp_roots_raw: Vec<FcmpDigest>,
    spent_pq_nullifiers_raw: Vec<FcmpDigest>,
) -> Result<RebuiltPqAccumulators, LedgerError> {
    let mut tree = FcmpTree::default();
    let mut committed_commitments = HashSet::with_capacity(pq_committed_outputs.len());
    let mut produced_roots = HashMap::with_capacity(pq_committed_outputs.len().saturating_add(1));
    produced_roots.insert(tree.root(), 0usize);

    for (expected_idx, indexed) in pq_committed_outputs.iter().enumerate() {
        if indexed.leaf_index != expected_idx {
            return Err(LedgerError::CorruptSnapshot(
                "non-contiguous PQ committed output index",
            ));
        }
        indexed.output.verify_integrity()?;
        if !committed_commitments.insert(indexed.output.note_commitment) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate PQ note commitment in snapshot",
            ));
        }
        tree.append(indexed.output.note_commitment)
            .map_err(|_| LedgerError::CorruptSnapshot("FCMP tree capacity exceeded"))?;
        produced_roots.insert(tree.root(), expected_idx + 1);
    }

    if spent_pq_nullifiers_raw.len() > pq_committed_outputs.len() {
        return Err(LedgerError::CorruptSnapshot(
            "spent_pq_nullifiers count exceeds pq_committed_outputs",
        ));
    }
    let mut spent_pq_nullifiers = HashSet::with_capacity(spent_pq_nullifiers_raw.len());
    for nf in spent_pq_nullifiers_raw {
        if nf.iter().any(|&v| v >= GOLDILOCKS_MODULUS) {
            return Err(LedgerError::CorruptSnapshot(
                "non-canonical Goldilocks limb in spent_pq_nullifiers",
            ));
        }
        if !spent_pq_nullifiers.insert(nf) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate nullifier in spent_pq_nullifiers",
            ));
        }
    }

    let tip_root = tree.root();
    if pq_committed_outputs.is_empty() && valid_fcmp_roots_raw.is_empty() {
        let mut valid_fcmp_roots = HashSet::new();
        valid_fcmp_roots.insert(tip_root);
        let mut valid_fcmp_roots_order = VecDeque::new();
        valid_fcmp_roots_order.push_back(tip_root);
        return Ok((
            tree,
            committed_commitments,
            valid_fcmp_roots,
            valid_fcmp_roots_order,
            spent_pq_nullifiers,
        ));
    }

    if valid_fcmp_roots_raw.len() > MAX_VALID_ROOTS
        || valid_fcmp_roots_raw.len() > pq_committed_outputs.len().saturating_add(1)
    {
        return Err(LedgerError::CorruptSnapshot(
            "valid_fcmp_roots count exceeds PQ note history or window limit",
        ));
    }
    let mut valid_fcmp_roots = HashSet::with_capacity(valid_fcmp_roots_raw.len());
    let mut valid_fcmp_roots_order = VecDeque::with_capacity(valid_fcmp_roots_raw.len());
    let mut prev_output_count: Option<usize> = None;
    for root in valid_fcmp_roots_raw {
        let Some(&output_count) = produced_roots.get(&root) else {
            return Err(LedgerError::CorruptSnapshot(
                "valid_fcmp_roots contains root not produced by pq_committed_outputs",
            ));
        };
        if let Some(prev) = prev_output_count {
            if output_count <= prev {
                return Err(LedgerError::CorruptSnapshot(
                    "valid_fcmp_roots must be strictly ordered by PQ note output count",
                ));
            }
        }
        prev_output_count = Some(output_count);
        if !valid_fcmp_roots.insert(root) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate entry in valid_fcmp_roots",
            ));
        }
        valid_fcmp_roots_order.push_back(root);
    }
    if !valid_fcmp_roots.contains(&tip_root) || valid_fcmp_roots_order.back() != Some(&tip_root) {
        return Err(LedgerError::CorruptSnapshot(
            "rebuilt FCMP root absent from valid_fcmp_roots tail",
        ));
    }

    Ok((
        tree,
        committed_commitments,
        valid_fcmp_roots,
        valid_fcmp_roots_order,
        spent_pq_nullifiers,
    ))
}

fn validate_snapshot_asset_pools(
    pools: Vec<(AssetId, u64)>,
) -> Result<BTreeMap<AssetId, u64>, LedgerError> {
    let mut shielded_asset_pools = BTreeMap::new();
    for (asset_id, amount) in pools {
        if asset_id == AssetId::NATIVE_VYLT {
            return Err(LedgerError::CorruptSnapshot(
                "native VYLT belongs in shielded_pool_motes",
            ));
        }
        if shielded_asset_pools.insert(asset_id, amount).is_some() {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate asset_id in shielded_asset_pools",
            ));
        }
    }
    Ok(shielded_asset_pools)
}

#[allow(clippy::too_many_arguments)]
fn validate_snapshot_stakes(
    stakes: &[ConfidentialStake],
    total_slashed_motes: u64,
    slash_burned_motes: u64,
    slash_bounty_motes: u64,
    bond_burns: &BTreeMap<[u8; 32], bool>,
    slashed_bond_burns: &HashSet<[u8; 32]>,
    slashed_bond_motes: u128,
    retired_burn_commitments: &BTreeSet<[u8; 32]>,
) -> Result<(), LedgerError> {
    let mut seen_stakes = HashSet::new();
    let mut burn_slash_status: BTreeMap<[u8; 32], bool> = BTreeMap::new();
    let mut unbonded_slashed_bounds: BTreeMap<[u8; 32], (u64, u64)> = BTreeMap::new();
    for &retired in retired_burn_commitments {
        if !is_valid_account_or_validator_id(&retired) {
            return Err(LedgerError::CorruptSnapshot(
                "retired_burn_commitments contains invalid point",
            ));
        }
        if bond_burns.contains_key(&retired) {
            return Err(LedgerError::CorruptSnapshot(
                "retired burn_commitment still has active validator bond",
            ));
        }
    }
    for stake in stakes {
        if stake.epoch_rounds == 0 || stake.staked_motes == 0 {
            return Err(LedgerError::CorruptSnapshot(
                "stake entry has zero epoch_rounds or zero staked_motes",
            ));
        }
        if !is_valid_account_or_validator_id(&stake.burn_commitment) {
            return Err(LedgerError::CorruptSnapshot(
                "stake entry has invalid or identity burn_commitment",
            ));
        }
        if stake.retired != retired_burn_commitments.contains(&stake.burn_commitment) {
            return Err(LedgerError::CorruptSnapshot(
                "stake retired flag inconsistent with retired_burn_commitments",
            ));
        }
        if stake.retired && stake.slashed {
            return Err(LedgerError::CorruptSnapshot(
                "stake entry cannot be both retired and slashed",
            ));
        }
        if !seen_stakes.insert((stake.epoch, stake.burn_commitment)) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate validator stake entry for epoch",
            ));
        }
        if let Some(&prev_slashed) = burn_slash_status.get(&stake.burn_commitment) {
            if prev_slashed != stake.slashed {
                return Err(LedgerError::CorruptSnapshot(
                    "inconsistent slashed status across epochs for same burn_commitment",
                ));
            }
        } else {
            burn_slash_status.insert(stake.burn_commitment, stake.slashed);
        }
        if let Some(&bond_slashed) = bond_burns.get(&stake.burn_commitment) {
            if bond_slashed != stake.slashed {
                return Err(LedgerError::CorruptSnapshot(
                    "stake slashed status conflicts with validator bond",
                ));
            }
        }
        if stake.slashed
            && !bond_burns.contains_key(&stake.burn_commitment)
            && !slashed_bond_burns.contains(&stake.burn_commitment)
        {
            unbonded_slashed_bounds
                .entry(stake.burn_commitment)
                .and_modify(|(min_m, max_m)| {
                    *min_m = (*min_m).min(stake.staked_motes);
                    *max_m = (*max_m).max(stake.staked_motes);
                })
                .or_insert((stake.staked_motes, stake.staked_motes));
        }
    }
    let mut min_slashed_sum = slashed_bond_motes;
    let mut max_slashed_sum = slashed_bond_motes;
    for (min_m, max_m) in unbonded_slashed_bounds.into_values() {
        min_slashed_sum = min_slashed_sum
            .checked_add(u128::from(min_m))
            .ok_or(LedgerError::CorruptSnapshot("slashed stake sum overflow"))?;
        max_slashed_sum = max_slashed_sum
            .checked_add(u128::from(max_m))
            .ok_or(LedgerError::CorruptSnapshot("slashed stake sum overflow"))?;
    }
    let total_slashed = u128::from(total_slashed_motes);
    if total_slashed < min_slashed_sum || total_slashed > max_slashed_sum {
        return Err(LedgerError::CorruptSnapshot(
            "total_slashed_motes mismatch against slashed stakes",
        ));
    }
    if slash_burned_motes.checked_add(slash_bounty_motes) != Some(total_slashed_motes) {
        return Err(LedgerError::CorruptSnapshot(
            "slash_burned_motes + slash_bounty_motes mismatch against total_slashed_motes",
        ));
    }
    let max_bounty = ((u128::from(total_slashed_motes) * u128::from(SLASH_BOUNTY_BPS))
        / u128::from(BPS_DENOMINATOR)) as u64;
    if slash_bounty_motes > max_bounty {
        return Err(LedgerError::CorruptSnapshot(
            "slash_bounty_motes exceeds SLASH_BOUNTY_BPS protocol cap",
        ));
    }
    Ok(())
}

fn validate_snapshot_rewards(
    entries: Vec<([u8; 32], u64)>,
    validator_rewards_pool_motes: u64,
) -> Result<BTreeMap<[u8; 32], u64>, LedgerError> {
    let mut validator_rewards_motes = BTreeMap::new();
    let mut reward_sum = 0u64;
    for (pk, amt) in entries {
        if validator_rewards_motes.insert(pk, amt).is_some() {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate validator entry in validator_rewards_motes",
            ));
        }
        reward_sum = reward_sum
            .checked_add(amt)
            .ok_or(LedgerError::CorruptSnapshot(
                "validator reward sum overflow",
            ))?;
    }
    if reward_sum != validator_rewards_pool_motes {
        return Err(LedgerError::CorruptSnapshot(
            "validator_rewards_motes sum mismatch against validator_rewards_pool_motes",
        ));
    }
    Ok(validator_rewards_motes)
}

fn validate_settled_epochs(epochs: Vec<u64>) -> Result<BTreeSet<u64>, LedgerError> {
    let mut settled_reward_epochs = BTreeSet::new();
    for ep in epochs {
        if !settled_reward_epochs.insert(ep) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate settled epoch entry",
            ));
        }
    }
    Ok(settled_reward_epochs)
}
