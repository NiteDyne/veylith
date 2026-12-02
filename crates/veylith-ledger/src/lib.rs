//! Veylith ledger accounting, Multi-Asset Shielded Pool (MASP),
//! genesis vault split, encrypted memos, mixed turnstile enforcement, and blind slashing.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use veylith_crypto::poseidon2::Poseidon2Accumulator;
use veylith_crypto::{
    extract_burn_secret, is_valid_non_identity_point, verify_mixed_pedersen_balance,
    verify_transparent_sig, AssetId, MerkleAccumulator, RangeProof64, RingBatchItem, RingMember,
    RingSpendProof, ValueCommitment,
};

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
/// Annual validator emission schedule in whole VYLT (Years 1-4 + permanent Year 5+ flat tail).
pub const YEAR_1_EMISSION_VYLT: u64 = 4_000_000;
pub const YEAR_2_EMISSION_VYLT: u64 = 3_000_000;
pub const YEAR_3_EMISSION_VYLT: u64 = 2_250_000;
pub const YEAR_4_EMISSION_VYLT: u64 = 1_500_000;
pub const TAIL_EMISSION_VYLT: u64 = 1_000_000;
/// Equivocation slash split: `10%` whistleblower/finder bounty, `90%` permanently burned.
pub const SLASH_BOUNTY_BPS: u64 = 1_000;
pub const SLASH_BURN_BPS: u64 = 9_000;
/// Victim restitution unlock schedule: `10%` liquid at claim + `90%` linear over `720` days (24 months).
pub const RESTITUTION_IMMEDIATE_BPS: u64 = 1_000;
pub const RESTITUTION_VESTING_DAYS: u64 = 720;
/// EIP-1559 dynamic base-fee floor (`0.00001 VYLT`) and batch utilization target (`50%` of `256` tx).
pub const DEFAULT_MIN_BASE_FEE_MOTES: u64 = 10_000;
pub const DEFAULT_TARGET_BATCH_TXS: usize = 128;
/// Maximum dynamic base fee aligned with `veylith-prover` `FEE_VALUE_BITS = 40`.
pub const MAX_BASE_FEE_MOTES: u64 = (1u64 << 40) - 1;
/// Maximum recent accumulator roots retained in the sliding anchor window.
pub const MAX_VALID_ROOTS: usize = 512;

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
    pub spent_nullifiers: HashSet<[u8; 32]>,
    committed_commitments: HashSet<[u8; 32]>,
    committed_output_pubkeys: HashSet<[u8; 32]>,
    pub transparent_pool_motes: u64,
    pub transparent_accounts: BTreeMap<[u8; 32], TransparentAccount>,
    pub shielded_pool_motes: u64,
    pub burned_fees_motes: u64,
    pub shielded_asset_pools: BTreeMap<AssetId, u64>,
    pub stakes: Vec<ConfidentialStake>,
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
            spent_nullifiers: HashSet::new(),
            committed_commitments: HashSet::new(),
            committed_output_pubkeys: HashSet::new(),
            stakes: Vec::new(),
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
        if !is_valid_non_identity_point(&pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        if !self.committed_outputs.is_empty()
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

    /// Returns `valid_roots` in exact chronological FIFO insertion order.
    pub fn valid_roots_ordered(&self) -> Vec<[u8; 32]> {
        self.valid_roots_order.iter().copied().collect()
    }

    fn record_valid_root(&mut self, root: [u8; 32]) {
        if self.valid_roots.insert(root) {
            self.valid_roots_order.push_back(root);
            while self.valid_roots_order.len() > MAX_VALID_ROOTS {
                if let Some(evicted) = self.valid_roots_order.pop_front() {
                    self.valid_roots.remove(&evicted);
                }
            }
        }
    }

    /// Exports a deterministic `LedgerSnapshot` (chronological roots, sorted nullifiers, and asset map).
    pub fn to_snapshot(&self) -> LedgerSnapshot {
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
        }
    }

    /// Reconstructs and verifies `LedgerState` from a persisted `LedgerSnapshot`.
    pub fn from_snapshot(snap: LedgerSnapshot) -> Result<Self, LedgerError> {
        validate_snapshot_monetary(&snap.genesis, &snap.restitution, &snap.fee_market)?;
        let transparent_acct_total = snap
            .transparent_accounts
            .iter()
            .fold(0u128, |acc, (_, acct)| acc + u128::from(acct.balance_motes));
        validate_snapshot_pools(&snap, transparent_acct_total)?;
        let (transparent_accounts, _) = rebuild_transparent_accounts(snap.transparent_accounts)?;

        let (
            accumulator,
            poseidon2_accumulator,
            committed_commitments,
            committed_output_pubkeys,
            valid_roots,
            valid_roots_order,
        ) = rebuild_snapshot_accumulators(&snap.committed_outputs, snap.valid_roots)?;

        let spent_nullifiers: HashSet<[u8; 32]> = snap.spent_nullifiers.into_iter().collect();
        let shielded_asset_pools = validate_snapshot_asset_pools(snap.shielded_asset_pools)?;
        validate_snapshot_stakes(
            &snap.stakes,
            snap.total_slashed_motes,
            snap.slash_burned_motes,
            snap.slash_bounty_motes,
        )?;
        let validator_rewards_motes = validate_snapshot_rewards(
            snap.validator_rewards_motes,
            snap.validator_rewards_pool_motes,
        )?;
        let settled_reward_epochs = validate_settled_epochs(snap.settled_reward_epochs)?;

        Ok(Self {
            genesis: snap.genesis,
            restitution: snap.restitution,
            accumulator,
            poseidon2_accumulator,
            committed_outputs: snap.committed_outputs,
            valid_roots,
            valid_roots_order,
            spent_nullifiers,
            committed_commitments,
            committed_output_pubkeys,
            transparent_pool_motes: snap.transparent_pool_motes,
            transparent_accounts,
            shielded_pool_motes: snap.shielded_pool_motes,
            burned_fees_motes: snap.burned_fees_motes,
            shielded_asset_pools,
            stakes: snap.stakes,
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

    /// Mints a shielded non-native MASP asset note (e.g., bridged `vBTC` / `vUSD`) and updates its pool tracker.
    pub fn mint_bridged_asset_note(
        &mut self,
        output: ShieldedOutput,
        amount_units: u64,
    ) -> Result<usize, LedgerError> {
        if output.asset_id == AssetId::NATIVE_VYLT {
            return Err(LedgerError::InvalidAssetId);
        }
        if amount_units == 0 {
            return Err(LedgerError::ZeroAmount);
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
        if !is_valid_non_identity_point(&burn_commitment) {
            return Err(LedgerError::InvalidBurnCommitment);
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
        });
        Ok(())
    }

    /// Enforces active EIP-1559 `fee_market.base_fee_motes` on value transfers (`Slash` is fee-exempt).
    pub fn validate_tx_fee(&self, tx: &VeyTx) -> Result<(), LedgerError> {
        let paid_motes = match tx {
            VeyTx::Shielded { fee_motes, .. }
            | VeyTx::Mixed { fee_motes, .. }
            | VeyTx::RingShielded { fee_motes, .. }
            | VeyTx::Transparent { fee_motes, .. }
            | VeyTx::Unshield { fee_motes, .. }
            | VeyTx::Shield { fee_motes, .. } => *fee_motes,
            VeyTx::Slash { .. } => return Ok(()),
        };
        if paid_motes < self.fee_market.base_fee_motes {
            return Err(LedgerError::FeeBelowBaseFee {
                paid_motes,
                required_base_fee_motes: self.fee_market.base_fee_motes,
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
            .filter(|s| s.epoch == epoch && !s.slashed)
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

        for payout in &payouts {
            let cur = self
                .validator_rewards_motes
                .get(&payout.burn_commitment)
                .copied()
                .unwrap_or(0);
            let next_bal = cur
                .checked_add(payout.total_motes)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            self.validator_rewards_motes
                .insert(payout.burn_commitment, next_bal);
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
        self.validate_tx_fee(tx)?;
        match tx {
            VeyTx::Shielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                ..
            } => {
                if inputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
                }
                self.shielded_pool_motes
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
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
                self.shielded_pool_motes
                    .checked_add(*transparent_in_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?
                    .checked_sub(*transparent_out_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?
                    .checked_sub(*fee_motes)
                    .ok_or(LedgerError::ShieldedPoolUnderflow)?;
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
                if outputs.is_empty() {
                    return Err(LedgerError::EmptyInputs);
                }
                if outputs.len() > MAX_TX_OUTPUTS {
                    return Err(LedgerError::TxBatchTooLarge);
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
        match tx {
            VeyTx::Shielded { .. } => self.apply_shielded(tx, verify_crypto),
            VeyTx::Mixed { .. } => self.apply_mixed(tx, verify_crypto),
            VeyTx::RingShielded { .. } => self.apply_ring_shielded(tx, verify_crypto),
            VeyTx::Slash { .. } => self.apply_slash(tx),
            VeyTx::Transparent { .. } => self.apply_transparent(tx, verify_crypto),
            VeyTx::Unshield { .. } => self.apply_unshield(tx, verify_crypto),
            VeyTx::Shield { .. } => self.apply_shield(tx, verify_crypto),
        }
    }

    fn apply_shielded(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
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
        if !self.valid_roots.contains(&anchor_root) {
            return Err(LedgerError::UnknownAnchorRoot);
        }
        let mut seen_nf = HashSet::with_capacity(inputs.len());
        for sp in inputs {
            if self.spent_nullifiers.contains(&sp.nullifier) || !seen_nf.insert(sp.nullifier) {
                return Err(LedgerError::DuplicateNullifier);
            }
            validate_ring_spend_shape(sp)?;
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
        }
        self.commit_outputs(outputs);
        Ok(())
    }

    fn validate_slash_stateful(&self, tx: &VeyTx) -> Result<(usize, u64, u64, u64), LedgerError> {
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
        let (stake_idx, stake) = self
            .stakes
            .iter()
            .enumerate()
            .find(|(_, s)| s.burn_commitment == *burn_commitment && s.epoch == sig_a.epoch)
            .ok_or(LedgerError::UnknownStake)?;
        if stake.slashed {
            return Err(LedgerError::StakeAlreadySlashed);
        }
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
        let bounty = ((u128::from(stake.staked_motes) * u128::from(SLASH_BOUNTY_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let burned = stake.staked_motes.saturating_sub(bounty);
        let next_slashed = self
            .total_slashed_motes
            .checked_add(stake.staked_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_burned = self
            .slash_burned_motes
            .checked_add(burned)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let next_bounty = self
            .slash_bounty_motes
            .checked_add(bounty)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        Ok((stake_idx, next_slashed, next_burned, next_bounty))
    }

    fn apply_slash(&mut self, tx: &VeyTx) -> Result<(), LedgerError> {
        let (stake_idx, next_slashed, next_burned, next_bounty) =
            self.validate_slash_stateful(tx)?;
        self.total_slashed_motes = next_slashed;
        self.slash_burned_motes = next_burned;
        self.slash_bounty_motes = next_bounty;
        self.stakes[stake_idx].slashed = true;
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
        }
        self.commit_outputs(shielded_change);
        Ok(())
    }

    fn apply_shield(&mut self, tx: &VeyTx, verify_crypto: bool) -> Result<(), LedgerError> {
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
            if vc.immediate_liquid_motes.checked_add(vc.vesting_motes) != Some(vc.total_motes) {
                return Err(LedgerError::CorruptSnapshot(
                    "restitution vesting split does not conserve claim amount",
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
        if !is_valid_non_identity_point(&pk) {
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
) -> Result<(), LedgerError> {
    if snap.validator_rewards_pool_motes < snap.total_minted_rewards_motes {
        return Err(LedgerError::CorruptSnapshot(
            "validator_rewards_pool_motes cannot be less than total_minted_rewards_motes",
        ));
    }
    let tracked_vylt = u128::from(snap.transparent_pool_motes)
        + transparent_acct_total
        + u128::from(snap.shielded_pool_motes)
        + u128::from(snap.burned_fees_motes)
        + u128::from(snap.validator_tips_motes)
        + u128::from(snap.validator_rewards_pool_motes);
    let max_vylt =
        u128::from(snap.genesis.total_motes) + u128::from(snap.total_minted_rewards_motes);
    if tracked_vylt > max_vylt {
        return Err(LedgerError::CorruptSnapshot(
            "tracked native pools exceed total_motes plus minted rewards",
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
);

fn rebuild_snapshot_accumulators(
    committed_outputs: &[IndexedOutput],
    valid_roots_raw: Vec<[u8; 32]>,
) -> Result<RebuiltAccumulators, LedgerError> {
    let mut accumulator = MerkleAccumulator::default();
    let mut poseidon2_accumulator = Poseidon2Accumulator::default();
    let mut committed_commitments = HashSet::with_capacity(committed_outputs.len());
    let mut committed_output_pubkeys = HashSet::with_capacity(committed_outputs.len());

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
    for root in valid_roots_raw {
        if !valid_roots.insert(root) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate entry in valid_roots",
            ));
        }
        valid_roots_order.push_back(root);
    }
    if !valid_roots.contains(&accumulator.root()) {
        return Err(LedgerError::CorruptSnapshot(
            "rebuilt accumulator root absent from valid_roots",
        ));
    }

    Ok((
        accumulator,
        poseidon2_accumulator,
        committed_commitments,
        committed_output_pubkeys,
        valid_roots,
        valid_roots_order,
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

fn validate_snapshot_stakes(
    stakes: &[ConfidentialStake],
    total_slashed_motes: u64,
    slash_burned_motes: u64,
    slash_bounty_motes: u64,
) -> Result<(), LedgerError> {
    let mut seen_stakes = HashSet::new();
    let mut slashed_sum = 0u64;
    for stake in stakes {
        if stake.epoch_rounds == 0 || stake.staked_motes == 0 {
            return Err(LedgerError::CorruptSnapshot(
                "stake entry has zero epoch_rounds or zero staked_motes",
            ));
        }
        if !is_valid_non_identity_point(&stake.burn_commitment) {
            return Err(LedgerError::CorruptSnapshot(
                "stake entry has invalid or identity burn_commitment",
            ));
        }
        if !seen_stakes.insert((stake.epoch, stake.burn_commitment)) {
            return Err(LedgerError::CorruptSnapshot(
                "duplicate validator stake entry for epoch",
            ));
        }
        if stake.slashed {
            slashed_sum = slashed_sum
                .checked_add(stake.staked_motes)
                .ok_or(LedgerError::CorruptSnapshot("slashed stake sum overflow"))?;
        }
    }
    if slashed_sum != total_slashed_motes {
        return Err(LedgerError::CorruptSnapshot(
            "total_slashed_motes mismatch against slashed stakes",
        ));
    }
    if slash_burned_motes.checked_add(slash_bounty_motes) != Some(total_slashed_motes) {
        return Err(LedgerError::CorruptSnapshot(
            "slash_burned_motes + slash_bounty_motes mismatch against total_slashed_motes",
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
