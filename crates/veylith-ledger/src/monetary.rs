//! Genesis allocation, restitution vesting vault, staking emissions, and EIP-1559 fee market state.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use veylith_crypto::{hash32, MerkleAccumulator, MerkleProof};

use crate::{
    LedgerError, BPS_DENOMINATOR, CLAIM_WINDOW_DAYS, DEFAULT_MIN_BASE_FEE_MOTES,
    DEFAULT_TARGET_BATCH_TXS, EPOCHS_PER_YEAR, MAX_BASE_FEE_MOTES, MAX_DELEGATION_MULTIPLE,
    MOTES_PER_VYLT, RESTITUTION_IMMEDIATE_BPS, RESTITUTION_VESTING_DAYS, TAIL_EMISSION_VYLT,
    YEAR_1_EMISSION_VYLT, YEAR_2_EMISSION_VYLT, YEAR_3_EMISSION_VYLT, YEAR_4_EMISSION_VYLT,
};
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Canonical Genesis supply breakdown (75% Fair-Launch+POL / 10% Victims / 8% Dev / 4% Ecosystem / 2.5% Audit / 0.5% OpsGasFloat).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisAllocation {
    pub total_motes: u64,
    pub victim_vault_motes: u64, // 10.0% (365-day claim, Day-365 unclaimed burn)
    pub post_mainnet_bootstrap_motes: u64, // 75.0% (50% capped auction + 25% POL)
    pub dev_stream_motes: u64,   // 8.0%  (12m cliff + 36m transparent stream)
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ecosystem_infra_motes: u64, // 4.0%  (testnet rewards, ObfsBridge/seed infra, grants)
    pub ops_gas_float_motes: u64, // 0.5%  (public Day-1 gas & smoke-test float)
    pub security_audit_vault_motes: u64, // 2.5%  (external audits & bug bounties)
}

impl GenesisAllocation {
    /// Builds a verified Genesis allocation enforcing exact basis-point conservation.
    pub fn from_total_vylt(total_vylt: u64) -> Result<Self, LedgerError> {
        if total_vylt == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let total_motes = total_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or(LedgerError::SupplyOverflow)?;
        let victim_vault_motes = (total_motes / 1_000) * 100;
        let post_mainnet_bootstrap_motes = (total_motes / 1_000) * 750;
        let dev_stream_motes = (total_motes / 1_000) * 80;
        let ecosystem_infra_motes = (total_motes / 1_000) * 40;
        let ops_gas_float_motes = (total_motes / 1_000) * 5;
        let allocated = victim_vault_motes
            .checked_add(post_mainnet_bootstrap_motes)
            .and_then(|v| v.checked_add(dev_stream_motes))
            .and_then(|v| v.checked_add(ecosystem_infra_motes))
            .and_then(|v| v.checked_add(ops_gas_float_motes))
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let security_audit_vault_motes = total_motes
            .checked_sub(allocated)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        Ok(Self {
            total_motes,
            victim_vault_motes,
            post_mainnet_bootstrap_motes,
            dev_stream_motes,
            ecosystem_infra_motes,
            ops_gas_float_motes,
            security_audit_vault_motes,
        })
    }
}

/// 10% liquid + 90% 18-month (`540` days) linear restitution schedule; `100%` is stakeable immediately.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingClaim {
    pub leaf: [u8; 32],
    pub claim_day: u64,
    pub total_motes: u64,
    pub immediate_liquid_motes: u64,
    pub vesting_motes: u64,
}

impl VestingClaim {
    /// Creates a restitution vesting schedule (`10%` immediate liquid, `90%` linear over `540` days).
    pub fn new(leaf: [u8; 32], claim_day: u64, total_motes: u64) -> Self {
        let immediate_liquid_motes = ((u128::from(total_motes)
            * u128::from(RESTITUTION_IMMEDIATE_BPS))
            / u128::from(BPS_DENOMINATOR)) as u64;
        let vesting_motes = total_motes.saturating_sub(immediate_liquid_motes);
        Self {
            leaf,
            claim_day,
            total_motes,
            immediate_liquid_motes,
            vesting_motes,
        }
    }

    /// Returns cumulative spendable/liquid motes on `current_day`.
    pub fn unlocked_motes_at(&self, current_day: u64) -> u64 {
        if current_day <= self.claim_day {
            return self.immediate_liquid_motes;
        }
        let elapsed = current_day - self.claim_day;
        if elapsed >= RESTITUTION_VESTING_DAYS {
            return self.total_motes;
        }
        let streamed = ((u128::from(self.vesting_motes) * u128::from(elapsed))
            / u128::from(RESTITUTION_VESTING_DAYS)) as u64;
        self.immediate_liquid_motes.saturating_add(streamed)
    }

    /// Returns unvested motes remaining locked for transfer on `current_day`.
    pub fn locked_motes_at(&self, current_day: u64) -> u64 {
        self.total_motes
            .saturating_sub(self.unlocked_motes_at(current_day))
    }

    /// Returns total balance immediately eligible to back a `VeilStake` validator bond (`100%`).
    pub fn stakeable_motes(&self) -> u64 {
        self.total_motes
    }
}

/// On-chain 365-day RestitutionVault with Merkle claim verification and Day-365 permanent burn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestitutionVault {
    pub merkle_root: [u8; 32],
    pub remaining_motes: u64,
    pub claimed_motes: u64,
    pub burned_motes: u64,
    pub closed: bool,
    pub claimed_leaves: HashSet<[u8; 32]>,
    #[serde(default)]
    pub vesting_claims: BTreeMap<[u8; 32], VestingClaim>,
}

impl RestitutionVault {
    /// Initializes the locked Genesis claim vault.
    pub fn new(merkle_root: [u8; 32], total_motes: u64) -> Self {
        Self {
            merkle_root,
            remaining_motes: total_motes,
            claimed_motes: 0,
            burned_motes: 0,
            closed: false,
            claimed_leaves: HashSet::new(),
            vesting_claims: BTreeMap::new(),
        }
    }

    /// Computes the canonical restitution Merkle leaf for `(bsc_address, amount_motes)`.
    pub fn victim_claim_leaf(bsc_address: &[u8], amount_motes: u64) -> [u8; 32] {
        hash32(
            b"veylith.restitution.leaf.v1",
            &[bsc_address, &amount_motes.to_le_bytes()],
        )
    }

    /// Processes a Merkle-verified victim claim before Day 365, rejecting replays and forgeries.
    pub fn record_claim(
        &mut self,
        current_day: u64,
        bsc_address: &[u8],
        amount_motes: u64,
        proof: &MerkleProof,
    ) -> Result<(), LedgerError> {
        if self.closed || current_day >= CLAIM_WINDOW_DAYS {
            return Err(LedgerError::ClaimWindowClosed);
        }
        if amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let leaf = Self::victim_claim_leaf(bsc_address, amount_motes);
        if self.claimed_leaves.contains(&leaf) {
            return Err(LedgerError::ClaimAlreadyProcessed);
        }
        if amount_motes > self.remaining_motes {
            return Err(LedgerError::ExceedsRestitutionVault);
        }
        if !MerkleAccumulator::verify(self.merkle_root, leaf, proof) {
            return Err(LedgerError::InvalidClaimProof);
        }
        let next_claimed = self
            .claimed_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        self.claimed_leaves.insert(leaf);
        self.remaining_motes -= amount_motes;
        self.claimed_motes = next_claimed;
        self.vesting_claims
            .insert(leaf, VestingClaim::new(leaf, current_day, amount_motes));
        Ok(())
    }

    /// Looks up the `VestingClaim` for a processed restitution leaf.
    pub fn vesting_claim(&self, leaf: &[u8; 32]) -> Option<&VestingClaim> {
        self.vesting_claims.get(leaf)
    }

    /// Returns total unlocked motes across all claimed restitution entries on `current_day`.
    pub fn total_unlocked_motes_at(&self, current_day: u64) -> u64 {
        self.vesting_claims.values().fold(0u64, |acc, c| {
            acc.saturating_add(c.unlocked_motes_at(current_day))
        })
    }

    /// Permanently burns 100% of unclaimed tokens once Day 365 is reached.
    pub fn finalize_unclaimed_burn(&mut self, current_day: u64) -> u64 {
        if self.closed || current_day < CLAIM_WINDOW_DAYS {
            return 0;
        }
        let burned = self.remaining_motes;
        self.burned_motes += burned;
        self.remaining_motes = 0;
        self.closed = true;
        burned
    }
}

/// Deterministic staking emission schedule (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` permanent tail).
pub struct EpochEmissionSchedule;

impl EpochEmissionSchedule {
    /// Annual emission cap in motes for `year_index` (`0` = Year 1).
    pub fn annual_emission_motes(year_index: u64) -> u64 {
        let vylt = match year_index {
            0 => YEAR_1_EMISSION_VYLT,
            1 => YEAR_2_EMISSION_VYLT,
            2 => YEAR_3_EMISSION_VYLT,
            3 => YEAR_4_EMISSION_VYLT,
            _ => TAIL_EMISSION_VYLT,
        };
        vylt.saturating_mul(MOTES_PER_VYLT)
    }

    /// Per-epoch (`EPOCHS_PER_YEAR = 365`) emission budget in motes for `epoch`.
    pub fn epoch_emission_motes(epoch: u64) -> u64 {
        let year_index = epoch / EPOCHS_PER_YEAR;
        Self::annual_emission_motes(year_index) / EPOCHS_PER_YEAR
    }
}

/// Observed validator round participation count for an epoch settlement call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorEpochParticipation {
    pub burn_commitment: [u8; 32],
    pub participated_rounds: u64,
}

/// Per-validator reward payout emitted during epoch settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorEpochPayout {
    pub burn_commitment: [u8; 32],
    pub emission_motes: u64,
    pub tip_motes: u64,
    pub total_motes: u64,
    pub liveness_bps: u64,
}

/// Deterministic accounting summary returned when settling an epoch's staking rewards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochRewardSummary {
    pub epoch: u64,
    pub scheduled_emission_motes: u64,
    pub minted_emission_motes: u64,
    pub forfeited_emission_motes: u64,
    pub distributed_tips_motes: u64,
    pub payouts: Vec<ValidatorEpochPayout>,
}

/// Deterministic EIP-1559 fee market (`0.00001 VYLT` floor, `±12.5%` max adjustment around `50%` batch utilization).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeMarketState {
    pub base_fee_motes: u64,
    pub min_base_fee_motes: u64,
    pub target_batch_txs: usize,
}

impl Default for FeeMarketState {
    fn default() -> Self {
        Self {
            base_fee_motes: DEFAULT_MIN_BASE_FEE_MOTES,
            min_base_fee_motes: DEFAULT_MIN_BASE_FEE_MOTES,
            target_batch_txs: DEFAULT_TARGET_BATCH_TXS,
        }
    }
}

impl FeeMarketState {
    /// Splits `fee_motes` into `(burned_base_motes, priority_tip_motes)`.
    pub fn split_fee(&self, fee_motes: u64) -> (u64, u64) {
        let burned = fee_motes.min(self.base_fee_motes);
        (burned, fee_motes.saturating_sub(burned))
    }

    /// Updates `base_fee_motes` deterministically using integer arithmetic (`max ±12.5%` per wave).
    pub fn update_after_block(&mut self, tx_count: usize) -> u64 {
        let target = self.target_batch_txs.max(1);
        if tx_count > target {
            let excess = tx_count - target;
            let max_delta = (self.base_fee_motes / 8).max(1);
            let num = u128::from(self.base_fee_motes) * (excess as u128);
            let den = (target as u128) * 8;
            let raw_delta = u64::try_from(num / den).unwrap_or(u64::MAX);
            let delta = raw_delta.max(1).min(max_delta);
            self.base_fee_motes = self
                .base_fee_motes
                .saturating_add(delta)
                .min(MAX_BASE_FEE_MOTES);
        } else if tx_count < target && self.base_fee_motes > self.min_base_fee_motes {
            let deficit = target - tx_count;
            let max_delta = (self.base_fee_motes / 8).max(1);
            let num = u128::from(self.base_fee_motes) * (deficit as u128);
            let den = (target as u128) * 8;
            let raw_delta = u64::try_from(num / den).unwrap_or(self.base_fee_motes);
            let delta = raw_delta.max(1).min(max_delta);
            self.base_fee_motes = self
                .base_fee_motes
                .saturating_sub(delta)
                .max(self.min_base_fee_motes);
        }
        self.base_fee_motes
    }

    /// Validates fee market bounds upon snapshot reload.
    pub fn validate(&self) -> Result<(), LedgerError> {
        if self.min_base_fee_motes == 0 || self.target_batch_txs == 0 {
            return Err(LedgerError::CorruptSnapshot(
                "fee market minimum base fee and target batch size must be non-zero",
            ));
        }
        if self.base_fee_motes < self.min_base_fee_motes || self.base_fee_motes > MAX_BASE_FEE_MOTES
        {
            return Err(LedgerError::CorruptSnapshot(
                "fee market base_fee_motes outside protocol bounds",
            ));
        }
        Ok(())
    }
}

/// Computes the canonical PQ recovery commitment `BLAKE3("veylith.pq0.recovery.v1", pq_seed || to_pubkey || amount_motes.to_le_bytes())`.
pub fn compute_pq_recovery_commitment(
    pq_seed: &[u8; 32],
    to_pubkey: &[u8; 32],
    amount_motes: u64,
) -> [u8; 32] {
    hash32(
        b"veylith.pq0.recovery.v1",
        &[pq_seed, to_pubkey, &amount_motes.to_le_bytes()],
    )
}

/// Dynamic VeilStake validator bond record tracking operator self-bond, ecosystem grant vesting,
/// capped delegations, slashing status, and unbonding delay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorBondRecord {
    pub validator_id: [u8; 32],
    pub burn_commitment: [u8; 32],
    #[serde(default)]
    pub vrf_pubkey: [u8; 32],
    pub self_bond_motes: u64,
    #[serde(default)]
    pub ecosystem_grant_bond_motes: u64,
    #[serde(default)]
    pub vested_ecosystem_motes: u64,
    #[serde(default)]
    pub ecosystem_live_epochs: u64,
    #[serde(default)]
    pub delegated_motes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<([u8; 32], u64)>,
    #[serde(default)]
    pub slashed: bool,
    #[serde(default)]
    pub unbonding_unlock_epoch: Option<u64>,
}

impl ValidatorBondRecord {
    /// Returns combined operator and ecosystem self-bond backing delegation limits and eligibility.
    pub fn total_self_bond_motes(&self) -> Result<u64, LedgerError> {
        self.self_bond_motes
            .checked_add(self.ecosystem_grant_bond_motes)
            .ok_or(LedgerError::ArithmeticOverflow)
    }

    /// Returns total slashable stake (`self_bond + ecosystem_grant_bond + delegated`).
    pub fn total_bond_motes(&self) -> Result<u64, LedgerError> {
        self.total_self_bond_motes()?
            .checked_add(self.delegated_motes)
            .ok_or(LedgerError::ArithmeticOverflow)
    }

    /// Returns maximum delegated motes permitted (`total_self_bond * MAX_DELEGATION_MULTIPLE`).
    pub fn max_delegation_motes(&self) -> Result<u64, LedgerError> {
        self.total_self_bond_motes()?
            .checked_mul(MAX_DELEGATION_MULTIPLE)
            .ok_or(LedgerError::ArithmeticOverflow)
    }

    /// Returns unvested non-transferable ecosystem grant motes remaining locked.
    pub fn unvested_ecosystem_motes(&self) -> u64 {
        self.ecosystem_grant_bond_motes
            .saturating_sub(self.vested_ecosystem_motes)
    }

    pub(crate) fn add_delegation(
        &mut self,
        delegator_id: [u8; 32],
        amount_motes: u64,
    ) -> Result<(), LedgerError> {
        let next_total = self
            .delegated_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        match self
            .delegations
            .binary_search_by_key(&delegator_id, |(k, _)| *k)
        {
            Ok(idx) => {
                self.delegations[idx].1 = self.delegations[idx]
                    .1
                    .checked_add(amount_motes)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
            Err(idx) => {
                self.delegations.insert(idx, (delegator_id, amount_motes));
            }
        }
        self.delegated_motes = next_total;
        Ok(())
    }
}

/// Deterministic accounting summary returned upon clean completion of validator unbonding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorUnbondOutcome {
    pub validator_id: [u8; 32],
    pub self_bond_returned_motes: u64,
    pub vested_ecosystem_released_motes: u64,
    pub unvested_ecosystem_returned_motes: u64,
    pub delegated_returned_motes: u64,
}

/// Emergency quantum guardrail state freezing Ristretto shielded spends and gating PQ seed-preimage recovery.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolFreezeState {
    #[serde(default)]
    pub frozen: bool,
    #[serde(default)]
    pub frozen_epoch: Option<u64>,
    #[serde(default)]
    pub frozen_pool_cap_motes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_commitments: Vec<([u8; 32], u64)>,
    /// Sorted 1-to-1 `(bound_nullifier, recovery_commitment)` pairs revoking recovery when a note is spent pre-freeze.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_nullifier_bindings: Vec<([u8; 32], [u8; 32])>,
    #[serde(default)]
    pub total_committed_recovery_motes: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub spent_recovery_commitments: BTreeSet<[u8; 32]>,
}

impl PoolFreezeState {
    /// Looks up a registered PQ recovery commitment amount in `O(log N)`.
    pub fn commitment_amount(&self, commitment: &[u8; 32]) -> Option<u64> {
        self.recovery_commitments
            .binary_search_by_key(commitment, |(k, _)| *k)
            .ok()
            .map(|idx| self.recovery_commitments[idx].1)
    }

    /// Looks up the bound note nullifier for a registered PQ recovery commitment.
    pub fn bound_nullifier_for_commitment(&self, commitment: &[u8; 32]) -> Option<[u8; 32]> {
        self.recovery_nullifier_bindings
            .iter()
            .find_map(|(nf, cm)| (cm == commitment).then_some(*nf))
    }

    /// Returns `total_committed_recovery_motes` after subtracting any commitments bound to `spending_nullifiers`.
    pub fn committed_motes_after_spending<'a, I>(&self, spending_nullifiers: I) -> u64
    where
        I: IntoIterator<Item = &'a [u8; 32]>,
    {
        let mut released = 0u64;
        for nf in spending_nullifiers {
            if let Ok(idx) = self
                .recovery_nullifier_bindings
                .binary_search_by_key(nf, |(k, _)| *k)
            {
                let cm = self.recovery_nullifier_bindings[idx].1;
                if let Some(amt) = self.commitment_amount(&cm) {
                    released = released.saturating_add(amt);
                }
            }
        }
        self.total_committed_recovery_motes.saturating_sub(released)
    }

    /// Revokes any PQ recovery commitment bound to `nullifier` when the note is spent pre-freeze.
    pub(crate) fn revoke_for_nullifier(&mut self, nullifier: &[u8; 32]) {
        if let Ok(b_idx) = self
            .recovery_nullifier_bindings
            .binary_search_by_key(nullifier, |(k, _)| *k)
        {
            let (_, commitment) = self.recovery_nullifier_bindings.remove(b_idx);
            if let Ok(c_idx) = self
                .recovery_commitments
                .binary_search_by_key(&commitment, |(k, _)| *k)
            {
                let (_, amt) = self.recovery_commitments.remove(c_idx);
                self.total_committed_recovery_motes =
                    self.total_committed_recovery_motes.saturating_sub(amt);
            }
        }
    }

    pub(crate) fn insert_commitment(
        &mut self,
        commitment: [u8; 32],
        bound_nullifier: [u8; 32],
        amount_motes: u64,
    ) -> Result<(), LedgerError> {
        if self.frozen {
            return Err(LedgerError::ShieldedPoolFrozen);
        }
        if commitment == [0u8; 32] || bound_nullifier == [0u8; 32] {
            return Err(LedgerError::InvalidRecoveryCommitment);
        }
        if amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if self.spent_recovery_commitments.contains(&commitment) {
            return Err(LedgerError::RecoveryCommitmentAlreadyClaimed);
        }
        let next_total = self
            .total_committed_recovery_motes
            .checked_add(amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let c_idx = match self
            .recovery_commitments
            .binary_search_by_key(&commitment, |(k, _)| *k)
        {
            Ok(_) => return Err(LedgerError::DuplicateRecoveryCommitment),
            Err(idx) => idx,
        };
        let b_idx = match self
            .recovery_nullifier_bindings
            .binary_search_by_key(&bound_nullifier, |(k, _)| *k)
        {
            Ok(_) => return Err(LedgerError::DuplicateRecoveryCommitment),
            Err(idx) => idx,
        };
        self.recovery_commitments
            .insert(c_idx, (commitment, amount_motes));
        self.recovery_nullifier_bindings
            .insert(b_idx, (bound_nullifier, commitment));
        self.total_committed_recovery_motes = next_total;
        Ok(())
    }
}
