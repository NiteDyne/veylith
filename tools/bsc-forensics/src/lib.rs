//! Deterministic BSC archive indexer for Veylith Genesis victim restitution.
//!
//! Nominative references to legacy `BDIS` / `Discreet` contract logs are quarantined strictly
//! inside this read-only archive pipeline. Outputs are 100% deterministic, independent of
//! input log ordering or EIP-55 address casing, and emit Merkle proofs directly redeemable
//! against `veylith_ledger::RestitutionVault`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use veylith_crypto::{decode_hex, encode_hex, hash32, MerkleAccumulator, MerkleProof};
use veylith_ledger::{RestitutionVault, MOTES_PER_VYLT};

pub mod rpc;

/// Typed errors enforcing archive indexing and integer apportionment invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForensicsError {
    InvalidAddress(String),
    InvalidConfig(&'static str),
    BalanceUnderflow { address: String, block_number: u64 },
    ArithmeticOverflow,
    NoEligibleVictims,
}

impl fmt::Display for ForensicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(addr) => write!(f, "invalid 20-byte BSC address '{addr}'"),
            Self::InvalidConfig(msg) => write!(f, "invalid forensics configuration: {msg}"),
            Self::BalanceUnderflow {
                address,
                block_number,
            } => write!(
                f,
                "transfer exceeds balance for {address} at block {block_number}"
            ),
            Self::ArithmeticOverflow => f.write_str("checked integer arithmetic overflow"),
            Self::NoEligibleVictims => {
                f.write_str("no eligible non-excluded victim balances found")
            }
        }
    }
}

impl std::error::Error for ForensicsError {}

/// Canonical 20-byte EVM/BSC address normalized to lowercase `0x` hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BscAddress(pub [u8; 20]);

impl BscAddress {
    /// EVM zero/burn address `0x0000...0000`.
    pub const ZERO: Self = Self([0u8; 20]);
    /// Standard EVM dead/burn address `0x0000...dead`.
    pub const DEAD: Self = Self([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad,
    ]);

    /// Parses a `0x`-prefixed 40-hex-character EVM/BSC address (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, ForensicsError> {
        let trimmed = raw.trim();
        let hex_part = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .ok_or_else(|| ForensicsError::InvalidAddress(raw.to_owned()))?;
        if hex_part.len() != 40 {
            return Err(ForensicsError::InvalidAddress(raw.to_owned()));
        }
        let decoded =
            decode_hex(hex_part).ok_or_else(|| ForensicsError::InvalidAddress(raw.to_owned()))?;
        let bytes: [u8; 20] = decoded
            .try_into()
            .map_err(|_| ForensicsError::InvalidAddress(raw.to_owned()))?;
        Ok(Self(bytes))
    }

    /// Returns the canonical lowercase `0x`-prefixed address string.
    pub fn to_canonical_string(self) -> String {
        format!("0x{}", encode_hex(&self.0))
    }
}

/// Exact `(a * b) / d` and `(a * b) % d` using 256-bit intermediate product (zero floats).
pub fn mul_div_rem_u128(a: u128, b: u128, d: u128) -> Option<(u128, u128)> {
    if d == 0 {
        return None;
    }
    const LOW64: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a_lo = a & LOW64;
    let a_hi = a >> 64;
    let b_lo = b & LOW64;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid1 = (p0 >> 64) + (p1 & LOW64) + (p2 & LOW64);
    let lo = (p0 & LOW64) | ((mid1 & LOW64) << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid1 >> 64);

    if hi >= d {
        return None;
    }

    let mut q = 0u128;
    let mut rem = hi;
    for bit_idx in (0..128).rev() {
        let next_bit = (lo >> bit_idx) & 1;
        let overflow = (rem >> 127) != 0;
        rem = (rem << 1) | next_bit;
        if overflow || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1u128 << bit_idx;
        }
    }
    Some((q, rem))
}

/// Reason a BSC address is permanently excluded from Genesis victim restitution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExclusionReason {
    DevLock,
    TeamWallet,
    DeployerSybil,
    ContractSelfBalance,
    LiquidityPool,
    BurnAddress,
}

/// Insider, contract, LP, or Sybil address excluded from restitution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedAddress {
    pub address: String,
    pub reason: ExclusionReason,
}

/// Normalized BSC archive event extracted from legacy token or preseed contract logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ArchiveEvent {
    Transfer {
        block_number: u64,
        log_index: u32,
        from: String,
        to: String,
        amount: u128,
    },
    PresaleOwed {
        block_number: u64,
        log_index: u32,
        buyer: String,
        amount: u128,
    },
}

/// Archived BSC dataset input for deterministic restitution indexing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDataset {
    pub cutoff_block: u64,
    pub total_restitution_motes: u64,
    pub exclusions: Vec<ExcludedAddress>,
    pub events: Vec<ArchiveEvent>,
}

/// Verified victim allocation entry exported to the 7-day community audit CSV.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VictimAllocation {
    pub leaf_index: usize,
    pub bsc_address: String,
    pub eligible_units: u128,
    pub allocation_motes: u64,
    pub leaf_hash_hex: String,
}

/// Self-contained Merkle inclusion claim proof redeemable on Veylith Mainnet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VictimClaimProof {
    pub leaf_index: usize,
    pub bsc_address: String,
    pub allocation_motes: u64,
    pub leaf_hash_hex: String,
    pub proof: MerkleProof,
}

/// Complete deterministic output of the BSC archive audit pipeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicsResult {
    pub cutoff_block: u64,
    pub total_restitution_motes: u64,
    pub merkle_root: [u8; 32],
    pub merkle_root_hex: String,
    pub post_cutoff_events_ignored: usize,
    pub excluded_addresses: usize,
    pub excluded_units_total: u128,
    pub total_eligible_units: u128,
    pub allocations: Vec<VictimAllocation>,
    pub claims: Vec<VictimClaimProof>,
    pub csv_blake3_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ParsedEventKind {
    Transfer {
        from: BscAddress,
        to: BscAddress,
        amount: u128,
    },
    PresaleOwed {
        buyer: BscAddress,
        amount: u128,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedEvent {
    block_number: u64,
    log_index: u32,
    kind: ParsedEventKind,
}

/// Deterministically indexes archived pre-cutoff logs, excludes insiders/post-cutoff buyers,
/// apportions `total_restitution_motes` via exact largest-remainder integer math, and emits
/// the canonical `RestitutionVault` Merkle root + individual proofs.
pub fn run_forensics(dataset: &ArchiveDataset) -> Result<ForensicsResult, ForensicsError> {
    if dataset.cutoff_block == 0 {
        return Err(ForensicsError::InvalidConfig(
            "cutoff_block must be greater than zero",
        ));
    }
    if dataset.total_restitution_motes == 0 {
        return Err(ForensicsError::InvalidConfig(
            "total_restitution_motes must be greater than zero",
        ));
    }

    let mut excluded_set: BTreeSet<BscAddress> = BTreeSet::new();
    excluded_set.insert(BscAddress::ZERO);
    excluded_set.insert(BscAddress::DEAD);
    for ex in &dataset.exclusions {
        excluded_set.insert(BscAddress::parse(&ex.address)?);
    }

    let mut parsed = Vec::with_capacity(dataset.events.len());
    for ev in &dataset.events {
        match ev {
            ArchiveEvent::Transfer {
                block_number,
                log_index,
                from,
                to,
                amount,
            } => parsed.push(ParsedEvent {
                block_number: *block_number,
                log_index: *log_index,
                kind: ParsedEventKind::Transfer {
                    from: BscAddress::parse(from)?,
                    to: BscAddress::parse(to)?,
                    amount: *amount,
                },
            }),
            ArchiveEvent::PresaleOwed {
                block_number,
                log_index,
                buyer,
                amount,
            } => parsed.push(ParsedEvent {
                block_number: *block_number,
                log_index: *log_index,
                kind: ParsedEventKind::PresaleOwed {
                    buyer: BscAddress::parse(buyer)?,
                    amount: *amount,
                },
            }),
        }
    }
    parsed.sort();
    for pair in parsed.windows(2) {
        if pair[0].block_number == pair[1].block_number && pair[0].log_index == pair[1].log_index {
            return Err(ForensicsError::InvalidConfig(
                "duplicate (block_number, log_index) archive event",
            ));
        }
    }

    let mut token_balances: BTreeMap<BscAddress, u128> = BTreeMap::new();
    let mut presale_owed: BTreeMap<BscAddress, u128> = BTreeMap::new();
    let mut post_cutoff_events_ignored = 0usize;

    for ev in parsed {
        if ev.block_number > dataset.cutoff_block {
            post_cutoff_events_ignored += 1;
            continue;
        }
        match ev.kind {
            ParsedEventKind::Transfer { from, to, amount } => {
                if from != BscAddress::ZERO {
                    let bal = token_balances.entry(from).or_insert(0);
                    *bal = bal.checked_sub(amount).ok_or_else(|| {
                        ForensicsError::BalanceUnderflow {
                            address: from.to_canonical_string(),
                            block_number: ev.block_number,
                        }
                    })?;
                }
                let dst = token_balances.entry(to).or_insert(0);
                *dst = dst
                    .checked_add(amount)
                    .ok_or(ForensicsError::ArithmeticOverflow)?;
            }
            ParsedEventKind::PresaleOwed { buyer, amount } => {
                let owed = presale_owed.entry(buyer).or_insert(0);
                *owed = owed
                    .checked_add(amount)
                    .ok_or(ForensicsError::ArithmeticOverflow)?;
            }
        }
    }

    let mut combined: BTreeMap<BscAddress, u128> = BTreeMap::new();
    for (addr, bal) in token_balances {
        if bal > 0 {
            combined.insert(addr, bal);
        }
    }
    for (addr, owed) in presale_owed {
        if owed > 0 {
            let entry = combined.entry(addr).or_insert(0);
            *entry = entry
                .checked_add(owed)
                .ok_or(ForensicsError::ArithmeticOverflow)?;
        }
    }

    let mut eligible: Vec<(BscAddress, u128)> = Vec::new();
    let mut excluded_units_total = 0u128;
    let mut excluded_addresses_with_balance = 0usize;
    let mut total_eligible_units = 0u128;

    for (addr, units) in combined {
        if excluded_set.contains(&addr) {
            excluded_addresses_with_balance += 1;
            excluded_units_total = excluded_units_total
                .checked_add(units)
                .ok_or(ForensicsError::ArithmeticOverflow)?;
        } else {
            total_eligible_units = total_eligible_units
                .checked_add(units)
                .ok_or(ForensicsError::ArithmeticOverflow)?;
            eligible.push((addr, units));
        }
    }

    if eligible.is_empty() || total_eligible_units == 0 {
        return Err(ForensicsError::NoEligibleVictims);
    }

    // Hamilton (largest remainder) exact integer apportionment against total_restitution_motes.
    let mut shares: Vec<(BscAddress, u128, u64, u128)> = Vec::with_capacity(eligible.len());
    let mut allocated_sum = 0u64;
    for (addr, units) in eligible {
        let (q, rem) = mul_div_rem_u128(
            units,
            u128::from(dataset.total_restitution_motes),
            total_eligible_units,
        )
        .ok_or(ForensicsError::ArithmeticOverflow)?;
        let base_motes = u64::try_from(q).map_err(|_| ForensicsError::ArithmeticOverflow)?;
        allocated_sum = allocated_sum
            .checked_add(base_motes)
            .ok_or(ForensicsError::ArithmeticOverflow)?;
        shares.push((addr, units, base_motes, rem));
    }

    let leftover = dataset
        .total_restitution_motes
        .checked_sub(allocated_sum)
        .ok_or(ForensicsError::ArithmeticOverflow)?;

    let mut order: Vec<usize> = (0..shares.len()).collect();
    order.sort_by_key(|&idx| (Reverse(shares[idx].3), shares[idx].0));
    for idx in order.into_iter().take(leftover as usize) {
        shares[idx].2 = shares[idx]
            .2
            .checked_add(1)
            .ok_or(ForensicsError::ArithmeticOverflow)?;
    }

    let nonzero_shares: Vec<(BscAddress, u128, u64)> = shares
        .into_iter()
        .filter(|(_, _, motes, _)| *motes > 0)
        .map(|(addr, units, motes, _)| (addr, units, motes))
        .collect();
    if nonzero_shares.is_empty() {
        return Err(ForensicsError::NoEligibleVictims);
    }

    let mut tree = MerkleAccumulator::default();
    let mut allocations = Vec::with_capacity(nonzero_shares.len());
    for (addr, units, motes) in nonzero_shares {
        let addr_str = addr.to_canonical_string();
        let leaf = RestitutionVault::victim_claim_leaf(addr_str.as_bytes(), motes);
        let leaf_index = tree.append(leaf);
        allocations.push(VictimAllocation {
            leaf_index,
            bsc_address: addr_str,
            eligible_units: units,
            allocation_motes: motes,
            leaf_hash_hex: encode_hex(&leaf),
        });
    }

    let merkle_root = tree.root();
    let mut claims = Vec::with_capacity(allocations.len());
    for alloc in &allocations {
        let proof = tree
            .prove(alloc.leaf_index)
            .ok_or(ForensicsError::ArithmeticOverflow)?;
        claims.push(VictimClaimProof {
            leaf_index: alloc.leaf_index,
            bsc_address: alloc.bsc_address.clone(),
            allocation_motes: alloc.allocation_motes,
            leaf_hash_hex: alloc.leaf_hash_hex.clone(),
            proof,
        });
    }

    let csv = render_csv(&allocations);
    let csv_hash = hash32(b"veylith.forensics.csv.v1", &[csv.as_bytes()]);

    Ok(ForensicsResult {
        cutoff_block: dataset.cutoff_block,
        total_restitution_motes: dataset.total_restitution_motes,
        merkle_root,
        merkle_root_hex: encode_hex(&merkle_root),
        post_cutoff_events_ignored,
        excluded_addresses: excluded_addresses_with_balance,
        excluded_units_total,
        total_eligible_units,
        allocations,
        claims,
        csv_blake3_hex: encode_hex(&csv_hash),
    })
}

/// Renders the canonical audit CSV table sorted by `leaf_index` / canonical BSC address.
pub fn render_csv(allocations: &[VictimAllocation]) -> String {
    let mut out = String::from(
        "leaf_index,bsc_address,eligible_units,allocation_motes,allocation_vylt,leaf_hash\n",
    );
    for row in allocations {
        let whole = row.allocation_motes / MOTES_PER_VYLT;
        let frac = row.allocation_motes % MOTES_PER_VYLT;
        out.push_str(&format!(
            "{},{},{},{},{}.{:09},{}\n",
            row.leaf_index,
            row.bsc_address,
            row.eligible_units,
            row.allocation_motes,
            whole,
            frac,
            row.leaf_hash_hex
        ));
    }
    out
}

/// Built-in deterministic fixture demonstrating exclusion of insiders, LP, Sybils, and post-cutoff buys.
pub fn sample_archive_dataset() -> ArchiveDataset {
    let zero = "0x0000000000000000000000000000000000000000";
    let deployer = "0x1111111111111111111111111111111111111111";
    let devlock = "0x2222222222222222222222222222222222222222";
    let team = "0x3333333333333333333333333333333333333333";
    let pancake_lp = "0x4444444444444444444444444444444444444444";
    let sybil = "0x5555555555555555555555555555555555555555";
    let victim_1 = "0xaAaA000000000000000000000000000000000001";
    let victim_2 = "0xbBbB000000000000000000000000000000000002";
    let victim_3 = "0xcCcC000000000000000000000000000000000003";
    let presale_victim_4 = "0xdDdD000000000000000000000000000000000004";
    let post_rug_vulture = "0xeEeE000000000000000000000000000000000005";

    let unit: u128 = 1_000_000_000_000_000_000; // 1e18

    ArchiveDataset {
        cutoff_block: 28_500_000,
        total_restitution_motes: 10_000_000 * MOTES_PER_VYLT,
        exclusions: vec![
            ExcludedAddress {
                address: deployer.to_owned(),
                reason: ExclusionReason::DeployerSybil,
            },
            ExcludedAddress {
                address: devlock.to_owned(),
                reason: ExclusionReason::DevLock,
            },
            ExcludedAddress {
                address: team.to_owned(),
                reason: ExclusionReason::TeamWallet,
            },
            ExcludedAddress {
                address: pancake_lp.to_owned(),
                reason: ExclusionReason::LiquidityPool,
            },
            ExcludedAddress {
                address: sybil.to_owned(),
                reason: ExclusionReason::DeployerSybil,
            },
        ],
        events: vec![
            ArchiveEvent::Transfer {
                block_number: 27_000_000,
                log_index: 0,
                from: zero.to_owned(),
                to: deployer.to_owned(),
                amount: 100_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_000_100,
                log_index: 1,
                from: deployer.to_owned(),
                to: devlock.to_owned(),
                amount: 5_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_000_100,
                log_index: 2,
                from: deployer.to_owned(),
                to: team.to_owned(),
                amount: 15_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_000_200,
                log_index: 3,
                from: deployer.to_owned(),
                to: sybil.to_owned(),
                amount: 2_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_100_000,
                log_index: 4,
                from: deployer.to_owned(),
                to: pancake_lp.to_owned(),
                amount: 50_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_200_000,
                log_index: 0,
                from: pancake_lp.to_owned(),
                to: victim_1.to_owned(),
                amount: 1_500_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_300_000,
                log_index: 1,
                from: pancake_lp.to_owned(),
                to: victim_2.to_owned(),
                amount: 3_000_000 * unit,
            },
            ArchiveEvent::Transfer {
                block_number: 27_400_000,
                log_index: 2,
                from: pancake_lp.to_owned(),
                to: victim_3.to_owned(),
                amount: 500_000 * unit,
            },
            ArchiveEvent::PresaleOwed {
                block_number: 27_450_000,
                log_index: 0,
                buyer: presale_victim_4.to_owned(),
                amount: 1_000_000 * unit,
            },
            // Post-cutoff speculative buy at block > cutoff_block: MUST BE IGNORED.
            ArchiveEvent::Transfer {
                block_number: 28_500_001,
                log_index: 0,
                from: pancake_lp.to_owned(),
                to: post_rug_vulture.to_owned(),
                amount: 10_000_000 * unit,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylith_ledger::{LedgerError, LedgerState};

    #[test]
    fn mul_div_rem_handles_large_18_decimal_wei_without_overflow() {
        let one_e18: u128 = 1_000_000_000_000_000_000;
        let a = 100_000_000 * one_e18; // 1e26
        let b = 80_000_000 * u128::from(MOTES_PER_VYLT); // 8e16
        let d = 300_000_000 * one_e18; // 3e26
        let (q, rem) = mul_div_rem_u128(a, b, d).expect("must not overflow");
        assert_eq!(q, b / 3);
        assert_eq!(rem, (b % 3) * one_e18 * 100_000_000);
    }

    #[test]
    fn forensics_is_order_independent_and_reproducible() {
        let base = sample_archive_dataset();
        let res_a = run_forensics(&base).expect("base run succeeds");

        // Reverse events, reverse exclusions, and flip hex case on addresses.
        let mut shuffled = base.clone();
        shuffled.events.reverse();
        shuffled.exclusions.reverse();
        for ex in &mut shuffled.exclusions {
            ex.address = ex.address.to_uppercase().replace("0X", "0x");
        }
        let res_b = run_forensics(&shuffled).expect("shuffled run succeeds");

        assert_eq!(res_a.merkle_root, res_b.merkle_root);
        assert_eq!(res_a.csv_blake3_hex, res_b.csv_blake3_hex);
        assert_eq!(res_a.allocations, res_b.allocations);
    }

    #[test]
    fn excludes_insiders_and_post_cutoff_vultures_and_conserves_every_mote() {
        let dataset = sample_archive_dataset();
        let res = run_forensics(&dataset).expect("forensics succeeds");

        assert_eq!(res.post_cutoff_events_ignored, 1);
        assert_eq!(res.allocations.len(), 4);

        let sum: u64 = res.allocations.iter().map(|a| a.allocation_motes).sum();
        assert_eq!(sum, dataset.total_restitution_motes);

        let excluded_addrs = [
            "0x1111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222",
            "0x3333333333333333333333333333333333333333",
            "0x4444444444444444444444444444444444444444",
            "0x5555555555555555555555555555555555555555",
            "0xeeee000000000000000000000000000000000005",
        ];
        for bad in excluded_addrs {
            assert!(
                !res.allocations.iter().any(|a| a.bsc_address == bad),
                "excluded/post-cutoff address {bad} must receive zero restitution"
            );
        }
    }

    #[test]
    fn generated_proofs_redeem_in_veylith_ledger_restitution_vault() {
        let dataset = sample_archive_dataset();
        let res = run_forensics(&dataset).expect("forensics succeeds");
        let mut ledger = LedgerState::bootstrap(100_000_000, res.merkle_root).unwrap();

        ledger
            .restitution
            .record_claim(
                30,
                res.claims[0].bsc_address.as_bytes(),
                res.claims[0].allocation_motes,
                &res.claims[0].proof,
            )
            .expect("first claim must redeem");

        let replay = ledger.restitution.record_claim(
            31,
            res.claims[0].bsc_address.as_bytes(),
            res.claims[0].allocation_motes,
            &res.claims[0].proof,
        );
        assert_eq!(replay, Err(LedgerError::ClaimAlreadyProcessed));

        for claim in &res.claims[1..] {
            ledger
                .restitution
                .record_claim(
                    30,
                    claim.bsc_address.as_bytes(),
                    claim.allocation_motes,
                    &claim.proof,
                )
                .expect("forensics proof must redeem on RestitutionVault");
        }

        assert_eq!(ledger.restitution.remaining_motes, 0);
        assert_eq!(
            ledger.restitution.claimed_motes,
            ledger.genesis.victim_vault_motes
        );
    }

    #[test]
    fn duplicate_block_log_index_is_rejected() {
        let mut dataset = sample_archive_dataset();
        let dup = dataset.events[0].clone();
        dataset.events.push(dup);
        assert_eq!(
            run_forensics(&dataset).unwrap_err(),
            ForensicsError::InvalidConfig("duplicate (block_number, log_index) archive event")
        );
    }

    #[test]
    fn dead_burn_address_is_auto_excluded() {
        let mut dataset = sample_archive_dataset();
        let dead = "0x000000000000000000000000000000000000dEaD";
        dataset.events.push(ArchiveEvent::Transfer {
            block_number: 27_350_000,
            log_index: 0,
            from: "0x4444444444444444444444444444444444444444".to_owned(),
            to: dead.to_owned(),
            amount: 5_000_000 * 1_000_000_000_000_000_000u128,
        });
        let res = run_forensics(&dataset).expect("forensics succeeds");
        assert!(!res
            .allocations
            .iter()
            .any(|a| a.bsc_address == BscAddress::DEAD.to_canonical_string()));
        let sum: u64 = res.allocations.iter().map(|a| a.allocation_motes).sum();
        assert_eq!(sum, dataset.total_restitution_motes);
    }
}
