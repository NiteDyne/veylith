use std::fmt;

/// Typed errors enforcing ledger, restitution, MASP, and transaction invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    SupplyOverflow,
    ZeroAmount,
    InvalidAssetId,
    ClaimWindowClosed,
    ExceedsRestitutionVault,
    InvalidClaimProof,
    ClaimAlreadyProcessed,
    UnknownAnchorRoot,
    EmptyInputs,
    TxBatchTooLarge,
    DuplicateNoteOutput,
    DuplicateNullifier,
    InvalidMembershipProof,
    InvalidNoteCommitment,
    InvalidMemo,
    InvalidRangeProof,
    InvalidStealthKeys,
    InvalidBurnCommitment,
    InvalidSpendAuthorization,
    InvalidBalanceProof,
    InsufficientTransparentPool,
    ShieldedPoolUnderflow,
    MixedPassthroughForbidden,
    ArithmeticOverflow,
    InvalidSlashProof,
    UnknownStake,
    StakeAlreadySlashed,
    StakeAlreadyRegistered,
    InvalidEpochSchedule,
    FeeBelowBaseFee {
        paid_motes: u64,
        required_base_fee_motes: u64,
    },
    EpochAlreadySettled,
    DuplicateParticipationEntry,
    InvalidParticipationRounds,
    InsufficientTransparentBalance,
    InvalidTransparentNonce {
        expected: u64,
        got: u64,
    },
    InvalidTransparentSignature,
    InvalidTransparentAddress,
    CorruptSnapshot(&'static str),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FeeBelowBaseFee {
                paid_motes,
                required_base_fee_motes,
            } => write!(
                f,
                "transaction fee {paid_motes} motes is below active base fee {required_base_fee_motes} motes"
            ),
            Self::InvalidTransparentNonce { expected, got } => write!(
                f,
                "transparent account nonce mismatch: expected {expected}, got {got}"
            ),
            Self::CorruptSnapshot(reason) => f.write_str(reason),
            _ => {
                let msg = match self {
                    Self::SupplyOverflow => "genesis supply overflows u64 motes",
                    Self::ZeroAmount => "amount must be greater than zero",
                    Self::InvalidAssetId => "expected non-native MASP asset identifier",
                    Self::ClaimWindowClosed => "restitution claim window is closed",
                    Self::ExceedsRestitutionVault => "claim exceeds remaining restitution vault",
                    Self::InvalidClaimProof => "invalid victim restitution Merkle proof",
                    Self::ClaimAlreadyProcessed => "victim restitution claim already processed",
                    Self::UnknownAnchorRoot => "unknown accumulator anchor root",
                    Self::EmptyInputs => "shielded transaction must have at least one input",
                    Self::TxBatchTooLarge => {
                        "transaction input or output count exceeds protocol limit"
                    }
                    Self::DuplicateNoteOutput => {
                        "duplicate note commitment or stealth output_pubkey detected"
                    }
                    Self::DuplicateNullifier => "double-spend nullifier detected",
                    Self::InvalidMembershipProof => "invalid note accumulator membership proof",
                    Self::InvalidNoteCommitment => {
                        "output commitment hash does not match note payload"
                    }
                    Self::InvalidMemo => "encrypted note memo has invalid size",
                    Self::InvalidRangeProof => "invalid 64-bit Pedersen range proof",
                    Self::InvalidStealthKeys => "invalid or identity stealth key in shielded output",
                    Self::InvalidBurnCommitment => {
                        "invalid or identity validator burn commitment"
                    }
                    Self::InvalidSpendAuthorization => {
                        "invalid DLEQ spend authorization or nullifier"
                    }
                    Self::InvalidBalanceProof => "Pedersen value conservation proof failed",
                    Self::InsufficientTransparentPool => "insufficient transparent pool balance",
                    Self::ShieldedPoolUnderflow => {
                        "unshield or shielded fee exceeds tracked shielded pool supply"
                    }
                    Self::MixedPassthroughForbidden => {
                        "mixed transaction cannot combine transparent inputs and outputs in one tx"
                    }
                    Self::ArithmeticOverflow => "checked arithmetic overflow",
                    Self::InvalidSlashProof => "invalid VeilStake equivocation slash proof",
                    Self::UnknownStake => "stake entry not registered for epoch",
                    Self::StakeAlreadySlashed => "validator stake already slashed",
                    Self::StakeAlreadyRegistered => "validator stake already registered for epoch",
                    Self::InvalidEpochSchedule => "invalid epoch schedule rounds",
                    Self::EpochAlreadySettled => "epoch validator rewards already settled",
                    Self::DuplicateParticipationEntry => {
                        "duplicate validator entry in epoch participation list"
                    }
                    Self::InvalidParticipationRounds => {
                        "participated rounds exceed registered epoch_rounds"
                    }
                    Self::InsufficientTransparentBalance => {
                        "insufficient transparent account balance"
                    }
                    Self::InvalidTransparentSignature => {
                        "invalid Schnorr authorization signature for transparent account"
                    }
                    Self::InvalidTransparentAddress => {
                        "invalid or identity transparent account public key"
                    }
                    Self::FeeBelowBaseFee { .. }
                    | Self::InvalidTransparentNonce { .. }
                    | Self::CorruptSnapshot(_) => "",
                };
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for LedgerError {}
