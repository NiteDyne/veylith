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
    UnsupportedCryptoSuite(u8),
    ShieldedPoolFrozen,
    ShieldedPoolNotFrozen,
    DuplicateRecoveryCommitment,
    InvalidRecoveryCommitment,
    UnknownRecoveryCommitment,
    RecoveryCommitmentAlreadyClaimed,
    InsufficientValidatorSelfBond,
    ValidatorAlreadyRegistered,
    UnknownValidatorBond,
    ValidatorUnbonding,
    ValidatorNotUnbonding,
    UnbondingPeriodNotElapsed {
        unlock_epoch: u64,
        current_epoch: u64,
    },
    DelegationCapExceeded,
    ExceedsEcosystemInfraVault,
    ClassicalSuiteSunset,
    DuplicatePqAddress,
    PqAddressDirectoryFull,
    InvalidPqAddressBundle,
    InvalidPqProof(&'static str),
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
            Self::UnsupportedCryptoSuite(suite) => {
                write!(f, "unsupported transaction crypto suite: 0x{suite:02x}")
            }
            Self::UnbondingPeriodNotElapsed {
                unlock_epoch,
                current_epoch,
            } => write!(
                f,
                "validator unbonding locked until epoch {unlock_epoch} (current epoch {current_epoch})"
            ),
            Self::InvalidPqProof(reason) => write!(f, "invalid post-quantum proof: {reason}"),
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
                    Self::ShieldedPoolFrozen => {
                        "shielded pool is frozen by emergency quantum guardrail"
                    }
                    Self::ShieldedPoolNotFrozen => "shielded pool is not frozen",
                    Self::DuplicateRecoveryCommitment => "PQ recovery commitment already registered",
                    Self::InvalidRecoveryCommitment => "PQ recovery commitment cannot be all-zero",
                    Self::UnknownRecoveryCommitment => {
                        "PQ recovery preimage does not match any registered commitment"
                    }
                    Self::RecoveryCommitmentAlreadyClaimed => {
                        "PQ recovery commitment already claimed"
                    }
                    Self::InsufficientValidatorSelfBond => {
                        "validator self-bond is below MIN_VALIDATOR_SELF_BOND_VYLT"
                    }
                    Self::ValidatorAlreadyRegistered => {
                        "validator bond or burn commitment already registered"
                    }
                    Self::UnknownValidatorBond => "validator bond not found",
                    Self::ValidatorUnbonding => "validator bond is currently unbonding",
                    Self::ValidatorNotUnbonding => "validator bond has not requested unbonding",
                    Self::DelegationCapExceeded => {
                        "delegation exceeds MAX_DELEGATION_MULTIPLE times validator self-bond"
                    }
                    Self::ExceedsEcosystemInfraVault => {
                        "grant exceeds remaining ecosystem_infra_remaining_motes"
                    }
                    Self::ClassicalSuiteSunset => {
                        "classical v1 cryptographic suite is disabled under pq_only_mode"
                    }
                    Self::DuplicatePqAddress => {
                        "compact PQ shielded address is already registered in directory"
                    }
                    Self::PqAddressDirectoryFull => {
                        "on-chain PQ address directory has reached capacity"
                    }
                    Self::InvalidPqAddressBundle => {
                        "invalid PQ receive address owner_pk or hybrid KEM public key"
                    }
                    Self::FeeBelowBaseFee { .. }
                    | Self::InvalidTransparentNonce { .. }
                    | Self::UnsupportedCryptoSuite(_)
                    | Self::UnbondingPeriodNotElapsed { .. }
                    | Self::InvalidPqProof(_)
                    | Self::CorruptSnapshot(_) => "",
                };
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for LedgerError {}
