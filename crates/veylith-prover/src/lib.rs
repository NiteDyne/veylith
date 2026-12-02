#![forbid(unsafe_code)]
//! Plonky3 (`0.9.0-rc.2`) FRI-STARK provers for Veylith.
//!
//! Includes:
//! - `VeyBatchAir`: batched accounting conservation AIR over the 64-bit Goldilocks prime field
//!   (`p = 2^64 - 2^32 + 1`), enforcing `in_motes == out_motes + fee_motes` via boolean bit
//!   decompositions (`out_motes < 2^59`, `fee_motes < 2^40`), pool monotonicity, and an in-circuit
//!   256-bit Poseidon2-12 cryptographic sponge chain (`init_digest -> final_digest`) over up to
//!   `MAX_BATCH_ROWS` transitions.
//! - `fcmp`: in-circuit depth-32 Poseidon2-12 Full-Chain Membership Proof AIR (`VeyFcmpAir`).
//!
//! Both circuits instantiate `TwoAdicFriPcs` over Goldilocks (`log_blowup = 2`, `num_queries = 56`,
//! `query_proof_of_work_bits = 16`, `128`-bit conjectured FRI security).

use std::fmt;

pub mod fcmp;
mod poseidon2_air;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::{default_goldilocks_poseidon2_12, Goldilocks, Poseidon2Goldilocks};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use serde::{Deserialize, Serialize};

use crate::poseidon2_air::{
    eval_poseidon2_in_circuit, fill_poseidon2_witness_row, poseidon2_12_block, POSEIDON_TOTAL_COLS,
    POSEIDON_WIDTH,
};

/// 256-bit algebraic batch rolling digest represented as 4 canonical Goldilocks field elements.
pub type BatchDigest = [u64; 4];

/// Domain tag for `VeyBatchAir` in-circuit Poseidon2-12 batch transition absorption.
pub const DOMAIN_BATCH_SPONGE: u64 = 0x5659_4C54_5F42_5405;

/// Goldilocks prime modulus `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;
/// Minimum padded STARK trace height (`2^4 = 16` rows).
pub const MIN_BATCH_TRACE_ROWS: usize = 16;
/// Maximum trace height (`2^14 = 16,384` rows), guaranteeing `MAX_BATCH_ROWS * 2^FEE_VALUE_BITS < 2^54`.
pub const MAX_BATCH_ROWS: usize = 16_384;
/// Bit width of verified `out_motes` (`2^59 ≈ 576.46M VYLT`, giving >460 years of tail-emission headroom
/// while keeping `2^59 + 2^54 < 2^60 << p = 2^64 - 2^32 + 1`).
pub const OUT_VALUE_BITS: usize = 59;
/// Bit width of verified `fee_motes` (`2^40 - 1 = ~1,099.5 VYLT` max fee per tx).
pub const FEE_VALUE_BITS: usize = 40;
/// Maximum exclusive output value (`2^59`).
pub const MAX_OUT_MOTES: u64 = 1u64 << OUT_VALUE_BITS;
/// Maximum exclusive fee value (`2^40`).
pub const MAX_FEE_MOTES: u64 = 1u64 << FEE_VALUE_BITS;
/// FRI blowup factor (`log_blowup = 2` -> `4x` LDE domain).
pub const FRI_LOG_BLOWUP: usize = 2;
/// FRI query count (`num_queries = 56`).
pub const FRI_NUM_QUERIES: usize = 56;
/// FRI query PoW grinding bits (`query_proof_of_work_bits = 16`).
pub const FRI_QUERY_POW_BITS: usize = 16;
/// Conjectured FRI soundness: `log_blowup * num_queries + query_pow_bits = 2 * 56 + 16 = 128` bits.
pub const CONJECTURED_SOUNDNESS_BITS: usize = FRI_LOG_BLOWUP * FRI_NUM_QUERIES + FRI_QUERY_POW_BITS;
/// Maximum accepted serialized STARK proof JSON byte length (`4 MiB`).
pub const MAX_PROOF_JSON_BYTES: usize = 4 * 1024 * 1024;

const COL_IS_ACTIVE: usize = 0;
const COL_IN_MOTES: usize = 1;
const COL_OUT_MOTES: usize = 2;
const COL_FEE_MOTES: usize = 3;
const COL_POOL_BEFORE: usize = 4;
const COL_POOL_AFTER: usize = 5;
const COL_BURNED_BEFORE: usize = 6;
const COL_BURNED_AFTER: usize = 7;
const COL_NULLIFIER_TAG: usize = 8;
const COL_OUTPUT_TAG: usize = 9;
const COL_DIGEST_BEFORE_0: usize = 10; // 10..14
const COL_DIGEST_AFTER_0: usize = 14; // 14..18
const COL_COUNT_BEFORE: usize = 18;
const COL_COUNT_AFTER: usize = 19;
const COL_OUT_BITS_START: usize = 20;
const COL_FEE_BITS_START: usize = COL_OUT_BITS_START + OUT_VALUE_BITS;
const COL_PIN_0: usize = COL_FEE_BITS_START + FEE_VALUE_BITS;
const NUM_COLS: usize = COL_PIN_0 + POSEIDON_TOTAL_COLS;
const NUM_PUBLIC_VALUES: usize = 14;

type Val = Goldilocks;
type Perm = Poseidon2Goldilocks<12>;
type SpongeHash = PaddingFreeSponge<Perm, 12, 8, 4>;
type TreeCompress = TruncatedPermutation<Perm, 2, 4, 12>;
type ValMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    SpongeHash,
    TreeCompress,
    2,
    4,
>;
type Challenge = BinomialExtensionField<Val, 2>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = DuplexChallenger<Val, Perm, 12, 8>;
type Dft = Radix2DitParallel<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

/// Canonical Plonky3 `0.9.0-rc.2` Goldilocks + Poseidon2-12 + TwoAdicFriPcs configuration.
pub type VeyStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// Underlying Plonky3 serialized STARK proof type.
pub type RawStarkProof = Proof<VeyStarkConfig>;

/// One shielded/ledger transaction transition entering a batch STARK proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchTransitionRow {
    pub in_motes: u64,
    pub out_motes: u64,
    pub fee_motes: u64,
    pub nullifier_hash: [u8; 32],
    pub output_commitment: [u8; 32],
}

/// Public inputs bound to a `VeyBatchProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPublicInputs {
    pub init_shielded_pool: u64,
    pub final_shielded_pool: u64,
    pub init_burned_fees: u64,
    pub final_burned_fees: u64,
    pub init_digest: BatchDigest,
    pub final_digest: BatchDigest,
    pub active_tx_count: u64,
    pub trace_rows: usize,
}

/// Self-contained serialized Plonky3 FRI-STARK batch transition proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeyBatchProof {
    pub public_inputs: BatchPublicInputs,
    pub proof_json: Vec<u8>,
}

impl VeyBatchProof {
    /// Serialized Plonky3 proof byte length.
    #[must_use]
    pub fn proof_bytes_len(&self) -> usize {
        self.proof_json.len()
    }
}

/// Structured error type for `veylith-prover`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverError {
    EmptyBatch,
    BatchTooLarge {
        count: usize,
        max: usize,
    },
    AmountOutOfRange {
        row: usize,
        field: &'static str,
        value: u64,
    },
    ConservationViolation {
        row: usize,
        in_motes: u64,
        expected: u64,
    },
    PoolUnderflow {
        row: usize,
        pool: u64,
        fee: u64,
    },
    InvalidPublicInputs(String),
    ProvingFailed(String),
    SerializationFailed(String),
    VerificationFailed(String),
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => write!(f, "cannot prove an empty transaction batch"),
            Self::BatchTooLarge { count, max } => {
                write!(f, "batch size {count} exceeds MAX_BATCH_ROWS ({max})")
            }
            Self::AmountOutOfRange { row, field, value } => {
                write!(
                    f,
                    "row {row} field '{field}' value {value} exceeds circuit bit width"
                )
            }
            Self::ConservationViolation {
                row,
                in_motes,
                expected,
            } => write!(
                f,
                "row {row} value conservation mismatch: in_motes={in_motes}, out+fee={expected}"
            ),
            Self::PoolUnderflow { row, pool, fee } => {
                write!(
                    f,
                    "row {row} shielded pool underflow: pool={pool}, fee={fee}"
                )
            }
            Self::InvalidPublicInputs(msg) => write!(f, "invalid public inputs: {msg}"),
            Self::ProvingFailed(msg) => write!(f, "Plonky3 STARK proving failed: {msg}"),
            Self::SerializationFailed(msg) => write!(f, "proof serialization failed: {msg}"),
            Self::VerificationFailed(msg) => write!(f, "Plonky3 STARK verification failed: {msg}"),
        }
    }
}

impl std::error::Error for ProverError {}

/// Degree-3 Algebraic Intermediate Representation for batched Veylith state transitions.
#[derive(Clone, Copy, Debug, Default)]
pub struct VeyBatchAir;

impl<F> BaseAir<F> for VeyBatchAir {
    fn width(&self) -> usize {
        NUM_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder> Air<AB> for VeyBatchAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();

        let pi_init_pool: AB::Expr = pis[0].into();
        let pi_final_pool: AB::Expr = pis[1].into();
        let pi_init_burned: AB::Expr = pis[2].into();
        let pi_final_burned: AB::Expr = pis[3].into();
        let pi_init_digest: [AB::Expr; 4] = core::array::from_fn(|i| pis[4 + i].into());
        let pi_final_digest: [AB::Expr; 4] = core::array::from_fn(|i| pis[8 + i].into());
        let pi_active_count: AB::Expr = pis[12].into();
        let pi_zero_check: AB::Expr = pis[13].into();

        // Execute exact 30-round Goldilocks Poseidon2-12 permutation on every row.
        let pose_out = eval_poseidon2_in_circuit(builder, local, COL_PIN_0);

        let is_active: AB::Expr = local[COL_IS_ACTIVE].into();
        let inactive: AB::Expr = AB::Expr::ONE - is_active.clone();

        // is_active must be boolean (0 or 1).
        builder.assert_bool(local[COL_IS_ACTIVE]);

        // Value bit-decompositions: out_bits[0..59] and fee_bits[0..40].
        let mut out_reconstructed = AB::Expr::ZERO;
        let mut pow2 = AB::Expr::ONE;
        for bit_idx in 0..OUT_VALUE_BITS {
            let bit_var = local[COL_OUT_BITS_START + bit_idx];
            builder.assert_bool(bit_var);
            out_reconstructed += bit_var.into() * pow2.clone();
            pow2 = pow2.clone() + pow2;
        }
        builder.assert_eq(local[COL_OUT_MOTES], out_reconstructed);

        let mut fee_reconstructed = AB::Expr::ZERO;
        let mut fee_pow2 = AB::Expr::ONE;
        for bit_idx in 0..FEE_VALUE_BITS {
            let bit_var = local[COL_FEE_BITS_START + bit_idx];
            builder.assert_bool(bit_var);
            fee_reconstructed += bit_var.into() * fee_pow2.clone();
            fee_pow2 = fee_pow2.clone() + fee_pow2;
        }
        builder.assert_eq(local[COL_FEE_MOTES], fee_reconstructed);

        // Padding rows (`is_active == 0`) must carry zero amounts, fees, and transaction tags.
        builder.assert_zero(inactive.clone() * local[COL_IN_MOTES].into());
        builder.assert_zero(inactive.clone() * local[COL_OUT_MOTES].into());
        builder.assert_zero(inactive.clone() * local[COL_FEE_MOTES].into());
        builder.assert_zero(inactive.clone() * local[COL_NULLIFIER_TAG].into());
        builder.assert_zero(inactive.clone() * local[COL_OUTPUT_TAG].into());

        // Exact value conservation on every row (integers cannot wrap mod p).
        builder.assert_eq(
            local[COL_IN_MOTES],
            local[COL_OUT_MOTES].into() + local[COL_FEE_MOTES].into(),
        );

        // Shielded pool & burned-fee updates on every row.
        builder.assert_eq(
            local[COL_POOL_BEFORE],
            local[COL_POOL_AFTER].into() + local[COL_FEE_MOTES].into(),
        );
        builder.assert_eq(
            local[COL_BURNED_AFTER],
            local[COL_BURNED_BEFORE].into() + local[COL_FEE_MOTES].into(),
        );
        builder.assert_eq(
            local[COL_COUNT_AFTER],
            local[COL_COUNT_BEFORE].into() + is_active.clone(),
        );

        // Bind Poseidon2-12 sponge inputs to (digest_before[0..4], nf_tag, cm_tag, out_motes, fee_motes, DOMAIN_BATCH_SPONGE).
        for i in 0..4 {
            builder.assert_eq(
                local[COL_PIN_0 + i],
                is_active.clone() * local[COL_DIGEST_BEFORE_0 + i].into(),
            );
        }
        builder.assert_eq(
            local[COL_PIN_0 + 4],
            is_active.clone() * local[COL_NULLIFIER_TAG].into(),
        );
        builder.assert_eq(
            local[COL_PIN_0 + 5],
            is_active.clone() * local[COL_OUTPUT_TAG].into(),
        );
        builder.assert_eq(
            local[COL_PIN_0 + 6],
            is_active.clone() * local[COL_OUT_MOTES].into(),
        );
        builder.assert_eq(
            local[COL_PIN_0 + 7],
            is_active.clone() * local[COL_FEE_MOTES].into(),
        );
        builder.assert_eq(
            local[COL_PIN_0 + 8],
            is_active.clone() * AB::Expr::from_u64(DOMAIN_BATCH_SPONGE),
        );
        builder.assert_zero(local[COL_PIN_0 + 9].into());
        builder.assert_zero(local[COL_PIN_0 + 10].into());
        builder.assert_zero(local[COL_PIN_0 + 11].into());

        // Cryptographic Poseidon2-12 digest update on active rows; pass-through on padding.
        for (i, pose_i) in pose_out.iter().take(4).enumerate() {
            let active_err = local[COL_DIGEST_AFTER_0 + i].into() - pose_i.clone();
            let idle_err =
                local[COL_DIGEST_AFTER_0 + i].into() - local[COL_DIGEST_BEFORE_0 + i].into();
            builder.assert_zero(is_active.clone() * active_err + inactive.clone() * idle_err);
        }

        // Inter-row continuity + monotonically non-increasing `is_active`.
        let mut when_transition = builder.when_transition();
        when_transition.assert_eq(next[COL_POOL_BEFORE], local[COL_POOL_AFTER]);
        when_transition.assert_eq(next[COL_BURNED_BEFORE], local[COL_BURNED_AFTER]);
        for i in 0..4 {
            when_transition.assert_eq(next[COL_DIGEST_BEFORE_0 + i], local[COL_DIGEST_AFTER_0 + i]);
        }
        when_transition.assert_eq(next[COL_COUNT_BEFORE], local[COL_COUNT_AFTER]);
        when_transition.assert_zero(
            next[COL_IS_ACTIVE].into() * (AB::Expr::ONE - local[COL_IS_ACTIVE].into()),
        );

        // First-row boundary constraints.
        let mut when_first = builder.when_first_row();
        when_first.assert_eq(local[COL_IS_ACTIVE], AB::Expr::ONE);
        when_first.assert_eq(local[COL_POOL_BEFORE], pi_init_pool);
        when_first.assert_eq(local[COL_BURNED_BEFORE], pi_init_burned);
        for (i, d_i) in pi_init_digest.into_iter().enumerate() {
            when_first.assert_eq(local[COL_DIGEST_BEFORE_0 + i], d_i);
        }
        when_first.assert_eq(local[COL_COUNT_BEFORE], pi_zero_check);

        // Last-row boundary constraints.
        let mut when_last = builder.when_last_row();
        when_last.assert_eq(local[COL_POOL_AFTER], pi_final_pool);
        when_last.assert_eq(local[COL_BURNED_AFTER], pi_final_burned);
        for (i, d_i) in pi_final_digest.into_iter().enumerate() {
            when_last.assert_eq(local[COL_DIGEST_AFTER_0 + i], d_i);
        }
        when_last.assert_eq(local[COL_COUNT_AFTER], pi_active_count);
    }
}

/// Reduce 32 bytes canonically into a Goldilocks element in `[0, p)`.
#[must_use]
pub fn digest32_to_goldilocks_u64(domain: &[u8], bytes: &[u8; 32]) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(bytes);
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 8];
    loop {
        xof.fill(&mut buf);
        let candidate = u64::from_le_bytes(buf);
        if candidate < GOLDILOCKS_MODULUS {
            return candidate;
        }
    }
}

fn validate_batch_digest(label: &str, d: &BatchDigest) -> Result<(), ProverError> {
    for (i, &limb) in d.iter().enumerate() {
        if limb >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "{label}[{i}] ({limb}) is not canonical modulo Goldilocks"
            )));
        }
    }
    Ok(())
}

/// Independently compute the Poseidon2-12 rolling `BatchDigest` over `rows` starting from `init_digest`.
#[must_use]
pub fn compute_batch_final_digest(
    init_digest: BatchDigest,
    rows: &[BatchTransitionRow],
) -> BatchDigest {
    let mut cur: [Goldilocks; 4] = core::array::from_fn(|i| Goldilocks::new(init_digest[i]));
    for tx in rows {
        let nf_tag = Goldilocks::new(digest32_to_goldilocks_u64(
            b"veylith-stark-nf-tag-v1",
            &tx.nullifier_hash,
        ));
        let cm_tag = Goldilocks::new(digest32_to_goldilocks_u64(
            b"veylith-stark-cm-tag-v1",
            &tx.output_commitment,
        ));
        let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
        pin[0..4].copy_from_slice(&cur);
        pin[4] = nf_tag;
        pin[5] = cm_tag;
        pin[6] = Goldilocks::new(tx.out_motes);
        pin[7] = Goldilocks::new(tx.fee_motes);
        pin[8] = Goldilocks::new(DOMAIN_BATCH_SPONGE);
        let out = poseidon2_12_block(pin);
        cur = [out[0], out[1], out[2], out[3]];
    }
    core::array::from_fn(|i| cur[i].as_canonical_u64())
}

/// Construct the canonical `Plonky3` `0.9.0-rc.2` Goldilocks + Poseidon2-12 FRI configuration.
#[must_use]
pub fn default_stark_config() -> VeyStarkConfig {
    let perm: Perm = default_goldilocks_poseidon2_12();
    let hash = SpongeHash::new(perm.clone());
    let compress = TreeCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    VeyStarkConfig::new(pcs, challenger)
}

/// Convert validated `BatchPublicInputs` to canonical `Goldilocks` public values.
pub fn public_inputs_to_field_vec(pis: &BatchPublicInputs) -> Result<Vec<Goldilocks>, ProverError> {
    if pis.trace_rows < MIN_BATCH_TRACE_ROWS
        || pis.trace_rows > MAX_BATCH_ROWS
        || !pis.trace_rows.is_power_of_two()
    {
        return Err(ProverError::InvalidPublicInputs(format!(
            "trace_rows ({}) must be a power of two in [{MIN_BATCH_TRACE_ROWS}, {MAX_BATCH_ROWS}]",
            pis.trace_rows
        )));
    }
    if pis.active_tx_count == 0 || pis.active_tx_count > pis.trace_rows as u64 {
        return Err(ProverError::InvalidPublicInputs(format!(
            "active_tx_count ({}) out of bounds for {} trace rows",
            pis.active_tx_count, pis.trace_rows
        )));
    }
    if pis.init_shielded_pool >= MAX_OUT_MOTES || pis.init_burned_fees >= MAX_OUT_MOTES {
        return Err(ProverError::InvalidPublicInputs(format!(
            "initial pool or burned fees exceed {OUT_VALUE_BITS}-bit bound"
        )));
    }
    if pis.final_shielded_pool > pis.init_shielded_pool {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "final_shielded_pool exceeds init_shielded_pool",
        )));
    }
    let total_fees = pis.init_shielded_pool - pis.final_shielded_pool;
    let max_possible_fees = pis.active_tx_count.saturating_mul(MAX_FEE_MOTES - 1);
    if total_fees > max_possible_fees {
        return Err(ProverError::InvalidPublicInputs(format!(
            "total_fees ({total_fees}) exceeds batch fee capacity ({max_possible_fees})"
        )));
    }
    let expected_final_burned = pis
        .init_burned_fees
        .checked_add(total_fees)
        .ok_or_else(|| ProverError::InvalidPublicInputs(String::from("burned_fees overflow")))?;
    if pis.final_burned_fees != expected_final_burned {
        return Err(ProverError::InvalidPublicInputs(format!(
            "final_burned_fees ({}) != init_burned_fees + fees ({expected_final_burned})",
            pis.final_burned_fees
        )));
    }
    validate_batch_digest("init_digest", &pis.init_digest)?;
    validate_batch_digest("final_digest", &pis.final_digest)?;

    Ok(vec![
        Goldilocks::new(pis.init_shielded_pool),
        Goldilocks::new(pis.final_shielded_pool),
        Goldilocks::new(pis.init_burned_fees),
        Goldilocks::new(pis.final_burned_fees),
        Goldilocks::new(pis.init_digest[0]),
        Goldilocks::new(pis.init_digest[1]),
        Goldilocks::new(pis.init_digest[2]),
        Goldilocks::new(pis.init_digest[3]),
        Goldilocks::new(pis.final_digest[0]),
        Goldilocks::new(pis.final_digest[1]),
        Goldilocks::new(pis.final_digest[2]),
        Goldilocks::new(pis.final_digest[3]),
        Goldilocks::new(pis.active_tx_count),
        Goldilocks::ZERO,
    ])
}

fn build_trace_and_public_inputs(
    rows: &[BatchTransitionRow],
    init_shielded_pool: u64,
    init_burned_fees: u64,
    init_digest: BatchDigest,
) -> Result<
    (
        RowMajorMatrix<Goldilocks>,
        BatchPublicInputs,
        Vec<Goldilocks>,
    ),
    ProverError,
> {
    if rows.is_empty() {
        return Err(ProverError::EmptyBatch);
    }
    if rows.len() > MAX_BATCH_ROWS {
        return Err(ProverError::BatchTooLarge {
            count: rows.len(),
            max: MAX_BATCH_ROWS,
        });
    }
    if init_shielded_pool >= MAX_OUT_MOTES {
        return Err(ProverError::AmountOutOfRange {
            row: 0,
            field: "init_shielded_pool",
            value: init_shielded_pool,
        });
    }
    if init_burned_fees >= MAX_OUT_MOTES {
        return Err(ProverError::AmountOutOfRange {
            row: 0,
            field: "init_burned_fees",
            value: init_burned_fees,
        });
    }
    validate_batch_digest("init_digest", &init_digest)?;

    let trace_rows = rows.len().next_power_of_two().max(MIN_BATCH_TRACE_ROWS);
    let active_tx_count = rows.len() as u64;

    let mut values = Goldilocks::zero_vec(trace_rows * NUM_COLS);
    let mut cur_pool = init_shielded_pool;
    let mut cur_burned = init_burned_fees;
    let mut cur_digest: [Goldilocks; 4] = core::array::from_fn(|i| Goldilocks::new(init_digest[i]));
    let mut cur_count = 0u64;
    let zero_pin = [Goldilocks::ZERO; POSEIDON_WIDTH];

    for idx in 0..trace_rows {
        let row_slice = &mut values[idx * NUM_COLS..(idx + 1) * NUM_COLS];
        if let Some(tx) = rows.get(idx) {
            if tx.out_motes >= MAX_OUT_MOTES {
                return Err(ProverError::AmountOutOfRange {
                    row: idx,
                    field: "out_motes",
                    value: tx.out_motes,
                });
            }
            if tx.fee_motes >= MAX_FEE_MOTES {
                return Err(ProverError::AmountOutOfRange {
                    row: idx,
                    field: "fee_motes",
                    value: tx.fee_motes,
                });
            }
            let expected_in =
                tx.out_motes
                    .checked_add(tx.fee_motes)
                    .ok_or(ProverError::AmountOutOfRange {
                        row: idx,
                        field: "in_motes",
                        value: tx.in_motes,
                    })?;
            if tx.in_motes != expected_in {
                return Err(ProverError::ConservationViolation {
                    row: idx,
                    in_motes: tx.in_motes,
                    expected: expected_in,
                });
            }
            if cur_pool < tx.fee_motes {
                return Err(ProverError::PoolUnderflow {
                    row: idx,
                    pool: cur_pool,
                    fee: tx.fee_motes,
                });
            }

            let next_pool = cur_pool - tx.fee_motes;
            let next_burned = cur_burned + tx.fee_motes;
            let next_count = cur_count + 1;
            let nf_tag = Goldilocks::new(digest32_to_goldilocks_u64(
                b"veylith-stark-nf-tag-v1",
                &tx.nullifier_hash,
            ));
            let cm_tag = Goldilocks::new(digest32_to_goldilocks_u64(
                b"veylith-stark-cm-tag-v1",
                &tx.output_commitment,
            ));
            let out_f = Goldilocks::new(tx.out_motes);
            let fee_f = Goldilocks::new(tx.fee_motes);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            pin[0..4].copy_from_slice(&cur_digest);
            pin[4] = nf_tag;
            pin[5] = cm_tag;
            pin[6] = out_f;
            pin[7] = fee_f;
            pin[8] = Goldilocks::new(DOMAIN_BATCH_SPONGE);
            let next_digest = fill_poseidon2_witness_row(row_slice, COL_PIN_0, pin);

            row_slice[COL_IS_ACTIVE] = Goldilocks::ONE;
            row_slice[COL_IN_MOTES] = Goldilocks::new(tx.in_motes);
            row_slice[COL_OUT_MOTES] = out_f;
            row_slice[COL_FEE_MOTES] = fee_f;
            row_slice[COL_POOL_BEFORE] = Goldilocks::new(cur_pool);
            row_slice[COL_POOL_AFTER] = Goldilocks::new(next_pool);
            row_slice[COL_BURNED_BEFORE] = Goldilocks::new(cur_burned);
            row_slice[COL_BURNED_AFTER] = Goldilocks::new(next_burned);
            row_slice[COL_NULLIFIER_TAG] = nf_tag;
            row_slice[COL_OUTPUT_TAG] = cm_tag;
            row_slice[COL_DIGEST_BEFORE_0..COL_DIGEST_BEFORE_0 + 4].copy_from_slice(&cur_digest);
            row_slice[COL_DIGEST_AFTER_0..COL_DIGEST_AFTER_0 + 4].copy_from_slice(&next_digest);
            row_slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            row_slice[COL_COUNT_AFTER] = Goldilocks::new(next_count);

            for bit in 0..OUT_VALUE_BITS {
                if ((tx.out_motes >> bit) & 1) == 1 {
                    row_slice[COL_OUT_BITS_START + bit] = Goldilocks::ONE;
                }
            }
            for bit in 0..FEE_VALUE_BITS {
                if ((tx.fee_motes >> bit) & 1) == 1 {
                    row_slice[COL_FEE_BITS_START + bit] = Goldilocks::ONE;
                }
            }

            cur_pool = next_pool;
            cur_burned = next_burned;
            cur_digest = next_digest;
            cur_count = next_count;
        } else {
            // Padding row: is_active = 0, zero amounts/bits/Poseidon inputs, unchanged pool/burned/digest/count.
            row_slice[COL_IS_ACTIVE] = Goldilocks::ZERO;
            row_slice[COL_POOL_BEFORE] = Goldilocks::new(cur_pool);
            row_slice[COL_POOL_AFTER] = Goldilocks::new(cur_pool);
            row_slice[COL_BURNED_BEFORE] = Goldilocks::new(cur_burned);
            row_slice[COL_BURNED_AFTER] = Goldilocks::new(cur_burned);
            row_slice[COL_DIGEST_BEFORE_0..COL_DIGEST_BEFORE_0 + 4].copy_from_slice(&cur_digest);
            row_slice[COL_DIGEST_AFTER_0..COL_DIGEST_AFTER_0 + 4].copy_from_slice(&cur_digest);
            row_slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            row_slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);
            let _ = fill_poseidon2_witness_row(row_slice, COL_PIN_0, zero_pin);
        }
    }

    let public_inputs = BatchPublicInputs {
        init_shielded_pool,
        final_shielded_pool: cur_pool,
        init_burned_fees,
        final_burned_fees: cur_burned,
        init_digest,
        final_digest: core::array::from_fn(|i| cur_digest[i].as_canonical_u64()),
        active_tx_count,
        trace_rows,
    };
    let pis_vec = public_inputs_to_field_vec(&public_inputs)?;
    let trace = RowMajorMatrix::new(values, NUM_COLS);
    Ok((trace, public_inputs, pis_vec))
}

/// Generate a raw `Plonky3` STARK proof and validated public inputs without JSON overhead.
pub fn prove_batch_raw(
    rows: &[BatchTransitionRow],
    init_shielded_pool: u64,
    init_burned_fees: u64,
    init_digest: BatchDigest,
) -> Result<(RawStarkProof, BatchPublicInputs), ProverError> {
    let (trace, public_inputs, pis_vec) =
        build_trace_and_public_inputs(rows, init_shielded_pool, init_burned_fees, init_digest)?;
    let config = default_stark_config();
    let proof = prove(&config, &VeyBatchAir, trace, &pis_vec)
        .map_err(|err| ProverError::ProvingFailed(format!("{err:?}")))?;
    Ok((proof, public_inputs))
}

/// Verify an in-memory `Plonky3` STARK proof directly against `BatchPublicInputs`.
pub fn verify_batch_raw(
    proof: &RawStarkProof,
    public_inputs: &BatchPublicInputs,
) -> Result<(), ProverError> {
    let pis_vec = public_inputs_to_field_vec(public_inputs)?;
    let expected_degree_bits = public_inputs.trace_rows.trailing_zeros() as usize;
    if proof.degree_bits != expected_degree_bits {
        return Err(ProverError::VerificationFailed(format!(
            "proof degree_bits ({}) != expected ({expected_degree_bits})",
            proof.degree_bits
        )));
    }
    let config = default_stark_config();
    verify(&config, &VeyBatchAir, proof, &pis_vec)
        .map_err(|err| ProverError::VerificationFailed(format!("{err:?}")))
}

/// Generate a portable, serialized `VeyBatchProof` for a batch of transaction transitions.
pub fn prove_batch(
    rows: &[BatchTransitionRow],
    init_shielded_pool: u64,
    init_burned_fees: u64,
    init_digest: BatchDigest,
) -> Result<VeyBatchProof, ProverError> {
    let (raw_proof, public_inputs) =
        prove_batch_raw(rows, init_shielded_pool, init_burned_fees, init_digest)?;
    let proof_json = serde_json::to_vec(&raw_proof)
        .map_err(|err| ProverError::SerializationFailed(err.to_string()))?;
    Ok(VeyBatchProof {
        public_inputs,
        proof_json,
    })
}

/// Verify a portable `VeyBatchProof` (bounds, canonical Goldilocks checks, deserialization, and FRI-STARK check).
pub fn verify_batch(batch_proof: &VeyBatchProof) -> Result<(), ProverError> {
    if batch_proof.proof_json.len() > MAX_PROOF_JSON_BYTES {
        return Err(ProverError::SerializationFailed(format!(
            "proof_json ({} bytes) exceeds MAX_PROOF_JSON_BYTES ({MAX_PROOF_JSON_BYTES})",
            batch_proof.proof_json.len()
        )));
    }
    let raw_proof: RawStarkProof = serde_json::from_slice(&batch_proof.proof_json)
        .map_err(|err| ProverError::SerializationFailed(err.to_string()))?;
    verify_batch_raw(&raw_proof, &batch_proof.public_inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rows(count: usize) -> Vec<BatchTransitionRow> {
        (0..count)
            .map(|i| {
                let mut nf = [0u8; 32];
                let mut cm = [0u8; 32];
                nf[0..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
                cm[0..8].copy_from_slice(&(i as u64 + 90_000).to_le_bytes());
                let out_motes = 1_000_000_000u64 + (i as u64) * 123_457;
                let fee_motes = 50_000u64 + ((i as u64) % 17) * 1_000;
                BatchTransitionRow {
                    in_motes: out_motes + fee_motes,
                    out_motes,
                    fee_motes,
                    nullifier_hash: nf,
                    output_commitment: cm,
                }
            })
            .collect()
    }

    #[test]
    fn proves_and_verifies_padded_16_row_batch_roundtrip() {
        let rows = sample_rows(11);
        let init_pool = 10_000_000_000_000u64;
        let init_burned = 42_000_000u64;
        let init_digest = [11, 29, 0, 0];
        let proof =
            prove_batch(&rows, init_pool, init_burned, init_digest).expect("prove 11->16 batch");
        assert_eq!(proof.public_inputs.trace_rows, 16);
        assert_eq!(proof.public_inputs.active_tx_count, 11);
        let total_fees: u64 = rows.iter().map(|r| r.fee_motes).sum();
        assert_eq!(
            proof.public_inputs.final_shielded_pool,
            init_pool - total_fees
        );
        assert_eq!(
            proof.public_inputs.final_burned_fees,
            init_burned + total_fees
        );
        assert_eq!(
            proof.public_inputs.final_digest,
            compute_batch_final_digest(init_digest, &rows)
        );
        verify_batch(&proof).expect("verify 11->16 batch");
    }

    #[test]
    fn proves_and_verifies_256_row_batch_and_json_roundtrip() {
        let rows = sample_rows(256);
        let init_pool = 80_000_000 * 1_000_000_000u64;
        let init_digest = [7, 13, 19, 23];
        let proof = prove_batch(&rows, init_pool, 0, init_digest).expect("prove 256 batch");
        assert_eq!(proof.public_inputs.trace_rows, 256);
        assert!(!proof.proof_json.is_empty());
        assert_eq!(
            proof.public_inputs.final_digest,
            compute_batch_final_digest(init_digest, &rows)
        );

        let wire = serde_json::to_vec(&proof).expect("encode batch proof");
        let decoded: VeyBatchProof = serde_json::from_slice(&wire).expect("decode batch proof");
        verify_batch(&decoded).expect("verify decoded 256 batch proof");
    }

    #[test]
    fn rejects_tampered_public_inputs() {
        let rows = sample_rows(16);
        let init_digest = [3, 5, 7, 11];
        let proof = prove_batch(&rows, 50_000_000_000, 100_000, init_digest).expect("prove 16");

        let mut bad_pool = proof.clone();
        bad_pool.public_inputs.final_shielded_pool -= 1;
        bad_pool.public_inputs.final_burned_fees += 1;
        assert!(verify_batch(&bad_pool).is_err());

        for lane in 0..4 {
            let mut bad_digest = proof.clone();
            bad_digest.public_inputs.final_digest[lane] ^= 1;
            assert!(verify_batch(&bad_digest).is_err());
        }

        // Changing any transaction's out_motes alters the Poseidon2 sponge final_digest.
        let mut alt_rows = rows.clone();
        alt_rows[0].out_motes += 1;
        alt_rows[0].in_motes += 1;
        assert_ne!(
            compute_batch_final_digest(init_digest, &alt_rows),
            proof.public_inputs.final_digest
        );

        let mut bad_count = proof.clone();
        bad_count.public_inputs.active_tx_count -= 1;
        assert!(verify_batch(&bad_count).is_err());
    }

    #[test]
    fn rejects_tampered_proof_payload() {
        let rows = sample_rows(16);
        let mut proof = prove_batch(&rows, 50_000_000_000, 0, [1, 2, 3, 4]).expect("prove 16");
        assert!(verify_batch(&proof).is_ok());

        // Flip digits in serialized Plonky3 proof JSON safely inside valid JSON characters.
        let mut flipped = false;
        for byte in &mut proof.proof_json {
            if byte.is_ascii_digit() {
                *byte = if *byte == b'0' { b'1' } else { b'0' };
                flipped = true;
                break;
            }
        }
        assert!(flipped);
        assert!(verify_batch(&proof).is_err());

        let oversized = VeyBatchProof {
            public_inputs: proof.public_inputs,
            proof_json: vec![b' '; MAX_PROOF_JSON_BYTES + 1],
        };
        assert!(matches!(
            verify_batch(&oversized),
            Err(ProverError::SerializationFailed(_))
        ));
    }

    #[test]
    fn rejects_invalid_conservation_and_underflow_witnesses_and_raw_forgeries() {
        let mut bad_cons = sample_rows(16);
        bad_cons[4].in_motes += 1;
        assert!(matches!(
            prove_batch(&bad_cons, 50_000_000_000, 0, [1, 2, 0, 0]),
            Err(ProverError::ConservationViolation { row: 4, .. })
        ));

        let rows = sample_rows(16);
        let too_small_pool: u64 = rows.iter().map(|r| r.fee_motes).sum::<u64>() - 1;
        assert!(matches!(
            prove_batch(&rows, too_small_pool, 0, [1, 2, 0, 0]),
            Err(ProverError::PoolUnderflow { .. })
        ));

        let mut bad_fee_bits = sample_rows(16);
        bad_fee_bits[0].fee_motes = MAX_FEE_MOTES;
        bad_fee_bits[0].in_motes = bad_fee_bits[0].out_motes + MAX_FEE_MOTES;
        assert!(matches!(
            prove_batch(&bad_fee_bits, 50_000_000_000, 0, [1, 2, 0, 0]),
            Err(ProverError::AmountOutOfRange {
                row: 0,
                field: "fee_motes",
                ..
            })
        ));

        // Confirm underflow/wraparound public input (`final_pool > init_pool`) fails validation even before FRI,
        // and mutated OOD trace evaluations fail STARK verification.
        let (mut raw, pis) =
            prove_batch_raw(&rows, 50_000_000_000, 0, [1, 2, 0, 0]).expect("prove raw");
        let mut wrapped_pis = pis.clone();
        wrapped_pis.final_shielded_pool = GOLDILOCKS_MODULUS - 5;
        assert!(matches!(
            verify_batch_raw(&raw, &wrapped_pis),
            Err(ProverError::InvalidPublicInputs(_))
        ));

        raw.degree_bits += 1;
        assert!(matches!(
            verify_batch_raw(&raw, &pis),
            Err(ProverError::VerificationFailed(_))
        ));
        raw.degree_bits -= 1;

        raw.opened_values.trace_local[COL_IN_MOTES] += Challenge::ONE;
        assert!(verify_batch_raw(&raw, &pis).is_err());
    }

    #[test]
    fn conjectured_soundness_meets_128_bit_target() {
        const { assert!(CONJECTURED_SOUNDNESS_BITS >= 128) };
        const { assert!(CONJECTURED_SOUNDNESS_BITS == 128) };
        const { assert!(<Goldilocks as p3_field::TwoAdicField>::TWO_ADICITY >= 16) };
        let perm = default_goldilocks_poseidon2_12();
        let hash = SpongeHash::new(perm.clone());
        let compress = TreeCompress::new(perm);
        let val_mmcs = ValMmcs::new(hash, compress, 0);
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs);
        let fri_params = FriParameters {
            log_blowup: FRI_LOG_BLOWUP,
            log_final_poly_len: 0,
            max_log_arity: 1,
            num_queries: FRI_NUM_QUERIES,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: FRI_QUERY_POW_BITS,
            mmcs: challenge_mmcs,
        };
        assert_eq!(fri_params.conjectured_soundness_bits(), 128);
        assert!(fri_params.conjectured_soundness_bits() >= 128);
    }

    #[test]
    fn proves_and_verifies_59_bit_tail_emission_headroom_and_rejects_overflow() {
        // 200M VYLT exceeds the old 57-bit ceiling (2^57 ~ 144.1M VYLT) while remaining strictly < 2^59.
        const LARGE_OUT: u64 = 200_000_000u64 * 1_000_000_000u64;
        const { assert!(LARGE_OUT > (1u64 << 57)) };
        const { assert!(LARGE_OUT < MAX_OUT_MOTES) };

        let mut rows = sample_rows(16);
        let fee = rows[0].fee_motes;
        rows[0].out_motes = LARGE_OUT;
        rows[0].in_motes = LARGE_OUT + fee;

        let init_pool = rows.iter().map(|r| r.fee_motes).sum::<u64>() + 50_000_000;
        let proof =
            prove_batch(&rows, init_pool, 0, [1, 2, 0, 0]).expect("59-bit prove must succeed");
        verify_batch(&proof).expect("59-bit verify must succeed");

        let mut overflow_rows = sample_rows(16);
        overflow_rows[0].out_motes = MAX_OUT_MOTES;
        overflow_rows[0].in_motes = MAX_OUT_MOTES + overflow_rows[0].fee_motes;
        assert!(matches!(
            prove_batch(&overflow_rows, init_pool, 0, [1, 2, 0, 0]),
            Err(ProverError::AmountOutOfRange {
                row: 0,
                field: "out_motes",
                ..
            })
        ));
    }
}
