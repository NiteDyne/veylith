#![forbid(unsafe_code)]
//! In-circuit Depth-32 Goldilocks Poseidon2-12 Full-Chain Membership Proof (FCMP) STARK.
//!
//! # Protocol Semantics
//! `VeyFcmpAir` proves batched spends in a single transparent `Plonky3 0.9.0-rc.2` FRI-STARK proof
//! (`128`-bit conjectured FRI soundness) against a depth-32 append-only Poseidon2 note accumulator
//! (`2^32 = 4,294,967,296` note slots):
//!
//! For each hidden spend `(spend_sk, value, asset_tag, rho, rcm, leaf_index, siblings[0..32])`:
//! 1. **Key derivation (`PK` row):** `owner_pk = Poseidon2(spend_sk[0..4], 0..0, DOMAIN_PK, 0..0)[0..4]`
//! 2. **Note commitment (`CM` row):** `cm = Poseidon2(owner_pk[0..4], value, asset_tag, rho, rcm, DOMAIN_NOTE, 0..0)[0..4]`
//! 3. **Nullifier binding (`NF` row):** `nf = Poseidon2(spend_sk[0..4], cm[0..4], DOMAIN_NF, rho, 0, 0)[0..4]`
//!    folded into dual BLAKE3-seeded Schwartz-Zippel public accumulators (`nf_acc1`, `nf_acc2`) bound
//!    to the ordered `nullifiers` vector verified externally for uniqueness.
//! 4. **Full-chain depth-32 Merkle path (`32` rows):** starting from `cur = cm` at `level = 0`, hashes
//!    `(cur, sibling)` or `(sibling, cur)` per hidden `dir_bit` under `DOMAIN_NODE` all the way to
//!    `level == 31`, asserting the resulting digest equals the public `fcmp_root`.
//!
//! `spend_sk`, `owner_pk`, `value`, `asset_tag`, `cm`, `rho`, `rcm`, `leaf_index`, and all 32
//! sibling nodes remain strictly inside the STARK witness trace (never revealed as public inputs).
//! Every row executes exact `p3_goldilocks::default_goldilocks_poseidon2_12` round constants
//! (Grain-LFSR) and degree-3 `x^7` S-box intermediate witnesses (`s3 = y^3`, `s7 = s3^2 * y`).

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    default_goldilocks_poseidon2_12, Goldilocks, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_12_INTERNAL,
    MATRIX_DIAG_12_GOLDILOCKS,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::{mds_light_permutation, MDSMat4};
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify};
use serde::{Deserialize, Serialize};

use crate::{default_stark_config, ProverError, RawStarkProof, GOLDILOCKS_MODULUS};

/// 256-bit algebraic digest represented as 4 canonical Goldilocks field elements.
pub type FcmpDigest = [u64; 4];

/// Depth of the global Full-Chain Membership Proof tree (`2^32` note capacity).
pub const FCMP_TREE_DEPTH: usize = 32;
/// Number of Poseidon2 permutation rows consumed by each complete spend (`PK + CM + NF + 32 Merkle`).
pub const FCMP_ROWS_PER_SPEND: usize = 3 + FCMP_TREE_DEPTH;
/// Minimum STARK trace height for `VeyFcmpAir` (`2^6 = 64 >= 35`).
pub const MIN_FCMP_TRACE_ROWS: usize = 64;
/// Maximum STARK trace height supported by `VeyFcmpAir` (`2^12 = 4,096` rows).
pub const MAX_FCMP_TRACE_ROWS: usize = 4_096;
/// Maximum spends provable inside a single `VeyFcmpAir` proof (`floor(4096 / 35) = 117`).
pub const MAX_FCMP_BATCH_SPENDS: usize = MAX_FCMP_TRACE_ROWS / FCMP_ROWS_PER_SPEND;

/// Domain tag for owner key derivation (`Poseidon2(spend_sk, DOMAIN_PK)`).
pub const DOMAIN_PK: u64 = 0x5659_4C54_5F50_4B01;
/// Domain tag for note commitments (`Poseidon2(pk, val, asset, rho, rcm, DOMAIN_NOTE)`).
pub const DOMAIN_NOTE: u64 = 0x5659_4C54_5F43_4D02;
/// Domain tag for spend nullifiers (`Poseidon2(spend_sk, cm, DOMAIN_NF, rho)`).
pub const DOMAIN_NF: u64 = 0x5659_4C54_5F4E_4603;
/// Domain tag for internal Merkle compression (`Poseidon2(left, right, DOMAIN_NODE)`).
pub const DOMAIN_NODE: u64 = 0x5659_4C54_5F4E_4404;

const POSEIDON_WIDTH: usize = 12;
const POSEIDON_EXT_HALF: usize = 4;
const POSEIDON_INTERNAL: usize = 22;

const COL_IS_PK: usize = 0;
const COL_IS_CM: usize = 1;
const COL_IS_NF: usize = 2;
const COL_IS_MERKLE: usize = 3;
const COL_IS_PAD: usize = 4;
const COL_IS_LAST_MERKLE: usize = 5;
const COL_MERKLE_LEVEL: usize = 6;
const COL_DIR_BIT: usize = 7;
const COL_SK_0: usize = 8; // 8..12
const COL_PK_0: usize = 12; // 12..16
const COL_CM_0: usize = 16; // 16..20
const COL_CUR_0: usize = 20; // 20..24
const COL_SIB_0: usize = 24; // 24..28
const COL_VALUE: usize = 28;
const COL_ASSET: usize = 29;
const COL_RHO: usize = 30;
const COL_RCM: usize = 31;
const COL_ACC1_BEFORE: usize = 32;
const COL_ACC1_AFTER: usize = 33;
const COL_ACC2_BEFORE: usize = 34;
const COL_ACC2_AFTER: usize = 35;
const COL_COUNT_BEFORE: usize = 36;
const COL_COUNT_AFTER: usize = 37;
const COL_PIN_0: usize = 38; // 38..50 (12 Poseidon2 inputs)
const COL_EXT_INIT_SBOX: usize = COL_PIN_0 + POSEIDON_WIDTH; // 50..146 (4*12*2 = 96)
const COL_INT_SBOX: usize = COL_EXT_INIT_SBOX + POSEIDON_EXT_HALF * POSEIDON_WIDTH * 2; // 146..190 (22*2 = 44)
const COL_EXT_TERM_SBOX: usize = COL_INT_SBOX + POSEIDON_INTERNAL * 2; // 190..286 (4*12*2 = 96)
const NUM_FCMP_COLS: usize = COL_EXT_TERM_SBOX + POSEIDON_EXT_HALF * POSEIDON_WIDTH * 2; // 286
const NUM_FCMP_PUBLIC_VALUES: usize = 15;

/// Canonicalize an arbitrary `u64` into `[0, GOLDILOCKS_MODULUS)`.
#[must_use]
pub const fn canonical_fe(v: u64) -> u64 {
    if v >= GOLDILOCKS_MODULUS {
        v - GOLDILOCKS_MODULUS
    } else {
        v
    }
}

fn validate_digest(label: &str, d: &FcmpDigest) -> Result<(), ProverError> {
    for (i, &limb) in d.iter().enumerate() {
        if limb >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "{label}[{i}] ({limb}) is not canonical modulo Goldilocks"
            )));
        }
    }
    Ok(())
}

fn poseidon2_12_block(inputs: [Goldilocks; POSEIDON_WIDTH]) -> [Goldilocks; POSEIDON_WIDTH] {
    let mut state = inputs;
    default_goldilocks_poseidon2_12().permute_mut(&mut state);
    state
}

/// Compress two 256-bit `FcmpDigest` nodes into a parent digest via width-12 Poseidon2.
#[must_use]
pub fn poseidon2_compress(left: FcmpDigest, right: FcmpDigest) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(left[i]);
        state[4 + i] = Goldilocks::new(right[i]);
    }
    state[8] = Goldilocks::new(DOMAIN_NODE);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

/// Derive a 256-bit owner public key from secret `spend_sk` inside Poseidon2-12.
#[must_use]
pub fn derive_owner_pk(spend_sk: FcmpDigest) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(spend_sk[i]);
    }
    state[8] = Goldilocks::new(DOMAIN_PK);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

/// Compute a 256-bit Poseidon2-12 shielded note commitment.
#[must_use]
pub fn compute_note_commitment(
    owner_pk: FcmpDigest,
    value: u64,
    asset_tag: u64,
    rho: u64,
    rcm: u64,
) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(owner_pk[i]);
    }
    state[4] = Goldilocks::new(value);
    state[5] = Goldilocks::new(asset_tag);
    state[6] = Goldilocks::new(rho);
    state[7] = Goldilocks::new(rcm);
    state[8] = Goldilocks::new(DOMAIN_NOTE);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

/// Derive the deterministic nullifier bound to `(spend_sk, cm, rho)`.
#[must_use]
pub fn compute_nullifier(spend_sk: FcmpDigest, cm: FcmpDigest, rho: u64) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(spend_sk[i]);
        state[4 + i] = Goldilocks::new(cm[i]);
    }
    state[8] = Goldilocks::new(DOMAIN_NF);
    state[9] = Goldilocks::new(rho);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

/// Membership path inside a fixed depth-32 global `FcmpTree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpMerklePath {
    pub leaf_index: u32,
    pub siblings: [FcmpDigest; FCMP_TREE_DEPTH],
}

/// Depth-32 append-only sparse Poseidon2-12 FCMP note accumulator (`2^32` capacity).
///
/// Stores only filled subtree frontiers (`[FcmpDigest; 32]`) and appended leaves, enabling
/// `O(32)` Poseidon2 compressions per `append`, `O(1)` root reads, and full depth-32 witnesses.
#[derive(Clone, Debug)]
pub struct FcmpTree {
    zero_hashes: [FcmpDigest; FCMP_TREE_DEPTH + 1],
    frontier: [FcmpDigest; FCMP_TREE_DEPTH],
    leaves: Vec<FcmpDigest>,
    root: FcmpDigest,
}

impl Default for FcmpTree {
    fn default() -> Self {
        Self::new()
    }
}

impl FcmpTree {
    /// Create an empty depth-32 Poseidon2-12 accumulator.
    #[must_use]
    pub fn new() -> Self {
        let mut zero_hashes = [[0u64; 4]; FCMP_TREE_DEPTH + 1];
        for level in 0..FCMP_TREE_DEPTH {
            let z = zero_hashes[level];
            zero_hashes[level + 1] = poseidon2_compress(z, z);
        }
        let frontier = core::array::from_fn(|i| zero_hashes[i]);
        Self {
            root: zero_hashes[FCMP_TREE_DEPTH],
            zero_hashes,
            frontier,
            leaves: Vec::new(),
        }
    }

    /// Number of notes currently appended.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Returns true if zero notes have been inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Current global depth-32 Poseidon2 root in `O(1)`.
    #[must_use]
    pub const fn root(&self) -> FcmpDigest {
        self.root
    }

    /// Append a canonical note commitment `cm` and return its `u32` leaf index.
    pub fn append(&mut self, cm: FcmpDigest) -> Result<u32, ProverError> {
        validate_digest("cm", &cm)?;
        if self.leaves.len() >= (u32::MAX as usize) {
            return Err(ProverError::InvalidPublicInputs(String::from(
                "FCMP depth-32 tree is full",
            )));
        }
        let idx = self.leaves.len() as u32;
        self.leaves.push(cm);

        let mut cur = cm;
        let mut bit_idx = idx;
        for level in 0..FCMP_TREE_DEPTH {
            if (bit_idx & 1) == 0 {
                self.frontier[level] = cur;
                cur = poseidon2_compress(cur, self.zero_hashes[level]);
            } else {
                cur = poseidon2_compress(self.frontier[level], cur);
            }
            bit_idx >>= 1;
        }
        self.root = cur;
        Ok(idx)
    }

    /// Generate a depth-32 sibling path for `leaf_index` in `O(N_leaves)` for sparse memory efficiency.
    #[must_use]
    pub fn prove(&self, leaf_index: u32) -> Option<FcmpMerklePath> {
        let target = leaf_index as usize;
        if target >= self.leaves.len() {
            return None;
        }
        let mut level_nodes: Vec<FcmpDigest> = self.leaves.clone();
        let mut siblings = [[0u64; 4]; FCMP_TREE_DEPTH];
        let mut cursor = target;

        for (depth, sibling_slot) in siblings.iter_mut().enumerate() {
            let sib_idx = cursor ^ 1;
            *sibling_slot = level_nodes
                .get(sib_idx)
                .copied()
                .unwrap_or(self.zero_hashes[depth]);

            let next_len = level_nodes.len().div_ceil(2);
            let mut next_nodes = Vec::with_capacity(next_len);
            for pair in level_nodes.chunks(2) {
                let left = pair[0];
                let right = pair.get(1).copied().unwrap_or(self.zero_hashes[depth]);
                next_nodes.push(poseidon2_compress(left, right));
            }
            level_nodes = next_nodes;
            cursor >>= 1;
        }

        Some(FcmpMerklePath {
            leaf_index,
            siblings,
        })
    }

    /// Verify a depth-32 Merkle path natively against `expected_root`.
    #[must_use]
    pub fn verify_path(expected_root: FcmpDigest, cm: FcmpDigest, path: &FcmpMerklePath) -> bool {
        if validate_digest("expected_root", &expected_root).is_err()
            || validate_digest("cm", &cm).is_err()
            || path
                .siblings
                .iter()
                .any(|s| validate_digest("sibling", s).is_err())
        {
            return false;
        }
        let mut cur = cm;
        let mut idx = path.leaf_index;
        for level in 0..FCMP_TREE_DEPTH {
            cur = if (idx & 1) == 0 {
                poseidon2_compress(cur, path.siblings[level])
            } else {
                poseidon2_compress(path.siblings[level], cur)
            };
            idx >>= 1;
        }
        cur == expected_root
    }
}

/// Complete private witness for one shielded FCMP spend inside the depth-32 tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpSpendWitness {
    pub spend_sk: FcmpDigest,
    pub value: u64,
    pub asset_tag: u64,
    pub rho: u64,
    pub rcm: u64,
    pub path: FcmpMerklePath,
}

/// Public statement proved by a `FcmpBatchProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpPublicInputs {
    pub fcmp_root: FcmpDigest,
    pub init_nf_acc1: u64,
    pub final_nf_acc1: u64,
    pub init_nf_acc2: u64,
    pub final_nf_acc2: u64,
    pub mix_alpha: u64,
    pub mix_alpha2: u64,
    pub mix_alpha3: u64,
    pub mix_beta: u64,
    pub mix_gamma: u64,
    pub spend_count: u64,
    pub trace_rows: usize,
}

/// Self-contained serialized Plonky3 FRI-STARK proof of full-chain depth-32 note membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpBatchProof {
    pub public_inputs: FcmpPublicInputs,
    pub nullifiers: Vec<FcmpDigest>,
    pub proof_json: Vec<u8>,
}

impl FcmpBatchProof {
    /// Serialized proof byte length.
    #[must_use]
    pub fn proof_bytes_len(&self) -> usize {
        self.proof_json.len()
    }
}

fn non_zero_fe_from_xof(xof: &mut blake3::OutputReader) -> u64 {
    let mut buf = [0u8; 8];
    loop {
        xof.fill(&mut buf);
        let v = u64::from_le_bytes(buf);
        if (2..GOLDILOCKS_MODULUS).contains(&v) {
            return v;
        }
    }
}

/// Derive canonical `(alpha, alpha^2, alpha^3, beta, gamma)` over Goldilocks bound to all public
/// statement inputs including the full `nullifiers` sequence.
#[must_use]
pub fn derive_fcmp_mix(
    fcmp_root: FcmpDigest,
    init_nf_acc1: u64,
    init_nf_acc2: u64,
    spend_count: u64,
    trace_rows: usize,
    nullifiers: &[FcmpDigest],
) -> (u64, u64, u64, u64, u64) {
    let mut h = blake3::Hasher::new();
    h.update(b"veylith-fcmp-stark-mix-v2");
    for limb in fcmp_root {
        h.update(&limb.to_le_bytes());
    }
    h.update(&init_nf_acc1.to_le_bytes());
    h.update(&init_nf_acc2.to_le_bytes());
    h.update(&spend_count.to_le_bytes());
    h.update(&(trace_rows as u64).to_le_bytes());
    h.update(&(nullifiers.len() as u64).to_le_bytes());
    for nf in nullifiers {
        for limb in nf {
            h.update(&limb.to_le_bytes());
        }
    }
    let mut xof = h.finalize_xof();

    let alpha = non_zero_fe_from_xof(&mut xof);
    let beta = non_zero_fe_from_xof(&mut xof);
    let gamma = non_zero_fe_from_xof(&mut xof);
    let a = Goldilocks::new(alpha);
    let a2 = a * a;
    let a3 = a2 * a;
    (
        alpha,
        a2.as_canonical_u64(),
        a3.as_canonical_u64(),
        beta,
        gamma,
    )
}

#[derive(Clone, Copy)]
struct MixChallenges {
    alpha: Goldilocks,
    alpha2: Goldilocks,
    alpha3: Goldilocks,
    beta: Goldilocks,
    gamma: Goldilocks,
}

fn fold_nullifier_step(
    acc1: Goldilocks,
    acc2: Goldilocks,
    nf: FcmpDigest,
    mix: &MixChallenges,
) -> (Goldilocks, Goldilocks) {
    let n0 = Goldilocks::new(nf[0]);
    let n1 = Goldilocks::new(nf[1]);
    let n2 = Goldilocks::new(nf[2]);
    let n3 = Goldilocks::new(nf[3]);
    let comb1 = n0 + n1 * mix.alpha + n2 * mix.alpha2 + n3 * mix.alpha3;
    let comb2 = n3 + n2 * mix.alpha + n1 * mix.alpha2 + n0 * mix.alpha3;
    let next1 = acc1 * mix.alpha + comb1 * mix.beta + Goldilocks::ONE;
    let next2 = acc2 * mix.gamma + comb2 * mix.beta + Goldilocks::TWO;
    (next1, next2)
}

struct FcmpTraceBundle {
    trace: RowMajorMatrix<Goldilocks>,
    public_inputs: FcmpPublicInputs,
    nullifiers: Vec<FcmpDigest>,
    pis_vec: Vec<Goldilocks>,
}

/// Degree-3 Plonky3 AIR executing depth-32 Poseidon2-12 FCMP verification inside each STARK proof.
#[derive(Clone, Copy, Debug, Default)]
pub struct VeyFcmpAir;

impl<F> BaseAir<F> for VeyFcmpAir {
    fn width(&self) -> usize {
        NUM_FCMP_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_FCMP_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

fn eval_poseidon2_in_circuit<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
) -> [AB::Expr; POSEIDON_WIDTH] {
    let mut state: [AB::Expr; POSEIDON_WIDTH] =
        core::array::from_fn(|i| local[COL_PIN_0 + i].into());

    mds_light_permutation::<AB::Expr, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);

    // 4 initial external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL
        .iter()
        .enumerate()
    {
        let base = COL_EXT_INIT_SBOX + r * POSEIDON_WIDTH * 2;
        for (i, &rc_fe) in round_rcs.iter().enumerate() {
            let rc = AB::Expr::from_u64(rc_fe.as_canonical_u64());
            let y = state[i].clone() + rc;
            let s3: AB::Expr = local[base + i * 2].into();
            let s7: AB::Expr = local[base + i * 2 + 1].into();
            builder.assert_zero(s3.clone() - y.clone() * y.clone() * y.clone());
            builder.assert_zero(s7.clone() - s3.clone() * s3 * y);
            state[i] = s7;
        }
        mds_light_permutation::<AB::Expr, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);
    }

    // 22 internal partial rounds (S-box on lane 0, diagonal + full sum matrix multiplication).
    for (r, &rc_fe) in GOLDILOCKS_POSEIDON2_RC_12_INTERNAL.iter().enumerate() {
        let base = COL_INT_SBOX + r * 2;
        let rc = AB::Expr::from_u64(rc_fe.as_canonical_u64());
        let y0 = state[0].clone() + rc;
        let s3: AB::Expr = local[base].into();
        let s7: AB::Expr = local[base + 1].into();
        builder.assert_zero(s3.clone() - y0.clone() * y0.clone() * y0.clone());
        builder.assert_zero(s7.clone() - s3.clone() * s3 * y0);
        state[0] = s7;

        let mut sum = AB::Expr::ZERO;
        for lane in &state {
            sum += lane.clone();
        }
        for (i, lane) in state.iter_mut().enumerate() {
            let diag = AB::Expr::from_u64(MATRIX_DIAG_12_GOLDILOCKS[i].as_canonical_u64());
            *lane = lane.clone() * diag + sum.clone();
        }
    }

    // 4 terminal external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL.iter().enumerate() {
        let base = COL_EXT_TERM_SBOX + r * POSEIDON_WIDTH * 2;
        for (i, &rc_fe) in round_rcs.iter().enumerate() {
            let rc = AB::Expr::from_u64(rc_fe.as_canonical_u64());
            let y = state[i].clone() + rc;
            let s3: AB::Expr = local[base + i * 2].into();
            let s7: AB::Expr = local[base + i * 2 + 1].into();
            builder.assert_zero(s3.clone() - y.clone() * y.clone() * y.clone());
            builder.assert_zero(s7.clone() - s3.clone() * s3 * y);
            state[i] = s7;
        }
        mds_light_permutation::<AB::Expr, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);
    }

    state
}

impl<AB: AirBuilder> Air<AB> for VeyFcmpAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();

        let pi_root: [AB::Expr; 4] = core::array::from_fn(|i| pis[i].into());
        let pi_init_acc1: AB::Expr = pis[4].into();
        let pi_final_acc1: AB::Expr = pis[5].into();
        let pi_init_acc2: AB::Expr = pis[6].into();
        let pi_final_acc2: AB::Expr = pis[7].into();
        let pi_alpha: AB::Expr = pis[8].into();
        let pi_alpha2: AB::Expr = pis[9].into();
        let pi_alpha3: AB::Expr = pis[10].into();
        let pi_beta: AB::Expr = pis[11].into();
        let pi_gamma: AB::Expr = pis[12].into();
        let pi_spend_count: AB::Expr = pis[13].into();
        let pi_zero: AB::Expr = pis[14].into();

        // Execute exact 30-round Goldilocks Poseidon2-12 permutation on every row.
        let pose_out = eval_poseidon2_in_circuit(builder, local);

        // Boolean phase selectors & one-hot completeness.
        let is_pk: AB::Expr = local[COL_IS_PK].into();
        let is_cm: AB::Expr = local[COL_IS_CM].into();
        let is_nf: AB::Expr = local[COL_IS_NF].into();
        let is_merkle: AB::Expr = local[COL_IS_MERKLE].into();
        let is_pad: AB::Expr = local[COL_IS_PAD].into();
        let is_last_merkle: AB::Expr = local[COL_IS_LAST_MERKLE].into();
        let dir_bit: AB::Expr = local[COL_DIR_BIT].into();

        builder.assert_bool(local[COL_IS_PK]);
        builder.assert_bool(local[COL_IS_CM]);
        builder.assert_bool(local[COL_IS_NF]);
        builder.assert_bool(local[COL_IS_MERKLE]);
        builder.assert_bool(local[COL_IS_PAD]);
        builder.assert_bool(local[COL_IS_LAST_MERKLE]);
        builder.assert_bool(local[COL_DIR_BIT]);

        builder.assert_eq(
            is_pk.clone() + is_cm.clone() + is_nf.clone() + is_merkle.clone() + is_pad.clone(),
            AB::Expr::ONE,
        );
        builder.assert_zero(is_last_merkle.clone() * (AB::Expr::ONE - is_merkle.clone()));
        builder.assert_zero(
            is_last_merkle.clone()
                * (local[COL_MERKLE_LEVEL].into() - AB::Expr::from_u64(FCMP_TREE_DEPTH as u64 - 1)),
        );

        let d_pk = AB::Expr::from_u64(DOMAIN_PK);
        let d_cm = AB::Expr::from_u64(DOMAIN_NOTE);
        let d_nf = AB::Expr::from_u64(DOMAIN_NF);
        let d_nd = AB::Expr::from_u64(DOMAIN_NODE);

        // Route Poseidon2 inputs per active phase (`in[0..12]`).
        for i in 0..4 {
            let pin_i: AB::Expr = local[COL_PIN_0 + i].into();
            let pin_4i: AB::Expr = local[COL_PIN_0 + 4 + i].into();
            let sk_i: AB::Expr = local[COL_SK_0 + i].into();
            let pk_i: AB::Expr = local[COL_PK_0 + i].into();
            let cm_i: AB::Expr = local[COL_CM_0 + i].into();
            let cur_i: AB::Expr = local[COL_CUR_0 + i].into();
            let sib_i: AB::Expr = local[COL_SIB_0 + i].into();

            // PK phase
            builder.assert_zero(is_pk.clone() * (pin_i.clone() - sk_i.clone()));
            builder.assert_zero(is_pk.clone() * pin_4i.clone());
            // CM phase
            builder.assert_zero(is_cm.clone() * (pin_i.clone() - pk_i));
            // NF phase
            builder.assert_zero(is_nf.clone() * (pin_i.clone() - sk_i));
            builder.assert_zero(is_nf.clone() * (pin_4i.clone() - cm_i));
            // Merkle phase: conditional left/right swap (max degree 3!)
            let left_i = cur_i.clone() + dir_bit.clone() * (sib_i.clone() - cur_i.clone());
            let right_i = sib_i.clone() + dir_bit.clone() * (cur_i - sib_i);
            builder.assert_zero(is_merkle.clone() * (pin_i.clone() - left_i));
            builder.assert_zero(is_merkle.clone() * (pin_4i.clone() - right_i));
            // Pad phase
            builder.assert_zero(is_pad.clone() * pin_i);
            builder.assert_zero(is_pad.clone() * pin_4i);
        }

        // CM fields on lanes 4..8 and capacity domain tags [8..12].
        builder
            .assert_zero(is_cm.clone() * (local[COL_PIN_0 + 4].into() - local[COL_VALUE].into()));
        builder
            .assert_zero(is_cm.clone() * (local[COL_PIN_0 + 5].into() - local[COL_ASSET].into()));
        builder.assert_zero(is_cm.clone() * (local[COL_PIN_0 + 6].into() - local[COL_RHO].into()));
        builder.assert_zero(is_cm.clone() * (local[COL_PIN_0 + 7].into() - local[COL_RCM].into()));

        let expected_dom8 = is_pk.clone() * d_pk
            + is_cm.clone() * d_cm
            + is_nf.clone() * d_nf
            + is_merkle.clone() * d_nd;
        builder.assert_eq(local[COL_PIN_0 + 8], expected_dom8);
        builder.assert_eq(local[COL_PIN_0 + 9], is_nf.clone() * local[COL_RHO].into());
        builder.assert_zero(local[COL_PIN_0 + 10].into());
        builder.assert_zero(local[COL_PIN_0 + 11].into());

        // Root enforcement at the 32nd Merkle level (`is_last_merkle == 1`).
        for (i, root_i) in pi_root.iter().enumerate() {
            builder.assert_zero(is_last_merkle.clone() * (pose_out[i].clone() - root_i.clone()));
        }

        // Spend counter increments exclusively on completed 32-level Merkle proofs.
        builder.assert_eq(
            local[COL_COUNT_AFTER],
            local[COL_COUNT_BEFORE].into() + is_last_merkle.clone(),
        );

        // Nullifier rolling digests accumulate exclusively on `is_nf == 1` rows.
        let comb1 = pose_out[0].clone()
            + pose_out[1].clone() * pi_alpha.clone()
            + pose_out[2].clone() * pi_alpha2.clone()
            + pose_out[3].clone() * pi_alpha3.clone();
        let comb2 = pose_out[3].clone()
            + pose_out[2].clone() * pi_alpha.clone()
            + pose_out[1].clone() * pi_alpha2
            + pose_out[0].clone() * pi_alpha3;

        let step1 =
            local[COL_ACC1_BEFORE].into() * pi_alpha + comb1 * pi_beta.clone() + AB::Expr::ONE;
        let step2 = local[COL_ACC2_BEFORE].into() * pi_gamma + comb2 * pi_beta + AB::Expr::TWO;
        let not_nf = AB::Expr::ONE - is_nf.clone();
        builder.assert_zero(
            is_nf.clone() * (local[COL_ACC1_AFTER].into() - step1)
                + not_nf.clone() * (local[COL_ACC1_AFTER].into() - local[COL_ACC1_BEFORE].into()),
        );
        builder.assert_zero(
            is_nf.clone() * (local[COL_ACC2_AFTER].into() - step2)
                + not_nf * (local[COL_ACC2_AFTER].into() - local[COL_ACC2_BEFORE].into()),
        );

        // Strict deterministic FSM transitions (`when_transition`).
        let is_mid_merkle = is_merkle - is_last_merkle.clone();
        let mut wt = builder.when_transition();

        // Accumulator & spend-count continuity.
        wt.assert_eq(next[COL_ACC1_BEFORE], local[COL_ACC1_AFTER]);
        wt.assert_eq(next[COL_ACC2_BEFORE], local[COL_ACC2_AFTER]);
        wt.assert_eq(next[COL_COUNT_BEFORE], local[COL_COUNT_AFTER]);

        // PK -> CM
        wt.assert_zero(is_pk.clone() * (next[COL_IS_CM].into() - AB::Expr::ONE));
        for i in 0..4 {
            wt.assert_zero(
                is_pk.clone() * (next[COL_SK_0 + i].into() - local[COL_SK_0 + i].into()),
            );
            wt.assert_zero(is_pk.clone() * (next[COL_PK_0 + i].into() - pose_out[i].clone()));
        }
        wt.assert_zero(is_pk.clone() * (next[COL_VALUE].into() - local[COL_VALUE].into()));
        wt.assert_zero(is_pk.clone() * (next[COL_ASSET].into() - local[COL_ASSET].into()));
        wt.assert_zero(is_pk.clone() * (next[COL_RHO].into() - local[COL_RHO].into()));
        wt.assert_zero(is_pk * (next[COL_RCM].into() - local[COL_RCM].into()));

        // CM -> NF
        wt.assert_zero(is_cm.clone() * (next[COL_IS_NF].into() - AB::Expr::ONE));
        for i in 0..4 {
            wt.assert_zero(
                is_cm.clone() * (next[COL_SK_0 + i].into() - local[COL_SK_0 + i].into()),
            );
            wt.assert_zero(is_cm.clone() * (next[COL_CM_0 + i].into() - pose_out[i].clone()));
            wt.assert_zero(is_cm.clone() * (next[COL_CUR_0 + i].into() - pose_out[i].clone()));
        }
        wt.assert_zero(is_cm * (next[COL_RHO].into() - local[COL_RHO].into()));

        // NF -> Merkle level 0
        wt.assert_zero(is_nf.clone() * (next[COL_IS_MERKLE].into() - AB::Expr::ONE));
        wt.assert_zero(is_nf.clone() * next[COL_MERKLE_LEVEL].into());
        for i in 0..4 {
            wt.assert_zero(
                is_nf.clone() * (next[COL_CUR_0 + i].into() - local[COL_CUR_0 + i].into()),
            );
        }

        // Merkle level k -> Merkle level k+1 (`k < 31`)
        wt.assert_zero(is_mid_merkle.clone() * (next[COL_IS_MERKLE].into() - AB::Expr::ONE));
        wt.assert_zero(
            is_mid_merkle.clone()
                * (next[COL_MERKLE_LEVEL].into() - local[COL_MERKLE_LEVEL].into() - AB::Expr::ONE),
        );
        for i in 0..4 {
            wt.assert_zero(
                is_mid_merkle.clone() * (next[COL_CUR_0 + i].into() - pose_out[i].clone()),
            );
        }

        // Last Merkle level -> next spend (`PK`) or terminal padding (`PAD`)
        wt.assert_zero(
            is_last_merkle * (next[COL_IS_PK].into() + next[COL_IS_PAD].into() - AB::Expr::ONE),
        );

        // Padding stays in padding permanently
        wt.assert_zero(is_pad * (next[COL_IS_PAD].into() - AB::Expr::ONE));

        // First-row & last-row boundaries.
        let mut wf = builder.when_first_row();
        wf.assert_eq(local[COL_IS_PK], AB::Expr::ONE);
        wf.assert_eq(local[COL_ACC1_BEFORE], pi_init_acc1);
        wf.assert_eq(local[COL_ACC2_BEFORE], pi_init_acc2);
        wf.assert_eq(local[COL_COUNT_BEFORE], pi_zero);

        let mut wl = builder.when_last_row();
        wl.assert_eq(
            local[COL_IS_PAD].into() + local[COL_IS_LAST_MERKLE].into(),
            AB::Expr::ONE,
        );
        wl.assert_eq(local[COL_ACC1_AFTER], pi_final_acc1);
        wl.assert_eq(local[COL_ACC2_AFTER], pi_final_acc2);
        wl.assert_eq(local[COL_COUNT_AFTER], pi_spend_count);
    }
}

fn fill_poseidon2_witness_row(
    row_slice: &mut [Goldilocks],
    pin: [Goldilocks; POSEIDON_WIDTH],
) -> [Goldilocks; 4] {
    for (i, &val) in pin.iter().enumerate() {
        row_slice[COL_PIN_0 + i] = val;
    }

    let mut state = pin;
    mds_light_permutation::<Goldilocks, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);

    // 4 initial external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL
        .iter()
        .enumerate()
    {
        let base = COL_EXT_INIT_SBOX + r * POSEIDON_WIDTH * 2;
        for (i, &rc) in round_rcs.iter().enumerate() {
            let y = state[i] + rc;
            let s3 = y * y * y;
            let s7 = s3 * s3 * y;
            row_slice[base + i * 2] = s3;
            row_slice[base + i * 2 + 1] = s7;
            state[i] = s7;
        }
        mds_light_permutation::<Goldilocks, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);
    }

    // 22 internal rounds.
    for (r, &rc) in GOLDILOCKS_POSEIDON2_RC_12_INTERNAL.iter().enumerate() {
        let base = COL_INT_SBOX + r * 2;
        let y0 = state[0] + rc;
        let s3 = y0 * y0 * y0;
        let s7 = s3 * s3 * y0;
        row_slice[base] = s3;
        row_slice[base + 1] = s7;
        state[0] = s7;

        let mut sum = Goldilocks::ZERO;
        for &lane in &state {
            sum += lane;
        }
        for (i, lane) in state.iter_mut().enumerate() {
            *lane = *lane * MATRIX_DIAG_12_GOLDILOCKS[i] + sum;
        }
    }

    // 4 terminal external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL.iter().enumerate() {
        let base = COL_EXT_TERM_SBOX + r * POSEIDON_WIDTH * 2;
        for (i, &rc) in round_rcs.iter().enumerate() {
            let y = state[i] + rc;
            let s3 = y * y * y;
            let s7 = s3 * s3 * y;
            row_slice[base + i * 2] = s3;
            row_slice[base + i * 2 + 1] = s7;
            state[i] = s7;
        }
        mds_light_permutation::<Goldilocks, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);
    }

    [state[0], state[1], state[2], state[3]]
}

/// Convert and validate `FcmpPublicInputs` + `nullifiers` before FRI verification.
pub fn validate_fcmp_public_inputs(
    pis: &FcmpPublicInputs,
    nullifiers: &[FcmpDigest],
) -> Result<Vec<Goldilocks>, ProverError> {
    if pis.trace_rows < MIN_FCMP_TRACE_ROWS
        || pis.trace_rows > MAX_FCMP_TRACE_ROWS
        || !pis.trace_rows.is_power_of_two()
    {
        return Err(ProverError::InvalidPublicInputs(format!(
            "trace_rows ({}) must be a power of two in [{MIN_FCMP_TRACE_ROWS}, {MAX_FCMP_TRACE_ROWS}]",
            pis.trace_rows
        )));
    }
    if pis.spend_count == 0 || pis.spend_count > MAX_FCMP_BATCH_SPENDS as u64 {
        return Err(ProverError::InvalidPublicInputs(format!(
            "spend_count ({}) out of [1, {MAX_FCMP_BATCH_SPENDS}]",
            pis.spend_count
        )));
    }
    if pis.spend_count as usize * FCMP_ROWS_PER_SPEND > pis.trace_rows {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "spend_count * 35 exceeds trace_rows",
        )));
    }
    if nullifiers.len() != pis.spend_count as usize {
        return Err(ProverError::InvalidPublicInputs(format!(
            "nullifiers len ({}) != spend_count ({})",
            nullifiers.len(),
            pis.spend_count
        )));
    }
    validate_digest("fcmp_root", &pis.fcmp_root)?;
    for (idx, nf) in nullifiers.iter().enumerate() {
        validate_digest("nullifier", nf)?;
        if nullifiers[..idx].contains(nf) {
            return Err(ProverError::InvalidPublicInputs(format!(
                "duplicate nullifier at index {idx} in FCMP batch"
            )));
        }
    }

    for (label, val) in [
        ("init_nf_acc1", pis.init_nf_acc1),
        ("final_nf_acc1", pis.final_nf_acc1),
        ("init_nf_acc2", pis.init_nf_acc2),
        ("final_nf_acc2", pis.final_nf_acc2),
        ("mix_alpha", pis.mix_alpha),
        ("mix_alpha2", pis.mix_alpha2),
        ("mix_alpha3", pis.mix_alpha3),
        ("mix_beta", pis.mix_beta),
        ("mix_gamma", pis.mix_gamma),
    ] {
        if val >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "{label} ({val}) is not canonical modulo Goldilocks"
            )));
        }
    }

    let (e_a, e_a2, e_a3, e_b, e_g) = derive_fcmp_mix(
        pis.fcmp_root,
        pis.init_nf_acc1,
        pis.init_nf_acc2,
        pis.spend_count,
        pis.trace_rows,
        nullifiers,
    );
    if pis.mix_alpha != e_a
        || pis.mix_alpha2 != e_a2
        || pis.mix_alpha3 != e_a3
        || pis.mix_beta != e_b
        || pis.mix_gamma != e_g
    {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "FCMP mix challenges mismatch canonical derivation",
        )));
    }

    let mix = MixChallenges {
        alpha: Goldilocks::new(pis.mix_alpha),
        alpha2: Goldilocks::new(pis.mix_alpha2),
        alpha3: Goldilocks::new(pis.mix_alpha3),
        beta: Goldilocks::new(pis.mix_beta),
        gamma: Goldilocks::new(pis.mix_gamma),
    };

    let mut acc1 = Goldilocks::new(pis.init_nf_acc1);
    let mut acc2 = Goldilocks::new(pis.init_nf_acc2);
    for &nf in nullifiers {
        (acc1, acc2) = fold_nullifier_step(acc1, acc2, nf, &mix);
    }
    if acc1.as_canonical_u64() != pis.final_nf_acc1 || acc2.as_canonical_u64() != pis.final_nf_acc2
    {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "public nullifiers list does not fold to final_nf_acc1/final_nf_acc2",
        )));
    }

    Ok(vec![
        Goldilocks::new(pis.fcmp_root[0]),
        Goldilocks::new(pis.fcmp_root[1]),
        Goldilocks::new(pis.fcmp_root[2]),
        Goldilocks::new(pis.fcmp_root[3]),
        Goldilocks::new(pis.init_nf_acc1),
        Goldilocks::new(pis.final_nf_acc1),
        Goldilocks::new(pis.init_nf_acc2),
        Goldilocks::new(pis.final_nf_acc2),
        Goldilocks::new(pis.mix_alpha),
        Goldilocks::new(pis.mix_alpha2),
        Goldilocks::new(pis.mix_alpha3),
        Goldilocks::new(pis.mix_beta),
        Goldilocks::new(pis.mix_gamma),
        Goldilocks::new(pis.spend_count),
        Goldilocks::ZERO,
    ])
}

#[allow(clippy::too_many_lines)]
fn build_fcmp_trace_and_inputs(
    spends: &[FcmpSpendWitness],
    expected_root: FcmpDigest,
    init_nf_acc1: u64,
    init_nf_acc2: u64,
) -> Result<FcmpTraceBundle, ProverError> {
    if spends.is_empty() {
        return Err(ProverError::EmptyBatch);
    }
    if spends.len() > MAX_FCMP_BATCH_SPENDS {
        return Err(ProverError::BatchTooLarge {
            count: spends.len(),
            max: MAX_FCMP_BATCH_SPENDS,
        });
    }
    validate_digest("expected_root", &expected_root)?;
    if init_nf_acc1 >= GOLDILOCKS_MODULUS || init_nf_acc2 >= GOLDILOCKS_MODULUS {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "initial nullifier accumulator exceeds Goldilocks modulus",
        )));
    }

    let min_rows = spends.len() * FCMP_ROWS_PER_SPEND;
    let trace_rows = min_rows.next_power_of_two().max(MIN_FCMP_TRACE_ROWS);
    let spend_count = spends.len() as u64;

    // Pass 1: validate witnesses, Merkle paths, and unique nullifiers before deriving Fiat-Shamir
    // mixing challenges so challenges depend on the full public nullifier set.
    let mut nullifiers = Vec::with_capacity(spends.len());
    let mut prepared = Vec::with_capacity(spends.len());
    for (spend_idx, w) in spends.iter().enumerate() {
        validate_digest("spend_sk", &w.spend_sk)?;
        for s in &w.path.siblings {
            validate_digest("sibling", s)?;
        }
        for (label, val) in [
            ("value", w.value),
            ("asset_tag", w.asset_tag),
            ("rho", w.rho),
            ("rcm", w.rcm),
        ] {
            if val >= GOLDILOCKS_MODULUS {
                return Err(ProverError::AmountOutOfRange {
                    row: spend_idx,
                    field: label,
                    value: val,
                });
            }
        }

        let pk = derive_owner_pk(w.spend_sk);
        let cm = compute_note_commitment(pk, w.value, w.asset_tag, w.rho, w.rcm);
        if !FcmpTree::verify_path(expected_root, cm, &w.path) {
            return Err(ProverError::VerificationFailed(format!(
                "FCMP spend #{spend_idx} failed depth-32 Merkle membership check"
            )));
        }
        let nf = compute_nullifier(w.spend_sk, cm, w.rho);
        if nullifiers.contains(&nf) {
            return Err(ProverError::InvalidPublicInputs(format!(
                "duplicate nullifier at spend #{spend_idx}"
            )));
        }
        nullifiers.push(nf);
        prepared.push((w, pk, cm));
    }

    let (mix_alpha, mix_alpha2, mix_alpha3, mix_beta, mix_gamma) = derive_fcmp_mix(
        expected_root,
        init_nf_acc1,
        init_nf_acc2,
        spend_count,
        trace_rows,
        &nullifiers,
    );

    let mix = MixChallenges {
        alpha: Goldilocks::new(mix_alpha),
        alpha2: Goldilocks::new(mix_alpha2),
        alpha3: Goldilocks::new(mix_alpha3),
        beta: Goldilocks::new(mix_beta),
        gamma: Goldilocks::new(mix_gamma),
    };

    let mut values = Goldilocks::zero_vec(trace_rows * NUM_FCMP_COLS);
    let mut cur_acc1 = Goldilocks::new(init_nf_acc1);
    let mut cur_acc2 = Goldilocks::new(init_nf_acc2);
    let mut cur_count = 0u64;
    let mut row_idx = 0usize;

    for (w, pk, cm) in prepared {
        // Row 0: PK
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_PK] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_SK_0 + i] = Goldilocks::new(w.spend_sk[i]);
            }
            slice[COL_VALUE] = Goldilocks::new(w.value);
            slice[COL_ASSET] = Goldilocks::new(w.asset_tag);
            slice[COL_RHO] = Goldilocks::new(w.rho);
            slice[COL_RCM] = Goldilocks::new(w.rcm);
            slice[COL_ACC1_BEFORE] = cur_acc1;
            slice[COL_ACC1_AFTER] = cur_acc1;
            slice[COL_ACC2_BEFORE] = cur_acc2;
            slice[COL_ACC2_AFTER] = cur_acc2;
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for (i, slot) in pin.iter_mut().enumerate().take(4) {
                *slot = Goldilocks::new(w.spend_sk[i]);
            }
            pin[8] = Goldilocks::new(DOMAIN_PK);
            let _ = fill_poseidon2_witness_row(slice, pin);
            row_idx += 1;
        }

        // Row 1: CM
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_CM] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_SK_0 + i] = Goldilocks::new(w.spend_sk[i]);
                slice[COL_PK_0 + i] = Goldilocks::new(pk[i]);
            }
            slice[COL_VALUE] = Goldilocks::new(w.value);
            slice[COL_ASSET] = Goldilocks::new(w.asset_tag);
            slice[COL_RHO] = Goldilocks::new(w.rho);
            slice[COL_RCM] = Goldilocks::new(w.rcm);
            slice[COL_ACC1_BEFORE] = cur_acc1;
            slice[COL_ACC1_AFTER] = cur_acc1;
            slice[COL_ACC2_BEFORE] = cur_acc2;
            slice[COL_ACC2_AFTER] = cur_acc2;
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for (i, slot) in pin.iter_mut().enumerate().take(4) {
                *slot = Goldilocks::new(pk[i]);
            }
            pin[4] = Goldilocks::new(w.value);
            pin[5] = Goldilocks::new(w.asset_tag);
            pin[6] = Goldilocks::new(w.rho);
            pin[7] = Goldilocks::new(w.rcm);
            pin[8] = Goldilocks::new(DOMAIN_NOTE);
            let _ = fill_poseidon2_witness_row(slice, pin);
            row_idx += 1;
        }

        // Row 2: NF
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_NF] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_SK_0 + i] = Goldilocks::new(w.spend_sk[i]);
                slice[COL_CM_0 + i] = Goldilocks::new(cm[i]);
                slice[COL_CUR_0 + i] = Goldilocks::new(cm[i]);
            }
            slice[COL_RHO] = Goldilocks::new(w.rho);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for i in 0..4 {
                pin[i] = Goldilocks::new(w.spend_sk[i]);
                pin[4 + i] = Goldilocks::new(cm[i]);
            }
            pin[8] = Goldilocks::new(DOMAIN_NF);
            pin[9] = Goldilocks::new(w.rho);
            let out_nf = fill_poseidon2_witness_row(slice, pin);
            let computed_nf = [
                out_nf[0].as_canonical_u64(),
                out_nf[1].as_canonical_u64(),
                out_nf[2].as_canonical_u64(),
                out_nf[3].as_canonical_u64(),
            ];
            let (next_acc1, next_acc2) = fold_nullifier_step(cur_acc1, cur_acc2, computed_nf, &mix);
            slice[COL_ACC1_BEFORE] = cur_acc1;
            slice[COL_ACC1_AFTER] = next_acc1;
            slice[COL_ACC2_BEFORE] = cur_acc2;
            slice[COL_ACC2_AFTER] = next_acc2;
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);
            cur_acc1 = next_acc1;
            cur_acc2 = next_acc2;
            row_idx += 1;
        }

        // Rows 3..34: 32 Merkle compression levels
        let mut cur_node = cm;
        for level in 0..FCMP_TREE_DEPTH {
            let dir_bit = ((w.path.leaf_index >> level) & 1) as u64;
            let sib = w.path.siblings[level];
            let (left, right) = if dir_bit == 0 {
                (cur_node, sib)
            } else {
                (sib, cur_node)
            };
            let is_last = level + 1 == FCMP_TREE_DEPTH;

            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_MERKLE] = Goldilocks::ONE;
            slice[COL_IS_LAST_MERKLE] = if is_last {
                Goldilocks::ONE
            } else {
                Goldilocks::ZERO
            };
            slice[COL_MERKLE_LEVEL] = Goldilocks::new(level as u64);
            slice[COL_DIR_BIT] = Goldilocks::new(dir_bit);
            for i in 0..4 {
                slice[COL_CUR_0 + i] = Goldilocks::new(cur_node[i]);
                slice[COL_SIB_0 + i] = Goldilocks::new(sib[i]);
            }
            slice[COL_ACC1_BEFORE] = cur_acc1;
            slice[COL_ACC1_AFTER] = cur_acc1;
            slice[COL_ACC2_BEFORE] = cur_acc2;
            slice[COL_ACC2_AFTER] = cur_acc2;
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            if is_last {
                cur_count += 1;
            }
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for i in 0..4 {
                pin[i] = Goldilocks::new(left[i]);
                pin[4 + i] = Goldilocks::new(right[i]);
            }
            pin[8] = Goldilocks::new(DOMAIN_NODE);
            let out_hash = fill_poseidon2_witness_row(slice, pin);
            cur_node = [
                out_hash[0].as_canonical_u64(),
                out_hash[1].as_canonical_u64(),
                out_hash[2].as_canonical_u64(),
                out_hash[3].as_canonical_u64(),
            ];
            row_idx += 1;
        }
    }

    // Remaining padding rows.
    let zero_pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
    while row_idx < trace_rows {
        let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
        slice[COL_IS_PAD] = Goldilocks::ONE;
        slice[COL_ACC1_BEFORE] = cur_acc1;
        slice[COL_ACC1_AFTER] = cur_acc1;
        slice[COL_ACC2_BEFORE] = cur_acc2;
        slice[COL_ACC2_AFTER] = cur_acc2;
        slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
        slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);
        let _ = fill_poseidon2_witness_row(slice, zero_pin);
        row_idx += 1;
    }

    let public_inputs = FcmpPublicInputs {
        fcmp_root: expected_root,
        init_nf_acc1,
        final_nf_acc1: cur_acc1.as_canonical_u64(),
        init_nf_acc2,
        final_nf_acc2: cur_acc2.as_canonical_u64(),
        mix_alpha,
        mix_alpha2,
        mix_alpha3,
        mix_beta,
        mix_gamma,
        spend_count,
        trace_rows,
    };
    let pis_vec = validate_fcmp_public_inputs(&public_inputs, &nullifiers)?;
    let trace = RowMajorMatrix::new(values, NUM_FCMP_COLS);
    Ok(FcmpTraceBundle {
        trace,
        public_inputs,
        nullifiers,
        pis_vec,
    })
}

/// Generate a raw `Plonky3` depth-32 FCMP STARK proof for a batch of private spends.
pub fn prove_fcmp_batch_raw(
    spends: &[FcmpSpendWitness],
    expected_root: FcmpDigest,
    init_nf_acc1: u64,
    init_nf_acc2: u64,
) -> Result<(RawStarkProof, FcmpPublicInputs, Vec<FcmpDigest>), ProverError> {
    let bundle = build_fcmp_trace_and_inputs(spends, expected_root, init_nf_acc1, init_nf_acc2)?;
    let config = default_stark_config();
    let proof = prove(&config, &VeyFcmpAir, bundle.trace, &bundle.pis_vec)
        .map_err(|err| ProverError::ProvingFailed(format!("{err:?}")))?;
    Ok((proof, bundle.public_inputs, bundle.nullifiers))
}

/// Verify an in-memory `Plonky3` depth-32 FCMP STARK proof against public inputs & nullifiers.
pub fn verify_fcmp_batch_raw(
    proof: &RawStarkProof,
    public_inputs: &FcmpPublicInputs,
    nullifiers: &[FcmpDigest],
) -> Result<(), ProverError> {
    let pis_vec = validate_fcmp_public_inputs(public_inputs, nullifiers)?;
    let expected_degree_bits = public_inputs.trace_rows.trailing_zeros() as usize;
    if proof.degree_bits != expected_degree_bits {
        return Err(ProverError::VerificationFailed(format!(
            "FCMP proof degree_bits ({}) != expected ({expected_degree_bits})",
            proof.degree_bits
        )));
    }
    let config = default_stark_config();
    verify(&config, &VeyFcmpAir, proof, &pis_vec)
        .map_err(|err| ProverError::VerificationFailed(format!("{err:?}")))
}

/// Generate a serialized `FcmpBatchProof` for a batch of depth-32 FCMP spends.
pub fn prove_fcmp_batch(
    spends: &[FcmpSpendWitness],
    expected_root: FcmpDigest,
    init_nf_acc1: u64,
    init_nf_acc2: u64,
) -> Result<FcmpBatchProof, ProverError> {
    let (raw_proof, public_inputs, nullifiers) =
        prove_fcmp_batch_raw(spends, expected_root, init_nf_acc1, init_nf_acc2)?;
    let proof_json = serde_json::to_vec(&raw_proof)
        .map_err(|err| ProverError::SerializationFailed(err.to_string()))?;
    Ok(FcmpBatchProof {
        public_inputs,
        nullifiers,
        proof_json,
    })
}

/// Verify a serialized `FcmpBatchProof`.
pub fn verify_fcmp_batch(batch_proof: &FcmpBatchProof) -> Result<(), ProverError> {
    if batch_proof.proof_json.len() > crate::MAX_PROOF_JSON_BYTES {
        return Err(ProverError::SerializationFailed(format!(
            "proof_json ({} bytes) exceeds MAX_PROOF_JSON_BYTES ({})",
            batch_proof.proof_json.len(),
            crate::MAX_PROOF_JSON_BYTES
        )));
    }
    let raw_proof: RawStarkProof = serde_json::from_slice(&batch_proof.proof_json)
        .map_err(|err| ProverError::SerializationFailed(err.to_string()))?;
    verify_fcmp_batch_raw(
        &raw_proof,
        &batch_proof.public_inputs,
        &batch_proof.nullifiers,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_spend(seed: u64) -> (FcmpDigest, FcmpDigest, FcmpDigest, u64, u64, u64, u64) {
        let sk = [
            canonical_fe(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1)),
            canonical_fe(seed.wrapping_mul(0xBF58_476D_1CE4_E5B9).wrapping_add(2)),
            canonical_fe(seed.wrapping_mul(0x94D0_49BB_1331_11EB).wrapping_add(3)),
            canonical_fe(seed.wrapping_add(4)),
        ];
        let pk = derive_owner_pk(sk);
        let value = 10_000_000_000u64 + seed * 123_457;
        let asset_tag = canonical_fe(seed % 3 + 1);
        let rho = canonical_fe(seed * 77 + 19);
        let rcm = canonical_fe(seed * 991 + 42);
        let cm = compute_note_commitment(pk, value, asset_tag, rho, rcm);
        (sk, cm, pk, value, asset_tag, rho, rcm)
    }

    #[test]
    fn in_circuit_poseidon2_matches_official_p3_goldilocks_kat() {
        let input_arr: [Goldilocks; 12] =
            Goldilocks::new_array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let expected: [u64; 4] = [
            0xf292ab67c0f14b03,
            0x0a32f1b37656544c,
            0x053c61ab895498de,
            0x02ff92e55b196ffb,
        ];
        let mut row = vec![Goldilocks::ZERO; NUM_FCMP_COLS];
        let out = fill_poseidon2_witness_row(&mut row, input_arr);
        let got = [
            out[0].as_canonical_u64(),
            out[1].as_canonical_u64(),
            out[2].as_canonical_u64(),
            out[3].as_canonical_u64(),
        ];
        assert_eq!(got, expected);
    }

    #[test]
    fn fcmp_tree_depth32_append_prove_verify_and_tamper_rejection() {
        let mut tree = FcmpTree::new();
        let mut cms = Vec::new();
        for i in 0..37u64 {
            let (_, cm, _, _, _, _, _) = test_spend(i);
            let idx = tree.append(cm).expect("append note");
            assert_eq!(idx as usize, i as usize);
            cms.push(cm);
        }
        let root = tree.root();
        for (i, &cm) in cms.iter().enumerate() {
            let path = tree.prove(i as u32).expect("path exists");
            assert!(FcmpTree::verify_path(root, cm, &path));

            let mut bad_cm = cm;
            bad_cm[0] = canonical_fe(bad_cm[0] + 1);
            assert!(!FcmpTree::verify_path(root, bad_cm, &path));

            let mut bad_path = path.clone();
            bad_path.leaf_index ^= 1;
            assert!(!FcmpTree::verify_path(root, cm, &bad_path));

            let mut non_canon_cm = cm;
            non_canon_cm[0] = GOLDILOCKS_MODULUS;
            assert!(!FcmpTree::verify_path(root, non_canon_cm, &path));
        }
    }

    #[test]
    fn proves_and_verifies_single_depth32_fcmp_spend() {
        let mut tree = FcmpTree::new();
        let mut target = None;
        for i in 0..9u64 {
            let (sk, cm, _, val, asset, rho, rcm) = test_spend(i);
            let idx = tree.append(cm).expect("append");
            if i == 5 {
                target = Some((sk, val, asset, rho, rcm, idx));
            }
        }
        let (sk, val, asset, rho, rcm, idx) = target.expect("target note");
        let witnesses = vec![FcmpSpendWitness {
            spend_sk: sk,
            value: val,
            asset_tag: asset,
            rho,
            rcm,
            path: tree.prove(idx).expect("path after full epoch append"),
        }];

        let proof =
            prove_fcmp_batch(&witnesses, tree.root(), 7, 11).expect("prove single depth-32 FCMP");
        assert_eq!(proof.public_inputs.trace_rows, 64);
        assert_eq!(proof.public_inputs.spend_count, 1);
        assert_eq!(proof.nullifiers.len(), 1);
        verify_fcmp_batch(&proof).expect("verify single depth-32 FCMP");
    }

    #[test]
    fn proves_and_verifies_batched_16_depth32_fcmp_spends_roundtrip() {
        let mut tree = FcmpTree::new();
        let mut records = Vec::new();
        for i in 0..48u64 {
            let (sk, cm, _, val, asset, rho, rcm) = test_spend(100 + i);
            let idx = tree.append(cm).expect("append");
            records.push((sk, val, asset, rho, rcm, idx));
        }

        let spends: Vec<FcmpSpendWitness> = records
            .iter()
            .step_by(3)
            .take(16)
            .map(|&(sk, val, asset, rho, rcm, idx)| FcmpSpendWitness {
                spend_sk: sk,
                value: val,
                asset_tag: asset,
                rho,
                rcm,
                path: tree.prove(idx).expect("path"),
            })
            .collect();

        let proof = prove_fcmp_batch(&spends, tree.root(), 19, 31).expect("prove 16-spend FCMP");
        assert_eq!(proof.public_inputs.spend_count, 16);
        assert_eq!(proof.public_inputs.trace_rows, 1024);

        let wire = serde_json::to_vec(&proof).expect("serialize FCMP proof");
        let decoded: FcmpBatchProof =
            serde_json::from_slice(&wire).expect("deserialize FCMP proof");
        verify_fcmp_batch(&decoded).expect("verify 16-spend FCMP roundtrip");
    }

    #[test]
    fn rejects_tampered_root_nullifier_duplicate_and_wrong_sk_or_sibling() {
        let mut tree = FcmpTree::new();
        let (sk0, cm0, _, val0, a0, r0, rc0) = test_spend(500);
        let idx0 = tree.append(cm0).expect("append 0");
        let (_, cm1, _, _, _, _, _) = test_spend(501);
        tree.append(cm1).expect("append 1");
        let root = tree.root();
        let path0 = tree.prove(idx0).expect("path 0");

        let valid_w = FcmpSpendWitness {
            spend_sk: sk0,
            value: val0,
            asset_tag: a0,
            rho: r0,
            rcm: rc0,
            path: path0.clone(),
        };

        let mut wrong_sk = valid_w.clone();
        wrong_sk.spend_sk[0] = canonical_fe(wrong_sk.spend_sk[0] + 1);
        assert!(prove_fcmp_batch(&[wrong_sk], root, 1, 2).is_err());

        let mut wrong_sib = valid_w.clone();
        wrong_sib.path.siblings[17][0] = canonical_fe(wrong_sib.path.siblings[17][0] + 1);
        assert!(prove_fcmp_batch(&[wrong_sib], root, 1, 2).is_err());

        assert!(prove_fcmp_batch(&[valid_w.clone(), valid_w.clone()], root, 1, 2).is_err());

        let (raw, pis, nfs) = prove_fcmp_batch_raw(&[valid_w], root, 1, 2).expect("prove valid");
        let mut bad_root_pis = pis.clone();
        bad_root_pis.fcmp_root[0] = canonical_fe(bad_root_pis.fcmp_root[0] + 1);
        assert!(verify_fcmp_batch_raw(&raw, &bad_root_pis, &nfs).is_err());

        let mut bad_nfs = nfs.clone();
        bad_nfs[0][0] = canonical_fe(bad_nfs[0][0] + 1);
        assert_ne!(
            derive_fcmp_mix(root, 1, 2, 1, 64, &nfs),
            derive_fcmp_mix(root, 1, 2, 1, 64, &bad_nfs)
        );
        assert!(verify_fcmp_batch_raw(&raw, &pis, &bad_nfs).is_err());

        let mut bad_deg = raw;
        bad_deg.degree_bits += 1;
        assert!(matches!(
            verify_fcmp_batch_raw(&bad_deg, &pis, &nfs),
            Err(ProverError::VerificationFailed(_))
        ));
    }

    #[test]
    fn rejects_tampered_fcmp_proof_payload() {
        let mut tree = FcmpTree::new();
        let (sk, cm, _, val, asset, rho, rcm) = test_spend(900);
        let idx = tree.append(cm).expect("append");
        let w = FcmpSpendWitness {
            spend_sk: sk,
            value: val,
            asset_tag: asset,
            rho,
            rcm,
            path: tree.prove(idx).expect("path"),
        };
        let mut proof = prove_fcmp_batch(&[w], tree.root(), 3, 5).expect("prove");
        assert!(verify_fcmp_batch(&proof).is_ok());

        let mut flipped = false;
        for byte in &mut proof.proof_json {
            if byte.is_ascii_digit() {
                *byte = if *byte == b'0' { b'1' } else { b'0' };
                flipped = true;
                break;
            }
        }
        assert!(flipped);
        assert!(verify_fcmp_batch(&proof).is_err());

        let oversized = FcmpBatchProof {
            public_inputs: proof.public_inputs,
            nullifiers: proof.nullifiers,
            proof_json: vec![b' '; crate::MAX_PROOF_JSON_BYTES + 1],
        };
        assert!(matches!(
            verify_fcmp_batch(&oversized),
            Err(ProverError::SerializationFailed(_))
        ));
    }

    #[test]
    fn fcmp_conjectured_soundness_meets_128_bit_target() {
        const { assert!(crate::CONJECTURED_SOUNDNESS_BITS >= 128) };
        assert_eq!(crate::CONJECTURED_SOUNDNESS_BITS, 128);
        assert_eq!(crate::FRI_LOG_BLOWUP, 2);
        assert_eq!(crate::FRI_NUM_QUERIES, 56);
        assert_eq!(crate::FRI_QUERY_POW_BITS, 16);
    }
}
