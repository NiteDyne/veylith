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
//! 3. **Nullifier binding (`NF` + `NF_ABSORB` rows):**
//!    `nf = Poseidon2(spend_sk[0..4], cm[0..4], DOMAIN_NF, rho, 0, 0)[0..4]` is absorbed into an
//!    in-circuit 256-bit cryptographic Poseidon2-12 rolling sponge (`init_nf_digest -> final_nf_digest`)
//!    via `DOMAIN_NF_SPONGE`, bound to the ordered `nullifiers` vector verified externally for uniqueness.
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
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify, StarkGenericConfig};
use serde::{Deserialize, Serialize};

use crate::poseidon2_air::{
    eval_poseidon2_in_circuit as eval_poseidon2_gadget,
    fill_poseidon2_witness_row as fill_poseidon2_gadget, poseidon2_12_block, POSEIDON_TOTAL_COLS,
    POSEIDON_WIDTH,
};
use crate::{
    default_stark_config_for_circuit, verify_canonical_proof_json, ProverError, RawStarkProof,
    CIRCUIT_DOMAIN_FCMP, GOLDILOCKS_MODULUS,
};

/// 256-bit algebraic digest represented as 4 canonical Goldilocks field elements.
pub type FcmpDigest = [u64; 4];

/// Depth of the global Full-Chain Membership Proof tree (`2^32` note capacity).
pub const FCMP_TREE_DEPTH: usize = 32;
/// Number of Poseidon2 permutation rows consumed by each complete spend (`PK + CM + NF + NF_ABSORB + 32 Merkle`).
pub const FCMP_ROWS_PER_SPEND: usize = 4 + FCMP_TREE_DEPTH;
/// Minimum STARK trace height for `VeyFcmpAir` (`2^8 = 256`, satisfying `HidingFriPcs` hiding
/// budget `2 * (num_queries + ext_deg * num_points) = 2 * (60 + 3 * 2) = 132 <= 256`).
pub const MIN_FCMP_TRACE_ROWS: usize = 256;
/// Maximum STARK trace height supported by `VeyFcmpAir` (`2^12 = 4,096` rows).
pub const MAX_FCMP_TRACE_ROWS: usize = 4_096;
/// Maximum spends provable inside a single `VeyFcmpAir` proof (`floor(4096 / 36) = 113`).
pub const MAX_FCMP_BATCH_SPENDS: usize = MAX_FCMP_TRACE_ROWS / FCMP_ROWS_PER_SPEND;

/// Domain tag for owner key derivation (`Poseidon2(spend_sk, DOMAIN_PK)`).
pub const DOMAIN_PK: u64 = 0x5659_4C54_5F50_4B01;
/// Domain tag for note commitments (`Poseidon2(pk, val, asset, rho, rcm, DOMAIN_NOTE)`).
pub const DOMAIN_NOTE: u64 = 0x5659_4C54_5F43_4D02;
/// Domain tag for spend nullifiers (`Poseidon2(spend_sk, cm, DOMAIN_NF, rho)`).
pub const DOMAIN_NF: u64 = 0x5659_4C54_5F4E_4603;
/// Domain tag for internal Merkle compression (`Poseidon2(left, right, DOMAIN_NODE)`).
pub const DOMAIN_NODE: u64 = 0x5659_4C54_5F4E_4404;
/// Domain tag for rolling 256-bit nullifier sponge absorption (`Poseidon2(nf_digest, nf, DOMAIN_NF_SPONGE)`).
pub const DOMAIN_NF_SPONGE: u64 = 0x5659_4C54_5F4E_5305;

const COL_IS_PK: usize = 0;
const COL_IS_CM: usize = 1;
const COL_IS_NF: usize = 2;
const COL_IS_NF_ABSORB: usize = 3;
const COL_IS_MERKLE: usize = 4;
const COL_IS_PAD: usize = 5;
const COL_IS_LAST_MERKLE: usize = 6;
const COL_MERKLE_LEVEL: usize = 7;
const COL_DIR_BIT: usize = 8;
const COL_SK_0: usize = 9; // 9..13
const COL_PK_0: usize = 13; // 13..17
const COL_CM_0: usize = 17; // 17..21
const COL_CUR_0: usize = 21; // 21..25
const COL_SIB_0: usize = 25; // 25..29
const COL_VALUE: usize = 29;
const COL_ASSET: usize = 30;
const COL_RHO: usize = 31;
const COL_RCM: usize = 32;
const COL_NF_DIG_BEFORE_0: usize = 33; // 33..37
const COL_NF_DIG_AFTER_0: usize = 37; // 37..41
const COL_COUNT_BEFORE: usize = 41;
const COL_COUNT_AFTER: usize = 42;
const COL_PIN_0: usize = 43; // 43..291 (248 Poseidon2 columns)
const NUM_FCMP_COLS: usize = COL_PIN_0 + POSEIDON_TOTAL_COLS; // 291
const NUM_FCMP_PUBLIC_VALUES: usize = 14;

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

/// Complete private witness for one shielded FCMP spend inside the depth-32 tree (zeroized on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpSpendWitness {
    pub spend_sk: FcmpDigest,
    pub value: u64,
    pub asset_tag: u64,
    pub rho: u64,
    pub rcm: u64,
    pub path: FcmpMerklePath,
}

impl std::fmt::Debug for FcmpSpendWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcmpSpendWitness")
            .field("spend_sk", &"<redacted>")
            .field("value", &"<redacted>")
            .field("asset_tag", &"<redacted>")
            .field("rho", &"<redacted>")
            .field("rcm", &"<redacted>")
            .field("leaf_index", &"<redacted>")
            .finish()
    }
}

impl Drop for FcmpSpendWitness {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.spend_sk.zeroize();
        self.value.zeroize();
        self.asset_tag.zeroize();
        self.rho.zeroize();
        self.rcm.zeroize();
        self.path.leaf_index.zeroize();
        for sib in &mut self.path.siblings {
            sib.zeroize();
        }
    }
}

fn deserialize_bounded_fcmp_nullifiers<'de, D>(deserializer: D) -> Result<Vec<FcmpDigest>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedNullifiersVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedNullifiersVisitor {
        type Value = Vec<FcmpDigest>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_FCMP_BATCH_SPENDS} FCMP nullifiers")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_FCMP_BATCH_SPENDS);
            let mut out = Vec::with_capacity(cap);
            while let Some(nf) = seq.next_element::<FcmpDigest>()? {
                if out.len() >= MAX_FCMP_BATCH_SPENDS {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(nf);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedNullifiersVisitor)
}

/// Public statement proved by a `FcmpBatchProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpPublicInputs {
    pub fcmp_root: FcmpDigest,
    pub init_nf_digest: FcmpDigest,
    pub final_nf_digest: FcmpDigest,
    pub spend_count: u64,
    pub trace_rows: usize,
}

/// Self-contained serialized Plonky3 FRI-STARK proof of full-chain depth-32 note membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmpBatchProof {
    pub public_inputs: FcmpPublicInputs,
    #[serde(deserialize_with = "deserialize_bounded_fcmp_nullifiers")]
    pub nullifiers: Vec<FcmpDigest>,
    #[serde(deserialize_with = "crate::deserialize_bounded_proof_json")]
    pub proof_json: Vec<u8>,
}

impl FcmpBatchProof {
    /// Serialized proof byte length.
    #[must_use]
    pub fn proof_bytes_len(&self) -> usize {
        self.proof_json.len()
    }
}

/// Absorb one 256-bit nullifier into the rolling 256-bit Poseidon2-12 nullifier sponge.
#[must_use]
pub fn absorb_fcmp_nullifier(prev_digest: FcmpDigest, nf: FcmpDigest) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(prev_digest[i]);
        state[4 + i] = Goldilocks::new(nf[i]);
    }
    state[8] = Goldilocks::new(DOMAIN_NF_SPONGE);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

/// Compute the final 256-bit rolling Poseidon2-12 nullifier sponge digest over `nullifiers`.
pub fn compute_fcmp_nullifier_digest(
    init_nf_digest: FcmpDigest,
    nullifiers: &[FcmpDigest],
) -> Result<FcmpDigest, ProverError> {
    validate_digest("init_nf_digest", &init_nf_digest)?;
    let mut cur = init_nf_digest;
    for nf in nullifiers {
        validate_digest("nullifier", nf)?;
        cur = absorb_fcmp_nullifier(cur, *nf);
    }
    Ok(cur)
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
    eval_poseidon2_gadget(builder, local, COL_PIN_0)
}

impl<AB: AirBuilder> Air<AB> for VeyFcmpAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();

        let pi_root: [AB::Expr; 4] = core::array::from_fn(|i| pis[i].into());
        let pi_init_nf_dig: [AB::Expr; 4] = core::array::from_fn(|i| pis[4 + i].into());
        let pi_final_nf_dig: [AB::Expr; 4] = core::array::from_fn(|i| pis[8 + i].into());
        let pi_spend_count: AB::Expr = pis[12].into();
        let pi_zero: AB::Expr = pis[13].into();

        // Execute exact 30-round Goldilocks Poseidon2-12 permutation on every row.
        let pose_out = eval_poseidon2_in_circuit(builder, local);

        // Boolean phase selectors & one-hot completeness.
        let is_pk: AB::Expr = local[COL_IS_PK].into();
        let is_cm: AB::Expr = local[COL_IS_CM].into();
        let is_nf: AB::Expr = local[COL_IS_NF].into();
        let is_nf_absorb: AB::Expr = local[COL_IS_NF_ABSORB].into();
        let is_merkle: AB::Expr = local[COL_IS_MERKLE].into();
        let is_pad: AB::Expr = local[COL_IS_PAD].into();
        let is_last_merkle: AB::Expr = local[COL_IS_LAST_MERKLE].into();
        let dir_bit: AB::Expr = local[COL_DIR_BIT].into();

        builder.assert_bool(local[COL_IS_PK]);
        builder.assert_bool(local[COL_IS_CM]);
        builder.assert_bool(local[COL_IS_NF]);
        builder.assert_bool(local[COL_IS_NF_ABSORB]);
        builder.assert_bool(local[COL_IS_MERKLE]);
        builder.assert_bool(local[COL_IS_PAD]);
        builder.assert_bool(local[COL_IS_LAST_MERKLE]);
        builder.assert_bool(local[COL_DIR_BIT]);

        builder.assert_eq(
            is_pk.clone()
                + is_cm.clone()
                + is_nf.clone()
                + is_nf_absorb.clone()
                + is_merkle.clone()
                + is_pad.clone(),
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
        let d_ns = AB::Expr::from_u64(DOMAIN_NF_SPONGE);

        // Route Poseidon2 inputs per active phase (`in[0..12]`).
        for i in 0..4 {
            let pin_i: AB::Expr = local[COL_PIN_0 + i].into();
            let pin_4i: AB::Expr = local[COL_PIN_0 + 4 + i].into();
            let sk_i: AB::Expr = local[COL_SK_0 + i].into();
            let pk_i: AB::Expr = local[COL_PK_0 + i].into();
            let cm_i: AB::Expr = local[COL_CM_0 + i].into();
            let cur_i: AB::Expr = local[COL_CUR_0 + i].into();
            let sib_i: AB::Expr = local[COL_SIB_0 + i].into();
            let nfd_i: AB::Expr = local[COL_NF_DIG_BEFORE_0 + i].into();

            // PK phase
            builder.assert_zero(is_pk.clone() * (pin_i.clone() - sk_i.clone()));
            builder.assert_zero(is_pk.clone() * pin_4i.clone());
            // CM phase
            builder.assert_zero(is_cm.clone() * (pin_i.clone() - pk_i));
            // NF phase
            builder.assert_zero(is_nf.clone() * (pin_i.clone() - sk_i));
            builder.assert_zero(is_nf.clone() * (pin_4i.clone() - cm_i));
            // NF_ABSORB phase: absorb latched `nf` (in `COL_SIB_0..4`) into rolling 256-bit sponge
            builder.assert_zero(is_nf_absorb.clone() * (pin_i.clone() - nfd_i));
            builder.assert_zero(is_nf_absorb.clone() * (pin_4i.clone() - sib_i.clone()));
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
            + is_nf_absorb.clone() * d_ns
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

        // 256-bit cryptographic Poseidon2-12 nullifier sponge updates exclusively on `is_nf_absorb == 1`.
        let not_nf_absorb = AB::Expr::ONE - is_nf_absorb.clone();
        for (i, pose_i) in pose_out.iter().enumerate().take(4) {
            let dig_before: AB::Expr = local[COL_NF_DIG_BEFORE_0 + i].into();
            let dig_after: AB::Expr = local[COL_NF_DIG_AFTER_0 + i].into();
            builder.assert_zero(
                is_nf_absorb.clone() * (dig_after.clone() - pose_i.clone())
                    + not_nf_absorb.clone() * (dig_after - dig_before),
            );
        }

        // Strict deterministic FSM transitions (`when_transition`).
        let is_mid_merkle = is_merkle - is_last_merkle.clone();
        let mut wt = builder.when_transition();

        // Sponge digest & spend-count continuity.
        for i in 0..4 {
            wt.assert_eq(next[COL_NF_DIG_BEFORE_0 + i], local[COL_NF_DIG_AFTER_0 + i]);
        }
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

        // NF -> NF_ABSORB (latch derived nullifier into `COL_SIB_0..4` while preserving `cur = cm`)
        wt.assert_zero(is_nf.clone() * (next[COL_IS_NF_ABSORB].into() - AB::Expr::ONE));
        for i in 0..4 {
            wt.assert_zero(
                is_nf.clone() * (next[COL_CUR_0 + i].into() - local[COL_CUR_0 + i].into()),
            );
            wt.assert_zero(is_nf.clone() * (next[COL_SIB_0 + i].into() - pose_out[i].clone()));
        }

        // NF_ABSORB -> Merkle level 0 (preserve `cur = cm`)
        wt.assert_zero(is_nf_absorb.clone() * (next[COL_IS_MERKLE].into() - AB::Expr::ONE));
        wt.assert_zero(is_nf_absorb.clone() * next[COL_MERKLE_LEVEL].into());
        for i in 0..4 {
            wt.assert_zero(
                is_nf_absorb.clone() * (next[COL_CUR_0 + i].into() - local[COL_CUR_0 + i].into()),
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
        for (i, init_i) in pi_init_nf_dig.into_iter().enumerate() {
            wf.assert_eq(local[COL_NF_DIG_BEFORE_0 + i], init_i);
        }
        wf.assert_eq(local[COL_COUNT_BEFORE], pi_zero);

        let mut wl = builder.when_last_row();
        wl.assert_eq(
            local[COL_IS_PAD].into() + local[COL_IS_LAST_MERKLE].into(),
            AB::Expr::ONE,
        );
        for (i, final_i) in pi_final_nf_dig.into_iter().enumerate() {
            wl.assert_eq(local[COL_NF_DIG_AFTER_0 + i], final_i);
        }
        wl.assert_eq(local[COL_COUNT_AFTER], pi_spend_count);
    }
}

fn fill_poseidon2_witness_row(
    row_slice: &mut [Goldilocks],
    pin: [Goldilocks; POSEIDON_WIDTH],
) -> [Goldilocks; 4] {
    fill_poseidon2_gadget(row_slice, COL_PIN_0, pin)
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
    let expected_trace_rows = (pis.spend_count as usize * FCMP_ROWS_PER_SPEND)
        .next_power_of_two()
        .max(MIN_FCMP_TRACE_ROWS);
    if pis.trace_rows != expected_trace_rows {
        return Err(ProverError::InvalidPublicInputs(format!(
            "trace_rows ({}) must equal minimal padded height ({expected_trace_rows}) for {} spends",
            pis.trace_rows, pis.spend_count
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
    validate_digest("init_nf_digest", &pis.init_nf_digest)?;
    validate_digest("final_nf_digest", &pis.final_nf_digest)?;
    for (idx, nf) in nullifiers.iter().enumerate() {
        validate_digest("nullifier", nf)?;
        if nullifiers[..idx].contains(nf) {
            return Err(ProverError::InvalidPublicInputs(format!(
                "duplicate nullifier at index {idx} in FCMP batch"
            )));
        }
    }

    let expected_final = compute_fcmp_nullifier_digest(pis.init_nf_digest, nullifiers)?;
    if expected_final != pis.final_nf_digest {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "public nullifiers list does not hash to final_nf_digest",
        )));
    }

    Ok(vec![
        Goldilocks::new(pis.fcmp_root[0]),
        Goldilocks::new(pis.fcmp_root[1]),
        Goldilocks::new(pis.fcmp_root[2]),
        Goldilocks::new(pis.fcmp_root[3]),
        Goldilocks::new(pis.init_nf_digest[0]),
        Goldilocks::new(pis.init_nf_digest[1]),
        Goldilocks::new(pis.init_nf_digest[2]),
        Goldilocks::new(pis.init_nf_digest[3]),
        Goldilocks::new(pis.final_nf_digest[0]),
        Goldilocks::new(pis.final_nf_digest[1]),
        Goldilocks::new(pis.final_nf_digest[2]),
        Goldilocks::new(pis.final_nf_digest[3]),
        Goldilocks::new(pis.spend_count),
        Goldilocks::ZERO,
    ])
}

#[allow(clippy::too_many_lines)]
fn build_fcmp_trace_and_inputs(
    spends: &[FcmpSpendWitness],
    expected_root: FcmpDigest,
    init_nf_digest: FcmpDigest,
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
    validate_digest("init_nf_digest", &init_nf_digest)?;

    let min_rows = spends.len() * FCMP_ROWS_PER_SPEND;
    let trace_rows = min_rows.next_power_of_two().max(MIN_FCMP_TRACE_ROWS);
    let spend_count = spends.len() as u64;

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

    let mut values = Goldilocks::zero_vec(trace_rows * NUM_FCMP_COLS);
    let mut cur_nf_dig: [Goldilocks; 4] =
        core::array::from_fn(|i| Goldilocks::new(init_nf_digest[i]));
    let mut cur_count = 0u64;
    let mut row_idx = 0usize;

    for (w, pk, cm) in prepared {
        // Row 0: PK
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_PK] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_SK_0 + i] = Goldilocks::new(w.spend_sk[i]);
                slice[COL_NF_DIG_BEFORE_0 + i] = cur_nf_dig[i];
                slice[COL_NF_DIG_AFTER_0 + i] = cur_nf_dig[i];
            }
            slice[COL_VALUE] = Goldilocks::new(w.value);
            slice[COL_ASSET] = Goldilocks::new(w.asset_tag);
            slice[COL_RHO] = Goldilocks::new(w.rho);
            slice[COL_RCM] = Goldilocks::new(w.rcm);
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
                slice[COL_NF_DIG_BEFORE_0 + i] = cur_nf_dig[i];
                slice[COL_NF_DIG_AFTER_0 + i] = cur_nf_dig[i];
            }
            slice[COL_VALUE] = Goldilocks::new(w.value);
            slice[COL_ASSET] = Goldilocks::new(w.asset_tag);
            slice[COL_RHO] = Goldilocks::new(w.rho);
            slice[COL_RCM] = Goldilocks::new(w.rcm);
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
        let derived_nf: [Goldilocks; 4];
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_NF] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_SK_0 + i] = Goldilocks::new(w.spend_sk[i]);
                slice[COL_CM_0 + i] = Goldilocks::new(cm[i]);
                slice[COL_CUR_0 + i] = Goldilocks::new(cm[i]);
                slice[COL_NF_DIG_BEFORE_0 + i] = cur_nf_dig[i];
                slice[COL_NF_DIG_AFTER_0 + i] = cur_nf_dig[i];
            }
            slice[COL_RHO] = Goldilocks::new(w.rho);
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for i in 0..4 {
                pin[i] = Goldilocks::new(w.spend_sk[i]);
                pin[4 + i] = Goldilocks::new(cm[i]);
            }
            pin[8] = Goldilocks::new(DOMAIN_NF);
            pin[9] = Goldilocks::new(w.rho);
            derived_nf = fill_poseidon2_witness_row(slice, pin);
            row_idx += 1;
        }

        // Row 3: NF_ABSORB (absorb derived nullifier into 256-bit Poseidon2-12 rolling sponge)
        {
            let slice = &mut values[row_idx * NUM_FCMP_COLS..(row_idx + 1) * NUM_FCMP_COLS];
            slice[COL_IS_NF_ABSORB] = Goldilocks::ONE;
            for i in 0..4 {
                slice[COL_CUR_0 + i] = Goldilocks::new(cm[i]);
                slice[COL_SIB_0 + i] = derived_nf[i];
                slice[COL_NF_DIG_BEFORE_0 + i] = cur_nf_dig[i];
            }
            slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
            slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);

            let mut pin = [Goldilocks::ZERO; POSEIDON_WIDTH];
            pin[..4].copy_from_slice(&cur_nf_dig);
            pin[4..8].copy_from_slice(&derived_nf);
            pin[8] = Goldilocks::new(DOMAIN_NF_SPONGE);
            let next_dig = fill_poseidon2_witness_row(slice, pin);
            slice[COL_NF_DIG_AFTER_0..COL_NF_DIG_AFTER_0 + 4].copy_from_slice(&next_dig);
            cur_nf_dig = next_dig;
            row_idx += 1;
        }

        // Rows 4..35: 32 Merkle compression levels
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
                slice[COL_NF_DIG_BEFORE_0 + i] = cur_nf_dig[i];
                slice[COL_NF_DIG_AFTER_0 + i] = cur_nf_dig[i];
            }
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
        slice[COL_NF_DIG_BEFORE_0..COL_NF_DIG_BEFORE_0 + 4].copy_from_slice(&cur_nf_dig);
        slice[COL_NF_DIG_AFTER_0..COL_NF_DIG_AFTER_0 + 4].copy_from_slice(&cur_nf_dig);
        slice[COL_COUNT_BEFORE] = Goldilocks::new(cur_count);
        slice[COL_COUNT_AFTER] = Goldilocks::new(cur_count);
        let _ = fill_poseidon2_witness_row(slice, zero_pin);
        row_idx += 1;
    }

    let final_nf_digest = core::array::from_fn(|i| cur_nf_dig[i].as_canonical_u64());
    let public_inputs = FcmpPublicInputs {
        fcmp_root: expected_root,
        init_nf_digest,
        final_nf_digest,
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
    init_nf_digest: FcmpDigest,
) -> Result<(RawStarkProof, FcmpPublicInputs, Vec<FcmpDigest>), ProverError> {
    let bundle = build_fcmp_trace_and_inputs(spends, expected_root, init_nf_digest)?;
    let config = default_stark_config_for_circuit(CIRCUIT_DOMAIN_FCMP);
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
    let config = default_stark_config_for_circuit(CIRCUIT_DOMAIN_FCMP);
    if config.is_zk() == 0 {
        return Err(ProverError::VerificationFailed(String::from(
            "STARK PCS must operate in zero-knowledge hiding mode",
        )));
    }
    let expected_degree_bits = public_inputs.trace_rows.trailing_zeros() as usize + config.is_zk();
    if proof.degree_bits != expected_degree_bits {
        return Err(ProverError::VerificationFailed(format!(
            "FCMP proof degree_bits ({}) != expected ({expected_degree_bits})",
            proof.degree_bits
        )));
    }
    verify(&config, &VeyFcmpAir, proof, &pis_vec)
        .map_err(|err| ProverError::VerificationFailed(format!("{err:?}")))
}

/// Generate a serialized `FcmpBatchProof` for a batch of depth-32 FCMP spends.
pub fn prove_fcmp_batch(
    spends: &[FcmpSpendWitness],
    expected_root: FcmpDigest,
    init_nf_digest: FcmpDigest,
) -> Result<FcmpBatchProof, ProverError> {
    let (raw_proof, public_inputs, nullifiers) =
        prove_fcmp_batch_raw(spends, expected_root, init_nf_digest)?;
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
    // Validate public inputs and nullifier folding BEFORE heap-allocating untrusted JSON proof.
    let _ = validate_fcmp_public_inputs(&batch_proof.public_inputs, &batch_proof.nullifiers)?;
    let raw_proof: RawStarkProof = serde_json::from_slice(&batch_proof.proof_json)
        .map_err(|err| ProverError::SerializationFailed(err.to_string()))?;
    verify_canonical_proof_json(&raw_proof, &batch_proof.proof_json)?;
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

        let proof = prove_fcmp_batch(&witnesses, tree.root(), [7, 11, 13, 17])
            .expect("prove single depth-32 FCMP");
        assert_eq!(proof.public_inputs.trace_rows, MIN_FCMP_TRACE_ROWS);
        assert_eq!(proof.public_inputs.spend_count, 1);
        assert_eq!(proof.nullifiers.len(), 1);
        verify_fcmp_batch(&proof).expect("verify single depth-32 FCMP");

        // Zero-knowledge check: proving the identical witness twice must produce distinct
        // randomized commitments and OOD trace openings (HidingFriPcs + MerkleTreeHidingMmcs).
        let (raw_a, _, _) =
            prove_fcmp_batch_raw(&witnesses, tree.root(), [7, 11, 13, 17]).expect("zk raw a");
        let (raw_b, _, _) =
            prove_fcmp_batch_raw(&witnesses, tree.root(), [7, 11, 13, 17]).expect("zk raw b");
        assert_ne!(
            raw_a.commitments.trace, raw_b.commitments.trace,
            "ZK hiding MMCS must produce distinct salted trace commitments"
        );
        assert_ne!(
            raw_a.opened_values.trace_local, raw_b.opened_values.trace_local,
            "ZK HidingFriPcs must blind OOD trace evaluations across proofs"
        );

        // Minimal trace_rows check: non-minimal trace_rows (512 for 1 spend) must be rejected.
        let mut bloated = proof.public_inputs.clone();
        bloated.trace_rows = MIN_FCMP_TRACE_ROWS * 2;
        let err = validate_fcmp_public_inputs(&bloated, &proof.nullifiers)
            .expect_err("non-minimal trace_rows must be rejected");
        assert!(format!("{err}").contains("minimal padded height"));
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

        let proof =
            prove_fcmp_batch(&spends, tree.root(), [19, 31, 37, 41]).expect("prove 16-spend FCMP");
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

        let init_dig = [1, 2, 3, 4];
        let mut wrong_sk = valid_w.clone();
        wrong_sk.spend_sk[0] = canonical_fe(wrong_sk.spend_sk[0] + 1);
        assert!(prove_fcmp_batch(&[wrong_sk], root, init_dig).is_err());

        let mut wrong_sib = valid_w.clone();
        wrong_sib.path.siblings[17][0] = canonical_fe(wrong_sib.path.siblings[17][0] + 1);
        assert!(prove_fcmp_batch(&[wrong_sib], root, init_dig).is_err());

        assert!(prove_fcmp_batch(&[valid_w.clone(), valid_w.clone()], root, init_dig).is_err());

        let (raw, pis, nfs) =
            prove_fcmp_batch_raw(&[valid_w], root, init_dig).expect("prove valid");
        let mut bad_root_pis = pis.clone();
        bad_root_pis.fcmp_root[0] = canonical_fe(bad_root_pis.fcmp_root[0] + 1);
        assert!(verify_fcmp_batch_raw(&raw, &bad_root_pis, &nfs).is_err());

        let mut bad_nfs = nfs.clone();
        bad_nfs[0][0] = canonical_fe(bad_nfs[0][0] + 1);
        assert_ne!(
            compute_fcmp_nullifier_digest(init_dig, &nfs).unwrap(),
            compute_fcmp_nullifier_digest(init_dig, &bad_nfs).unwrap()
        );
        assert!(verify_fcmp_batch_raw(&raw, &pis, &bad_nfs).is_err());

        // Non-linear Poseidon2-12 sponge rejects cross-spend order swaps and additive perturbations.
        let nf0 = [100u64, 200, 300, 400];
        let nf1 = [500u64, 600, 700, 800];
        let d_ab = compute_fcmp_nullifier_digest(init_dig, &[nf0, nf1]).unwrap();
        let d_ba = compute_fcmp_nullifier_digest(init_dig, &[nf1, nf0]).unwrap();
        assert_ne!(d_ab, d_ba);
        let forged0 = [101u64, 200, 300, 400];
        let forged1 = [500u64, 599, 700, 800];
        assert_ne!(
            d_ab,
            compute_fcmp_nullifier_digest(init_dig, &[forged0, forged1]).unwrap()
        );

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
        let mut proof = prove_fcmp_batch(&[w], tree.root(), [3, 5, 7, 9]).expect("prove");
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
        assert_eq!(crate::FRI_LOG_BLOWUP, 3);
        assert_eq!(crate::FRI_NUM_QUERIES, 60);
        assert_eq!(crate::FRI_QUERY_POW_BITS, 16);
    }

    #[test]
    fn fcmp_witness_debug_redacts_all_secrets_and_batch_proof_bounds_deserialization() {
        let w = FcmpSpendWitness {
            spend_sk: [11, 22, 33, 44],
            value: 987_654_321,
            asset_tag: 555_666,
            rho: 777_888,
            rcm: 999_111,
            path: FcmpMerklePath {
                leaf_index: 424_242,
                siblings: [[0u64; 4]; FCMP_TREE_DEPTH],
            },
        };
        let dbg = format!("{w:?}");
        assert!(!dbg.contains("987654321"));
        assert!(!dbg.contains("555666"));
        assert!(!dbg.contains("424242"));

        let over_nf = serde_json::json!({
            "public_inputs": {
                "fcmp_root": [0, 0, 0, 0],
                "init_nf_digest": [0, 0, 0, 0],
                "final_nf_digest": [0, 0, 0, 0],
                "spend_count": 0,
                "trace_rows": 128,
            },
            "nullifiers": vec![[1u64, 2, 3, 4]; MAX_FCMP_BATCH_SPENDS + 1],
            "proof_json": [],
        });
        assert!(serde_json::from_value::<FcmpBatchProof>(over_nf).is_err());
    }
}
