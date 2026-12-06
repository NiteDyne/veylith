#![forbid(unsafe_code)]
//! Zero-knowledge post-quantum `VeyNote v2` shielded transaction FRI-STARK (`veylith-prover::note_v2`).
//!
//! Proves a complete private shielded transition (`PqShield`, `PqShielded`, `PqUnshield`) in one
//! transparent `Plonky3 0.9.0-rc.2` `HidingFriPcs` zero-knowledge STARK proof (`128`-bit
//! conjectured PQ soundness, zero elliptic curves, zero Pedersen commitments, zero Bulletproofs,
//! zero Triptych rings):
//!
//! 1. **Depth-32 FCMP spends (`0..=8`):** For each spent note, proves knowledge of `spend_sk`,
//!    `owner_pk = Poseidon2(spend_sk, DOMAIN_PK)`, note commitment `cm`, 59-bit value range
//!    `0 <= value < 2^59` (degree-2 boolean bit decomposition), deterministic nullifier `nf`
//!    absorbed into the in-circuit 256-bit Poseidon2-12 rolling nullifier sponge, and full-chain
//!    depth-32 Poseidon2 Merkle membership in `fcmp_root`.
//!
//! 2. **Created PQ outputs (`0..=8`):** For each created note, proves `out_cm = Poseidon2(out_pk,
//!    out_value, 0, out_rho, out_rcm, DOMAIN_NOTE)`, 59-bit value range `0 <= out_value < 2^59`,
//!    and absorbs `out_cm` into the in-circuit 256-bit Poseidon2-12 rolling output sponge.
//!
//! 3. **Exact turnstile conservation:** Asserts
//!    `sum(in_values) + transparent_in == sum(out_values) + transparent_out + fee_motes` on the
//!    final row. Because every value is `< 2^59` and at most `8` spends / `8` outputs exist, all
//!    sums stay strictly below `2^62 < Goldilocks modulus`, making modular wraparound
//!    mathematically impossible.
//!
//! 4. **Non-malleability:** Binds `tx_binding_digest` into the STARK public inputs absorbed by
//!    Plonky3's Fiat-Shamir challenger before any polynomial or FRI challenges are sampled.

use std::collections::HashSet;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify, StarkGenericConfig};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::fcmp::{
    absorb_fcmp_nullifier, compute_fcmp_nullifier_digest, compute_note_commitment,
    compute_nullifier, derive_owner_pk, FcmpDigest, FcmpSpendWitness, FcmpTree, DOMAIN_NF,
    DOMAIN_NF_SPONGE, DOMAIN_NODE, DOMAIN_NOTE, DOMAIN_PK, FCMP_ROWS_PER_SPEND, FCMP_TREE_DEPTH,
};
use crate::poseidon2_air::{
    eval_poseidon2_in_circuit as eval_poseidon2_gadget,
    fill_poseidon2_witness_row as fill_poseidon2_gadget, poseidon2_12_block, POSEIDON_TOTAL_COLS,
    POSEIDON_WIDTH,
};
use crate::{
    default_stark_config_for_circuit, deserialize_bounded_proof_json, verify_canonical_proof_json,
    ProverError, RawStarkProof, CIRCUIT_DOMAIN_NOTE_V2, GOLDILOCKS_MODULUS, MAX_PROOF_JSON_BYTES,
};

/// Maximum number of FCMP spends in a single `VeyNote v2` transaction proof.
pub const MAX_NOTE_V2_SPENDS: usize = 8;
/// Maximum number of created outputs in a single `VeyNote v2` transaction proof.
pub const MAX_NOTE_V2_OUTPUTS: usize = 8;
/// Bit width of the in-circuit boolean range proof on every note value (`0 <= v < 2^59`).
pub const NOTE_V2_VALUE_BITS: usize = 59;
/// Maximum single note/transparent/fee value provable inside `VeyNoteV2Air` (`2^59 - 1` motes).
pub const MAX_NOTE_V2_VALUE: u64 = (1u64 << NOTE_V2_VALUE_BITS) - 1;
/// Rows consumed per created `VeyNote v2` output (`OUT_CM + OUT_ABSORB`).
pub const NOTE_V2_ROWS_PER_OUTPUT: usize = 2;
/// Minimum STARK trace height (`2^8 = 256`, satisfying `HidingFriPcs` hiding budget `132 <= 256`).
pub const MIN_NOTE_V2_TRACE_ROWS: usize = 256;
/// Maximum STARK trace height (`2^10 = 1,024`, supporting `8` spends + `8` outputs = `304` active rows).
pub const MAX_NOTE_V2_TRACE_ROWS: usize = 1_024;
/// Domain tag for the in-circuit 256-bit Poseidon2-12 rolling output commitment sponge.
pub const DOMAIN_OUT_SPONGE: u64 = 0x5659_4C54_4F55_5406;

const N2_NUM_PUBLIC_INPUTS: usize = 29;

/// Private witness for one newly created native VYLT `VeyNote v2` output (zeroized on drop).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteV2OutputWitness {
    pub owner_pk: FcmpDigest,
    pub value: u64,
    pub rho: u64,
    pub rcm: u64,
}

impl std::fmt::Debug for NoteV2OutputWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoteV2OutputWitness")
            .field("owner_pk", &"<redacted>")
            .field("value", &"<redacted>")
            .field("rho", &"<redacted>")
            .field("rcm", &"<redacted>")
            .finish()
    }
}

impl Drop for NoteV2OutputWitness {
    fn drop(&mut self) {
        self.owner_pk.zeroize();
        self.value.zeroize();
        self.rho.zeroize();
        self.rcm.zeroize();
    }
}

/// Public statement bound to a `NoteV2TransferProof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteV2PublicInputs {
    pub fcmp_root: FcmpDigest,
    pub init_nf_digest: FcmpDigest,
    pub final_nf_digest: FcmpDigest,
    pub init_out_digest: FcmpDigest,
    pub final_out_digest: FcmpDigest,
    pub transparent_in_motes: u64,
    pub transparent_out_motes: u64,
    pub fee_motes: u64,
    pub spend_count: u64,
    pub output_count: u64,
    pub tx_binding_digest: FcmpDigest,
    pub trace_rows: usize,
}

fn deserialize_bounded_spends<'de, D>(deserializer: D) -> Result<Vec<FcmpDigest>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedSpendsVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedSpendsVisitor {
        type Value = Vec<FcmpDigest>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_NOTE_V2_SPENDS} note v2 nullifiers")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_NOTE_V2_SPENDS);
            let mut out = Vec::with_capacity(cap);
            while let Some(v) = seq.next_element::<FcmpDigest>()? {
                if out.len() >= MAX_NOTE_V2_SPENDS {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(v);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedSpendsVisitor)
}

fn deserialize_bounded_outputs<'de, D>(deserializer: D) -> Result<Vec<FcmpDigest>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedOutputsVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedOutputsVisitor {
        type Value = Vec<FcmpDigest>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_NOTE_V2_OUTPUTS} note v2 commitments")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_NOTE_V2_OUTPUTS);
            let mut out = Vec::with_capacity(cap);
            while let Some(v) = seq.next_element::<FcmpDigest>()? {
                if out.len() >= MAX_NOTE_V2_OUTPUTS {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(v);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedOutputsVisitor)
}

/// Self-contained zero-knowledge `VeyNote v2` Plonky3 FRI-STARK proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteV2TransferProof {
    pub public_inputs: NoteV2PublicInputs,
    #[serde(deserialize_with = "deserialize_bounded_spends")]
    pub nullifiers: Vec<FcmpDigest>,
    #[serde(deserialize_with = "deserialize_bounded_outputs")]
    pub output_commitments: Vec<FcmpDigest>,
    #[serde(deserialize_with = "deserialize_bounded_proof_json")]
    pub proof_json: Vec<u8>,
}

impl NoteV2TransferProof {
    /// Serialized proof byte length.
    #[must_use]
    pub fn proof_bytes_len(&self) -> usize {
        self.proof_json.len()
    }
}

/// Converts a 32-byte BLAKE3 digest into 4 canonical Goldilocks field elements via BLAKE3 XOF
/// rejection sampling (`< GOLDILOCKS_MODULUS`), preserving full 256-bit preimage/collision entropy.
#[must_use]
pub fn bytes32_to_fcmp_digest(bytes: &[u8; 32]) -> FcmpDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veylith.fcmp.bytes32_to_digest.v2");
    hasher.update(bytes);
    let mut xof = hasher.finalize_xof();
    let mut out = [0u64; 4];
    let mut buf = [0u8; 8];
    for slot in &mut out {
        loop {
            xof.fill(&mut buf);
            let candidate = u64::from_le_bytes(buf);
            if candidate < GOLDILOCKS_MODULUS {
                *slot = candidate;
                break;
            }
        }
    }
    out
}

/// Absorb one 256-bit output commitment into the rolling 256-bit Poseidon2-12 output sponge.
#[must_use]
pub fn absorb_note_v2_output(prev_digest: FcmpDigest, cm: FcmpDigest) -> FcmpDigest {
    let mut state = [Goldilocks::ZERO; POSEIDON_WIDTH];
    for i in 0..4 {
        state[i] = Goldilocks::new(prev_digest[i]);
        state[4 + i] = Goldilocks::new(cm[i]);
    }
    state[8] = Goldilocks::new(DOMAIN_OUT_SPONGE);
    let out = poseidon2_12_block(state);
    [
        out[0].as_canonical_u64(),
        out[1].as_canonical_u64(),
        out[2].as_canonical_u64(),
        out[3].as_canonical_u64(),
    ]
}

fn validate_digest(label: &str, d: &FcmpDigest) -> Result<(), ProverError> {
    for (i, &limb) in d.iter().enumerate() {
        if limb >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "{label}[{i}]={limb} is not canonical (< GOLDILOCKS_MODULUS)"
            )));
        }
    }
    Ok(())
}

/// Computes the final 256-bit rolling Poseidon2-12 output sponge digest over `commitments`.
pub fn compute_note_v2_output_digest(
    init_out_digest: FcmpDigest,
    commitments: &[FcmpDigest],
) -> Result<FcmpDigest, ProverError> {
    validate_digest("init_out_digest", &init_out_digest)?;
    let mut cur = init_out_digest;
    for cm in commitments {
        validate_digest("output_commitment", cm)?;
        cur = absorb_note_v2_output(cur, *cm);
    }
    Ok(cur)
}

// Column layout for `VeyNoteV2Air` (all constraints degree <= 3).
const C_IS_PK: usize = POSEIDON_TOTAL_COLS;
const C_IS_CM: usize = C_IS_PK + 1;
const C_IS_NF: usize = C_IS_CM + 1;
const C_IS_NF_ABS: usize = C_IS_NF + 1;
const C_IS_MERKLE: usize = C_IS_NF_ABS + 1;
const C_IS_OUT_CM: usize = C_IS_MERKLE + 1;
const C_IS_OUT_ABS: usize = C_IS_OUT_CM + 1;
const C_IS_PAD: usize = C_IS_OUT_ABS + 1;
const C_SK: usize = C_IS_PAD + 1;
const C_PK: usize = C_SK + 4;
const C_CM: usize = C_PK + 4;
const C_NF: usize = C_CM + 4;
const C_CUR: usize = C_NF + 4;
const C_SIB: usize = C_CUR + 4;
const C_VALUE: usize = C_SIB + 4;
const C_RHO: usize = C_VALUE + 1;
const C_RCM: usize = C_RHO + 1;
const C_DIR_BIT: usize = C_RCM + 1;
const C_LEVEL: usize = C_DIR_BIT + 1;
const C_IS_LVL31: usize = C_LEVEL + 1;
const C_NF_DIGEST: usize = C_IS_LVL31 + 1;
const C_OUT_DIGEST: usize = C_NF_DIGEST + 4;
const C_SUM_IN: usize = C_OUT_DIGEST + 4;
const C_SUM_OUT: usize = C_SUM_IN + 1;
const C_SPEND_CNT: usize = C_SUM_OUT + 1;
const C_OUT_CNT: usize = C_SPEND_CNT + 1;
const C_VAL_BITS: usize = C_OUT_CNT + 1;
const C_TX_BIND: usize = C_VAL_BITS + NOTE_V2_VALUE_BITS;
const NOTE_V2_TRACE_WIDTH: usize = C_TX_BIND + 4;

/// Degree-3 Plonky3 AIR proving full `VeyNote v2` shielded transactions in zero knowledge.
#[derive(Clone, Copy, Debug, Default)]
pub struct VeyNoteV2Air;

impl<F> BaseAir<F> for VeyNoteV2Air {
    fn width(&self) -> usize {
        NOTE_V2_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        N2_NUM_PUBLIC_INPUTS
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder> Air<AB> for VeyNoteV2Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur = main.current_slice();
        let next = main.next_slice();

        let p_out = eval_poseidon2_gadget(builder, cur, 0);

        let pis = builder.public_values();
        let fcmp_root: [AB::Expr; 4] = [pis[0].into(), pis[1].into(), pis[2].into(), pis[3].into()];
        let init_nf: [AB::Expr; 4] = [pis[4].into(), pis[5].into(), pis[6].into(), pis[7].into()];
        let final_nf: [AB::Expr; 4] =
            [pis[8].into(), pis[9].into(), pis[10].into(), pis[11].into()];
        let init_out: [AB::Expr; 4] = [
            pis[12].into(),
            pis[13].into(),
            pis[14].into(),
            pis[15].into(),
        ];
        let final_out: [AB::Expr; 4] = [
            pis[16].into(),
            pis[17].into(),
            pis[18].into(),
            pis[19].into(),
        ];
        let transparent_in: AB::Expr = pis[20].into();
        let transparent_out: AB::Expr = pis[21].into();
        let fee_motes: AB::Expr = pis[22].into();
        let spend_count_pi: AB::Expr = pis[23].into();
        let out_count_pi: AB::Expr = pis[24].into();
        let tx_bind_pi: [AB::Expr; 4] = [
            pis[25].into(),
            pis[26].into(),
            pis[27].into(),
            pis[28].into(),
        ];

        let is_pk: AB::Expr = cur[C_IS_PK].into();
        let is_cm: AB::Expr = cur[C_IS_CM].into();
        let is_nf: AB::Expr = cur[C_IS_NF].into();
        let is_nf_abs: AB::Expr = cur[C_IS_NF_ABS].into();
        let is_merkle: AB::Expr = cur[C_IS_MERKLE].into();
        let is_out_cm: AB::Expr = cur[C_IS_OUT_CM].into();
        let is_out_abs: AB::Expr = cur[C_IS_OUT_ABS].into();
        let is_pad: AB::Expr = cur[C_IS_PAD].into();

        // 1. One-hot row flags and boolean bits (all degree <= 2).
        for flag in [
            is_pk.clone(),
            is_cm.clone(),
            is_nf.clone(),
            is_nf_abs.clone(),
            is_merkle.clone(),
            is_out_cm.clone(),
            is_out_abs.clone(),
            is_pad.clone(),
        ] {
            builder.assert_zero(flag.clone() * (AB::Expr::ONE - flag));
        }
        builder.assert_one(
            is_pk.clone()
                + is_cm.clone()
                + is_nf.clone()
                + is_nf_abs.clone()
                + is_merkle.clone()
                + is_out_cm.clone()
                + is_out_abs.clone()
                + is_pad.clone(),
        );

        let dir_bit: AB::Expr = cur[C_DIR_BIT].into();
        let is_lvl31: AB::Expr = cur[C_IS_LVL31].into();
        builder.assert_zero(dir_bit.clone() * (AB::Expr::ONE - dir_bit.clone()));
        builder.assert_zero(is_lvl31.clone() * (AB::Expr::ONE - is_lvl31.clone()));

        // 59-bit boolean range proof on `value` for both spent notes (`is_cm`) and outputs (`is_out_cm`).
        let mut bit_sum = AB::Expr::ZERO;
        for i in 0..NOTE_V2_VALUE_BITS {
            let b: AB::Expr = cur[C_VAL_BITS + i].into();
            builder.assert_zero(b.clone() * (AB::Expr::ONE - b.clone()));
            bit_sum += b * AB::Expr::from_u64(1u64 << i);
        }
        let val: AB::Expr = cur[C_VALUE].into();
        builder.assert_zero((is_cm.clone() + is_out_cm.clone()) * (val.clone() - bit_sum));

        // 2. First-row boundary conditions.
        {
            let mut first = builder.when_first_row();
            first.assert_one(is_pk.clone() + is_out_cm.clone());
            for k in 0..4 {
                first.assert_eq(cur[C_NF_DIGEST + k], init_nf[k].clone());
                first.assert_eq(cur[C_OUT_DIGEST + k], init_out[k].clone());
                first.assert_eq(cur[C_TX_BIND + k], tx_bind_pi[k].clone());
            }
            first.assert_zero(cur[C_SUM_IN]);
            first.assert_zero(cur[C_SUM_OUT]);
            first.assert_zero(cur[C_SPEND_CNT]);
            first.assert_zero(cur[C_OUT_CNT]);
        }

        // 3. Last-row boundary conditions (must end in `is_pad` with exact turnstile balance).
        {
            let mut last = builder.when_last_row();
            last.assert_one(is_pad.clone());
            for k in 0..4 {
                last.assert_eq(cur[C_NF_DIGEST + k], final_nf[k].clone());
                last.assert_eq(cur[C_OUT_DIGEST + k], final_out[k].clone());
                last.assert_eq(cur[C_TX_BIND + k], tx_bind_pi[k].clone());
            }
            last.assert_eq(cur[C_SPEND_CNT], spend_count_pi);
            last.assert_eq(cur[C_OUT_CNT], out_count_pi);
            let lhs: AB::Expr = cur[C_SUM_IN].into() + transparent_in;
            let rhs: AB::Expr = cur[C_SUM_OUT].into() + transparent_out + fee_motes;
            last.assert_eq(lhs, rhs);
        }

        // 4. Row-local Poseidon2-12 input/output wiring (all degree <= 3).
        // PK row: Poseidon2(sk[0..4], 0, 0, 0, 0, DOMAIN_PK, 0, 0, 0) -> pk[0..4].
        for k in 0..4 {
            builder.assert_zero(is_pk.clone() * (cur[k].into() - cur[C_SK + k].into()));
            builder.assert_zero(is_pk.clone() * cur[4 + k].into());
            builder.assert_zero(is_pk.clone() * (cur[C_PK + k].into() - p_out[k].clone()));
        }
        builder.assert_zero(is_pk.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_PK)));
        for &cap_cell in &cur[9..POSEIDON_WIDTH] {
            builder.assert_zero(is_pk.clone() * cap_cell.into());
        }

        // CM and OUT_CM rows share identical native VYLT (asset_tag = 0) note commitment wiring:
        // Poseidon2(pk[0..4], value, 0, rho, rcm, DOMAIN_NOTE, 0, 0, 0) -> cm[0..4].
        let is_any_cm = is_cm.clone() + is_out_cm.clone();
        for k in 0..4 {
            builder.assert_zero(is_any_cm.clone() * (cur[k].into() - cur[C_PK + k].into()));
            builder.assert_zero(is_any_cm.clone() * (cur[C_CM + k].into() - p_out[k].clone()));
        }
        builder.assert_zero(is_any_cm.clone() * (cur[4].into() - val.clone()));
        builder.assert_zero(is_any_cm.clone() * cur[5].into()); // asset_tag == 0 (VYLT)
        builder.assert_zero(is_any_cm.clone() * (cur[6].into() - cur[C_RHO].into()));
        builder.assert_zero(is_any_cm.clone() * (cur[7].into() - cur[C_RCM].into()));
        builder.assert_zero(is_any_cm.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_NOTE)));
        for &cap_cell in &cur[9..POSEIDON_WIDTH] {
            builder.assert_zero(is_any_cm.clone() * cap_cell.into());
        }

        // NF row: Poseidon2(sk[0..4], cm[0..4], DOMAIN_NF, rho, 0, 0) -> nf[0..4].
        for k in 0..4 {
            builder.assert_zero(is_nf.clone() * (cur[k].into() - cur[C_SK + k].into()));
            builder.assert_zero(is_nf.clone() * (cur[4 + k].into() - cur[C_CM + k].into()));
            builder.assert_zero(is_nf.clone() * (cur[C_NF + k].into() - p_out[k].clone()));
        }
        builder.assert_zero(is_nf.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_NF)));
        builder.assert_zero(is_nf.clone() * (cur[9].into() - cur[C_RHO].into()));
        builder.assert_zero(is_nf.clone() * cur[10].into());
        builder.assert_zero(is_nf.clone() * cur[11].into());

        // NF_ABSORB row: Poseidon2(nf_digest[0..4], nf[0..4], DOMAIN_NF_SPONGE, 0, 0, 0).
        for k in 0..4 {
            builder.assert_zero(is_nf_abs.clone() * (cur[k].into() - cur[C_NF_DIGEST + k].into()));
            builder.assert_zero(is_nf_abs.clone() * (cur[4 + k].into() - cur[C_NF + k].into()));
        }
        builder.assert_zero(
            is_nf_abs.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_NF_SPONGE)),
        );
        for &cap_cell in &cur[9..POSEIDON_WIDTH] {
            builder.assert_zero(is_nf_abs.clone() * cap_cell.into());
        }

        // OUT_ABSORB row: Poseidon2(out_digest[0..4], cm[0..4], DOMAIN_OUT_SPONGE, 0, 0, 0).
        for k in 0..4 {
            builder
                .assert_zero(is_out_abs.clone() * (cur[k].into() - cur[C_OUT_DIGEST + k].into()));
            builder.assert_zero(is_out_abs.clone() * (cur[4 + k].into() - cur[C_CM + k].into()));
        }
        builder.assert_zero(
            is_out_abs.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_OUT_SPONGE)),
        );
        for &cap_cell in &cur[9..POSEIDON_WIDTH] {
            builder.assert_zero(is_out_abs.clone() * cap_cell.into());
        }

        // MERKLE row: Poseidon2(left[0..4], right[0..4], DOMAIN_NODE, 0, 0, 0) (degree <= 3).
        for k in 0..4 {
            let c_k: AB::Expr = cur[C_CUR + k].into();
            let s_k: AB::Expr = cur[C_SIB + k].into();
            let left_k = c_k.clone() + dir_bit.clone() * (s_k.clone() - c_k.clone());
            let right_k = s_k.clone() + dir_bit.clone() * (c_k - s_k);
            builder.assert_zero(is_merkle.clone() * (cur[k].into() - left_k));
            builder.assert_zero(is_merkle.clone() * (cur[4 + k].into() - right_k));
            builder.assert_zero(
                is_merkle.clone() * is_lvl31.clone() * (p_out[k].clone() - fcmp_root[k].clone()),
            );
        }
        builder.assert_zero(is_merkle.clone() * (cur[8].into() - AB::Expr::from_u64(DOMAIN_NODE)));
        for &cap_cell in &cur[9..POSEIDON_WIDTH] {
            builder.assert_zero(is_merkle.clone() * cap_cell.into());
        }
        builder.assert_zero(
            is_merkle.clone()
                * is_lvl31.clone()
                * (cur[C_LEVEL].into() - AB::Expr::from_u64((FCMP_TREE_DEPTH - 1) as u64)),
        );
        builder.assert_zero(is_lvl31.clone() * (AB::Expr::ONE - is_merkle.clone()));
        for &p_in_cell in &cur[0..POSEIDON_WIDTH] {
            builder.assert_zero(is_pad.clone() * p_in_cell.into());
        }

        // 5. Transition constraints (every equation strictly degree <= 3).
        let mut tr = builder.when_transition();
        let n_is_pk: AB::Expr = next[C_IS_PK].into();
        let n_is_cm: AB::Expr = next[C_IS_CM].into();
        let n_is_nf: AB::Expr = next[C_IS_NF].into();
        let n_is_nf_abs: AB::Expr = next[C_IS_NF_ABS].into();
        let n_is_merkle: AB::Expr = next[C_IS_MERKLE].into();
        let n_is_out_cm: AB::Expr = next[C_IS_OUT_CM].into();
        let n_is_out_abs: AB::Expr = next[C_IS_OUT_ABS].into();
        let n_is_pad: AB::Expr = next[C_IS_PAD].into();

        // Global running accumulator transitions across all 8 states (degree <= 2).
        tr.assert_zero(
            (next[C_SUM_IN].into() - cur[C_SUM_IN].into()) - is_cm.clone() * val.clone(),
        );
        tr.assert_zero((next[C_SUM_OUT].into() - cur[C_SUM_OUT].into()) - is_out_cm.clone() * val);
        tr.assert_zero(
            (next[C_SPEND_CNT].into() - cur[C_SPEND_CNT].into())
                - is_merkle.clone() * is_lvl31.clone(),
        );
        tr.assert_zero((next[C_OUT_CNT].into() - cur[C_OUT_CNT].into()) - is_out_abs.clone());
        for k in 0..4 {
            let p_out_k = p_out[k].clone();
            let cur_nf_d: AB::Expr = cur[C_NF_DIGEST + k].into();
            let next_nf_d: AB::Expr = next[C_NF_DIGEST + k].into();
            tr.assert_zero(
                (next_nf_d - cur_nf_d.clone()) - is_nf_abs.clone() * (p_out_k.clone() - cur_nf_d),
            );

            let cur_out_d: AB::Expr = cur[C_OUT_DIGEST + k].into();
            let next_out_d: AB::Expr = next[C_OUT_DIGEST + k].into();
            tr.assert_zero(
                (next_out_d - cur_out_d.clone()) - is_out_abs.clone() * (p_out_k - cur_out_d),
            );
        }

        // Strict state-machine transitions and spend/output register propagation.
        // PK -> CM (preserve sk, pk).
        tr.assert_zero(is_pk.clone() * (n_is_cm - AB::Expr::ONE));
        for k in 0..4 {
            tr.assert_zero(is_pk.clone() * (next[C_SK + k].into() - cur[C_SK + k].into()));
            tr.assert_zero(is_pk.clone() * (next[C_PK + k].into() - cur[C_PK + k].into()));
        }

        // CM -> NF (preserve sk, cm, rho).
        tr.assert_zero(is_cm.clone() * (n_is_nf - AB::Expr::ONE));
        for k in 0..4 {
            tr.assert_zero(is_cm.clone() * (next[C_SK + k].into() - cur[C_SK + k].into()));
            tr.assert_zero(is_cm.clone() * (next[C_CM + k].into() - cur[C_CM + k].into()));
        }
        tr.assert_zero(is_cm.clone() * (next[C_RHO].into() - cur[C_RHO].into()));

        // NF -> NF_ABSORB (preserve cm, nf).
        tr.assert_zero(is_nf.clone() * (n_is_nf_abs - AB::Expr::ONE));
        for k in 0..4 {
            tr.assert_zero(is_nf.clone() * (next[C_CM + k].into() - cur[C_CM + k].into()));
            tr.assert_zero(is_nf.clone() * (next[C_NF + k].into() - cur[C_NF + k].into()));
        }

        // NF_ABSORB -> MERKLE level 0 (cur' == cm, level' == 0).
        tr.assert_zero(is_nf_abs.clone() * (n_is_merkle.clone() - AB::Expr::ONE));
        tr.assert_zero(is_nf_abs.clone() * next[C_LEVEL].into());
        for k in 0..4 {
            tr.assert_zero(is_nf_abs.clone() * (next[C_CUR + k].into() - cur[C_CM + k].into()));
        }

        // MERKLE (level < 31) -> MERKLE (level + 1, cur' == p_out).
        let is_merkle_mid = is_merkle.clone() * (AB::Expr::ONE - is_lvl31.clone());
        tr.assert_zero(is_merkle_mid.clone() * (n_is_merkle - AB::Expr::ONE));
        tr.assert_zero(
            is_merkle_mid.clone() * (next[C_LEVEL].into() - cur[C_LEVEL].into() - AB::Expr::ONE),
        );
        for k in 0..4 {
            tr.assert_zero(is_merkle_mid.clone() * (next[C_CUR + k].into() - p_out[k].clone()));
        }

        // MERKLE (level == 31) -> next spend (PK) | first output (OUT_CM) | PAD.
        tr.assert_zero(
            is_merkle
                * is_lvl31
                * (n_is_pk + n_is_out_cm.clone() + n_is_pad.clone() - AB::Expr::ONE),
        );

        // OUT_CM -> OUT_ABSORB (preserve cm).
        tr.assert_zero(is_out_cm.clone() * (n_is_out_abs - AB::Expr::ONE));
        for k in 0..4 {
            tr.assert_zero(is_out_cm.clone() * (next[C_CM + k].into() - cur[C_CM + k].into()));
        }

        // OUT_ABSORB -> next output (OUT_CM) | PAD.
        tr.assert_zero(is_out_abs * (n_is_out_cm + n_is_pad.clone() - AB::Expr::ONE));

        // PAD -> PAD forever, and tx_binding_digest stays constant across every row.
        tr.assert_zero(is_pad * (n_is_pad - AB::Expr::ONE));
        for k in 0..4 {
            tr.assert_zero(next[C_TX_BIND + k].into() - cur[C_TX_BIND + k].into());
        }
    }
}

fn build_note_v2_public_values(pis: &NoteV2PublicInputs) -> Vec<Goldilocks> {
    let mut out = Vec::with_capacity(N2_NUM_PUBLIC_INPUTS);
    for limb in pis.fcmp_root {
        out.push(Goldilocks::new(limb));
    }
    for limb in pis.init_nf_digest {
        out.push(Goldilocks::new(limb));
    }
    for limb in pis.final_nf_digest {
        out.push(Goldilocks::new(limb));
    }
    for limb in pis.init_out_digest {
        out.push(Goldilocks::new(limb));
    }
    for limb in pis.final_out_digest {
        out.push(Goldilocks::new(limb));
    }
    out.push(Goldilocks::new(pis.transparent_in_motes));
    out.push(Goldilocks::new(pis.transparent_out_motes));
    out.push(Goldilocks::new(pis.fee_motes));
    out.push(Goldilocks::new(pis.spend_count));
    out.push(Goldilocks::new(pis.output_count));
    for limb in pis.tx_binding_digest {
        out.push(Goldilocks::new(limb));
    }
    out
}

fn fill_val_bits(row: &mut [Goldilocks], value: u64) {
    for i in 0..NOTE_V2_VALUE_BITS {
        row[C_VAL_BITS + i] = Goldilocks::from_u64((value >> i) & 1);
    }
}

type NoteV2TraceResult = (
    RowMajorMatrix<Goldilocks>,
    NoteV2PublicInputs,
    Vec<FcmpDigest>,
    Vec<FcmpDigest>,
    Vec<Goldilocks>,
);

fn build_note_v2_trace(
    spends: &[FcmpSpendWitness],
    outputs: &[NoteV2OutputWitness],
    fcmp_root: FcmpDigest,
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    fee_motes: u64,
    tx_binding_digest: FcmpDigest,
) -> Result<NoteV2TraceResult, ProverError> {
    if spends.is_empty() && outputs.is_empty() {
        return Err(ProverError::EmptyBatch);
    }
    if spends.len() > MAX_NOTE_V2_SPENDS {
        return Err(ProverError::BatchTooLarge {
            count: spends.len(),
            max: MAX_NOTE_V2_SPENDS,
        });
    }
    if outputs.len() > MAX_NOTE_V2_OUTPUTS {
        return Err(ProverError::BatchTooLarge {
            count: outputs.len(),
            max: MAX_NOTE_V2_OUTPUTS,
        });
    }
    validate_digest("fcmp_root", &fcmp_root)?;
    validate_digest("tx_binding_digest", &tx_binding_digest)?;
    if transparent_in_motes > MAX_NOTE_V2_VALUE {
        return Err(ProverError::AmountOutOfRange {
            row: 0,
            field: "transparent_in_motes",
            value: transparent_in_motes,
        });
    }
    if transparent_out_motes > MAX_NOTE_V2_VALUE {
        return Err(ProverError::AmountOutOfRange {
            row: 0,
            field: "transparent_out_motes",
            value: transparent_out_motes,
        });
    }
    if fee_motes > MAX_NOTE_V2_VALUE {
        return Err(ProverError::AmountOutOfRange {
            row: 0,
            field: "fee_motes",
            value: fee_motes,
        });
    }

    let init_nf_digest: FcmpDigest = [0u64; 4];
    let init_out_digest: FcmpDigest = [0u64; 4];

    let active_rows = spends.len() * FCMP_ROWS_PER_SPEND + outputs.len() * NOTE_V2_ROWS_PER_OUTPUT;
    // Always reserve at least 1 trailing PAD row so `when_last_row` uniformly asserts `is_pad == 1`.
    let trace_rows = (active_rows + 1)
        .max(MIN_NOTE_V2_TRACE_ROWS)
        .next_power_of_two();
    if trace_rows > MAX_NOTE_V2_TRACE_ROWS {
        return Err(ProverError::BatchTooLarge {
            count: active_rows,
            max: MAX_NOTE_V2_TRACE_ROWS,
        });
    }

    let mut values = vec![Goldilocks::ZERO; trace_rows * NOTE_V2_TRACE_WIDTH];
    let mut nullifiers = Vec::with_capacity(spends.len());
    let mut output_commitments = Vec::with_capacity(outputs.len());
    let mut seen_nfs = HashSet::with_capacity(spends.len());

    let mut cur_nf_digest = init_nf_digest;
    let mut cur_out_digest = init_out_digest;
    let mut sum_in = 0u64;
    let mut sum_out = 0u64;
    let mut spend_cnt = 0u64;
    let mut out_cnt = 0u64;
    let mut row_idx = 0usize;

    for (s_idx, w) in spends.iter().enumerate() {
        validate_digest("spend_sk", &w.spend_sk)?;
        if w.asset_tag != 0 {
            return Err(ProverError::InvalidPublicInputs(format!(
                "spend[{s_idx}] non-native asset_tag {} unsupported in VeyNote v2 native pool",
                w.asset_tag
            )));
        }
        if w.value > MAX_NOTE_V2_VALUE {
            return Err(ProverError::AmountOutOfRange {
                row: s_idx,
                field: "spend.value",
                value: w.value,
            });
        }
        if w.rho >= GOLDILOCKS_MODULUS || w.rcm >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "spend[{s_idx}] rho/rcm not canonical Goldilocks element"
            )));
        }
        let pk = derive_owner_pk(w.spend_sk);
        let cm = compute_note_commitment(pk, w.value, 0, w.rho, w.rcm);
        if !FcmpTree::verify_path(fcmp_root, cm, &w.path) {
            return Err(ProverError::InvalidPublicInputs(format!(
                "spend[{s_idx}] Merkle path does not match fcmp_root"
            )));
        }
        let nf = compute_nullifier(w.spend_sk, cm, w.rho);
        if !seen_nfs.insert(nf) {
            return Err(ProverError::InvalidPublicInputs(format!(
                "duplicate nullifier at spend[{s_idx}]"
            )));
        }
        nullifiers.push(nf);

        // 1. PK row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(w.spend_sk[k]);
                row[C_SK + k] = Goldilocks::new(w.spend_sk[k]);
                row[C_PK + k] = Goldilocks::new(pk[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[8] = Goldilocks::new(DOMAIN_PK);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_PK] = Goldilocks::ONE;
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            row_idx += 1;
        }

        // 2. CM row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(pk[k]);
                row[C_SK + k] = Goldilocks::new(w.spend_sk[k]);
                row[C_PK + k] = Goldilocks::new(pk[k]);
                row[C_CM + k] = Goldilocks::new(cm[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[4] = Goldilocks::new(w.value);
            p_in[5] = Goldilocks::ZERO;
            p_in[6] = Goldilocks::new(w.rho);
            p_in[7] = Goldilocks::new(w.rcm);
            p_in[8] = Goldilocks::new(DOMAIN_NOTE);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_CM] = Goldilocks::ONE;
            row[C_VALUE] = Goldilocks::new(w.value);
            row[C_RHO] = Goldilocks::new(w.rho);
            row[C_RCM] = Goldilocks::new(w.rcm);
            fill_val_bits(row, w.value);
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            sum_in = sum_in
                .checked_add(w.value)
                .ok_or(ProverError::AmountOutOfRange {
                    row: s_idx,
                    field: "sum_in",
                    value: w.value,
                })?;
            row_idx += 1;
        }

        // 3. NF row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(w.spend_sk[k]);
                p_in[4 + k] = Goldilocks::new(cm[k]);
                row[C_SK + k] = Goldilocks::new(w.spend_sk[k]);
                row[C_CM + k] = Goldilocks::new(cm[k]);
                row[C_NF + k] = Goldilocks::new(nf[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[8] = Goldilocks::new(DOMAIN_NF);
            p_in[9] = Goldilocks::new(w.rho);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_NF] = Goldilocks::ONE;
            row[C_RHO] = Goldilocks::new(w.rho);
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            row_idx += 1;
        }

        // 4. NF_ABSORB row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(cur_nf_digest[k]);
                p_in[4 + k] = Goldilocks::new(nf[k]);
                row[C_CM + k] = Goldilocks::new(cm[k]);
                row[C_NF + k] = Goldilocks::new(nf[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[8] = Goldilocks::new(DOMAIN_NF_SPONGE);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_NF_ABS] = Goldilocks::ONE;
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            cur_nf_digest = absorb_fcmp_nullifier(cur_nf_digest, nf);
            row_idx += 1;
        }

        // 5. 32 Merkle rows.
        let mut cur_node = cm;
        let mut idx = w.path.leaf_index;
        for (lvl, sib) in w.path.siblings.iter().enumerate() {
            validate_digest("merkle_sibling", sib)?;
            let dir = (idx & 1) as u64;
            let (left, right) = if dir == 0 {
                (cur_node, *sib)
            } else {
                (*sib, cur_node)
            };
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(left[k]);
                p_in[4 + k] = Goldilocks::new(right[k]);
                row[C_CUR + k] = Goldilocks::new(cur_node[k]);
                row[C_SIB + k] = Goldilocks::new(sib[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[8] = Goldilocks::new(DOMAIN_NODE);
            let out_state = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_MERKLE] = Goldilocks::ONE;
            row[C_DIR_BIT] = Goldilocks::from_u64(dir);
            row[C_LEVEL] = Goldilocks::from_u64(lvl as u64);
            if lvl + 1 == FCMP_TREE_DEPTH {
                row[C_IS_LVL31] = Goldilocks::ONE;
            }
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            cur_node = [
                out_state[0].as_canonical_u64(),
                out_state[1].as_canonical_u64(),
                out_state[2].as_canonical_u64(),
                out_state[3].as_canonical_u64(),
            ];
            idx >>= 1;
            row_idx += 1;
        }
        spend_cnt += 1;
    }

    let mut seen_outputs = HashSet::with_capacity(outputs.len());
    for (o_idx, o) in outputs.iter().enumerate() {
        validate_digest("output.owner_pk", &o.owner_pk)?;
        if o.value > MAX_NOTE_V2_VALUE {
            return Err(ProverError::AmountOutOfRange {
                row: o_idx,
                field: "output.value",
                value: o.value,
            });
        }
        if o.rho >= GOLDILOCKS_MODULUS || o.rcm >= GOLDILOCKS_MODULUS {
            return Err(ProverError::InvalidPublicInputs(format!(
                "output[{o_idx}] rho/rcm not canonical Goldilocks element"
            )));
        }
        let cm = compute_note_commitment(o.owner_pk, o.value, 0, o.rho, o.rcm);
        if !seen_outputs.insert(cm) {
            return Err(ProverError::InvalidPublicInputs(String::from(
                "duplicate output commitment in note_v2 proof",
            )));
        }
        output_commitments.push(cm);

        // 1. OUT_CM row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(o.owner_pk[k]);
                row[C_PK + k] = Goldilocks::new(o.owner_pk[k]);
                row[C_CM + k] = Goldilocks::new(cm[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[4] = Goldilocks::new(o.value);
            p_in[5] = Goldilocks::ZERO;
            p_in[6] = Goldilocks::new(o.rho);
            p_in[7] = Goldilocks::new(o.rcm);
            p_in[8] = Goldilocks::new(DOMAIN_NOTE);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_OUT_CM] = Goldilocks::ONE;
            row[C_VALUE] = Goldilocks::new(o.value);
            row[C_RHO] = Goldilocks::new(o.rho);
            row[C_RCM] = Goldilocks::new(o.rcm);
            fill_val_bits(row, o.value);
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            sum_out = sum_out
                .checked_add(o.value)
                .ok_or(ProverError::AmountOutOfRange {
                    row: o_idx,
                    field: "sum_out",
                    value: o.value,
                })?;
            row_idx += 1;
        }

        // 2. OUT_ABSORB row.
        {
            let row =
                &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
            let mut p_in = [Goldilocks::ZERO; POSEIDON_WIDTH];
            for k in 0..4 {
                p_in[k] = Goldilocks::new(cur_out_digest[k]);
                p_in[4 + k] = Goldilocks::new(cm[k]);
                row[C_CM + k] = Goldilocks::new(cm[k]);
                row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
                row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
            }
            p_in[8] = Goldilocks::new(DOMAIN_OUT_SPONGE);
            let _ = fill_poseidon2_gadget(row, 0, p_in);
            row[C_IS_OUT_ABS] = Goldilocks::ONE;
            row[C_SUM_IN] = Goldilocks::new(sum_in);
            row[C_SUM_OUT] = Goldilocks::new(sum_out);
            row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
            row[C_OUT_CNT] = Goldilocks::new(out_cnt);
            cur_out_digest = absorb_note_v2_output(cur_out_digest, cm);
            out_cnt += 1;
            row_idx += 1;
        }
    }

    // Check exact turnstile conservation before padding.
    let lhs = sum_in
        .checked_add(transparent_in_motes)
        .ok_or(ProverError::AmountOutOfRange {
            row: 0,
            field: "sum_in + transparent_in",
            value: transparent_in_motes,
        })?;
    let rhs = sum_out
        .checked_add(transparent_out_motes)
        .and_then(|v| v.checked_add(fee_motes))
        .ok_or(ProverError::AmountOutOfRange {
            row: 0,
            field: "sum_out + transparent_out + fee",
            value: fee_motes,
        })?;
    if lhs != rhs {
        return Err(ProverError::ConservationViolation {
            row: 0,
            in_motes: lhs,
            expected: rhs,
        });
    }

    // Fill remaining rows with PAD rows executing valid all-zero Poseidon2 permutations.
    while row_idx < trace_rows {
        let row = &mut values[row_idx * NOTE_V2_TRACE_WIDTH..(row_idx + 1) * NOTE_V2_TRACE_WIDTH];
        let _ = fill_poseidon2_gadget(row, 0, [Goldilocks::ZERO; POSEIDON_WIDTH]);
        row[C_IS_PAD] = Goldilocks::ONE;
        for k in 0..4 {
            row[C_NF_DIGEST + k] = Goldilocks::new(cur_nf_digest[k]);
            row[C_OUT_DIGEST + k] = Goldilocks::new(cur_out_digest[k]);
        }
        row[C_SUM_IN] = Goldilocks::new(sum_in);
        row[C_SUM_OUT] = Goldilocks::new(sum_out);
        row[C_SPEND_CNT] = Goldilocks::new(spend_cnt);
        row[C_OUT_CNT] = Goldilocks::new(out_cnt);
        row_idx += 1;
    }

    // Pin tx_binding_digest across all trace rows so pis[25..29] is algebraically
    // enforced by the AIR itself in addition to Fiat-Shamir public-value observation.
    for r in 0..trace_rows {
        let base = r * NOTE_V2_TRACE_WIDTH + C_TX_BIND;
        for k in 0..4 {
            values[base + k] = Goldilocks::new(tx_binding_digest[k]);
        }
    }

    let public_inputs = NoteV2PublicInputs {
        fcmp_root,
        init_nf_digest,
        final_nf_digest: cur_nf_digest,
        init_out_digest,
        final_out_digest: cur_out_digest,
        transparent_in_motes,
        transparent_out_motes,
        fee_motes,
        spend_count: spend_cnt,
        output_count: out_cnt,
        tx_binding_digest,
        trace_rows,
    };
    let pis_vec = build_note_v2_public_values(&public_inputs);
    Ok((
        RowMajorMatrix::new(values, NOTE_V2_TRACE_WIDTH),
        public_inputs,
        nullifiers,
        output_commitments,
        pis_vec,
    ))
}

/// Proves a complete zero-knowledge `VeyNote v2` shielded transition (`128`-bit conjectured PQ FRI).
pub fn prove_note_v2_transfer(
    spends: &[FcmpSpendWitness],
    outputs: &[NoteV2OutputWitness],
    fcmp_root: FcmpDigest,
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    fee_motes: u64,
    tx_binding_digest: FcmpDigest,
) -> Result<NoteV2TransferProof, ProverError> {
    let (trace, public_inputs, nullifiers, output_commitments, pis_vec) = build_note_v2_trace(
        spends,
        outputs,
        fcmp_root,
        transparent_in_motes,
        transparent_out_motes,
        fee_motes,
        tx_binding_digest,
    )?;
    let config = default_stark_config_for_circuit(CIRCUIT_DOMAIN_NOTE_V2);
    let raw_proof = prove(&config, &VeyNoteV2Air, trace, &pis_vec)
        .map_err(|e| ProverError::ProvingFailed(format!("{e:?}")))?;
    let proof_json = serde_json::to_vec(&raw_proof)
        .map_err(|e| ProverError::SerializationFailed(e.to_string()))?;
    if proof_json.len() > MAX_PROOF_JSON_BYTES {
        return Err(ProverError::SerializationFailed(format!(
            "serialized note_v2 proof exceeds {MAX_PROOF_JSON_BYTES} bytes"
        )));
    }
    Ok(NoteV2TransferProof {
        public_inputs,
        nullifiers,
        output_commitments,
        proof_json,
    })
}

/// Verifies a zero-knowledge `VeyNote v2` shielded transaction STARK proof.
pub fn verify_note_v2_transfer(proof: &NoteV2TransferProof) -> Result<(), ProverError> {
    if proof.proof_json.len() > MAX_PROOF_JSON_BYTES {
        return Err(ProverError::SerializationFailed(format!(
            "note_v2 proof exceeds maximum {MAX_PROOF_JSON_BYTES} bytes"
        )));
    }
    let pis = &proof.public_inputs;
    if proof.nullifiers.is_empty() && proof.output_commitments.is_empty() {
        return Err(ProverError::EmptyBatch);
    }
    if proof.nullifiers.len() > MAX_NOTE_V2_SPENDS {
        return Err(ProverError::BatchTooLarge {
            count: proof.nullifiers.len(),
            max: MAX_NOTE_V2_SPENDS,
        });
    }
    if proof.output_commitments.len() > MAX_NOTE_V2_OUTPUTS {
        return Err(ProverError::BatchTooLarge {
            count: proof.output_commitments.len(),
            max: MAX_NOTE_V2_OUTPUTS,
        });
    }
    if pis.spend_count != proof.nullifiers.len() as u64 {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "spend_count does not match nullifiers length",
        )));
    }
    if pis.output_count != proof.output_commitments.len() as u64 {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "output_count does not match output_commitments length",
        )));
    }
    if pis.transparent_in_motes > MAX_NOTE_V2_VALUE
        || pis.transparent_out_motes > MAX_NOTE_V2_VALUE
        || pis.fee_motes > MAX_NOTE_V2_VALUE
    {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "transparent_in/transparent_out/fee exceeds MAX_NOTE_V2_VALUE",
        )));
    }
    validate_digest("fcmp_root", &pis.fcmp_root)?;
    validate_digest("init_nf_digest", &pis.init_nf_digest)?;
    validate_digest("final_nf_digest", &pis.final_nf_digest)?;
    validate_digest("init_out_digest", &pis.init_out_digest)?;
    validate_digest("final_out_digest", &pis.final_out_digest)?;
    validate_digest("tx_binding_digest", &pis.tx_binding_digest)?;

    if pis.init_nf_digest != [0u64; 4] || pis.init_out_digest != [0u64; 4] {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "init_nf_digest and init_out_digest must be zero for standalone note_v2 proofs",
        )));
    }

    let mut seen = HashSet::with_capacity(proof.nullifiers.len());
    for nf in &proof.nullifiers {
        if !seen.insert(*nf) {
            return Err(ProverError::InvalidPublicInputs(String::from(
                "duplicate nullifier in note_v2 proof",
            )));
        }
    }
    let mut seen_outputs = HashSet::with_capacity(proof.output_commitments.len());
    for cm in &proof.output_commitments {
        if !seen_outputs.insert(*cm) {
            return Err(ProverError::InvalidPublicInputs(String::from(
                "duplicate output commitment in note_v2 proof",
            )));
        }
    }
    let expected_nf = compute_fcmp_nullifier_digest(pis.init_nf_digest, &proof.nullifiers)?;
    if expected_nf != pis.final_nf_digest {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "final_nf_digest mismatches nullifiers sponge",
        )));
    }
    let expected_out =
        compute_note_v2_output_digest(pis.init_out_digest, &proof.output_commitments)?;
    if expected_out != pis.final_out_digest {
        return Err(ProverError::InvalidPublicInputs(String::from(
            "final_out_digest mismatches output_commitments sponge",
        )));
    }

    let active_rows = proof.nullifiers.len() * FCMP_ROWS_PER_SPEND
        + proof.output_commitments.len() * NOTE_V2_ROWS_PER_OUTPUT;
    let expected_trace_rows = (active_rows + 1)
        .max(MIN_NOTE_V2_TRACE_ROWS)
        .next_power_of_two();
    if pis.trace_rows != expected_trace_rows || expected_trace_rows > MAX_NOTE_V2_TRACE_ROWS {
        return Err(ProverError::InvalidPublicInputs(format!(
            "trace_rows {} does not match exact minimal {expected_trace_rows}",
            pis.trace_rows
        )));
    }

    let raw_proof: RawStarkProof = serde_json::from_slice(&proof.proof_json)
        .map_err(|e| ProverError::SerializationFailed(e.to_string()))?;
    verify_canonical_proof_json(&raw_proof, &proof.proof_json)?;
    let config = default_stark_config_for_circuit(CIRCUIT_DOMAIN_NOTE_V2);
    if config.is_zk() == 0 {
        return Err(ProverError::VerificationFailed(String::from(
            "STARK PCS must operate in zero-knowledge hiding mode",
        )));
    }
    let expected_degree_bits = (expected_trace_rows.trailing_zeros() as usize) + config.is_zk();
    if raw_proof.degree_bits != expected_degree_bits {
        return Err(ProverError::VerificationFailed(format!(
            "proof degree_bits {} does not match expected {expected_degree_bits}",
            raw_proof.degree_bits
        )));
    }
    let pis_vec = build_note_v2_public_values(pis);
    verify(&config, &VeyNoteV2Air, &raw_proof, &pis_vec)
        .map_err(|e| ProverError::VerificationFailed(format!("{e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fcmp::FcmpTree;

    #[test]
    fn note_v2_proves_shield_private_transfer_unshield_and_rejects_inflation_or_tamper() {
        let mut tree = FcmpTree::new();
        let alice_sk = [101, 202, 303, 404];
        let alice_pk = derive_owner_pk(alice_sk);
        let bob_sk = [505, 606, 707, 808];
        let bob_pk = derive_owner_pk(bob_sk);

        let binding_shield = bytes32_to_fcmp_digest(&[0x11; 32]);

        // 1. PqShield (0 spends, 1 output = 500_000, fee = 10_000, transparent_in = 510_000).
        let out0 = NoteV2OutputWitness {
            owner_pk: alice_pk,
            value: 500_000,
            rho: 1111,
            rcm: 2222,
        };
        let shield_proof = prove_note_v2_transfer(
            &[],
            std::slice::from_ref(&out0),
            tree.root(),
            510_000,
            0,
            10_000,
            binding_shield,
        )
        .expect("prove pq shield");
        verify_note_v2_transfer(&shield_proof).expect("verify pq shield");
        assert_eq!(shield_proof.nullifiers.len(), 0);
        assert_eq!(shield_proof.output_commitments.len(), 1);
        let idx0 = tree
            .append(shield_proof.output_commitments[0])
            .expect("append");

        // Tampering tx_binding_digest must fail STARK verification immediately.
        let mut bad_bind = shield_proof.clone();
        bad_bind.public_inputs.tx_binding_digest[0] ^= 1;
        assert!(verify_note_v2_transfer(&bad_bind).is_err());

        // Value inflation (transparent_in < output + fee) must be rejected by prover.
        assert!(matches!(
            prove_note_v2_transfer(
                &[],
                &[out0],
                tree.root(),
                509_999,
                0,
                10_000,
                binding_shield
            ),
            Err(ProverError::ConservationViolation { .. })
        ));

        // 2. PqShielded (1 spend = 500_000 -> 2 outputs = 300_000 + 190_000, fee = 10_000).
        let spend0 = FcmpSpendWitness {
            spend_sk: alice_sk,
            value: 500_000,
            asset_tag: 0,
            rho: 1111,
            rcm: 2222,
            path: tree.prove(idx0).expect("path0"),
        };
        let bob_out = NoteV2OutputWitness {
            owner_pk: bob_pk,
            value: 300_000,
            rho: 3333,
            rcm: 4444,
        };
        let alice_chg = NoteV2OutputWitness {
            owner_pk: alice_pk,
            value: 190_000,
            rho: 5555,
            rcm: 6666,
        };
        let binding_xfer = bytes32_to_fcmp_digest(&[0x22; 32]);
        let xfer_proof = prove_note_v2_transfer(
            &[spend0],
            &[bob_out, alice_chg],
            tree.root(),
            0,
            0,
            10_000,
            binding_xfer,
        )
        .expect("prove pq shielded transfer");
        assert!(verify_note_v2_transfer(&xfer_proof).is_ok());
        let idx_bob = tree
            .append(xfer_proof.output_commitments[0])
            .expect("append bob");
        let _idx_chg = tree
            .append(xfer_proof.output_commitments[1])
            .expect("append chg");

        // 3. PqUnshield (Bob spends 300_000 -> transparent_out = 250_000, change = 40_000, fee = 10_000).
        let spend_bob = FcmpSpendWitness {
            spend_sk: bob_sk,
            value: 300_000,
            asset_tag: 0,
            rho: 3333,
            rcm: 4444,
            path: tree.prove(idx_bob).expect("path bob"),
        };
        let bob_chg = NoteV2OutputWitness {
            owner_pk: bob_pk,
            value: 40_000,
            rho: 7777,
            rcm: 8888,
        };
        let binding_unshield = bytes32_to_fcmp_digest(&[0x33; 32]);
        let unshield_proof = prove_note_v2_transfer(
            &[spend_bob],
            &[bob_chg],
            tree.root(),
            0,
            250_000,
            10_000,
            binding_unshield,
        )
        .expect("prove pq unshield");
        assert!(verify_note_v2_transfer(&unshield_proof).is_ok());

        // Tampered output commitment or inflated trace_rows must fail verification.
        let mut bad_out = unshield_proof.clone();
        bad_out.output_commitments[0][0] ^= 1;
        assert!(verify_note_v2_transfer(&bad_out).is_err());
        let mut bad_rows = unshield_proof;
        bad_rows.public_inputs.trace_rows = MIN_NOTE_V2_TRACE_ROWS * 2;
        assert!(verify_note_v2_transfer(&bad_rows).is_err());
    }

    #[test]
    fn note_v2_max_capacity_fits_p2p_cap_and_rejects_non_canonical_json_and_dup_outputs() {
        let mut tree = FcmpTree::new();
        let sk = [11, 22, 33, 44];
        let pk = derive_owner_pk(sk);

        let mut spend_witnesses = Vec::with_capacity(MAX_NOTE_V2_SPENDS);
        for i in 0..MAX_NOTE_V2_SPENDS as u64 {
            let cm = compute_note_commitment(pk, 100_000, 0, 100 + i, 200 + i);
            let idx = tree.append(cm).expect("append note");
            spend_witnesses.push((i, idx));
        }
        let spends: Vec<FcmpSpendWitness> = spend_witnesses
            .into_iter()
            .map(|(i, idx)| FcmpSpendWitness {
                spend_sk: sk,
                value: 100_000,
                asset_tag: 0,
                rho: 100 + i,
                rcm: 200 + i,
                path: tree.prove(idx).expect("prove path"),
            })
            .collect();
        let outputs: Vec<NoteV2OutputWitness> = (0..MAX_NOTE_V2_OUTPUTS as u64)
            .map(|i| NoteV2OutputWitness {
                owner_pk: pk,
                value: if i == 0 { 90_000 } else { 100_000 },
                rho: 500 + i,
                rcm: 600 + i,
            })
            .collect();

        // Duplicate output commitment must be rejected before proving.
        let mut dup_outputs = outputs.clone();
        dup_outputs[1] = dup_outputs[0].clone();
        assert!(prove_note_v2_transfer(
            &spends,
            &dup_outputs,
            tree.root(),
            0,
            0,
            20_000,
            bytes32_to_fcmp_digest(&[0x44; 32]),
        )
        .is_err());

        let proof = prove_note_v2_transfer(
            &spends,
            &outputs,
            tree.root(),
            0,
            0,
            10_000,
            bytes32_to_fcmp_digest(&[0x55; 32]),
        )
        .expect("prove max 8x8 note_v2");
        assert!(
            proof.proof_bytes_len() <= MAX_PROOF_JSON_BYTES,
            "max-capacity note_v2 proof ({} bytes) exceeded MAX_PROOF_JSON_BYTES ({MAX_PROOF_JSON_BYTES})",
            proof.proof_bytes_len()
        );
        verify_note_v2_transfer(&proof).expect("verify max 8x8 note_v2");

        // Non-canonical JSON (trailing space / pretty formatting) must be rejected to block txid malleability.
        let mut padded = proof.clone();
        padded.proof_json.push(b' ');
        assert!(
            verify_note_v2_transfer(&padded).is_err(),
            "whitespace-padded proof_json must be rejected"
        );
        let mut ws_prefix = proof;
        ws_prefix.proof_json.insert(0, b'\n');
        assert!(
            verify_note_v2_transfer(&ws_prefix).is_err(),
            "leading-newline proof_json must be rejected"
        );
    }
}
