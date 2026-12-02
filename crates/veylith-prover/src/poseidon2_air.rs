//! Shared degree-3 Plonky3 Goldilocks Poseidon2-12 in-circuit constraint gadget and witness filler.
//!
//! Executes the exact `p3_goldilocks::default_goldilocks_poseidon2_12` permutation (4 initial
//! external rounds, 22 internal partial rounds, 4 terminal external rounds) using intermediate
//! witness columns `s3 = y^3`, `s7 = s3^2 * y` so every constraint remains max degree 3.

use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    default_goldilocks_poseidon2_12, Goldilocks, GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_FINAL,
    GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_12_INTERNAL,
    MATRIX_DIAG_12_GOLDILOCKS,
};
use p3_poseidon2::{mds_light_permutation, MDSMat4};
use p3_symmetric::Permutation;

pub(crate) const POSEIDON_WIDTH: usize = 12;
pub(crate) const POSEIDON_EXT_HALF: usize = 4;
pub(crate) const POSEIDON_INTERNAL: usize = 22;
pub(crate) const POSEIDON_EXT_INIT_OFFSET: usize = POSEIDON_WIDTH;
pub(crate) const POSEIDON_INT_OFFSET: usize =
    POSEIDON_EXT_INIT_OFFSET + POSEIDON_EXT_HALF * POSEIDON_WIDTH * 2;
pub(crate) const POSEIDON_EXT_TERM_OFFSET: usize = POSEIDON_INT_OFFSET + POSEIDON_INTERNAL * 2;
pub(crate) const POSEIDON_TOTAL_COLS: usize =
    POSEIDON_EXT_TERM_OFFSET + POSEIDON_EXT_HALF * POSEIDON_WIDTH * 2;

pub(crate) fn poseidon2_12_block(
    inputs: [Goldilocks; POSEIDON_WIDTH],
) -> [Goldilocks; POSEIDON_WIDTH] {
    let mut state = inputs;
    default_goldilocks_poseidon2_12().permute_mut(&mut state);
    state
}

pub(crate) fn eval_poseidon2_in_circuit<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    col_pin_0: usize,
) -> [AB::Expr; POSEIDON_WIDTH] {
    let col_ext_init = col_pin_0 + POSEIDON_EXT_INIT_OFFSET;
    let col_int = col_pin_0 + POSEIDON_INT_OFFSET;
    let col_ext_term = col_pin_0 + POSEIDON_EXT_TERM_OFFSET;

    let mut state: [AB::Expr; POSEIDON_WIDTH] =
        core::array::from_fn(|i| local[col_pin_0 + i].into());

    mds_light_permutation::<AB::Expr, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);

    // 4 initial external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL
        .iter()
        .enumerate()
    {
        let base = col_ext_init + r * POSEIDON_WIDTH * 2;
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
        let base = col_int + r * 2;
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
        let base = col_ext_term + r * POSEIDON_WIDTH * 2;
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

pub(crate) fn fill_poseidon2_witness_row(
    row_slice: &mut [Goldilocks],
    col_pin_0: usize,
    pin: [Goldilocks; POSEIDON_WIDTH],
) -> [Goldilocks; 4] {
    let col_ext_init = col_pin_0 + POSEIDON_EXT_INIT_OFFSET;
    let col_int = col_pin_0 + POSEIDON_INT_OFFSET;
    let col_ext_term = col_pin_0 + POSEIDON_EXT_TERM_OFFSET;

    for (i, &val) in pin.iter().enumerate() {
        row_slice[col_pin_0 + i] = val;
    }

    let mut state = pin;
    mds_light_permutation::<Goldilocks, MDSMat4, POSEIDON_WIDTH>(&mut state, &MDSMat4);

    // 4 initial external rounds.
    for (r, round_rcs) in GOLDILOCKS_POSEIDON2_RC_12_EXTERNAL_INITIAL
        .iter()
        .enumerate()
    {
        let base = col_ext_init + r * POSEIDON_WIDTH * 2;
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
        let base = col_int + r * 2;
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
        let base = col_ext_term + r * POSEIDON_WIDTH * 2;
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
