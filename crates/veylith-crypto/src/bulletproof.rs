//! 672-byte logarithmic Ristretto255 Bulletproofs (`value in [0, 2^64)`)
//! with single-MSM randomized batch verification across multi-asset commitments.
//!
//! Uses Veylith's Pedersen convention `V = blinding * B_blind + value * H_asset`, where
//! `B_blind = RISTRETTO_BASEPOINT_POINT` and `H_asset = generator_for_asset(asset_id)`.

use std::sync::OnceLock;

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::{MultiscalarMul, VartimeMultiscalarMul},
};
use rand_core::{CryptoRngCore, OsRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    generator_for_asset, hash_to_scalar, hash_wide, random_nonzero_scalar, random_scalar, AssetId,
    ValueCommitment,
};

/// Number of bits proven by `RangeProof64` (`value in [0, 2^64)`).
pub const BITS: usize = 64;
/// Logarithmic Inner-Product Argument rounds (`log2(64) = 6`).
pub const LOG_BITS: usize = 6;
/// Fixed encoded wire size of a single 64-bit Bulletproof (`21 * 32 = 672` bytes).
pub const PROOF_BYTES: usize = 672;

struct BulletproofGens {
    g_vec: [RistrettoPoint; BITS],
    h_vec: [RistrettoPoint; BITS],
    q_ipa: RistrettoPoint,
}

static BP_GENS: OnceLock<BulletproofGens> = OnceLock::new();

fn bp_gens() -> &'static BulletproofGens {
    BP_GENS.get_or_init(|| {
        let mut g_vec = [RistrettoPoint::default(); BITS];
        let mut h_vec = [RistrettoPoint::default(); BITS];
        for i in 0..BITS {
            let idx_le = (i as u32).to_le_bytes();
            g_vec[i] =
                RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.bp64.G.v1", &[&idx_le]));
            h_vec[i] =
                RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.bp64.H.v1", &[&idx_le]));
        }
        let q_ipa = RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.bp64.Q.v1", &[]));
        BulletproofGens {
            g_vec,
            h_vec,
            q_ipa,
        }
    })
}

fn msm(scalars: &[Scalar], points: &[RistrettoPoint]) -> RistrettoPoint {
    RistrettoPoint::vartime_multiscalar_mul(scalars.iter(), points.iter())
}

fn msm_ct(scalars: &[Scalar], points: &[RistrettoPoint]) -> RistrettoPoint {
    RistrettoPoint::multiscalar_mul(scalars.iter(), points.iter())
}

fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    let mut acc = Scalar::ZERO;
    for (x, y) in a.iter().zip(b.iter()) {
        acc += *x * *y;
    }
    acc
}

fn delta_yz(y: Scalar, z: Scalar) -> Scalar {
    let z2 = z * z;
    let z3 = z2 * z;
    let mut sum_y = Scalar::ZERO;
    let mut y_pow = Scalar::ONE;
    let mut sum_2 = Scalar::ZERO;
    let mut two_pow = Scalar::ONE;
    let two = Scalar::from(2u64);
    for _ in 0..BITS {
        sum_y += y_pow;
        y_pow *= y;
        sum_2 += two_pow;
        two_pow *= two;
    }
    (z - z2) * sum_y - z3 * sum_2
}

struct ParsedChallenges {
    y: Scalar,
    z: Scalar,
    x: Scalar,
    u_ipa: Scalar,
    u_rounds: [Scalar; LOG_BITS],
    tau_x: Scalar,
    mu: Scalar,
    t_hat: Scalar,
    a_final: Scalar,
    b_final: Scalar,
    v_pt: RistrettoPoint,
    a_pt: RistrettoPoint,
    s_pt: RistrettoPoint,
    t1_pt: RistrettoPoint,
    t2_pt: RistrettoPoint,
    l_pts: [RistrettoPoint; LOG_BITS],
    r_pts: [RistrettoPoint; LOG_BITS],
}

fn parse_and_transcript(
    asset_id: &AssetId,
    commitment: &ValueCommitment,
    proof: &RangeProof64,
) -> Option<ParsedChallenges> {
    let v_pt = CompressedRistretto(commitment.0).decompress()?;
    let a_pt = CompressedRistretto(proof.a_commit).decompress()?;
    let s_pt = CompressedRistretto(proof.s_commit).decompress()?;
    let t1_pt = CompressedRistretto(proof.t1_commit).decompress()?;
    let t2_pt = CompressedRistretto(proof.t2_commit).decompress()?;

    let tau_x = Scalar::from_canonical_bytes(proof.tau_x).into_option()?;
    let mu = Scalar::from_canonical_bytes(proof.mu).into_option()?;
    let t_hat = Scalar::from_canonical_bytes(proof.t_hat).into_option()?;
    let a_final = Scalar::from_canonical_bytes(proof.a_final).into_option()?;
    let b_final = Scalar::from_canonical_bytes(proof.b_final).into_option()?;

    let mut l_pts = [RistrettoPoint::default(); LOG_BITS];
    let mut r_pts = [RistrettoPoint::default(); LOG_BITS];
    for k in 0..LOG_BITS {
        l_pts[k] = CompressedRistretto(proof.l_vec[k]).decompress()?;
        r_pts[k] = CompressedRistretto(proof.r_vec[k]).decompress()?;
    }

    let y = hash_to_scalar(
        b"veylith.bp64.y.v1",
        &[&asset_id.0, &commitment.0, &proof.a_commit, &proof.s_commit],
    );
    let y_bytes = y.to_bytes();
    let z = hash_to_scalar(
        b"veylith.bp64.z.v1",
        &[
            &asset_id.0,
            &commitment.0,
            &proof.a_commit,
            &proof.s_commit,
            &y_bytes,
        ],
    );
    let x = hash_to_scalar(
        b"veylith.bp64.x.v1",
        &[
            &asset_id.0,
            &commitment.0,
            &proof.a_commit,
            &proof.s_commit,
            &y_bytes,
            &z.to_bytes(),
            &proof.t1_commit,
            &proof.t2_commit,
        ],
    );
    let u_ipa = hash_to_scalar(
        b"veylith.bp64.u_ipa.v1",
        &[&x.to_bytes(), &proof.tau_x, &proof.mu, &proof.t_hat],
    );
    if y == Scalar::ZERO || z == Scalar::ZERO || x == Scalar::ZERO || u_ipa == Scalar::ZERO {
        return None;
    }

    let mut u_rounds = [Scalar::ZERO; LOG_BITS];
    let mut prev_chal = u_ipa.to_bytes();
    for (k, u_slot) in u_rounds.iter_mut().enumerate() {
        let u_k = hash_to_scalar(
            b"veylith.bp64.ipa_round.v1",
            &[&[k as u8], &prev_chal, &proof.l_vec[k], &proof.r_vec[k]],
        );
        if u_k == Scalar::ZERO {
            return None;
        }
        *u_slot = u_k;
        prev_chal = u_k.to_bytes();
    }

    Some(ParsedChallenges {
        y,
        z,
        x,
        u_ipa,
        u_rounds,
        tau_x,
        mu,
        t_hat,
        a_final,
        b_final,
        v_pt,
        a_pt,
        s_pt,
        t1_pt,
        t2_pt,
        l_pts,
        r_pts,
    })
}

/// Fixed-size 672-byte logarithmic 64-bit Ristretto255 Bulletproof (`value in [0, 2^64)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeProof64 {
    pub a_commit: [u8; 32],
    pub s_commit: [u8; 32],
    pub t1_commit: [u8; 32],
    pub t2_commit: [u8; 32],
    pub tau_x: [u8; 32],
    pub mu: [u8; 32],
    pub t_hat: [u8; 32],
    pub l_vec: [[u8; 32]; LOG_BITS],
    pub r_vec: [[u8; 32]; LOG_BITS],
    pub a_final: [u8; 32],
    pub b_final: [u8; 32],
}

impl RangeProof64 {
    /// Commits to `value` of `asset_id` under `blinding` and proves `value < 2^64`.
    pub fn prove_asset(
        rng: &mut impl CryptoRngCore,
        asset_id: AssetId,
        value: u64,
        blinding: Scalar,
    ) -> (ValueCommitment, Self) {
        let gens = bp_gens();
        let commitment = ValueCommitment::commit_asset(asset_id, value, blinding);
        let h_asset = generator_for_asset(asset_id);

        let mut a_l = [Scalar::ZERO; BITS];
        let mut a_r = [Scalar::ZERO; BITS];
        for i in 0..BITS {
            let bit = Scalar::from(((value >> i) & 1) as u8);
            a_l[i] = bit;
            a_r[i] = bit - Scalar::ONE;
        }

        let alpha = Zeroizing::new(random_scalar(rng));
        let mut a_scalars = Vec::with_capacity(1 + 2 * BITS);
        let mut a_points = Vec::with_capacity(1 + 2 * BITS);
        a_scalars.push(*alpha);
        a_points.push(RISTRETTO_BASEPOINT_POINT);
        for i in 0..BITS {
            a_scalars.push(a_l[i]);
            a_points.push(gens.g_vec[i]);
            a_scalars.push(a_r[i]);
            a_points.push(gens.h_vec[i]);
        }
        let a_commit = msm_ct(&a_scalars, &a_points).compress().to_bytes();
        a_scalars.zeroize();

        let mut s_l = [Scalar::ZERO; BITS];
        let mut s_r = [Scalar::ZERO; BITS];
        for i in 0..BITS {
            s_l[i] = random_scalar(rng);
            s_r[i] = random_scalar(rng);
        }
        let rho = Zeroizing::new(random_scalar(rng));
        let mut s_scalars = Vec::with_capacity(1 + 2 * BITS);
        let mut s_points = Vec::with_capacity(1 + 2 * BITS);
        s_scalars.push(*rho);
        s_points.push(RISTRETTO_BASEPOINT_POINT);
        for i in 0..BITS {
            s_scalars.push(s_l[i]);
            s_points.push(gens.g_vec[i]);
            s_scalars.push(s_r[i]);
            s_points.push(gens.h_vec[i]);
        }
        let s_commit = msm_ct(&s_scalars, &s_points).compress().to_bytes();
        s_scalars.zeroize();

        let y = hash_to_scalar(
            b"veylith.bp64.y.v1",
            &[&asset_id.0, &commitment.0, &a_commit, &s_commit],
        );
        let z = hash_to_scalar(
            b"veylith.bp64.z.v1",
            &[
                &asset_id.0,
                &commitment.0,
                &a_commit,
                &s_commit,
                &y.to_bytes(),
            ],
        );
        let z2 = z * z;

        let mut l0 = [Scalar::ZERO; BITS];
        let mut l1 = s_l;
        let mut r0 = [Scalar::ZERO; BITS];
        let mut r1 = [Scalar::ZERO; BITS];
        let mut y_pow = Scalar::ONE;
        let mut two_pow = Scalar::ONE;
        let two = Scalar::from(2u64);
        for i in 0..BITS {
            l0[i] = a_l[i] - z;
            r0[i] = y_pow * (a_r[i] + z) + z2 * two_pow;
            r1[i] = y_pow * s_r[i];
            y_pow *= y;
            two_pow *= two;
        }

        let t1 = inner_product(&l0, &r1) + inner_product(&l1, &r0);
        let t2 = inner_product(&l1, &r1);
        let tau1 = Zeroizing::new(random_scalar(rng));
        let tau2 = Zeroizing::new(random_scalar(rng));

        let t1_pt = t1 * h_asset + RistrettoPoint::mul_base(&tau1);
        let t2_pt = t2 * h_asset + RistrettoPoint::mul_base(&tau2);
        let t1_commit = t1_pt.compress().to_bytes();
        let t2_commit = t2_pt.compress().to_bytes();

        let x = hash_to_scalar(
            b"veylith.bp64.x.v1",
            &[
                &asset_id.0,
                &commitment.0,
                &a_commit,
                &s_commit,
                &y.to_bytes(),
                &z.to_bytes(),
                &t1_commit,
                &t2_commit,
            ],
        );

        let mut a_vec = vec![Scalar::ZERO; BITS];
        let mut b_vec = vec![Scalar::ZERO; BITS];
        for i in 0..BITS {
            a_vec[i] = l0[i] + l1[i] * x;
            b_vec[i] = r0[i] + r1[i] * x;
        }
        let t_hat = inner_product(&a_vec, &b_vec);
        let tau_x = *tau2 * (x * x) + *tau1 * x + z2 * blinding;
        let mu = *alpha + *rho * x;

        let tau_x_bytes = tau_x.to_bytes();
        let mu_bytes = mu.to_bytes();
        let t_hat_bytes = t_hat.to_bytes();

        let u_ipa = hash_to_scalar(
            b"veylith.bp64.u_ipa.v1",
            &[&x.to_bytes(), &tau_x_bytes, &mu_bytes, &t_hat_bytes],
        );
        let q_pt = u_ipa * gens.q_ipa;

        // Build modified base vector H'_i = y^{-i} * H_i for the 6-round IPA folding.
        let y_inv = y.invert();
        let mut g_cur: Vec<RistrettoPoint> = gens.g_vec.to_vec();
        let mut h_cur: Vec<RistrettoPoint> = Vec::with_capacity(BITS);
        let mut y_inv_pow = Scalar::ONE;
        for i in 0..BITS {
            h_cur.push(y_inv_pow * gens.h_vec[i]);
            y_inv_pow *= y_inv;
        }

        let mut l_vec = [[0u8; 32]; LOG_BITS];
        let mut r_vec = [[0u8; 32]; LOG_BITS];
        let mut prev_chal = u_ipa.to_bytes();
        let mut n = BITS;
        for round in 0..LOG_BITS {
            let m = n / 2;
            let (a_left, a_right) = a_vec.split_at(m);
            let (b_left, b_right) = b_vec.split_at(m);
            let (g_left, g_right) = g_cur.split_at(m);
            let (h_left, h_right) = h_cur.split_at(m);

            let c_l = inner_product(a_left, b_right);
            let c_r = inner_product(a_right, b_left);

            let mut l_scalars = Vec::with_capacity(2 * m + 1);
            let mut l_points = Vec::with_capacity(2 * m + 1);
            l_scalars.extend_from_slice(a_left);
            l_points.extend_from_slice(g_right);
            l_scalars.extend_from_slice(b_right);
            l_points.extend_from_slice(h_left);
            l_scalars.push(c_l);
            l_points.push(q_pt);
            let l_bytes = msm_ct(&l_scalars, &l_points).compress().to_bytes();
            l_scalars.zeroize();

            let mut r_scalars = Vec::with_capacity(2 * m + 1);
            let mut r_points = Vec::with_capacity(2 * m + 1);
            r_scalars.extend_from_slice(a_right);
            r_points.extend_from_slice(g_left);
            r_scalars.extend_from_slice(b_left);
            r_points.extend_from_slice(h_right);
            r_scalars.push(c_r);
            r_points.push(q_pt);
            let r_bytes = msm_ct(&r_scalars, &r_points).compress().to_bytes();
            r_scalars.zeroize();

            l_vec[round] = l_bytes;
            r_vec[round] = r_bytes;

            let u_k = hash_to_scalar(
                b"veylith.bp64.ipa_round.v1",
                &[&[round as u8], &prev_chal, &l_bytes, &r_bytes],
            );
            prev_chal = u_k.to_bytes();
            let u_inv = u_k.invert();

            let mut next_a = Vec::with_capacity(m);
            let mut next_b = Vec::with_capacity(m);
            let mut next_g = Vec::with_capacity(m);
            let mut next_h = Vec::with_capacity(m);
            for j in 0..m {
                next_a.push(a_left[j] * u_k + a_right[j] * u_inv);
                next_b.push(b_left[j] * u_inv + b_right[j] * u_k);
                next_g.push(u_inv * g_left[j] + u_k * g_right[j]);
                next_h.push(u_k * h_left[j] + u_inv * h_right[j]);
            }
            a_vec.zeroize();
            b_vec.zeroize();
            a_vec = next_a;
            b_vec = next_b;
            g_cur = next_g;
            h_cur = next_h;
            n = m;
        }

        let a_final = a_vec[0].to_bytes();
        let b_final = b_vec[0].to_bytes();

        a_l.zeroize();
        a_r.zeroize();
        s_l.zeroize();
        s_r.zeroize();
        l0.zeroize();
        l1.zeroize();
        r0.zeroize();
        r1.zeroize();
        a_vec.zeroize();
        b_vec.zeroize();

        (
            commitment,
            Self {
                a_commit,
                s_commit,
                t1_commit,
                t2_commit,
                tau_x: tau_x_bytes,
                mu: mu_bytes,
                t_hat: t_hat_bytes,
                l_vec,
                r_vec,
                a_final,
                b_final,
            },
        )
    }

    /// Commits to native VYLT `value` under `blinding` and proves `value < 2^64`.
    pub fn prove(
        rng: &mut impl CryptoRngCore,
        value: u64,
        blinding: Scalar,
    ) -> (ValueCommitment, Self) {
        Self::prove_asset(rng, AssetId::NATIVE_VYLT, value, blinding)
    }

    /// Verifies that `commitment` commits to an integer in `[0, 2^64)` for `asset_id`.
    pub fn verify_asset(&self, asset_id: AssetId, commitment: &ValueCommitment) -> bool {
        Self::verify_batch(&[(asset_id, *commitment, self)])
    }

    /// Verifies that `commitment` commits to a native VYLT amount in `[0, 2^64)`.
    pub fn verify(&self, commitment: &ValueCommitment) -> bool {
        self.verify_asset(AssetId::NATIVE_VYLT, commitment)
    }

    /// Verifies a batch of asset-bound 64-bit Bulletproofs using one single randomized MSM.
    pub fn verify_batch(items: &[(AssetId, ValueCommitment, &RangeProof64)]) -> bool {
        if items.is_empty() {
            return true;
        }
        let gens = bp_gens();

        let mut parsed = Vec::with_capacity(items.len());
        for (asset_id, commitment, proof) in items {
            let Some(p) = parse_and_transcript(asset_id, commitment, proof) else {
                return false;
            };
            parsed.push((*asset_id, p));
        }

        let mut g_acc = [Scalar::ZERO; BITS];
        let mut h_acc = [Scalar::ZERO; BITS];
        let mut b_acc = Scalar::ZERO;
        let mut q_acc = Scalar::ZERO;
        let mut asset_h_acc: Vec<(AssetId, RistrettoPoint, Scalar)> = Vec::new();
        let mut extra_scalars = Vec::with_capacity(parsed.len() * (5 + 2 * LOG_BITS));
        let mut extra_points = Vec::with_capacity(parsed.len() * (5 + 2 * LOG_BITS));

        let two = Scalar::from(2u64);
        for (asset_id, p) in &parsed {
            let w_j = random_nonzero_scalar(&mut OsRng);
            let c_j = random_nonzero_scalar(&mut OsRng);

            let y_inv = p.y.invert();
            let z2 = p.z * p.z;
            let x2 = p.x * p.x;
            let delta = delta_yz(p.y, p.z);

            let mut u_invs = [Scalar::ZERO; LOG_BITS];
            for (u_inv, u_round) in u_invs.iter_mut().zip(p.u_rounds.iter()) {
                *u_inv = u_round.invert();
            }
            let mut s_vec = [Scalar::ONE; BITS];
            for (k, (&u_pos, &u_neg)) in p.u_rounds.iter().zip(u_invs.iter()).enumerate() {
                let bit = 1usize << (LOG_BITS - 1 - k);
                for (i, s_slot) in s_vec.iter_mut().enumerate() {
                    *s_slot *= if (i & bit) != 0 { u_pos } else { u_neg };
                }
            }

            let mut y_inv_pow = Scalar::ONE;
            let mut two_pow = Scalar::ONE;
            for i in 0..BITS {
                let s_i = s_vec[i];
                let s_inv_i = s_vec[BITS - 1 - i];
                g_acc[i] -= w_j * (p.z + p.a_final * s_i);
                h_acc[i] += w_j * (p.z + (z2 * two_pow - p.b_final * s_inv_i) * y_inv_pow);
                y_inv_pow *= y_inv;
                two_pow *= two;
            }

            b_acc += c_j * p.tau_x - w_j * p.mu;
            q_acc += w_j * (p.t_hat - p.a_final * p.b_final) * p.u_ipa;

            let asset_coeff = c_j * (p.t_hat - delta);
            if let Some(entry) = asset_h_acc.iter_mut().find(|(id, _, _)| id == asset_id) {
                entry.2 += asset_coeff;
            } else {
                asset_h_acc.push((*asset_id, generator_for_asset(*asset_id), asset_coeff));
            }

            extra_scalars.push(w_j);
            extra_points.push(p.a_pt);
            extra_scalars.push(w_j * p.x);
            extra_points.push(p.s_pt);
            extra_scalars.push(-c_j * z2);
            extra_points.push(p.v_pt);
            extra_scalars.push(-c_j * p.x);
            extra_points.push(p.t1_pt);
            extra_scalars.push(-c_j * x2);
            extra_points.push(p.t2_pt);

            for ((&u_r, &u_inv), (&l_pt, &r_pt)) in p
                .u_rounds
                .iter()
                .zip(u_invs.iter())
                .zip(p.l_pts.iter().zip(p.r_pts.iter()))
            {
                let u_sq = u_r * u_r;
                let u_inv_sq = u_inv * u_inv;
                extra_scalars.push(w_j * u_sq);
                extra_points.push(l_pt);
                extra_scalars.push(w_j * u_inv_sq);
                extra_points.push(r_pt);
            }
        }

        let total_terms = 2 * BITS + 2 + asset_h_acc.len() + extra_scalars.len();
        let mut scalars = Vec::with_capacity(total_terms);
        let mut points = Vec::with_capacity(total_terms);
        scalars.extend_from_slice(&g_acc);
        points.extend_from_slice(&gens.g_vec);
        scalars.extend_from_slice(&h_acc);
        points.extend_from_slice(&gens.h_vec);
        scalars.push(b_acc);
        points.push(RISTRETTO_BASEPOINT_POINT);
        scalars.push(q_acc);
        points.push(gens.q_ipa);
        for (_, h_pt, sc) in asset_h_acc {
            scalars.push(sc);
            points.push(h_pt);
        }
        scalars.extend_from_slice(&extra_scalars);
        points.extend_from_slice(&extra_points);

        msm(&scalars, &points) == RistrettoPoint::default()
    }
}
