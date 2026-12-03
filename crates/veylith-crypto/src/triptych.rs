//! Logarithmic 1-of-2^m Triptych linkable ring membership and Pedersen
//! value-commitment balance proofs (`veylith-crypto::triptych`).
//!
//! Proves in zero knowledge (with zero trusted setup and 1,025-byte proof size for N = 64):
//! 1) Secret index l in [0, N) satisfies `P_l = spend_sk * G`
//! 2) Deterministic linkable key-image nullifier satisfies `I = spend_sk * U` for the SAME `l`
//! 3) Blinded pseudo-output satisfies `V_l - V' = delta_b * G`, preserving exact hidden MASP
//!    `(asset_id, value)` from `V_l` while re-randomizing the blinding scalar to `pseudo_blinding`
//!
//! Bound strictly to `tx_binding` via Fiat-Shamir and verified via a single randomized MSM.

use std::collections::HashMap;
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
    decompress_non_identity, hash_wide, key_image_generator, random_nonzero_scalar, random_scalar,
    DomainHasher, ValueCommitment,
};

/// Minimum base-2 logarithm of ring size (`2^1 = 2` ring members).
pub const MIN_RING_LOG2: u8 = 1;
/// Maximum base-2 logarithm of ring size (`2^6 = 64` ring members).
pub const MAX_RING_LOG2: u8 = 6;
/// Maximum anonymity ring size supported per shielded input.
pub const MAX_RING_SIZE: usize = 1 << (MAX_RING_LOG2 as usize);

struct TriptychGens {
    h_mat: RistrettoPoint,
    g_mat: [RistrettoPoint; MAX_RING_LOG2 as usize],
}

static TRIPTYCH_GENS: OnceLock<TriptychGens> = OnceLock::new();

fn triptych_gens() -> &'static TriptychGens {
    TRIPTYCH_GENS.get_or_init(|| {
        let h_mat =
            RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.triptych.H_mat.v1", &[]));
        let mut g_mat = [RistrettoPoint::default(); MAX_RING_LOG2 as usize];
        for (j, slot) in g_mat.iter_mut().enumerate() {
            let j_le = (j as u32).to_le_bytes();
            *slot = RistrettoPoint::from_uniform_bytes(&hash_wide(
                b"veylith.triptych.G_mat.v1",
                &[&j_le],
            ));
        }
        TriptychGens { h_mat, g_mat }
    })
}

/// Public ring decoy/real slot extracted from a committed shielded output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingMember {
    pub output_pubkey: [u8; 32],
    pub value_commit: ValueCommitment,
}

fn deserialize_bounded_ring_vec<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedRingVecVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedRingVecVisitor {
        type Value = Vec<[u8; 32]>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_RING_LOG2} 32-byte ring proof elements")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let max_len = MAX_RING_LOG2 as usize;
            let cap = seq.size_hint().unwrap_or(0).min(max_len);
            let mut out = Vec::with_capacity(cap);
            while let Some(elem) = seq.next_element::<[u8; 32]>()? {
                if out.len() >= max_len {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedRingVecVisitor)
}

/// Logarithmic 1-of-`2^m` Triptych linkable ring spend proof (1,025 B encoded for `N = 64`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingSpendProof {
    pub m: u8,
    pub a_commit: [u8; 32],
    pub b_commit: [u8; 32],
    pub c_commit: [u8; 32],
    pub d_commit: [u8; 32],
    #[serde(deserialize_with = "deserialize_bounded_ring_vec")]
    pub x_commits: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_bounded_ring_vec")]
    pub y_commits: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_bounded_ring_vec")]
    pub z_commits: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_bounded_ring_vec")]
    pub f_scalars: Vec<[u8; 32]>,
    pub z1: [u8; 32],
    pub z2: [u8; 32],
    pub z_a: [u8; 32],
    pub z_b: [u8; 32],
}

fn ring_log2(len: usize) -> Option<usize> {
    if !((1usize << MIN_RING_LOG2)..=MAX_RING_SIZE).contains(&len) || !len.is_power_of_two() {
        return None;
    }
    Some(len.trailing_zeros() as usize)
}

#[allow(clippy::too_many_arguments)]
fn compute_triptych_challenge(
    m: u8,
    ring: &[RingMember],
    key_image: &[u8; 32],
    pseudo_commit: &ValueCommitment,
    tx_binding: &[u8],
    a_commit: &[u8; 32],
    b_commit: &[u8; 32],
    c_commit: &[u8; 32],
    d_commit: &[u8; 32],
    x_commits: &[[u8; 32]],
    y_commits: &[[u8; 32]],
    z_commits: &[[u8; 32]],
) -> Scalar {
    let m_arr = [m];
    let n_le = (ring.len() as u64).to_le_bytes();
    let mut part_count = 9usize;
    part_count = part_count.saturating_add(ring.len().saturating_mul(2));
    part_count = part_count.saturating_add(x_commits.len().saturating_mul(3));
    let mut hasher = DomainHasher::new(b"veylith.triptych.ring.v1", part_count);
    hasher.update_part(&m_arr);
    hasher.update_part(&n_le);
    for member in ring {
        hasher.update_part(&member.output_pubkey);
        hasher.update_part(&member.value_commit.0);
    }
    hasher.update_part(key_image);
    hasher.update_part(&pseudo_commit.0);
    hasher.update_part(tx_binding);
    hasher.update_part(a_commit);
    hasher.update_part(b_commit);
    hasher.update_part(c_commit);
    hasher.update_part(d_commit);
    for c in x_commits {
        hasher.update_part(c);
    }
    for c in y_commits {
        hasher.update_part(c);
    }
    for c in z_commits {
        hasher.update_part(c);
    }
    hasher.finalize_scalar()
}

struct RingSlotCache {
    p_cache: HashMap<[u8; 32], usize>,
    v_cache: HashMap<[u8; 32], usize>,
    points: Vec<RistrettoPoint>,
}

impl RingSlotCache {
    fn with_capacity(cap: usize) -> Self {
        Self {
            p_cache: HashMap::new(),
            v_cache: HashMap::new(),
            points: Vec::with_capacity(cap),
        }
    }

    fn resolve_pubkey(&mut self, bytes: &[u8; 32]) -> Option<usize> {
        if let Some(&slot) = self.p_cache.get(bytes) {
            return Some(slot);
        }
        let pt = decompress_non_identity(bytes)?;
        let slot = self.points.len();
        self.points.push(pt);
        self.p_cache.insert(*bytes, slot);
        Some(slot)
    }

    fn resolve_commit(&mut self, commit: &ValueCommitment) -> Option<usize> {
        if let Some(&slot) = self.v_cache.get(&commit.0) {
            return Some(slot);
        }
        let pt = commit.to_point()?;
        let slot = self.points.len();
        self.points.push(pt);
        self.v_cache.insert(commit.0, slot);
        Some(slot)
    }
}

struct ParsedBatchProof {
    m: usize,
    p_slots: Vec<usize>,
    v_slots: Vec<usize>,
    key_image: RistrettoPoint,
    pseudo_v: RistrettoPoint,
    a_pt: RistrettoPoint,
    b_pt: RistrettoPoint,
    c_pt: RistrettoPoint,
    d_pt: RistrettoPoint,
    x_pts: Vec<RistrettoPoint>,
    y_pts: Vec<RistrettoPoint>,
    z_pts: Vec<RistrettoPoint>,
    f_scalars: Vec<Scalar>,
    z1: Scalar,
    z2: Scalar,
    z_a: Scalar,
    z_b: Scalar,
    x_chal: Scalar,
}

/// Input tuple for batched `RingSpendProof::verify_batch`.
pub type RingBatchItem<'a> = (
    &'a [RingMember],
    [u8; 32],
    ValueCommitment,
    &'a [u8],
    &'a RingSpendProof,
);

impl RingSpendProof {
    /// Generates a zero-knowledge 1-of-`2^m` Triptych ring proof hiding `secret_index`
    /// and re-randomizing `input_blinding` into `pseudo_blinding` while preserving exact
    /// `(asset_id, value)` in the returned `pseudo_commit`.
    pub fn prove(
        rng: &mut impl CryptoRngCore,
        ring: &[RingMember],
        secret_index: usize,
        spend_sk: Scalar,
        input_blinding: Scalar,
        pseudo_blinding: Scalar,
        tx_binding: &[u8],
    ) -> Option<([u8; 32], ValueCommitment, Self)> {
        let m = ring_log2(ring.len())?;
        if secret_index >= ring.len() || spend_sk == Scalar::ZERO {
            return None;
        }
        let n = ring.len();

        let mut ring_p = Vec::with_capacity(n);
        let mut ring_v = Vec::with_capacity(n);
        for member in ring {
            ring_p.push(decompress_non_identity(&member.output_pubkey)?);
            ring_v.push(member.value_commit.to_point()?);
        }

        let g = RISTRETTO_BASEPOINT_POINT;
        if RistrettoPoint::mul_base(&spend_sk) != ring_p[secret_index] {
            return None;
        }

        let u = key_image_generator();
        let gens = triptych_gens();
        let key_image = (spend_sk * u).compress().to_bytes();

        let mut delta_b = Zeroizing::new(input_blinding - pseudo_blinding);
        let pseudo_v_pt = ring_v[secret_index] - (*delta_b * g);
        let pseudo_commit = ValueCommitment(pseudo_v_pt.compress().to_bytes());

        let mut a = Zeroizing::new(vec![Scalar::ZERO; m]);
        for s in a.iter_mut() {
            *s = random_scalar(rng);
        }
        let mut r_a = Zeroizing::new(random_scalar(rng));
        let mut r_b = Zeroizing::new(random_scalar(rng));
        let mut r_c = Zeroizing::new(random_scalar(rng));
        let mut r_d = Zeroizing::new(random_scalar(rng));

        let mut a_scalars = Vec::with_capacity(1 + m);
        let mut b_scalars = Vec::with_capacity(1 + m);
        let mut c_scalars = Vec::with_capacity(1 + m);
        let mut d_scalars = Vec::with_capacity(1 + m);
        let mut gen_pts = Vec::with_capacity(1 + m);

        a_scalars.push(*r_a);
        b_scalars.push(*r_b);
        c_scalars.push(*r_c);
        d_scalars.push(*r_d);
        gen_pts.push(gens.h_mat);

        for j in 0..m {
            let l_bit = ((secret_index >> j) & 1) as u8;
            let l_j = Scalar::from(l_bit);
            let a_j = a[j];
            let one_minus_two_l = Scalar::ONE - (l_j + l_j);
            a_scalars.push(a_j);
            b_scalars.push(l_j);
            c_scalars.push(a_j * one_minus_two_l);
            d_scalars.push(-(a_j * a_j));
            gen_pts.push(gens.g_mat[j]);
        }

        let a_commit = RistrettoPoint::multiscalar_mul(a_scalars.iter(), gen_pts.iter())
            .compress()
            .to_bytes();
        let b_commit = RistrettoPoint::multiscalar_mul(b_scalars.iter(), gen_pts.iter())
            .compress()
            .to_bytes();
        let c_commit = RistrettoPoint::multiscalar_mul(c_scalars.iter(), gen_pts.iter())
            .compress()
            .to_bytes();
        let d_commit = RistrettoPoint::multiscalar_mul(d_scalars.iter(), gen_pts.iter())
            .compress()
            .to_bytes();

        a_scalars.zeroize();
        b_scalars.zeroize();
        c_scalars.zeroize();
        d_scalars.zeroize();

        // Compute polynomial coefficients p_{i, k} for k in 0..m (degree < m).
        // Stored row-major by k: `p_cols[k][i]` so each MSM can slice directly.
        let mut p_cols = vec![vec![Scalar::ZERO; n]; m];
        let mut poly = Zeroizing::new(vec![Scalar::ZERO; m + 1]);
        for i in 0..n {
            poly.fill(Scalar::ZERO);
            poly[0] = Scalar::ONE;
            for (deg, &a_j) in a.iter().enumerate() {
                let bit_i = ((i >> deg) & 1) as u8;
                let bit_l = ((secret_index >> deg) & 1) as u8;
                let c1 = Scalar::from(1u8 ^ (bit_i ^ bit_l));
                let c0 = if bit_i == 1 { a_j } else { -a_j };
                for d in (1..=deg + 1).rev() {
                    poly[d] = poly[d] * c0 + poly[d - 1] * c1;
                }
                poly[0] *= c0;
            }
            for (col, &coeff) in p_cols.iter_mut().zip(poly.iter().take(m)) {
                col[i] = coeff;
            }
        }

        let mut rho = Zeroizing::new(vec![Scalar::ZERO; m]);
        let mut sigma = Zeroizing::new(vec![Scalar::ZERO; m]);
        for k in 0..m {
            rho[k] = random_scalar(rng);
            sigma[k] = random_scalar(rng);
        }

        let mut x_pts_vec = Vec::with_capacity(n + 1);
        x_pts_vec.extend_from_slice(&ring_p);
        x_pts_vec.push(g);

        let mut z_pts_vec = Vec::with_capacity(n + 1);
        z_pts_vec.extend_from_slice(&ring_v);
        z_pts_vec.push(g);

        let mut x_commits = Vec::with_capacity(m);
        let mut y_commits = Vec::with_capacity(m);
        let mut z_commits = Vec::with_capacity(m);

        let mut scalar_buf = Zeroizing::new(Vec::with_capacity(n + 1));
        for k in 0..m {
            scalar_buf.clear();
            scalar_buf.extend_from_slice(&p_cols[k]);
            scalar_buf.push(rho[k]);
            let x_k = RistrettoPoint::multiscalar_mul(scalar_buf.iter(), x_pts_vec.iter())
                .compress()
                .to_bytes();
            x_commits.push(x_k);

            let y_k = (rho[k] * u).compress().to_bytes();
            y_commits.push(y_k);

            scalar_buf.clear();
            scalar_buf.extend_from_slice(&p_cols[k]);
            scalar_buf.push(sigma[k]);
            let z_k = RistrettoPoint::multiscalar_mul(scalar_buf.iter(), z_pts_vec.iter())
                .compress()
                .to_bytes();
            z_commits.push(z_k);
        }
        for col in &mut p_cols {
            col.zeroize();
        }

        let x_chal = compute_triptych_challenge(
            m as u8,
            ring,
            &key_image,
            &pseudo_commit,
            tx_binding,
            &a_commit,
            &b_commit,
            &c_commit,
            &d_commit,
            &x_commits,
            &y_commits,
            &z_commits,
        );
        if x_chal == Scalar::ZERO {
            return None;
        }

        let mut f_scalars = Vec::with_capacity(m);
        for j in 0..m {
            let l_bit = ((secret_index >> j) & 1) as u8;
            let f_j = Scalar::from(l_bit) * x_chal + a[j];
            f_scalars.push(f_j.to_bytes());
        }

        let z1 = x_chal * (*r_b) + (*r_a);
        let z2 = x_chal * (*r_c) + (*r_d);

        let mut x_pow = Scalar::ONE;
        let mut rho_sum = Scalar::ZERO;
        let mut sigma_sum = Scalar::ZERO;
        for k in 0..m {
            rho_sum += rho[k] * x_pow;
            sigma_sum += sigma[k] * x_pow;
            x_pow *= x_chal;
        }
        // `x_pow` now equals `x_chal^m`.
        let z_a = spend_sk * x_pow - rho_sum;
        let z_b = (*delta_b) * x_pow - sigma_sum;

        for col in &mut p_cols {
            col.zeroize();
        }
        rho_sum.zeroize();
        sigma_sum.zeroize();
        r_a.zeroize();
        r_b.zeroize();
        r_c.zeroize();
        r_d.zeroize();
        delta_b.zeroize();

        Some((
            key_image,
            pseudo_commit,
            Self {
                m: m as u8,
                a_commit,
                b_commit,
                c_commit,
                d_commit,
                x_commits,
                y_commits,
                z_commits,
                f_scalars,
                z1: z1.to_bytes(),
                z2: z2.to_bytes(),
                z_a: z_a.to_bytes(),
                z_b: z_b.to_bytes(),
            },
        ))
    }

    fn parse_with_slot_cache(
        &self,
        ring: &[RingMember],
        key_image: &[u8; 32],
        pseudo_commit: &ValueCommitment,
        tx_binding: &[u8],
        cache: &mut RingSlotCache,
    ) -> Option<ParsedBatchProof> {
        let m = ring_log2(ring.len())?;
        if self.m as usize != m
            || self.x_commits.len() != m
            || self.y_commits.len() != m
            || self.z_commits.len() != m
            || self.f_scalars.len() != m
        {
            return None;
        }

        let mut p_slots = Vec::with_capacity(ring.len());
        let mut v_slots = Vec::with_capacity(ring.len());
        for member in ring {
            p_slots.push(cache.resolve_pubkey(&member.output_pubkey)?);
            v_slots.push(cache.resolve_commit(&member.value_commit)?);
        }

        let key_image_pt = decompress_non_identity(key_image)?;
        let pseudo_v = pseudo_commit.to_point()?;
        let a_pt = CompressedRistretto(self.a_commit).decompress()?;
        let b_pt = CompressedRistretto(self.b_commit).decompress()?;
        let c_pt = CompressedRistretto(self.c_commit).decompress()?;
        let d_pt = CompressedRistretto(self.d_commit).decompress()?;

        let mut x_pts = Vec::with_capacity(m);
        for c in &self.x_commits {
            x_pts.push(CompressedRistretto(*c).decompress()?);
        }
        let mut y_pts = Vec::with_capacity(m);
        for c in &self.y_commits {
            y_pts.push(CompressedRistretto(*c).decompress()?);
        }
        let mut z_pts = Vec::with_capacity(m);
        for c in &self.z_commits {
            z_pts.push(CompressedRistretto(*c).decompress()?);
        }

        let mut f_scalars = Vec::with_capacity(m);
        for bytes in &self.f_scalars {
            let f_j = Scalar::from_canonical_bytes(*bytes).into_option()?;
            f_scalars.push(f_j);
        }
        let z1 = Scalar::from_canonical_bytes(self.z1).into_option()?;
        let z2 = Scalar::from_canonical_bytes(self.z2).into_option()?;
        let z_a = Scalar::from_canonical_bytes(self.z_a).into_option()?;
        let z_b = Scalar::from_canonical_bytes(self.z_b).into_option()?;

        let x_chal = compute_triptych_challenge(
            self.m,
            ring,
            key_image,
            pseudo_commit,
            tx_binding,
            &self.a_commit,
            &self.b_commit,
            &self.c_commit,
            &self.d_commit,
            &self.x_commits,
            &self.y_commits,
            &self.z_commits,
        );
        if x_chal == Scalar::ZERO {
            return None;
        }

        Some(ParsedBatchProof {
            m,
            p_slots,
            v_slots,
            key_image: key_image_pt,
            pseudo_v,
            a_pt,
            b_pt,
            c_pt,
            d_pt,
            x_pts,
            y_pts,
            z_pts,
            f_scalars,
            z1,
            z2,
            z_a,
            z_b,
            x_chal,
        })
    }

    /// Verifies a single Triptych ring spend proof via one randomized multiscalar multiplication.
    pub fn verify(
        &self,
        ring: &[RingMember],
        key_image: &[u8; 32],
        pseudo_commit: &ValueCommitment,
        tx_binding: &[u8],
    ) -> bool {
        Self::verify_batch(&[(ring, *key_image, *pseudo_commit, tx_binding, self)])
    }

    /// Verifies multiple `RingBatchItem` entries in ONE cryptographically randomized Ristretto255 MSM,
    /// deduplicating shared ring member decompressions and group points across proofs.
    pub fn verify_batch(items: &[RingBatchItem<'_>]) -> bool {
        if items.is_empty() {
            return true;
        }
        let gens = triptych_gens();
        let g = RISTRETTO_BASEPOINT_POINT;
        let u = key_image_generator();

        let mut cache = RingSlotCache::with_capacity(256 + items.len() * 32);

        let mut parsed = Vec::with_capacity(items.len());
        let mut extra_points = 0usize;
        let mut max_ring_n = 0usize;
        for &(ring, ref key_image, ref pseudo_commit, tx_binding, proof) in items {
            let Some(p) =
                proof.parse_with_slot_cache(ring, key_image, pseudo_commit, tx_binding, &mut cache)
            else {
                return false;
            };
            max_ring_n = max_ring_n.max(p.p_slots.len());
            extra_points = extra_points.saturating_add(6 + p.m * 3);
            parsed.push(p);
        }

        let mut points = cache.points;
        let max_m = MAX_RING_LOG2 as usize;
        let ring_point_count = points.len();
        let mut scalars = Vec::with_capacity(ring_point_count + 3 + max_m + extra_points);
        scalars.resize(ring_point_count, Scalar::ZERO);
        points.reserve(3 + max_m + extra_points);

        // Shared base generators accumulated across all proofs in batch.
        let mut s_h_mat = Scalar::ZERO;
        let mut s_g_mat = [Scalar::ZERO; MAX_RING_LOG2 as usize];
        let mut s_g = Scalar::ZERO;
        let mut s_u = Scalar::ZERO;

        let mut evals_cur = Vec::with_capacity(max_ring_n);
        let mut evals_next = Vec::with_capacity(max_ring_n);
        let mut rng = OsRng;

        for (idx, p) in parsed.iter().enumerate() {
            let bw = if idx == 0 && parsed.len() == 1 {
                Scalar::ONE
            } else {
                random_nonzero_scalar(&mut rng)
            };
            let w1 = bw * random_nonzero_scalar(&mut rng);
            let w2 = bw * random_nonzero_scalar(&mut rng);
            let w3 = bw * random_nonzero_scalar(&mut rng);
            let w4 = bw * random_nonzero_scalar(&mut rng);

            let x = p.x_chal;

            // Eq 1: bw * (x*B + A - z1*H_mat - sum_j f[j]*G_mat[j]) = 0
            scalars.push(bw);
            points.push(p.a_pt);
            scalars.push(bw * x);
            points.push(p.b_pt);
            s_h_mat -= bw * p.z1;

            // Eq 2: w1 * (x*C + D - z2*H_mat - sum_j f[j]*(x - f[j])*G_mat[j]) = 0
            scalars.push(w1);
            points.push(p.d_pt);
            scalars.push(w1 * x);
            points.push(p.c_pt);
            s_h_mat -= w1 * p.z2;

            for (slot, &f_j) in s_g_mat.iter_mut().zip(p.f_scalars.iter()).take(p.m) {
                let prod = f_j * (x - f_j);
                *slot -= bw * f_j + w1 * prod;
            }

            // Evaluate p_i(x) in O(N) over bits m-1 down to 0 using reusable buffers.
            evals_cur.clear();
            evals_cur.push(Scalar::ONE);
            for j in (0..p.m).rev() {
                let f_j = p.f_scalars[j];
                let x_minus_f = x - f_j;
                evals_next.clear();
                for &val in &evals_cur {
                    evals_next.push(val * x_minus_f);
                    evals_next.push(val * f_j);
                }
                std::mem::swap(&mut evals_cur, &mut evals_next);
            }

            // Compute x^0..x^(m-1) and x^m, emitting X_k, Y_k, Z_k terms.
            let mut x_pow = Scalar::ONE;
            for k in 0..p.m {
                scalars.push(-(w2 * x_pow));
                points.push(p.x_pts[k]);
                scalars.push(-(w3 * x_pow));
                points.push(p.y_pts[k]);
                scalars.push(-(w4 * x_pow));
                points.push(p.z_pts[k]);
                x_pow *= x;
            }
            let x_pow_m = x_pow;

            // Eq 3 & Eq 5: fold ring member weights into deduplicated slots.
            for (i, &p_i) in evals_cur.iter().enumerate() {
                scalars[p.p_slots[i]] += w2 * p_i;
                scalars[p.v_slots[i]] += w4 * p_i;
            }
            s_g -= w2 * p.z_a + w4 * p.z_b;

            // Eq 4: w3 * (x^m * I - sum_k x^k Y_k - z_a*U) = 0
            scalars.push(w3 * x_pow_m);
            points.push(p.key_image);
            s_u -= w3 * p.z_a;

            // Remaining term of Eq 5: -w4 * x^m * V'
            scalars.push(-(w4 * x_pow_m));
            points.push(p.pseudo_v);
        }

        scalars.push(s_h_mat);
        points.push(gens.h_mat);
        scalars.push(s_g);
        points.push(g);
        scalars.push(s_u);
        points.push(u);
        for (j, &s_g_j) in s_g_mat.iter().enumerate().take(max_m) {
            if s_g_j != Scalar::ZERO {
                scalars.push(s_g_j);
                points.push(gens.g_mat[j]);
            }
        }

        RistrettoPoint::vartime_multiscalar_mul(scalars.iter(), points.iter())
            == RistrettoPoint::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{derive_key_image, generator_for_asset, AssetId, DeterministicRng};

    fn make_ring(
        rng: &mut DeterministicRng,
        n: usize,
        real_idx: usize,
        real_asset: AssetId,
        real_val: u64,
    ) -> (Vec<RingMember>, Scalar, Scalar) {
        let mut ring = Vec::with_capacity(n);
        let mut real_sk = Scalar::ZERO;
        let mut real_blind = Scalar::ZERO;

        for i in 0..n {
            let sk = random_nonzero_scalar(rng);
            let pk = RistrettoPoint::mul_base(&sk).compress().to_bytes();
            let blind = random_nonzero_scalar(rng);
            let commit = if i == real_idx {
                real_sk = sk;
                real_blind = blind;
                ValueCommitment::commit_asset(real_asset, real_val, blind)
            } else {
                ValueCommitment::commit(rng.gen_u32() as u64 + 10, blind)
            };
            ring.push(RingMember {
                output_pubkey: pk,
                value_commit: commit,
            });
        }
        (ring, real_sk, real_blind)
    }

    #[test]
    fn triptych_roundtrip_all_power_of_two_sizes_and_boundary_indices() {
        let mut rng = DeterministicRng::from_seed(20261126);
        let binding = b"triptych-ring-binding-test";
        for m in 1..=6u8 {
            let n = 1usize << m;
            let mut candidate_indices = vec![0usize, n - 1];
            if n > 2 {
                candidate_indices.push(n / 2 + 1);
            }
            for real_idx in candidate_indices {
                let (ring, sk, in_blind) =
                    make_ring(&mut rng, n, real_idx, AssetId::NATIVE_VYLT, 42_000_000_000);
                let pseudo_blind = random_nonzero_scalar(&mut rng);
                let (ki, pseudo_commit, proof) = RingSpendProof::prove(
                    &mut rng,
                    &ring,
                    real_idx,
                    sk,
                    in_blind,
                    pseudo_blind,
                    binding,
                )
                .expect("valid triptych proof must succeed");

                assert_eq!(ki, derive_key_image(sk));
                assert_eq!(
                    pseudo_commit,
                    ValueCommitment::commit(42_000_000_000, pseudo_blind)
                );
                assert!(proof.verify(&ring, &ki, &pseudo_commit, binding));
            }
        }
    }

    #[test]
    fn triptych_preserves_masp_asset_and_rejects_all_tampering() {
        let mut rng = DeterministicRng::from_seed(777);
        let btc = AssetId::derive(b"bridged:btc");
        let n = 64usize;
        let real_idx = 39usize;
        let real_val = 123_456_789u64;
        let (ring, sk, in_blind) = make_ring(&mut rng, n, real_idx, btc, real_val);
        let pseudo_blind = random_nonzero_scalar(&mut rng);
        let binding = b"masp-ring-tx";

        let (ki, pseudo_commit, proof) = RingSpendProof::prove(
            &mut rng,
            &ring,
            real_idx,
            sk,
            in_blind,
            pseudo_blind,
            binding,
        )
        .expect("MASP triptych proof must succeed");
        assert_eq!(
            pseudo_commit,
            ValueCommitment::commit_asset(btc, real_val, pseudo_blind)
        );
        assert!(proof.verify(&ring, &ki, &pseudo_commit, binding));

        // Swapping tx_binding fails.
        assert!(!proof.verify(&ring, &ki, &pseudo_commit, b"wrong-binding"));

        // Re-claiming same value under native VYLT instead of bridged BTC fails.
        let wrong_asset_commit = ValueCommitment::commit(real_val, pseudo_blind);
        assert!(!proof.verify(&ring, &ki, &wrong_asset_commit, binding));

        // Forged key image fails.
        let mut bad_ki = ki;
        bad_ki[0] ^= 0x55;
        assert!(!proof.verify(&ring, &bad_ki, &pseudo_commit, binding));

        // Corrupting ring member or proof elements fails.
        let mut bad_ring = ring.clone();
        bad_ring[12].value_commit.0[3] ^= 1;
        assert!(!proof.verify(&bad_ring, &ki, &pseudo_commit, binding));

        let mut bad_z_a = proof.clone();
        bad_z_a.z_a[0] ^= 1;
        assert!(!bad_z_a.verify(&ring, &ki, &pseudo_commit, binding));

        let mut bad_x = proof.clone();
        bad_x.x_commits[2][1] ^= 1;
        assert!(!bad_x.verify(&ring, &ki, &pseudo_commit, binding));

        let mut bad_f = proof.clone();
        bad_f.f_scalars[0][0] ^= 1;
        assert!(!bad_f.verify(&ring, &ki, &pseudo_commit, binding));

        let mut wrong_m = proof;
        wrong_m.m = 5;
        assert!(!wrong_m.verify(&ring, &ki, &pseudo_commit, binding));

        // Wrong secret fails prover check.
        let wrong_sk = random_nonzero_scalar(&mut rng);
        assert!(RingSpendProof::prove(
            &mut rng,
            &ring,
            real_idx,
            wrong_sk,
            in_blind,
            pseudo_blind,
            binding,
        )
        .is_none());

        // Check pseudo_commit indeed opens only under generator_for_asset(btc).
        let pt = pseudo_commit.to_point().unwrap();
        assert_eq!(
            pt,
            RistrettoPoint::mul_base(&pseudo_blind)
                + Scalar::from(real_val) * generator_for_asset(btc)
        );
    }

    #[test]
    fn triptych_batch_verify_mixed_sizes_and_single_corrupt_rejection() {
        let mut rng = DeterministicRng::from_seed(888);
        let (r1, sk1, b1) = make_ring(&mut rng, 16, 5, AssetId::NATIVE_VYLT, 1_000);
        let pb1 = random_nonzero_scalar(&mut rng);
        let (ki1, pc1, p1) =
            RingSpendProof::prove(&mut rng, &r1, 5, sk1, b1, pb1, b"tx-1").unwrap();

        let (r2, sk2, b2) = make_ring(&mut rng, 64, 61, AssetId::derive(b"usd"), 99_999);
        let pb2 = random_nonzero_scalar(&mut rng);
        let (ki2, pc2, p2) =
            RingSpendProof::prove(&mut rng, &r2, 61, sk2, b2, pb2, b"tx-2").unwrap();

        assert!(RingSpendProof::verify_batch(&[
            (&r1, ki1, pc1, b"tx-1", &p1),
            (&r2, ki2, pc2, b"tx-2", &p2),
        ]));

        let mut corrupt_p2 = p2.clone();
        corrupt_p2.z_b[0] ^= 0x80;
        assert!(!RingSpendProof::verify_batch(&[
            (&r1, ki1, pc1, b"tx-1", &p1),
            (&r2, ki2, pc2, b"tx-2", &corrupt_p2),
        ]));
    }
}
