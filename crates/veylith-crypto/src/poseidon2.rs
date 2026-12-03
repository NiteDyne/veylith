//! Goldilocks field arithmetic (`p = 2^64 - 2^32 + 1`), Poseidon2 algebraic hash
//! permutation (width 12, rate 8), and Poseidon2 Merkle accumulator for FCMP proving.

use std::ops::{Add, Mul, Sub};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::MerkleProof;

/// Prime modulus for the 64-bit Goldilocks field: `p = 2^64 - 2^32 + 1`.
pub const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

const WIDTH: usize = 12;
const RATE: usize = 8;
const EXTERNAL_HALF_ROUNDS: usize = 4;
const INTERNAL_ROUNDS: usize = 22;
const INTERNAL_DIAG: [u64; WIDTH] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Element of the prime field `F_p` where `p = 2^64 - 2^32 + 1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Goldilocks(u64);

impl<'de> Deserialize<'de> for Goldilocks {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = u64::deserialize(deserializer)?;
        if v >= GOLDILOCKS_MODULUS {
            return Err(serde::de::Error::custom(
                "non-canonical Goldilocks field element (>= GOLDILOCKS_MODULUS)",
            ));
        }
        Ok(Self(v))
    }
}

impl Goldilocks {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Reduces `v` modulo `GOLDILOCKS_MODULUS`.
    pub const fn new(v: u64) -> Self {
        Self(v % GOLDILOCKS_MODULUS)
    }

    /// Returns the canonical `u64` representative in `[0, GOLDILOCKS_MODULUS)`.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Field exponentiation `self^exp mod p`.
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc * base;
            }
            base = base * base;
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem, returning `None` for zero.
    pub fn inv(self) -> Option<Self> {
        let reduced = self.0 % GOLDILOCKS_MODULUS;
        if reduced == 0 {
            None
        } else {
            Some(Self(reduced).pow(GOLDILOCKS_MODULUS - 2))
        }
    }

    /// Poseidon2 degree-7 power S-box `x -> x^7`.
    #[inline]
    pub fn sbox(self) -> Self {
        let x2 = self * self;
        let x3 = x2 * self;
        let x4 = x2 * x2;
        x4 * x3
    }
}

impl Add for Goldilocks {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        let sum = u128::from(self.0) + u128::from(rhs.0);
        Self((sum % u128::from(GOLDILOCKS_MODULUS)) as u64)
    }
}

impl Sub for Goldilocks {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        let lhs = self.0 % GOLDILOCKS_MODULUS;
        let rhs = rhs.0 % GOLDILOCKS_MODULUS;
        if lhs >= rhs {
            Self(lhs - rhs)
        } else {
            Self(GOLDILOCKS_MODULUS - (rhs - lhs))
        }
    }
}

impl Mul for Goldilocks {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let prod = u128::from(self.0) * u128::from(rhs.0);
        Self((prod % u128::from(GOLDILOCKS_MODULUS)) as u64)
    }
}

struct RoundConstants {
    external_begin: [[Goldilocks; WIDTH]; EXTERNAL_HALF_ROUNDS],
    internal: [Goldilocks; INTERNAL_ROUNDS],
    external_end: [[Goldilocks; WIDTH]; EXTERNAL_HALF_ROUNDS],
}

static ROUND_CONSTANTS: OnceLock<RoundConstants> = OnceLock::new();

fn compute_round_constants() -> RoundConstants {
    let mut xof = blake3::Hasher::new();
    xof.update(b"veylith.poseidon2.goldilocks.w12.rc.v1");
    let mut reader = xof.finalize_xof();

    let mut next_fe = || -> Goldilocks {
        let mut buf = [0u8; 8];
        loop {
            reader.fill(&mut buf);
            let candidate = u64::from_le_bytes(buf);
            if candidate < GOLDILOCKS_MODULUS {
                return Goldilocks(candidate);
            }
        }
    };

    let mut external_begin = [[Goldilocks::ZERO; WIDTH]; EXTERNAL_HALF_ROUNDS];
    for round in &mut external_begin {
        for slot in round {
            *slot = next_fe();
        }
    }
    let mut internal = [Goldilocks::ZERO; INTERNAL_ROUNDS];
    for slot in &mut internal {
        *slot = next_fe();
    }
    let mut external_end = [[Goldilocks::ZERO; WIDTH]; EXTERNAL_HALF_ROUNDS];
    for round in &mut external_end {
        for slot in round {
            *slot = next_fe();
        }
    }

    RoundConstants {
        external_begin,
        internal,
        external_end,
    }
}

fn round_constants() -> &'static RoundConstants {
    ROUND_CONSTANTS.get_or_init(compute_round_constants)
}

#[inline]
fn mds_4x4(chunk: &mut [Goldilocks; 4]) {
    // Circulant MDS matrix circ(2, 3, 1, 1) from Poseidon2 specification.
    let [x0, x1, x2, x3] = *chunk;
    let two = Goldilocks(2);
    let three = Goldilocks(3);
    chunk[0] = two * x0 + three * x1 + x2 + x3;
    chunk[1] = x0 + two * x1 + three * x2 + x3;
    chunk[2] = x0 + x1 + two * x2 + three * x3;
    chunk[3] = three * x0 + x1 + x2 + two * x3;
}

#[inline]
fn external_mds(state: &mut [Goldilocks; WIDTH]) {
    for block in 0..3 {
        let base = block * 4;
        let mut chunk = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        mds_4x4(&mut chunk);
        state[base..base + 4].copy_from_slice(&chunk);
    }
    for j in 0..4 {
        let col_sum = state[j] + state[j + 4] + state[j + 8];
        state[j] = state[j] + col_sum;
        state[j + 4] = state[j + 4] + col_sum;
        state[j + 8] = state[j + 8] + col_sum;
    }
}

#[inline]
fn internal_mds(state: &mut [Goldilocks; WIDTH]) {
    let mut sum = Goldilocks::ZERO;
    for s in state.iter() {
        sum = sum + *s;
    }
    for (i, s) in state.iter_mut().enumerate() {
        *s = *s * Goldilocks(INTERNAL_DIAG[i]) + sum;
    }
}

/// Applies the width-12 Poseidon2 permutation over Goldilocks in place.
pub fn poseidon2_permute(state: &mut [Goldilocks; WIDTH]) {
    let rc = round_constants();

    external_mds(state);

    for round_rc in &rc.external_begin {
        for i in 0..WIDTH {
            state[i] = (state[i] + round_rc[i]).sbox();
        }
        external_mds(state);
    }

    for &rc_0 in &rc.internal {
        state[0] = (state[0] + rc_0).sbox();
        internal_mds(state);
    }

    for round_rc in &rc.external_end {
        for i in 0..WIDTH {
            state[i] = (state[i] + round_rc[i]).sbox();
        }
        external_mds(state);
    }
}

/// Hashes `inputs` with `domain_tag` using a Poseidon2 sponge, returning 4 Goldilocks elements.
pub fn poseidon2_hash(domain_tag: u64, inputs: &[Goldilocks]) -> [Goldilocks; 4] {
    let mut state = [Goldilocks::ZERO; WIDTH];
    state[RATE] = Goldilocks::new(domain_tag);
    state[RATE + 1] = Goldilocks::new(inputs.len() as u64);

    if inputs.is_empty() {
        poseidon2_permute(&mut state);
    } else {
        for chunk in inputs.chunks(RATE) {
            for (i, &val) in chunk.iter().enumerate() {
                state[i] = state[i] + val;
            }
            poseidon2_permute(&mut state);
        }
    }

    [state[0], state[1], state[2], state[3]]
}

/// Domain-separated 32-byte Poseidon2 digest over arbitrary byte slices.
pub fn poseidon2_hash_bytes(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut stream = Vec::new();
    stream.extend_from_slice(&(domain.len() as u32).to_le_bytes());
    stream.extend_from_slice(domain);
    stream.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        stream.extend_from_slice(&(part.len() as u64).to_le_bytes());
        stream.extend_from_slice(part);
    }
    stream.push(0x01);

    let mut fields = Vec::with_capacity(stream.len().div_ceil(7));
    for chunk in stream.chunks(7) {
        let mut limb = [0u8; 8];
        limb[..chunk.len()].copy_from_slice(chunk);
        fields.push(Goldilocks(u64::from_le_bytes(limb)));
    }

    let digest_fe = poseidon2_hash(0x5645_594C_4954_4832, &fields);
    let mut out = [0u8; 32];
    for (i, fe) in digest_fe.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&fe.0.to_le_bytes());
    }
    out
}

static EMPTY_POSEIDON2_NODE: OnceLock<[u8; 32]> = OnceLock::new();

fn empty_poseidon2_node() -> [u8; 32] {
    *EMPTY_POSEIDON2_NODE.get_or_init(|| poseidon2_hash_bytes(b"veylith.poseidon2.empty.v1", &[]))
}

/// Append-only Poseidon2 binary Merkle accumulator for Plonky3 Curve-Tree FCMP proofs.
///
/// Updates branches incrementally in `O(log N)` per `append`, providing `O(1)` `root()` and
/// `O(log N)` `prove(idx)` with zero full-tree rebuilds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Poseidon2Accumulator {
    levels: Vec<Vec<[u8; 32]>>,
}

/// Hard upper bound on leaves accepted during untrusted `Poseidon2Accumulator` deserialization
/// (`2^20 = 1,048,576` leaves, matching `LedgerState` snapshot ceilings while bounding pre-validation heap use).
const MAX_DESERIALIZED_POSEIDON2_LEAVES: usize = 1_048_576;

impl<'de> Deserialize<'de> for Poseidon2Accumulator {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedLevel<'a> {
            expected_len: Option<usize>,
            prev_level: Option<&'a [[u8; 32]]>,
            empty_node: [u8; 32],
        }
        impl<'de> serde::de::DeserializeSeed<'de> for BoundedLevel<'_> {
            type Value = Vec<[u8; 32]>;
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                struct LevelVisitor<'a> {
                    expected_len: Option<usize>,
                    prev_level: Option<&'a [[u8; 32]]>,
                    empty_node: [u8; 32],
                }
                impl<'de> serde::de::Visitor<'de> for LevelVisitor<'_> {
                    type Value = Vec<[u8; 32]>;
                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        write!(f, "bounded Poseidon2 accumulator level")
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let max_len = self
                            .expected_len
                            .unwrap_or(MAX_DESERIALIZED_POSEIDON2_LEAVES);
                        let cap = self
                            .expected_len
                            .unwrap_or_else(|| seq.size_hint().unwrap_or(0).min(1024));
                        let mut level = Vec::with_capacity(cap);
                        while let Some(node) = seq.next_element::<[u8; 32]>()? {
                            if level.len() >= max_len {
                                return Err(serde::de::Error::custom(
                                    "Poseidon2Accumulator level length exceeds allowed bound",
                                ));
                            }
                            if let Some(prev) = self.prev_level {
                                let p_idx = level.len();
                                let left = prev[p_idx * 2];
                                let right =
                                    prev.get(p_idx * 2 + 1).copied().unwrap_or(self.empty_node);
                                let actual = poseidon2_hash_bytes(
                                    b"veylith.poseidon2.node.v1",
                                    &[&left, &right],
                                );
                                if actual != node {
                                    return Err(serde::de::Error::custom(
                                        "Poseidon2Accumulator parent hash mismatches child nodes",
                                    ));
                                }
                            }
                            level.push(node);
                        }
                        if let Some(expected) = self.expected_len {
                            if level.len() != expected {
                                return Err(serde::de::Error::custom(
                                    "Poseidon2Accumulator level lengths violate binary tree invariants",
                                ));
                            }
                        } else if level.is_empty() {
                            return Err(serde::de::Error::custom(
                                "Poseidon2Accumulator leaf level cannot be empty when levels is non-empty",
                            ));
                        }
                        Ok(level)
                    }
                }
                deserializer.deserialize_seq(LevelVisitor {
                    expected_len: self.expected_len,
                    prev_level: self.prev_level,
                    empty_node: self.empty_node,
                })
            }
        }

        struct BoundedLevels;
        impl<'de> serde::de::DeserializeSeed<'de> for BoundedLevels {
            type Value = Vec<Vec<[u8; 32]>>;
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                struct LevelsVisitor;
                impl<'de> serde::de::Visitor<'de> for LevelsVisitor {
                    type Value = Vec<Vec<[u8; 32]>>;
                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        write!(f, "bounded Poseidon2 accumulator levels")
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let max_depth = usize::BITS as usize;
                        let empty_node = empty_poseidon2_node();
                        let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
                        loop {
                            let (expected_len, prev_len) = match levels.last() {
                                None => (None, None),
                                Some(prev) => (Some(prev.len().div_ceil(2)), Some(prev.len())),
                            };
                            if let Some(prev_n) = prev_len {
                                // Check whether another level follows when the previous level already reached root (len == 1).
                                let next_opt = seq.next_element_seed(BoundedLevel {
                                    expected_len: if prev_n <= 1 { Some(0) } else { expected_len },
                                    prev_level: if prev_n <= 1 {
                                        None
                                    } else {
                                        levels.last().map(Vec::as_slice)
                                    },
                                    empty_node,
                                })?;
                                let Some(lvl) = next_opt else {
                                    break;
                                };
                                if prev_n <= 1 {
                                    return Err(serde::de::Error::custom(
                                        "Poseidon2Accumulator level lengths violate binary tree invariants",
                                    ));
                                }
                                if levels.len() >= max_depth {
                                    return Err(serde::de::Error::custom(
                                        "Poseidon2Accumulator depth exceeds maximum binary tree height",
                                    ));
                                }
                                levels.push(lvl);
                            } else {
                                let next_opt = seq.next_element_seed(BoundedLevel {
                                    expected_len: None,
                                    prev_level: None,
                                    empty_node,
                                })?;
                                let Some(lvl) = next_opt else {
                                    break;
                                };
                                levels.push(lvl);
                            }
                        }
                        if !levels.is_empty() && levels.last().map_or(0, Vec::len) != 1 {
                            return Err(serde::de::Error::custom(
                                "Poseidon2Accumulator root level must contain exactly 1 node",
                            ));
                        }
                        Ok(levels)
                    }
                }
                deserializer.deserialize_seq(LevelsVisitor)
            }
        }

        struct AccVisitor;
        impl<'de> serde::de::Visitor<'de> for AccVisitor {
            type Value = Poseidon2Accumulator;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "struct Poseidon2Accumulator")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut levels: Option<Vec<Vec<[u8; 32]>>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "levels" {
                        if levels.is_some() {
                            return Err(serde::de::Error::duplicate_field("levels"));
                        }
                        levels = Some(map.next_value_seed(BoundedLevels)?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                let levels = levels.ok_or_else(|| serde::de::Error::missing_field("levels"))?;
                Ok(Poseidon2Accumulator { levels })
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let levels = seq
                    .next_element_seed(BoundedLevels)?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                Ok(Poseidon2Accumulator { levels })
            }
        }
        deserializer.deserialize_struct("Poseidon2Accumulator", &["levels"], AccVisitor)
    }
}

impl Poseidon2Accumulator {
    /// Appends a note commitment and returns its zero-based leaf index.
    pub fn append(&mut self, commitment: [u8; 32]) -> usize {
        let leaf = poseidon2_hash_bytes(b"veylith.poseidon2.leaf.v1", &[&commitment]);
        if self.levels.is_empty() {
            self.levels.push(vec![leaf]);
            return 0;
        }
        let leaf_index = self.levels[0].len();
        self.levels[0].push(leaf);

        let mut depth = 0usize;
        let mut idx = leaf_index;
        while self.levels[depth].len() > 1 {
            let left_idx = idx & !1;
            let left = self.levels[depth][left_idx];
            let right = self.levels[depth]
                .get(left_idx + 1)
                .copied()
                .unwrap_or_else(empty_poseidon2_node);
            let parent = poseidon2_hash_bytes(b"veylith.poseidon2.node.v1", &[&left, &right]);
            let parent_idx = left_idx >> 1;
            if depth + 1 == self.levels.len() {
                self.levels.push(vec![parent]);
            } else if parent_idx < self.levels[depth + 1].len() {
                self.levels[depth + 1][parent_idx] = parent;
            } else {
                self.levels[depth + 1].push(parent);
            }
            idx = parent_idx;
            depth += 1;
        }
        leaf_index
    }

    /// Returns the number of committed notes.
    pub fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Returns true if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the current Poseidon2 Merkle root in `O(1)`.
    pub fn root(&self) -> [u8; 32] {
        self.levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or([0u8; 32])
    }

    /// Generates an inclusion proof for `leaf_index` in `O(log N)`.
    pub fn prove(&self, leaf_index: usize) -> Option<MerkleProof> {
        if leaf_index >= self.len() {
            return None;
        }
        let depth_count = self.levels.len().saturating_sub(1);
        let mut siblings = Vec::with_capacity(depth_count);
        let mut idx = leaf_index;
        for level in &self.levels[..depth_count] {
            let is_right = (idx & 1) == 1;
            let sib_idx = if is_right { idx - 1 } else { idx + 1 };
            let sib = level
                .get(sib_idx)
                .copied()
                .unwrap_or_else(empty_poseidon2_node);
            siblings.push((sib, is_right));
            idx >>= 1;
        }
        Some(MerkleProof {
            leaf_index,
            siblings,
        })
    }

    /// Verifies a Poseidon2 Merkle inclusion proof against `expected_root`.
    pub fn verify(expected_root: [u8; 32], commitment: [u8; 32], proof: &MerkleProof) -> bool {
        if proof.siblings.len() >= usize::BITS as usize {
            return false;
        }
        if (proof.leaf_index >> proof.siblings.len()) != 0 {
            return false;
        }
        let mut cur = poseidon2_hash_bytes(b"veylith.poseidon2.leaf.v1", &[&commitment]);
        for (depth, (sib, is_right)) in proof.siblings.iter().enumerate() {
            let expected_right = ((proof.leaf_index >> depth) & 1) == 1;
            if *is_right != expected_right {
                return false;
            }
            cur = if *is_right {
                poseidon2_hash_bytes(b"veylith.poseidon2.node.v1", &[sib, &cur])
            } else {
                poseidon2_hash_bytes(b"veylith.poseidon2.node.v1", &[&cur, sib])
            };
        }
        cur == expected_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goldilocks_unreduced_sub_and_inv_never_panic() {
        let unreduced = Goldilocks(u64::MAX);
        let reduced = Goldilocks::new(u64::MAX);
        assert_eq!(unreduced - Goldilocks::ZERO, reduced);
        assert_eq!(Goldilocks::ZERO - unreduced, Goldilocks::ZERO - reduced);
        assert_eq!(Goldilocks(GOLDILOCKS_MODULUS).inv(), None);
        let inv = unreduced.inv().expect("non-zero inverse");
        assert_eq!(reduced * inv, Goldilocks::ONE);
    }

    #[test]
    fn poseidon2_accumulator_deserialize_rejects_trailing_singleton_and_forged_parent() {
        use serde::de::value::{Error as DeError, SeqDeserializer};
        use serde::de::{Deserialize, MapAccess};

        struct LevelsMap(Option<Vec<Vec<[u8; 32]>>>);
        impl<'de> MapAccess<'de> for LevelsMap {
            type Error = DeError;
            fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, Self::Error> {
                if self.0.is_some() {
                    seed.deserialize(serde::de::value::StrDeserializer::new("levels"))
                        .map(Some)
                } else {
                    Ok(None)
                }
            }
            fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, Self::Error> {
                let lvls = self.0.take().unwrap();
                let seq = SeqDeserializer::new(lvls.into_iter().map(|lvl| {
                    SeqDeserializer::new(
                        lvl.into_iter().map(|b| SeqDeserializer::new(b.into_iter())),
                    )
                }));
                seed.deserialize(seq)
            }
        }
        struct AccDe(Vec<Vec<[u8; 32]>>);
        impl<'de> serde::Deserializer<'de> for AccDe {
            type Error = DeError;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                visitor.visit_map(LevelsMap(Some(self.0)))
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
                option unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
            }
        }

        let mut acc = Poseidon2Accumulator::default();
        acc.append([0x11; 32]);
        let leaf0 = acc.levels[0][0];
        let bogus_parent = poseidon2_hash_bytes(
            b"veylith.poseidon2.node.v1",
            &[&leaf0, &empty_poseidon2_node()],
        );
        assert!(
            Poseidon2Accumulator::deserialize(AccDe(vec![vec![leaf0], vec![bogus_parent]]))
                .is_err()
        );

        acc.append([0x22; 32]);
        assert!(Poseidon2Accumulator::deserialize(AccDe(acc.levels.clone())).is_ok());
        let mut forged = acc.levels.clone();
        forged[1][0][0] ^= 0xFF;
        assert!(Poseidon2Accumulator::deserialize(AccDe(forged)).is_err());

        // Empty-level flood must fail on the very first empty level during streaming deserialization.
        let empty_flood: Vec<Vec<[u8; 32]>> = (0..128).map(|_| Vec::new()).collect();
        assert!(Poseidon2Accumulator::deserialize(AccDe(empty_flood)).is_err());
    }
}
