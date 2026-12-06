//! Append-only BLAKE3 binary Merkle accumulator over committed note hashes.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::hash32;

static EMPTY_MERKLE_NODE: OnceLock<[u8; 32]> = OnceLock::new();

fn empty_merkle_node() -> [u8; 32] {
    *EMPTY_MERKLE_NODE.get_or_init(|| hash32(b"veylith.merkle.empty.v1", &[]))
}

/// Maximum binary Merkle path depth supported by `MerkleProof` (`2^63` leaves).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 63;

fn deserialize_bounded_siblings<'de, D>(deserializer: D) -> Result<Vec<([u8; 32], bool)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedSiblingsVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedSiblingsVisitor {
        type Value = Vec<([u8; 32], bool)>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_MERKLE_PROOF_DEPTH} Merkle proof siblings")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_MERKLE_PROOF_DEPTH);
            let mut out = Vec::with_capacity(cap);
            while let Some(elem) = seq.next_element::<([u8; 32], bool)>()? {
                if out.len() >= MAX_MERKLE_PROOF_DEPTH {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(elem);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedSiblingsVisitor)
}

/// Cryptographic Merkle proof for membership in the global note accumulator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    #[serde(deserialize_with = "deserialize_bounded_siblings")]
    pub siblings: Vec<([u8; 32], bool)>,
}

/// Append-only BLAKE3 binary Merkle accumulator over committed note hashes.
///
/// Maintains all intermediate levels incrementally so `append` runs in `O(log N)`,
/// `root()` runs in `O(1)`, and `prove(idx)` runs in `O(log N)` with zero tree rebuilds.
#[derive(Clone, Debug, Default)]
pub struct MerkleAccumulator {
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleAccumulator {
    /// Appends a note commitment and returns its zero-based leaf index.
    pub fn append(&mut self, commitment: [u8; 32]) -> usize {
        let leaf = hash32(b"veylith.merkle.leaf.v1", &[&commitment]);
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
                .unwrap_or_else(empty_merkle_node);
            let parent = hash32(b"veylith.merkle.node.v1", &[&left, &right]);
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

    /// Returns the current accumulator root in `O(1)`.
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
                .unwrap_or_else(empty_merkle_node);
            siblings.push((sib, is_right));
            idx >>= 1;
        }
        Some(MerkleProof {
            leaf_index,
            siblings,
        })
    }

    /// Reconstructs the implied Merkle root from an already-hashed `leaf_hash` and `proof`,
    /// enforcing that every `is_right` bit matches `proof.leaf_index`.
    pub(crate) fn reconstruct_root_from_leaf(
        leaf_hash: [u8; 32],
        proof: &MerkleProof,
    ) -> Option<[u8; 32]> {
        if proof.siblings.len() >= usize::BITS as usize {
            return None;
        }
        if (proof.leaf_index >> proof.siblings.len()) != 0 {
            return None;
        }
        let mut cur = leaf_hash;
        for (depth, (sib, is_right)) in proof.siblings.iter().enumerate() {
            let expected_right = ((proof.leaf_index >> depth) & 1) == 1;
            if *is_right != expected_right {
                return None;
            }
            cur = if *is_right {
                hash32(b"veylith.merkle.node.v1", &[sib, &cur])
            } else {
                hash32(b"veylith.merkle.node.v1", &[&cur, sib])
            };
        }
        Some(cur)
    }

    /// Verifies an inclusion proof against `expected_root` for `commitment`,
    /// enforcing that every `is_right` bit matches `proof.leaf_index`.
    pub fn verify(expected_root: [u8; 32], commitment: [u8; 32], proof: &MerkleProof) -> bool {
        let leaf = hash32(b"veylith.merkle.leaf.v1", &[&commitment]);
        Self::reconstruct_root_from_leaf(leaf, proof)
            .map(|root| root == expected_root)
            .unwrap_or(false)
    }

    /// Reconstructs the implied Merkle root for an uncompressed `commitment` leaf and `proof`.
    pub fn reconstruct_root(commitment: [u8; 32], proof: &MerkleProof) -> Option<[u8; 32]> {
        let leaf = hash32(b"veylith.merkle.leaf.v1", &[&commitment]);
        Self::reconstruct_root_from_leaf(leaf, proof)
    }

    /// Verifies an inclusion proof against `expected_root` with an exact required tree depth.
    pub fn verify_with_depth(
        expected_root: [u8; 32],
        commitment: [u8; 32],
        proof: &MerkleProof,
        expected_depth: usize,
    ) -> bool {
        proof.siblings.len() == expected_depth && Self::verify(expected_root, commitment, proof)
    }
}
