//! Cryptographic primitives for Veylith.
//!
//! Implements:
//! - Goldilocks (`2^64 - 2^32 + 1`) Poseidon2 algebraic sponge and Merkle accumulator
//! - Cofactor-free Ristretto255 DKSAP-v2 stealth addresses
//! - Multi-Asset Shielded Pool (`AssetId`) Pedersen commitments with 672-byte Bulletproof range proofs (`bulletproof`)
//! - Ristretto255 ECVRF (`vrf`) & order-independent `EpochBeacon` derivation
//! - Authenticated encrypted note memos under DKSAP-v2 shared secrets
//! - Scoped payment disclosure proofs (DLEQ + Pedersen opening, zero view-key leakage)
//! - Chaum-Pedersen DLEQ spend authorization & verifiable key-image nullifiers
//! - Append-only BLAKE3 Merkle accumulator with strict path-index/depth verification
//! - VeilStake 2-of-2 one-time equivocation trapdoor bound to epoch slope Merkle commitments

pub mod address;
pub mod bulletproof;
pub mod onion;
pub mod poseidon2;
pub mod pq_kem;
pub mod pq_sig;
pub mod triptych;
pub mod vrf;

mod commitment;
mod merkle;
mod stealth;
#[cfg(test)]
mod tests;
mod transparent;
mod trapdoor;

pub use address::*;
pub use bulletproof::RangeProof64;
pub use commitment::*;
pub use merkle::*;
pub use pq_kem::*;
pub use pq_sig::*;
pub use stealth::*;
pub use transparent::*;
pub use trapdoor::*;
pub use triptych::{RingBatchItem, RingMember, RingSpendProof};

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::{CryptoRng, CryptoRngCore, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a hexadecimal string (accepting an optional `0x` or `0X` prefix).
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = raw.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Decodes an exact 32-byte hexadecimal string.
pub fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex(s)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Deterministic CSPRNG strictly for reproducible simulations and tests.
///
/// Never use this for production key generation.
#[derive(Clone, Debug)]
pub struct DeterministicRng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicRng {
    /// Creates a deterministic RNG stream from a 64-bit simulation seed.
    pub fn from_seed(seed: u64) -> Self {
        Self {
            seed: hash32(b"veylith.sim.seed.v1", &[&seed.to_le_bytes()]),
            counter: 0,
        }
    }

    /// Generates a deterministic `u32` without requiring callers to import `rand_core::RngCore`.
    pub fn gen_u32(&mut self) -> u32 {
        self.next_u32()
    }
}

impl RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"veylith.sim.rng.v1");
        hasher.update(&self.seed);
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        hasher.finalize_xof().fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicRng {}

/// Domain-separated hash returning 64 wide bytes for uniform curve/scalar derivation.
pub fn hash_wide(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = DomainHasher::new(domain, parts.len());
    for part in parts {
        hasher.update_part(part);
    }
    hasher.finalize_wide()
}

/// Zero-allocation streaming equivalent of `hash_wide` / `hash32` / `hash_to_scalar`.
///
/// Produces byte-for-byte identical BLAKE3 output when fed the declared `part_count` slices.
#[derive(Clone, Debug)]
pub struct DomainHasher {
    hasher: blake3::Hasher,
}

impl DomainHasher {
    /// Initializes a domain-separated BLAKE3 hasher expecting `part_count` length-prefixed parts.
    pub fn new(domain: &[u8], part_count: usize) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(&(part_count as u64).to_le_bytes());
        Self { hasher }
    }

    /// Feeds the next length-prefixed byte slice into the transcript.
    pub fn update_part(&mut self, part: &[u8]) {
        self.hasher.update(&(part.len() as u64).to_le_bytes());
        self.hasher.update(part);
    }

    /// Finalizes the 64-byte XOF digest.
    pub fn finalize_wide(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.hasher.finalize_xof().fill(&mut out);
        out
    }

    /// Finalizes the 32-byte digest.
    pub fn finalize32(self) -> [u8; 32] {
        let wide = self.finalize_wide();
        let mut out = [0u8; 32];
        out.copy_from_slice(&wide[..32]);
        out
    }

    /// Finalizes XOF output directly into `out` (zero intermediate stack buffer).
    pub fn finalize_into(self, out: &mut [u8]) {
        self.hasher.finalize_xof().fill(out);
    }

    /// Finalizes into a uniformly reduced Ristretto255 scalar.
    pub fn finalize_scalar(self) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&self.finalize_wide())
    }
}

/// Domain-separated 32-byte digest.
pub fn hash32(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let wide = hash_wide(domain, parts);
    let mut out = [0u8; 32];
    out.copy_from_slice(&wide[..32]);
    out
}

/// Derives a scalar uniformly from domain-separated byte slices.
pub fn hash_to_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&hash_wide(domain, parts))
}

/// Samples a uniform Ristretto255 scalar using a CSPRNG.
pub fn random_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let scalar = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    scalar
}

/// Samples a uniform non-zero Ristretto255 scalar using a CSPRNG.
pub fn random_nonzero_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
    loop {
        let s = random_scalar(rng);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

/// Derives a hedged non-zero Schnorr/DLEQ nonce from `(secret, context, rng)` so weak or reused
/// RNG state cannot repeat nonces across distinct messages and recover `secret`.
pub(crate) fn hedged_nonzero_scalar(
    rng: &mut impl CryptoRngCore,
    domain: &[u8],
    secret: &Scalar,
    context: &[&[u8]],
) -> Zeroizing<Scalar> {
    let secret_bytes = Zeroizing::new(secret.to_bytes());
    let mut rand_bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *rand_bytes);
    let mut ctr = 0u32;
    loop {
        let ctr_le = ctr.to_le_bytes();
        let mut hasher = DomainHasher::new(domain, context.len() + 3);
        hasher.update_part(secret_bytes.as_slice());
        hasher.update_part(rand_bytes.as_slice());
        hasher.update_part(&ctr_le);
        for part in context {
            hasher.update_part(part);
        }
        let s = hasher.finalize_scalar();
        if s != Scalar::ZERO {
            return Zeroizing::new(s);
        }
        ctr = ctr.wrapping_add(1);
    }
}

pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub(crate) fn decompress_non_identity(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    let pt = CompressedRistretto(*bytes).decompress()?;
    if pt == RistrettoPoint::default() {
        None
    } else {
        Some(pt)
    }
}

/// Returns true iff `bytes` decodes to a canonical non-identity Ristretto255 point.
pub fn is_valid_non_identity_point(bytes: &[u8; 32]) -> bool {
    decompress_non_identity(bytes).is_some()
}
