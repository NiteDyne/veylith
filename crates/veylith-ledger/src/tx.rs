use serde::{Deserialize, Serialize};
use veylith_crypto::poseidon2::GOLDILOCKS_MODULUS;
use veylith_crypto::pq_kem::{HybridKemCiphertext, HybridKemPublicKey};
use veylith_crypto::pq_sig::{MlDsa65PublicKey, MlDsa65Signature};
use veylith_crypto::{
    hash32, is_valid_non_identity_point, AssetId, DomainHasher, EncryptedMemo, ExcessSchnorrProof,
    MerkleProof, OneTimeOutput, RangeProof64, RingSpendProof, RoundTrapdoorSig, SpendAuthProof,
    ValueCommitment, MEMO_PLAINTEXT_LEN,
};
use veylith_prover::{FcmpDigest, NoteV2TransferProof};

use crate::{codec, LedgerError};

/// Shielded MASP output stored in the global accumulator.
///
/// Enforces asset-bound `RangeProof64` commitments, homomorphic multi-asset balance conservation,
/// and optional post-quantum `X25519 + ML-KEM-768` (`pq_kem_ct`) HNDL-resistant encapsulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedOutput {
    pub asset_id: AssetId,
    pub stealth: OneTimeOutput,
    pub value_commit: ValueCommitment,
    pub range_proof: RangeProof64,
    pub memo: EncryptedMemo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_kem_ct: Option<HybridKemCiphertext>,
    pub commitment_hash: [u8; 32],
}

impl ShieldedOutput {
    /// Computes the effective memo digest binding `memo` and optional `pq_kem_ct` under domain separation.
    ///
    /// When `pq_kem_ct` is `None`, returns `memo.digest()` directly (preserving v3 commitments).
    /// When `pq_kem_ct` is `Some(ct)`, hashes `(memo.digest(), ct)` under `veylith.note.memo_pq.v1`
    /// so stripping or mutating `pq_kem_ct` invalidates `commitment_hash` while keeping `ShieldedSpend` 32B.
    pub fn compute_effective_memo_digest(
        memo: &EncryptedMemo,
        pq_kem_ct: Option<&HybridKemCiphertext>,
    ) -> [u8; 32] {
        match pq_kem_ct {
            None => memo.digest(),
            Some(ct) => hash32(
                b"veylith.note.memo_pq.v1",
                &[&memo.digest(), &ct.to_byte_array()],
            ),
        }
    }

    /// Returns this output's effective memo digest (`memo.digest()` or PQ-bound digest).
    pub fn effective_memo_digest(&self) -> [u8; 32] {
        Self::compute_effective_memo_digest(&self.memo, self.pq_kem_ct.as_ref())
    }

    /// Computes the canonical BLAKE3 note commitment from a precomputed effective memo digest.
    pub fn compute_commitment_from_digest(
        asset_id: AssetId,
        stealth: &OneTimeOutput,
        value_commit: &ValueCommitment,
        memo_digest: &[u8; 32],
    ) -> [u8; 32] {
        hash32(
            b"veylith.note.commit.v3",
            &[
                &asset_id.0,
                &stealth.tx_pubkey,
                &stealth.output_pubkey,
                &stealth.output_index.to_le_bytes(),
                &value_commit.0,
                memo_digest,
            ],
        )
    }

    /// Computes the canonical BLAKE3 commitment leaf hash binding asset, stealth keys, value, and memo (classical v3).
    pub fn compute_commitment(
        asset_id: AssetId,
        stealth: &OneTimeOutput,
        value_commit: &ValueCommitment,
        memo: &EncryptedMemo,
    ) -> [u8; 32] {
        Self::compute_commitment_from_digest(asset_id, stealth, value_commit, &memo.digest())
    }

    /// Computes the canonical BLAKE3 commitment leaf hash for this output (including `pq_kem_ct` when present).
    pub fn compute_commitment_for_output(&self) -> [u8; 32] {
        Self::compute_commitment_from_digest(
            self.asset_id,
            &self.stealth,
            &self.value_commit,
            &self.effective_memo_digest(),
        )
    }

    /// Constructs a MASP shielded output for `asset_id` with its canonical commitment hash.
    pub fn new_asset(
        asset_id: AssetId,
        stealth: OneTimeOutput,
        value_commit: ValueCommitment,
        range_proof: RangeProof64,
        memo: EncryptedMemo,
    ) -> Self {
        let commitment_hash = Self::compute_commitment(asset_id, &stealth, &value_commit, &memo);
        Self {
            asset_id,
            stealth,
            value_commit,
            range_proof,
            memo,
            pq_kem_ct: None,
            commitment_hash,
        }
    }

    /// Constructs a hybrid PQ (`X25519 + ML-KEM-768`) MASP shielded output with `pq_kem_ct` bound into `commitment_hash`.
    pub fn new_hybrid_asset(
        asset_id: AssetId,
        stealth: OneTimeOutput,
        value_commit: ValueCommitment,
        range_proof: RangeProof64,
        memo: EncryptedMemo,
        pq_kem_ct: HybridKemCiphertext,
    ) -> Self {
        let eff_memo = Self::compute_effective_memo_digest(&memo, Some(&pq_kem_ct));
        let commitment_hash =
            Self::compute_commitment_from_digest(asset_id, &stealth, &value_commit, &eff_memo);
        Self {
            asset_id,
            stealth,
            value_commit,
            range_proof,
            memo,
            pq_kem_ct: Some(pq_kem_ct),
            commitment_hash,
        }
    }

    /// Constructs a native VYLT shielded output with its canonical commitment hash.
    pub fn new(
        stealth: OneTimeOutput,
        value_commit: ValueCommitment,
        range_proof: RangeProof64,
        memo: EncryptedMemo,
    ) -> Self {
        Self::new_asset(
            AssetId::NATIVE_VYLT,
            stealth,
            value_commit,
            range_proof,
            memo,
        )
    }

    /// Constructs a native VYLT hybrid PQ shielded output with `pq_kem_ct` bound into `commitment_hash`.
    pub fn new_hybrid(
        stealth: OneTimeOutput,
        value_commit: ValueCommitment,
        range_proof: RangeProof64,
        memo: EncryptedMemo,
        pq_kem_ct: HybridKemCiphertext,
    ) -> Self {
        Self::new_hybrid_asset(
            AssetId::NATIVE_VYLT,
            stealth,
            value_commit,
            range_proof,
            memo,
            pq_kem_ct,
        )
    }

    /// Verifies encrypted memo length, non-identity stealth keys, and commitment hash integrity without range verification.
    pub fn verify_integrity_without_range(&self) -> Result<(), LedgerError> {
        if self.memo.ciphertext.len() != MEMO_PLAINTEXT_LEN {
            return Err(LedgerError::InvalidMemo);
        }
        if !is_valid_non_identity_point(&self.stealth.tx_pubkey)
            || !is_valid_non_identity_point(&self.stealth.output_pubkey)
        {
            return Err(LedgerError::InvalidStealthKeys);
        }
        if self.commitment_hash != self.compute_commitment_for_output() {
            return Err(LedgerError::InvalidNoteCommitment);
        }
        Ok(())
    }

    /// Verifies encrypted memo length, non-identity stealth keys, commitment hash integrity, and asset-bound 64-bit range proof.
    pub fn verify_integrity(&self) -> Result<(), LedgerError> {
        self.verify_integrity_without_range()?;
        if !self
            .range_proof
            .verify_asset(self.asset_id, &self.value_commit)
        {
            return Err(LedgerError::InvalidRangeProof);
        }
        Ok(())
    }

    /// Encodes this shielded output into canonical compact binary bytes.
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut w = codec::BinWriter::with_capacity(2_200);
        codec::write_output(&mut w, self);
        w.into_vec()
    }

    /// Decodes a canonical compact binary `ShieldedOutput`.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, LedgerError> {
        let mut r = codec::BinReader::new(bytes);
        let out = codec::read_output(&mut r)?;
        r.finish()?;
        Ok(out)
    }

    /// Decodes a standalone stored `ShieldedOutput`, accepting both pre-PQ-Phase 1 (`32`B tail)
    /// and current PQ-aware binary encodings unambiguously.
    pub fn decode_binary_compat(bytes: &[u8]) -> Result<Self, LedgerError> {
        let mut r = codec::BinReader::new(bytes);
        let out = codec::read_output_compat(&mut r)?;
        r.finish()?;
        Ok(out)
    }
}

/// Authorized spend over an existing shielded MASP output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedSpend {
    pub asset_id: AssetId,
    pub stealth: OneTimeOutput,
    pub value_commit: ValueCommitment,
    pub memo_digest: [u8; 32],
    pub nullifier: [u8; 32],
    pub membership_proof: MerkleProof,
    pub spend_auth: SpendAuthProof,
}

impl ShieldedSpend {
    /// Recomputes the exact note commitment hash bound to this spend's asset, stealth key, value, and memo.
    pub fn commitment_hash(&self) -> [u8; 32] {
        ShieldedOutput::compute_commitment_from_digest(
            self.asset_id,
            &self.stealth,
            &self.value_commit,
            &self.memo_digest,
        )
    }
}

/// On-chain output recorded along with its zero-based accumulator leaf index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedOutput {
    pub leaf_index: usize,
    pub output: ShieldedOutput,
}

/// Confidential validator stake entry locked under VeilStake for an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialStake {
    pub epoch: u64,
    pub epoch_rounds: u64,
    pub burn_commitment: [u8; 32],
    pub epoch_slope_root: [u8; 32],
    pub staked_motes: u64,
    pub slashed: bool,
    #[serde(default)]
    pub retired: bool,
}

/// Hidden-leaf-index MASP spend using a logarithmic 1-of-`2^m` Triptych ring proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingSpend {
    pub ring_indices: Vec<u64>,
    pub nullifier: [u8; 32],
    pub pseudo_commit: ValueCommitment,
    pub proof: RingSpendProof,
}

/// Computes the canonical transaction binding digest signed by `SpendAuthProof` and `ExcessSchnorrProof`.
pub fn compute_tx_binding(
    kind_tag: u8,
    anchor_root: [u8; 32],
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    fee_motes: u64,
    spend_pairs: &[([u8; 32], [u8; 32])],
    output_commitments: &[[u8; 32]],
) -> [u8; 32] {
    let part_count = 7usize
        .saturating_add(spend_pairs.len().saturating_mul(2))
        .saturating_add(output_commitments.len());
    let mut hasher = DomainHasher::new(b"veylith.tx.binding.v1", part_count);
    let kind_arr = [kind_tag];
    hasher.update_part(&kind_arr);
    hasher.update_part(&anchor_root);
    hasher.update_part(&transparent_in_motes.to_le_bytes());
    hasher.update_part(&transparent_out_motes.to_le_bytes());
    hasher.update_part(&fee_motes.to_le_bytes());
    hasher.update_part(&(spend_pairs.len() as u64).to_le_bytes());
    for (cm, nf) in spend_pairs {
        hasher.update_part(cm);
        hasher.update_part(nf);
    }
    hasher.update_part(&(output_commitments.len() as u64).to_le_bytes());
    for cm in output_commitments {
        hasher.update_part(cm);
    }
    hasher.finalize32()
}

/// Computes the canonical transaction binding digest for a hidden-index `VeyTx::RingShielded`
/// from raw `(ring_indices, nullifier, pseudo_commit)` tuples prior to proof generation.
pub fn compute_ring_inputs_binding(
    anchor_root: [u8; 32],
    fee_motes: u64,
    inputs: &[(&[u64], [u8; 32], ValueCommitment)],
    output_commitments: &[[u8; 32]],
) -> [u8; 32] {
    let mut part_count = 5usize.saturating_add(output_commitments.len());
    for (ring_indices, _, _) in inputs {
        part_count = part_count
            .saturating_add(3)
            .saturating_add(ring_indices.len());
    }
    let mut hasher = DomainHasher::new(b"veylith.tx.ring_binding.v1", part_count);
    hasher.update_part(&[3u8]);
    hasher.update_part(&anchor_root);
    hasher.update_part(&fee_motes.to_le_bytes());
    hasher.update_part(&(inputs.len() as u64).to_le_bytes());
    for (ring_indices, nullifier, pseudo_commit) in inputs {
        hasher.update_part(&(ring_indices.len() as u64).to_le_bytes());
        for idx in *ring_indices {
            hasher.update_part(&idx.to_le_bytes());
        }
        hasher.update_part(nullifier);
        hasher.update_part(&pseudo_commit.0);
    }
    hasher.update_part(&(output_commitments.len() as u64).to_le_bytes());
    for cm in output_commitments {
        hasher.update_part(cm);
    }
    hasher.finalize32()
}

/// Computes the canonical transaction binding digest for a hidden-index `VeyTx::RingShielded`.
pub fn compute_ring_tx_binding(
    anchor_root: [u8; 32],
    fee_motes: u64,
    inputs: &[RingSpend],
    output_commitments: &[[u8; 32]],
) -> [u8; 32] {
    let refs: Vec<(&[u64], [u8; 32], ValueCommitment)> = inputs
        .iter()
        .map(|sp| (sp.ring_indices.as_slice(), sp.nullifier, sp.pseudo_commit))
        .collect();
    compute_ring_inputs_binding(anchor_root, fee_motes, &refs, output_commitments)
}

/// Per-address transparent / exchange account state (`vylt_t...`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentAccount {
    pub balance_motes: u64,
    pub nonce: u64,
}

/// Public output targeting a `vylt_t...` transparent / exchange address with optional omnibus deposit tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentOutput {
    pub to_pubkey: [u8; 32],
    pub amount_motes: u64,
    #[serde(default)]
    pub memo_tag: Option<u64>,
}

/// Domain separator for Schnorr signatures authorizing `VeyTx::Transparent` transfers.
pub const TRANSPARENT_TX_SIG_DOMAIN: &[u8] = b"veylith.sig.transparent.v1";
/// Domain separator for Schnorr signatures authorizing `VeyTx::Shield` deposits.
pub const SHIELD_TX_SIG_DOMAIN: &[u8] = b"veylith.sig.shield.v1";

fn feed_transparent_outputs(hasher: &mut DomainHasher, outputs: &[TransparentOutput]) {
    hasher.update_part(&(outputs.len() as u64).to_le_bytes());
    for out in outputs {
        hasher.update_part(&out.to_pubkey);
        hasher.update_part(&out.amount_motes.to_le_bytes());
        match out.memo_tag {
            Some(tag) => {
                hasher.update_part(&[1u8]);
                hasher.update_part(&tag.to_le_bytes());
            }
            None => {
                hasher.update_part(&[0u8]);
                hasher.update_part(&0u64.to_le_bytes());
            }
        }
    }
}

/// Computes the canonical binding digest signed by `VeyTx::Transparent` senders.
pub fn compute_transparent_tx_binding(
    from_pubkey: &[u8; 32],
    nonce: u64,
    outputs: &[TransparentOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 4usize.saturating_add(outputs.len().saturating_mul(4));
    let mut hasher = DomainHasher::new(b"veylith.tx.transparent.v1", part_count);
    hasher.update_part(from_pubkey);
    hasher.update_part(&nonce.to_le_bytes());
    hasher.update_part(&fee_motes.to_le_bytes());
    feed_transparent_outputs(&mut hasher, outputs);
    hasher.finalize32()
}

/// Computes the canonical binding digest for `VeyTx::Unshield` (`z -> t`) from raw
/// `(ring_indices, nullifier, pseudo_commit)` tuples prior to Triptych proof generation.
pub fn compute_unshield_inputs_binding(
    anchor_root: [u8; 32],
    inputs: &[(&[u64], [u8; 32], ValueCommitment)],
    shielded_out_cms: &[[u8; 32]],
    transparent_outputs: &[TransparentOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let mut part_count = 6usize
        .saturating_add(shielded_out_cms.len())
        .saturating_add(transparent_outputs.len().saturating_mul(4));
    for (ring_indices, _, _) in inputs {
        part_count = part_count
            .saturating_add(3)
            .saturating_add(ring_indices.len());
    }
    let mut hasher = DomainHasher::new(b"veylith.tx.unshield.v2", part_count);
    hasher.update_part(&[5u8]);
    hasher.update_part(&anchor_root);
    hasher.update_part(&fee_motes.to_le_bytes());
    hasher.update_part(&(inputs.len() as u64).to_le_bytes());
    for (ring_indices, nullifier, pseudo_commit) in inputs {
        hasher.update_part(&(ring_indices.len() as u64).to_le_bytes());
        for idx in *ring_indices {
            hasher.update_part(&idx.to_le_bytes());
        }
        hasher.update_part(nullifier);
        hasher.update_part(&pseudo_commit.0);
    }
    hasher.update_part(&(shielded_out_cms.len() as u64).to_le_bytes());
    for cm in shielded_out_cms {
        hasher.update_part(cm);
    }
    feed_transparent_outputs(&mut hasher, transparent_outputs);
    hasher.finalize32()
}

/// Computes the canonical binding digest for hidden-index `VeyTx::Unshield` (`z -> t`) spends and excess proofs.
pub fn compute_unshield_tx_binding(
    anchor_root: [u8; 32],
    inputs: &[RingSpend],
    shielded_out_cms: &[[u8; 32]],
    transparent_outputs: &[TransparentOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let refs: Vec<(&[u64], [u8; 32], ValueCommitment)> = inputs
        .iter()
        .map(|sp| (sp.ring_indices.as_slice(), sp.nullifier, sp.pseudo_commit))
        .collect();
    compute_unshield_inputs_binding(
        anchor_root,
        &refs,
        shielded_out_cms,
        transparent_outputs,
        fee_motes,
    )
}

/// Computes the canonical binding digest for `VeyTx::Shield` (`t -> z`) deposits.
pub fn compute_shield_tx_binding(
    anchor_root: [u8; 32],
    from_pubkey: &[u8; 32],
    nonce: u64,
    transparent_in_motes: u64,
    shielded_out_cms: &[[u8; 32]],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 7usize.saturating_add(shielded_out_cms.len());
    let mut hasher = DomainHasher::new(b"veylith.tx.shield.v1", part_count);
    hasher.update_part(&[6u8]);
    hasher.update_part(&anchor_root);
    hasher.update_part(from_pubkey);
    hasher.update_part(&nonce.to_le_bytes());
    hasher.update_part(&transparent_in_motes.to_le_bytes());
    hasher.update_part(&fee_motes.to_le_bytes());
    hasher.update_part(&(shielded_out_cms.len() as u64).to_le_bytes());
    for cm in shielded_out_cms {
        hasher.update_part(cm);
    }
    hasher.finalize32()
}

/// Canonical transaction cryptographic suite version 1 (Ristretto255 + Bulletproofs + Triptych).
pub const TX_CRYPTO_SUITE_V1: u8 = 0x01;
/// Canonical transaction cryptographic suite version 2 (FIPS 204 `ML-DSA-65` + `VeyNote v2` FRI-STARK).
pub const TX_CRYPTO_SUITE_V2_PQ: u8 = 0x02;

/// Returns `true` if `suite` is an active supported transaction cryptographic suite.
pub fn is_supported_tx_suite(suite: u8) -> bool {
    suite == TX_CRYPTO_SUITE_V1 || suite == TX_CRYPTO_SUITE_V2_PQ
}

/// Validates an explicit transaction cryptographic suite identifier.
pub fn validate_tx_suite(suite: u8) -> Result<(), LedgerError> {
    if is_supported_tx_suite(suite) {
        Ok(())
    } else {
        Err(LedgerError::UnsupportedCryptoSuite(suite))
    }
}

/// Post-quantum `VeyNote v2` shielded output stored in the Goldilocks Poseidon2 `FcmpTree`.
///
/// Carries zero elliptic-curve commitments or Bulletproofs: note value range (`< 2^59`) and
/// commitment preimage integrity are proven inside `NoteV2TransferProof`, while `(kem_ct, memo)`
/// deliver the encrypted opening to the recipient under `X25519 + ML-KEM-768`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqShieldedOutput {
    pub note_commitment: FcmpDigest,
    pub kem_ct: HybridKemCiphertext,
    pub memo: EncryptedMemo,
}

impl PqShieldedOutput {
    /// Verifies canonical Goldilocks limbs on `note_commitment` and fixed padded memo length.
    pub fn verify_integrity(&self) -> Result<(), LedgerError> {
        if self
            .note_commitment
            .iter()
            .any(|&v| v >= GOLDILOCKS_MODULUS)
        {
            return Err(LedgerError::InvalidNoteCommitment);
        }
        if self.memo.ciphertext.len() != MEMO_PLAINTEXT_LEN {
            return Err(LedgerError::InvalidMemo);
        }
        Ok(())
    }
}

/// On-chain `VeyNote v2` output recorded along with its zero-based `FcmpTree` leaf index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedPqOutput {
    pub leaf_index: usize,
    pub output: PqShieldedOutput,
}

/// Computes the canonical 32-byte payload signed by `ML-DSA-65` consensus DAG headers (`suite = 2`)
/// and verified by `VeyTx::PqSlash`.
pub fn dag_header_mldsa_sign_payload(epoch: u64, round: u64, digest: &[u8; 32]) -> [u8; 32] {
    hash32(
        b"veylith.dag.header.mldsa.v2",
        &[&epoch.to_le_bytes(), &round.to_le_bytes(), digest],
    )
}

fn feed_fcmp_digest(hasher: &mut DomainHasher, d: &FcmpDigest) {
    let mut buf = [0u8; 32];
    for (i, &limb) in d.iter().enumerate() {
        buf[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    hasher.update_part(&buf);
}

fn feed_pq_outputs(hasher: &mut DomainHasher, outputs: &[PqShieldedOutput]) {
    hasher.update_part(&(outputs.len() as u64).to_le_bytes());
    for out in outputs {
        feed_fcmp_digest(hasher, &out.note_commitment);
        hasher.update_part(&out.kem_ct.to_byte_array());
        hasher.update_part(&out.memo.digest());
    }
}

/// Computes the canonical binding digest signed by `VeyTx::PqTransparent` (`ML-DSA-65`).
pub fn compute_pq_transparent_tx_binding(
    from_account_id: &[u8; 32],
    nonce: u64,
    outputs: &[TransparentOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 4usize.saturating_add(outputs.len().saturating_mul(4));
    let mut hasher = DomainHasher::new(b"veylith.tx.pq_transparent.v2", part_count);
    hasher.update_part(from_account_id);
    hasher.update_part(&nonce.to_le_bytes());
    hasher.update_part(&fee_motes.to_le_bytes());
    feed_transparent_outputs(&mut hasher, outputs);
    hasher.finalize32()
}

/// Computes the canonical binding digest signed by `VeyTx::PqShield` (`ML-DSA-65` + STARK `tx_binding_digest`).
pub fn compute_pq_shield_tx_binding(
    anchor_root: &FcmpDigest,
    from_account_id: &[u8; 32],
    nonce: u64,
    transparent_in_motes: u64,
    outputs: &[PqShieldedOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 7usize.saturating_add(outputs.len().saturating_mul(3));
    let mut hasher = DomainHasher::new(b"veylith.tx.pq_shield.v2", part_count);
    hasher.update_part(&[8u8]);
    feed_fcmp_digest(&mut hasher, anchor_root);
    hasher.update_part(from_account_id);
    hasher.update_part(&nonce.to_le_bytes());
    hasher.update_part(&transparent_in_motes.to_le_bytes());
    hasher.update_part(&fee_motes.to_le_bytes());
    feed_pq_outputs(&mut hasher, outputs);
    hasher.finalize32()
}

/// Computes the canonical binding digest bound into `VeyTx::PqShielded` (`VeyNote v2` STARK).
pub fn compute_pq_shielded_tx_binding(
    anchor_root: &FcmpDigest,
    outputs: &[PqShieldedOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 4usize.saturating_add(outputs.len().saturating_mul(3));
    let mut hasher = DomainHasher::new(b"veylith.tx.pq_shielded.v2", part_count);
    hasher.update_part(&[9u8]);
    feed_fcmp_digest(&mut hasher, anchor_root);
    hasher.update_part(&fee_motes.to_le_bytes());
    feed_pq_outputs(&mut hasher, outputs);
    hasher.finalize32()
}

/// Computes the canonical binding digest bound into `VeyTx::PqUnshield` (`VeyNote v2` STARK).
pub fn compute_pq_unshield_tx_binding(
    anchor_root: &FcmpDigest,
    shielded_change: &[PqShieldedOutput],
    transparent_outputs: &[TransparentOutput],
    fee_motes: u64,
) -> [u8; 32] {
    let part_count = 5usize
        .saturating_add(shielded_change.len().saturating_mul(3))
        .saturating_add(transparent_outputs.len().saturating_mul(4));
    let mut hasher = DomainHasher::new(b"veylith.tx.pq_unshield.v2", part_count);
    hasher.update_part(&[10u8]);
    feed_fcmp_digest(&mut hasher, anchor_root);
    hasher.update_part(&fee_motes.to_le_bytes());
    feed_pq_outputs(&mut hasher, shielded_change);
    feed_transparent_outputs(&mut hasher, transparent_outputs);
    hasher.finalize32()
}

/// Canonical VeyTx variants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VeyTx {
    /// Fully private MASP transfer (supports atomic multi-asset swaps).
    Shielded {
        anchor_root: [u8; 32],
        inputs: Vec<ShieldedSpend>,
        outputs: Vec<ShieldedOutput>,
        fee_motes: u64,
        excess_proof: ExcessSchnorrProof,
    },
    /// Atomic mixed transaction (e.g., transparent OpsGasFloat -> shielded or unshielded exit).
    Mixed {
        anchor_root: [u8; 32],
        transparent_in_motes: u64,
        transparent_out_motes: u64,
        shielded_inputs: Vec<ShieldedSpend>,
        shielded_outputs: Vec<ShieldedOutput>,
        fee_motes: u64,
        excess_proof: ExcessSchnorrProof,
    },
    /// Hidden-leaf-index 1-of-`2^m` Triptych ring MASP transfer hiding spent note identity & asset.
    RingShielded {
        anchor_root: [u8; 32],
        inputs: Vec<RingSpend>,
        outputs: Vec<ShieldedOutput>,
        fee_motes: u64,
        excess_proof: ExcessSchnorrProof,
    },
    /// Accountable blind-slashing tx recovering `nf_burn_secret` from equivocation.
    Slash {
        burn_commitment: [u8; 32],
        digest_a: [u8; 32],
        sig_a: Box<RoundTrapdoorSig>,
        digest_b: [u8; 32],
        sig_b: Box<RoundTrapdoorSig>,
    },
    /// Public / exchange account transfer (`t -> t`, `vylt_t...`) with replay nonce and optional deposit tag.
    Transparent {
        from_pubkey: [u8; 32],
        nonce: u64,
        outputs: Vec<TransparentOutput>,
        fee_motes: u64,
        sig_r: [u8; 32],
        sig_s: [u8; 32],
    },
    /// Withdrawal from shielded MASP notes directly to public / exchange `VYLTP...` accounts (`z -> t`)
    /// using hidden-leaf-index 1-of-`2^m` Triptych ring inputs.
    Unshield {
        anchor_root: [u8; 32],
        inputs: Vec<RingSpend>,
        shielded_change: Vec<ShieldedOutput>,
        transparent_outputs: Vec<TransparentOutput>,
        fee_motes: u64,
        excess_proof: ExcessSchnorrProof,
    },
    /// Deposit from a signed `vylt_t...` transparent account into randomized-blinding shielded notes (`t -> z`).
    Shield {
        anchor_root: [u8; 32],
        from_pubkey: [u8; 32],
        nonce: u64,
        transparent_in_motes: u64,
        outputs: Vec<ShieldedOutput>,
        fee_motes: u64,
        excess_proof: ExcessSchnorrProof,
        sig_r: [u8; 32],
        sig_s: [u8; 32],
    },
    /// Post-quantum FIPS 204 `ML-DSA-65` public / exchange account transfer (`t -> t`, `VYLTP...` suite v2).
    PqTransparent {
        from_pubkey: Box<MlDsa65PublicKey>,
        nonce: u64,
        outputs: Vec<TransparentOutput>,
        fee_motes: u64,
        signature: Box<MlDsa65Signature>,
    },
    /// Post-quantum deposit from an `ML-DSA-65` public account into `VeyNote v2` shielded notes (`t -> z_pq`).
    PqShield {
        anchor_root: FcmpDigest,
        from_pubkey: Box<MlDsa65PublicKey>,
        nonce: u64,
        transparent_in_motes: u64,
        outputs: Vec<PqShieldedOutput>,
        fee_motes: u64,
        proof: Box<NoteV2TransferProof>,
        signature: Box<MlDsa65Signature>,
    },
    /// Pure post-quantum `VeyNote v2` private shielded transfer (`z_pq -> z_pq`, FRI-STARK only).
    PqShielded {
        anchor_root: FcmpDigest,
        outputs: Vec<PqShieldedOutput>,
        fee_motes: u64,
        proof: Box<NoteV2TransferProof>,
    },
    /// Pure post-quantum withdrawal from `VeyNote v2` notes to public `VYLTP...` accounts (`z_pq -> t`).
    PqUnshield {
        anchor_root: FcmpDigest,
        shielded_change: Vec<PqShieldedOutput>,
        transparent_outputs: Vec<TransparentOutput>,
        fee_motes: u64,
        proof: Box<NoteV2TransferProof>,
    },
    /// Direct post-quantum `ML-DSA-65` double-sign equivocation slash proof (`digest_a < digest_b`).
    PqSlash {
        validator_id: [u8; 32],
        pq_pubkey: Box<MlDsa65PublicKey>,
        epoch: u64,
        round: u64,
        digest_a: [u8; 32],
        sig_a: Box<MlDsa65Signature>,
        digest_b: [u8; 32],
        sig_b: Box<MlDsa65Signature>,
    },
    /// Fee-gated on-chain registration of a 1,248-byte `(owner_pk, kem_pubkey)` bundle
    /// enabling compact 66-char suite-v2 `VYLTZ...` PQ shielded addresses.
    RegisterPqAddress {
        from_pubkey: Box<MlDsa65PublicKey>,
        nonce: u64,
        owner_pk: FcmpDigest,
        kem_pubkey: Box<HybridKemPublicKey>,
        fee_motes: u64,
        signature: Box<MlDsa65Signature>,
    },
}

/// Maximum number of on-chain registered 66-char PQ private address bundles (`~80 MiB` bound).
pub const MAX_PQ_ADDRESS_DIRECTORY_ENTRIES: usize = 65_536;
/// Minimum fee (`0.1 VYLT`) required to permanently register a 1,248-byte PQ receive bundle on-chain.
pub const PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES: u64 = 100_000_000;

/// On-chain content-addressed `VeyNote v2` PQ private receive key bundle indexed by 32-byte `address_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqAddressRecord {
    pub index: usize,
    pub address_id: [u8; 32],
    pub owner_pk: FcmpDigest,
    pub kem_pubkey: HybridKemPublicKey,
}

/// Converts a 4-limb Goldilocks `owner_pk` digest into its canonical 32-byte little-endian encoding.
pub fn owner_pk_to_bytes(owner_pk: &FcmpDigest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &limb) in owner_pk.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Validates that `owner_pk` consists of canonical Goldilocks limbs and is non-zero.
pub fn validate_pq_owner_pk(owner_pk: &FcmpDigest) -> Result<(), LedgerError> {
    if owner_pk.iter().any(|&limb| limb >= GOLDILOCKS_MODULUS) || *owner_pk == [0u64; 4] {
        return Err(LedgerError::InvalidPqAddressBundle);
    }
    Ok(())
}

/// Computes the canonical binding digest signed by `VeyTx::RegisterPqAddress`.
pub fn compute_register_pq_address_binding(
    from_id: &[u8; 32],
    nonce: u64,
    owner_pk: &FcmpDigest,
    kem_pubkey: &HybridKemPublicKey,
    fee_motes: u64,
) -> [u8; 32] {
    let owner_bytes = owner_pk_to_bytes(owner_pk);
    let kem_bytes = kem_pubkey.to_byte_array();
    let nonce_le = nonce.to_le_bytes();
    let fee_le = fee_motes.to_le_bytes();
    let mut hasher = DomainHasher::new(b"veylith.tx.register_pq_address.binding.v1", 5);
    hasher.update_part(from_id);
    hasher.update_part(&nonce_le);
    hasher.update_part(&owner_bytes);
    hasher.update_part(&kem_bytes);
    hasher.update_part(&fee_le);
    hasher.finalize32()
}

/// Maximum canonical binary-encoded `VeyTx` length (`1,900 KiB`, strictly below `MAX_P2P_FRAME_BYTES = 2 MiB`
/// so no transaction admitted via RPC can deadlock P2P gossip or consensus sync).
pub const MAX_ENCODED_TX_BYTES: usize = 1_900 * 1024;

impl VeyTx {
    /// Returns the cryptographic suite version byte governing this transaction variant.
    pub fn tx_suite_version(&self) -> u8 {
        match self {
            Self::Shielded { .. }
            | Self::Mixed { .. }
            | Self::RingShielded { .. }
            | Self::Slash { .. }
            | Self::Transparent { .. }
            | Self::Unshield { .. }
            | Self::Shield { .. } => TX_CRYPTO_SUITE_V1,
            Self::PqTransparent { .. }
            | Self::PqShield { .. }
            | Self::PqShielded { .. }
            | Self::PqUnshield { .. }
            | Self::PqSlash { .. }
            | Self::RegisterPqAddress { .. } => TX_CRYPTO_SUITE_V2_PQ,
        }
    }

    /// Validates that this transaction targets a supported cryptographic suite.
    pub fn validate_suite(&self) -> Result<(), LedgerError> {
        validate_tx_suite(self.tx_suite_version())
    }

    /// Returns the canonical transaction binding digest for shielded/mixed/transparent transactions.
    pub fn binding_digest(&self) -> Option<[u8; 32]> {
        match self {
            Self::Shielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                ..
            } => {
                let spend_pairs: Vec<([u8; 32], [u8; 32])> = inputs
                    .iter()
                    .map(|sp| (sp.commitment_hash(), sp.nullifier))
                    .collect();
                let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
                Some(compute_tx_binding(
                    0,
                    *anchor_root,
                    0,
                    0,
                    *fee_motes,
                    &spend_pairs,
                    &out_cms,
                ))
            }
            Self::Mixed {
                anchor_root,
                transparent_in_motes,
                transparent_out_motes,
                shielded_inputs,
                shielded_outputs,
                fee_motes,
                ..
            } => {
                let spend_pairs: Vec<([u8; 32], [u8; 32])> = shielded_inputs
                    .iter()
                    .map(|sp| (sp.commitment_hash(), sp.nullifier))
                    .collect();
                let out_cms: Vec<[u8; 32]> =
                    shielded_outputs.iter().map(|o| o.commitment_hash).collect();
                Some(compute_tx_binding(
                    1,
                    *anchor_root,
                    *transparent_in_motes,
                    *transparent_out_motes,
                    *fee_motes,
                    &spend_pairs,
                    &out_cms,
                ))
            }
            Self::RingShielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                ..
            } => {
                let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
                Some(compute_ring_tx_binding(
                    *anchor_root,
                    *fee_motes,
                    inputs,
                    &out_cms,
                ))
            }
            Self::Slash { .. } => None,
            Self::Transparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => Some(compute_transparent_tx_binding(
                from_pubkey,
                *nonce,
                outputs,
                *fee_motes,
            )),
            Self::Unshield {
                anchor_root,
                inputs,
                shielded_change,
                transparent_outputs,
                fee_motes,
                ..
            } => {
                let out_cms: Vec<[u8; 32]> =
                    shielded_change.iter().map(|o| o.commitment_hash).collect();
                Some(compute_unshield_tx_binding(
                    *anchor_root,
                    inputs,
                    &out_cms,
                    transparent_outputs,
                    *fee_motes,
                ))
            }
            Self::Shield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                ..
            } => {
                let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
                Some(compute_shield_tx_binding(
                    *anchor_root,
                    from_pubkey,
                    *nonce,
                    *transparent_in_motes,
                    &out_cms,
                    *fee_motes,
                ))
            }
            Self::PqTransparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                ..
            } => Some(compute_pq_transparent_tx_binding(
                &from_pubkey.account_id(),
                *nonce,
                outputs,
                *fee_motes,
            )),
            Self::PqShield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                ..
            } => Some(compute_pq_shield_tx_binding(
                anchor_root,
                &from_pubkey.account_id(),
                *nonce,
                *transparent_in_motes,
                outputs,
                *fee_motes,
            )),
            Self::PqShielded {
                anchor_root,
                outputs,
                fee_motes,
                ..
            } => Some(compute_pq_shielded_tx_binding(
                anchor_root,
                outputs,
                *fee_motes,
            )),
            Self::PqUnshield {
                anchor_root,
                shielded_change,
                transparent_outputs,
                fee_motes,
                ..
            } => Some(compute_pq_unshield_tx_binding(
                anchor_root,
                shielded_change,
                transparent_outputs,
                *fee_motes,
            )),
            Self::PqSlash { .. } => None,
            Self::RegisterPqAddress {
                from_pubkey,
                nonce,
                owner_pk,
                kem_pubkey,
                fee_motes,
                ..
            } => Some(compute_register_pq_address_binding(
                &from_pubkey.account_id(),
                *nonce,
                owner_pk,
                kem_pubkey,
                *fee_motes,
            )),
        }
    }

    /// Encodes `self` into the canonical compact binary wire format.
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut w = codec::BinWriter::with_capacity(256);
        codec::write_tx(&mut w, self);
        w.into_vec()
    }

    /// Decodes a canonical compact binary `VeyTx`, rejecting oversized counts or trailing bytes.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, LedgerError> {
        Self::decode_binary_with_policy(bytes, false)
    }

    /// Decodes a canonical compact binary `VeyTx`, rejecting oversized payloads or classical v1
    /// tags (`0..=6`) at byte 0 before any classical body decoding when `pq_only` is true.
    pub fn decode_binary_with_policy(bytes: &[u8], pq_only: bool) -> Result<Self, LedgerError> {
        if bytes.len() > MAX_ENCODED_TX_BYTES {
            return Err(LedgerError::CorruptSnapshot(
                "binary VeyTx exceeds MAX_ENCODED_TX_BYTES",
            ));
        }
        let mut r = codec::BinReader::new(bytes);
        let tx = codec::read_tx_with_policy(&mut r, pq_only)?;
        r.finish()?;
        tx.validate_suite()?;
        Ok(tx)
    }

    /// Encodes `self` with an explicit leading cryptographic suite byte prefix.
    pub fn encode_versioned_binary(&self) -> Vec<u8> {
        let mut w = codec::BinWriter::with_capacity(257);
        w.write_u8(self.tx_suite_version());
        codec::write_tx(&mut w, self);
        w.into_vec()
    }

    /// Decodes a suite-prefixed binary `VeyTx`, rejecting unsupported cryptographic suites.
    pub fn decode_versioned_binary(bytes: &[u8]) -> Result<Self, LedgerError> {
        Self::decode_versioned_binary_with_policy(bytes, false)
    }

    /// Decodes a suite-prefixed binary `VeyTx`, rejecting classical suites at byte 0 when
    /// `pq_only` is true and rejecting mismatched classical tags at byte 1 before body parsing.
    pub fn decode_versioned_binary_with_policy(
        bytes: &[u8],
        pq_only: bool,
    ) -> Result<Self, LedgerError> {
        let mut r = codec::BinReader::new(bytes);
        let suite = r.read_u8()?;
        validate_tx_suite(suite)?;
        if pq_only && suite < TX_CRYPTO_SUITE_V2_PQ {
            return Err(LedgerError::ClassicalSuiteSunset);
        }
        let require_pq = pq_only || suite == TX_CRYPTO_SUITE_V2_PQ;
        let tx = codec::read_tx_with_policy(&mut r, require_pq)?;
        r.finish()?;
        if tx.tx_suite_version() != suite {
            return Err(LedgerError::UnsupportedCryptoSuite(suite));
        }
        Ok(tx)
    }

    /// Encodes a bounded slice of transactions (`[u32::be count][u32::be len || tx_bytes]*`).
    pub fn encode_batch_binary(txs: &[Self]) -> Result<Vec<u8>, LedgerError> {
        let count = u32::try_from(txs.len()).map_err(|_| LedgerError::TxBatchTooLarge)?;
        let mut out = Vec::with_capacity(4 + txs.len().saturating_mul(512));
        out.extend_from_slice(&count.to_be_bytes());
        for tx in txs {
            let encoded = tx.encode_binary();
            let len = u32::try_from(encoded.len()).map_err(|_| LedgerError::TxBatchTooLarge)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }

    /// Decodes a binary batch of up to `max_txs` transactions.
    pub fn decode_batch_binary(bytes: &[u8], max_txs: usize) -> Result<Vec<Self>, LedgerError> {
        Self::decode_batch_binary_with_policy(bytes, max_txs, false)
    }

    /// Decodes a binary batch of up to `max_txs` transactions, rejecting classical v1 tags (`0..=6`)
    /// at byte 0 before parsing any classical body when `pq_only` is true.
    pub fn decode_batch_binary_with_policy(
        bytes: &[u8],
        max_txs: usize,
        pq_only: bool,
    ) -> Result<Vec<Self>, LedgerError> {
        let mut pos = 0usize;
        if bytes.len() < 4 {
            return Err(LedgerError::CorruptSnapshot(
                "truncated binary tx batch header",
            ));
        }
        let count = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        pos += 4;
        if count > max_txs {
            return Err(LedgerError::TxBatchTooLarge);
        }
        // Each batch element carries a 4-byte non-zero length prefix plus at least 1 tx byte.
        if count > (bytes.len() - pos) / 5 {
            return Err(LedgerError::CorruptSnapshot("truncated binary tx batch"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 4 > bytes.len() {
                return Err(LedgerError::CorruptSnapshot(
                    "truncated binary tx length prefix",
                ));
            }
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            pos += 4;
            if len == 0 || pos.checked_add(len).is_none_or(|end| end > bytes.len()) {
                return Err(LedgerError::CorruptSnapshot(
                    "invalid binary tx payload slice",
                ));
            }
            out.push(Self::decode_binary_with_policy(
                &bytes[pos..pos + len],
                pq_only,
            )?);
            pos += len;
        }
        if pos != bytes.len() {
            return Err(LedgerError::CorruptSnapshot(
                "trailing bytes in binary tx batch",
            ));
        }
        Ok(out)
    }

    /// Estimates owned heap plus inline bytes for bounding in-memory transaction caches
    /// without allocating a serialized buffer.
    pub fn approx_heap_bytes(&self) -> usize {
        use std::mem::size_of;
        let base = size_of::<Self>();
        let extra = match self {
            Self::Shielded {
                inputs, outputs, ..
            } => inputs
                .len()
                .saturating_mul(size_of::<ShieldedSpend>().saturating_add(512))
                .saturating_add(
                    outputs
                        .len()
                        .saturating_mul(size_of::<ShieldedOutput>().saturating_add(2_048)),
                ),
            Self::Mixed {
                shielded_inputs,
                shielded_outputs,
                ..
            } => shielded_inputs
                .len()
                .saturating_mul(size_of::<ShieldedSpend>().saturating_add(512))
                .saturating_add(
                    shielded_outputs
                        .len()
                        .saturating_mul(size_of::<ShieldedOutput>().saturating_add(2_048)),
                ),
            Self::RingShielded {
                inputs, outputs, ..
            } => inputs
                .len()
                .saturating_mul(size_of::<RingSpend>().saturating_add(3_072))
                .saturating_add(
                    outputs
                        .len()
                        .saturating_mul(size_of::<ShieldedOutput>().saturating_add(2_048)),
                ),
            Self::Slash { .. } => 2usize.saturating_mul(size_of::<RoundTrapdoorSig>()),
            Self::Transparent { outputs, .. } => {
                outputs.len().saturating_mul(size_of::<TransparentOutput>())
            }
            Self::Unshield {
                inputs,
                shielded_change,
                transparent_outputs,
                ..
            } => inputs
                .len()
                .saturating_mul(size_of::<RingSpend>().saturating_add(3_072))
                .saturating_add(
                    shielded_change
                        .len()
                        .saturating_mul(size_of::<ShieldedOutput>().saturating_add(2_048)),
                )
                .saturating_add(
                    transparent_outputs
                        .len()
                        .saturating_mul(size_of::<TransparentOutput>()),
                ),
            Self::Shield { outputs, .. } => outputs
                .len()
                .saturating_mul(size_of::<ShieldedOutput>().saturating_add(2_048)),
            Self::PqTransparent { outputs, .. } => size_of::<MlDsa65PublicKey>()
                .saturating_add(size_of::<MlDsa65Signature>())
                .saturating_add(outputs.len().saturating_mul(size_of::<TransparentOutput>())),
            Self::PqShield { outputs, proof, .. } => size_of::<MlDsa65PublicKey>()
                .saturating_add(size_of::<MlDsa65Signature>())
                .saturating_add(size_of::<NoteV2TransferProof>())
                .saturating_add(proof.proof_json.len())
                .saturating_add(
                    outputs
                        .len()
                        .saturating_mul(size_of::<PqShieldedOutput>().saturating_add(1_408)),
                ),
            Self::PqShielded { outputs, proof, .. } => size_of::<NoteV2TransferProof>()
                .saturating_add(proof.proof_json.len())
                .saturating_add(
                    outputs
                        .len()
                        .saturating_mul(size_of::<PqShieldedOutput>().saturating_add(1_408)),
                ),
            Self::PqUnshield {
                shielded_change,
                transparent_outputs,
                proof,
                ..
            } => size_of::<NoteV2TransferProof>()
                .saturating_add(proof.proof_json.len())
                .saturating_add(
                    shielded_change
                        .len()
                        .saturating_mul(size_of::<PqShieldedOutput>().saturating_add(1_408)),
                )
                .saturating_add(
                    transparent_outputs
                        .len()
                        .saturating_mul(size_of::<TransparentOutput>()),
                ),
            Self::PqSlash { .. } => size_of::<MlDsa65PublicKey>()
                .saturating_add(2usize.saturating_mul(size_of::<MlDsa65Signature>())),
            Self::RegisterPqAddress { .. } => size_of::<MlDsa65PublicKey>()
                .saturating_add(size_of::<HybridKemPublicKey>())
                .saturating_add(size_of::<MlDsa65Signature>()),
        };
        base.saturating_add(extra)
    }
}
