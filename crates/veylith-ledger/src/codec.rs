//! Bounded canonical binary encoding helpers reused across `veylith-ledger`, `veylith-consensus`, and `veylith-net`.

use crate::*;
use veylith_crypto::poseidon2::GOLDILOCKS_MODULUS;
use veylith_crypto::pq_kem::{
    HybridKemCiphertext, HybridKemPublicKey, HYBRID_KEM_CIPHERTEXT_LEN, HYBRID_KEM_PUBLIC_KEY_LEN,
};
use veylith_crypto::pq_sig::{
    MlDsa65PublicKey, MlDsa65Signature, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
};
use veylith_crypto::{
    AssetId, EncryptedMemo, ExcessSchnorrProof, MerkleProof, OneTimeOutput, RangeProof64,
    RingSpendProof, RoundTrapdoorSig, SpendAuthProof, ValueCommitment,
};
use veylith_prover::{
    FcmpDigest, NoteV2PublicInputs, NoteV2TransferProof, MAX_NOTE_V2_OUTPUTS, MAX_NOTE_V2_SPENDS,
    MAX_PROOF_JSON_BYTES,
};
const MAX_BINARY_MEMO_BYTES: usize = 4096;
const MAX_MERKLE_PROOF_DEPTH: usize = 63;

/// Sequential length-bounded binary encoder.
#[derive(Clone, Debug, Default)]
pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_var_u64(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                break;
            }
            self.buf.push(byte | 0x80);
        }
    }

    pub fn write_bytes32(&mut self, bytes: &[u8; 32]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounds-checked binary decoder rejecting truncated frames and trailing bytes.
#[derive(Clone, Copy, Debug)]
pub struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(crate) fn bounded_cap(&self, count: usize, min_elem_bytes: usize) -> usize {
        count.min(self.remaining() / min_elem_bytes.max(1))
    }

    pub fn read_u8(&mut self) -> Result<u8, LedgerError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or(LedgerError::CorruptSnapshot("unexpected EOF reading u8"))?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_bool(&mut self) -> Result<bool, LedgerError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LedgerError::CorruptSnapshot(
                "invalid boolean tag in binary frame",
            )),
        }
    }

    pub fn read_u32(&mut self) -> Result<u32, LedgerError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(LedgerError::CorruptSnapshot("unexpected EOF reading u32"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, LedgerError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 8)
            .ok_or(LedgerError::CorruptSnapshot("unexpected EOF reading u64"))?;
        self.pos += 8;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub fn read_var_u64(&mut self) -> Result<u64, LedgerError> {
        let mut out = 0u64;
        for shift in (0u32..70).step_by(7) {
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return Err(LedgerError::CorruptSnapshot("varint overflows u64"));
            }
            if shift > 0 && b == 0 {
                return Err(LedgerError::CorruptSnapshot(
                    "non-canonical varint encoding",
                ));
            }
            out |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
        }
        Err(LedgerError::CorruptSnapshot("unterminated varint"))
    }

    pub fn read_bytes32(&mut self) -> Result<[u8; 32], LedgerError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 32)
            .ok_or(LedgerError::CorruptSnapshot(
                "unexpected EOF reading 32B array",
            ))?;
        self.pos += 32;
        let mut out = [0u8; 32];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_len(&mut self, max: usize) -> Result<usize, LedgerError> {
        let len = self.read_u32()? as usize;
        if len > max {
            return Err(LedgerError::TxBatchTooLarge);
        }
        Ok(len)
    }

    pub fn read_bytes(&mut self, max: usize) -> Result<Vec<u8>, LedgerError> {
        let len = self.read_len(max)?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(LedgerError::CorruptSnapshot("byte slice length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(LedgerError::CorruptSnapshot(
                "unexpected EOF reading byte slice",
            ))?;
        self.pos = end;
        Ok(slice.to_vec())
    }

    pub fn finish(&self) -> Result<(), LedgerError> {
        if self.pos != self.bytes.len() {
            return Err(LedgerError::CorruptSnapshot(
                "trailing bytes after binary frame",
            ));
        }
        Ok(())
    }
}

pub fn write_one_time_output(w: &mut BinWriter, out: &OneTimeOutput) {
    w.write_bytes32(&out.tx_pubkey);
    w.write_bytes32(&out.output_pubkey);
    w.write_u32(out.output_index);
}

pub fn read_one_time_output(r: &mut BinReader<'_>) -> Result<OneTimeOutput, LedgerError> {
    Ok(OneTimeOutput {
        tx_pubkey: r.read_bytes32()?,
        output_pubkey: r.read_bytes32()?,
        output_index: r.read_u32()?,
    })
}

pub fn write_merkle_proof(w: &mut BinWriter, proof: &MerkleProof) {
    w.write_u64(proof.leaf_index as u64);
    w.write_u32(proof.siblings.len() as u32);
    for (sib, is_right) in &proof.siblings {
        w.write_bytes32(sib);
        w.write_bool(*is_right);
    }
}

pub fn read_merkle_proof(r: &mut BinReader<'_>) -> Result<MerkleProof, LedgerError> {
    let leaf_raw = r.read_u64()?;
    let leaf_index = usize::try_from(leaf_raw)
        .map_err(|_| LedgerError::CorruptSnapshot("merkle leaf_index overflows usize"))?;
    let depth = r.read_len(MAX_MERKLE_PROOF_DEPTH)?;
    let mut siblings = Vec::with_capacity(depth);
    for _ in 0..depth {
        let sib = r.read_bytes32()?;
        let is_right = r.read_bool()?;
        siblings.push((sib, is_right));
    }
    Ok(MerkleProof {
        leaf_index,
        siblings,
    })
}

pub fn write_round_sig(w: &mut BinWriter, sig: &RoundTrapdoorSig) {
    w.write_u64(sig.epoch);
    w.write_u64(sig.round);
    w.write_bytes32(&sig.slope_commitment);
    write_merkle_proof(w, &sig.slope_proof);
    w.write_bytes32(&sig.challenge);
    w.write_bytes32(&sig.response);
}

pub fn read_round_sig(r: &mut BinReader<'_>) -> Result<RoundTrapdoorSig, LedgerError> {
    Ok(RoundTrapdoorSig {
        epoch: r.read_u64()?,
        round: r.read_u64()?,
        slope_commitment: r.read_bytes32()?,
        slope_proof: read_merkle_proof(r)?,
        challenge: r.read_bytes32()?,
        response: r.read_bytes32()?,
    })
}

pub fn write_output(w: &mut BinWriter, out: &ShieldedOutput) {
    w.write_bytes32(&out.asset_id.0);
    write_one_time_output(w, &out.stealth);
    w.write_bytes32(&out.value_commit.0);
    let rp = &out.range_proof;
    w.write_bytes32(&rp.a_commit);
    w.write_bytes32(&rp.s_commit);
    w.write_bytes32(&rp.t1_commit);
    w.write_bytes32(&rp.t2_commit);
    w.write_bytes32(&rp.tau_x);
    w.write_bytes32(&rp.mu);
    w.write_bytes32(&rp.t_hat);
    for pt in &rp.l_vec {
        w.write_bytes32(pt);
    }
    for pt in &rp.r_vec {
        w.write_bytes32(pt);
    }
    w.write_bytes32(&rp.a_final);
    w.write_bytes32(&rp.b_final);
    w.write_bytes(&out.memo.ciphertext);
    w.write_bytes32(&out.memo.tag);
    match &out.pq_kem_ct {
        None => w.write_bool(false),
        Some(ct) => {
            w.write_bool(true);
            let raw = ct.to_byte_array();
            w.write_bytes(&raw);
        }
    }
    w.write_bytes32(&out.commitment_hash);
}

pub fn read_output(r: &mut BinReader<'_>) -> Result<ShieldedOutput, LedgerError> {
    let asset_id = AssetId(r.read_bytes32()?);
    let stealth = read_one_time_output(r)?;
    let value_commit = ValueCommitment(r.read_bytes32()?);
    let a_commit = r.read_bytes32()?;
    let s_commit = r.read_bytes32()?;
    let t1_commit = r.read_bytes32()?;
    let t2_commit = r.read_bytes32()?;
    let tau_x = r.read_bytes32()?;
    let mu = r.read_bytes32()?;
    let t_hat = r.read_bytes32()?;
    let mut l_vec = [[0u8; 32]; veylith_crypto::bulletproof::LOG_BITS];
    for slot in &mut l_vec {
        *slot = r.read_bytes32()?;
    }
    let mut r_vec = [[0u8; 32]; veylith_crypto::bulletproof::LOG_BITS];
    for slot in &mut r_vec {
        *slot = r.read_bytes32()?;
    }
    let a_final = r.read_bytes32()?;
    let b_final = r.read_bytes32()?;
    let ciphertext = r.read_bytes(MAX_BINARY_MEMO_BYTES)?;
    let tag = r.read_bytes32()?;
    let has_pq_kem = r.read_bool()?;
    let pq_kem_ct = if has_pq_kem {
        let ct_bytes = r.read_bytes(HYBRID_KEM_CIPHERTEXT_LEN)?;
        let ct = HybridKemCiphertext::from_bytes(&ct_bytes)
            .map_err(|_| LedgerError::CorruptSnapshot("invalid hybrid PQ KEM ciphertext"))?;
        Some(ct)
    } else {
        None
    };
    let commitment_hash = r.read_bytes32()?;
    Ok(ShieldedOutput {
        asset_id,
        stealth,
        value_commit,
        range_proof: RangeProof64 {
            a_commit,
            s_commit,
            t1_commit,
            t2_commit,
            tau_x,
            mu,
            t_hat,
            l_vec,
            r_vec,
            a_final,
            b_final,
        },
        memo: EncryptedMemo { ciphertext, tag },
        pq_kem_ct,
        commitment_hash,
    })
}

/// Decodes a standalone `ShieldedOutput` record supporting both pre-PQ-Phase 1 (`32`-byte tail)
/// and PQ-aware (`33`-byte classical or `1,157`-byte hybrid) storage layouts unambiguously.
pub fn read_output_compat(r: &mut BinReader<'_>) -> Result<ShieldedOutput, LedgerError> {
    let asset_id = AssetId(r.read_bytes32()?);
    let stealth = read_one_time_output(r)?;
    let value_commit = ValueCommitment(r.read_bytes32()?);
    let a_commit = r.read_bytes32()?;
    let s_commit = r.read_bytes32()?;
    let t1_commit = r.read_bytes32()?;
    let t2_commit = r.read_bytes32()?;
    let tau_x = r.read_bytes32()?;
    let mu = r.read_bytes32()?;
    let t_hat = r.read_bytes32()?;
    let mut l_vec = [[0u8; 32]; veylith_crypto::bulletproof::LOG_BITS];
    for slot in &mut l_vec {
        *slot = r.read_bytes32()?;
    }
    let mut r_vec = [[0u8; 32]; veylith_crypto::bulletproof::LOG_BITS];
    for slot in &mut r_vec {
        *slot = r.read_bytes32()?;
    }
    let a_final = r.read_bytes32()?;
    let b_final = r.read_bytes32()?;
    let ciphertext = r.read_bytes(MAX_BINARY_MEMO_BYTES)?;
    let tag = r.read_bytes32()?;
    const LEGACY_TAIL_LEN: usize = 32;
    const CLASSICAL_V2_TAIL_LEN: usize = 1 + 32;
    const HYBRID_V2_TAIL_LEN: usize = 1 + 4 + HYBRID_KEM_CIPHERTEXT_LEN + 32;
    let pq_kem_ct = match r.remaining() {
        LEGACY_TAIL_LEN => None,
        CLASSICAL_V2_TAIL_LEN => {
            if r.read_bool()? {
                return Err(LedgerError::CorruptSnapshot(
                    "unexpected PQ KEM flag in classical output record",
                ));
            }
            None
        }
        HYBRID_V2_TAIL_LEN => {
            if !r.read_bool()? {
                return Err(LedgerError::CorruptSnapshot(
                    "missing PQ KEM flag in hybrid output record",
                ));
            }
            let ct_bytes = r.read_bytes(HYBRID_KEM_CIPHERTEXT_LEN)?;
            let ct = HybridKemCiphertext::from_bytes(&ct_bytes)
                .map_err(|_| LedgerError::CorruptSnapshot("invalid hybrid PQ KEM ciphertext"))?;
            Some(ct)
        }
        _ => {
            return Err(LedgerError::CorruptSnapshot(
                "unexpected shielded output binary tail length",
            ));
        }
    };
    let commitment_hash = r.read_bytes32()?;
    Ok(ShieldedOutput {
        asset_id,
        stealth,
        value_commit,
        range_proof: RangeProof64 {
            a_commit,
            s_commit,
            t1_commit,
            t2_commit,
            tau_x,
            mu,
            t_hat,
            l_vec,
            r_vec,
            a_final,
            b_final,
        },
        memo: EncryptedMemo { ciphertext, tag },
        pq_kem_ct,
        commitment_hash,
    })
}

fn write_spend(w: &mut BinWriter, sp: &ShieldedSpend) {
    w.write_bytes32(&sp.asset_id.0);
    write_one_time_output(w, &sp.stealth);
    w.write_bytes32(&sp.value_commit.0);
    w.write_bytes32(&sp.memo_digest);
    w.write_bytes32(&sp.nullifier);
    write_merkle_proof(w, &sp.membership_proof);
    w.write_bytes32(&sp.spend_auth.challenge);
    w.write_bytes32(&sp.spend_auth.response);
}

fn read_spend(r: &mut BinReader<'_>) -> Result<ShieldedSpend, LedgerError> {
    Ok(ShieldedSpend {
        asset_id: AssetId(r.read_bytes32()?),
        stealth: read_one_time_output(r)?,
        value_commit: ValueCommitment(r.read_bytes32()?),
        memo_digest: r.read_bytes32()?,
        nullifier: r.read_bytes32()?,
        membership_proof: read_merkle_proof(r)?,
        spend_auth: SpendAuthProof {
            challenge: r.read_bytes32()?,
            response: r.read_bytes32()?,
        },
    })
}

fn write_ring_spend(w: &mut BinWriter, sp: &RingSpend) {
    w.write_u32(sp.ring_indices.len() as u32);
    for idx in &sp.ring_indices {
        w.write_var_u64(*idx);
    }
    w.write_bytes32(&sp.nullifier);
    w.write_bytes32(&sp.pseudo_commit.0);
    w.write_u8(sp.proof.m);
    w.write_bytes32(&sp.proof.a_commit);
    w.write_bytes32(&sp.proof.b_commit);
    w.write_bytes32(&sp.proof.c_commit);
    w.write_bytes32(&sp.proof.d_commit);
    for c in &sp.proof.x_commits {
        w.write_bytes32(c);
    }
    for c in &sp.proof.y_commits {
        w.write_bytes32(c);
    }
    for c in &sp.proof.z_commits {
        w.write_bytes32(c);
    }
    for s in &sp.proof.f_scalars {
        w.write_bytes32(s);
    }
    w.write_bytes32(&sp.proof.z1);
    w.write_bytes32(&sp.proof.z2);
    w.write_bytes32(&sp.proof.z_a);
    w.write_bytes32(&sp.proof.z_b);
}

fn read_ring_spend(r: &mut BinReader<'_>) -> Result<RingSpend, LedgerError> {
    let ring_len = r.read_len(MAX_RING_SIZE)?;
    if ring_len < MIN_RING_SIZE || !ring_len.is_power_of_two() {
        return Err(LedgerError::InvalidMembershipProof);
    }
    let mut ring_indices = Vec::with_capacity(ring_len);
    for _ in 0..ring_len {
        ring_indices.push(r.read_var_u64()?);
    }
    let nullifier = r.read_bytes32()?;
    let pseudo_commit = ValueCommitment(r.read_bytes32()?);
    let m = r.read_u8()?;
    let expected_m = ring_len.trailing_zeros() as usize;
    if usize::from(m) != expected_m {
        return Err(LedgerError::InvalidMembershipProof);
    }
    let a_commit = r.read_bytes32()?;
    let b_commit = r.read_bytes32()?;
    let c_commit = r.read_bytes32()?;
    let d_commit = r.read_bytes32()?;

    let mut x_commits = Vec::with_capacity(expected_m);
    for _ in 0..expected_m {
        x_commits.push(r.read_bytes32()?);
    }
    let mut y_commits = Vec::with_capacity(expected_m);
    for _ in 0..expected_m {
        y_commits.push(r.read_bytes32()?);
    }
    let mut z_commits = Vec::with_capacity(expected_m);
    for _ in 0..expected_m {
        z_commits.push(r.read_bytes32()?);
    }
    let mut f_scalars = Vec::with_capacity(expected_m);
    for _ in 0..expected_m {
        f_scalars.push(r.read_bytes32()?);
    }
    let z1 = r.read_bytes32()?;
    let z2 = r.read_bytes32()?;
    let z_a = r.read_bytes32()?;
    let z_b = r.read_bytes32()?;

    Ok(RingSpend {
        ring_indices,
        nullifier,
        pseudo_commit,
        proof: RingSpendProof {
            m,
            a_commit,
            b_commit,
            c_commit,
            d_commit,
            x_commits,
            y_commits,
            z_commits,
            f_scalars,
            z1,
            z2,
            z_a,
            z_b,
        },
    })
}

fn write_transparent_output(w: &mut BinWriter, out: &TransparentOutput) {
    w.write_bytes32(&out.to_pubkey);
    w.write_u64(out.amount_motes);
    match out.memo_tag {
        Some(tag) => {
            w.write_u8(1);
            w.write_u64(tag);
        }
        None => w.write_u8(0),
    }
}

fn read_transparent_output(r: &mut BinReader<'_>) -> Result<TransparentOutput, LedgerError> {
    let to_pubkey = r.read_bytes32()?;
    let amount_motes = r.read_u64()?;
    let memo_tag = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u64()?),
        _ => {
            return Err(LedgerError::CorruptSnapshot(
                "invalid transparent memo_tag presence flag",
            ));
        }
    };
    Ok(TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    })
}

pub fn write_tx(w: &mut BinWriter, tx: &VeyTx) {
    match tx {
        VeyTx::Shielded {
            anchor_root,
            inputs,
            outputs,
            fee_motes,
            excess_proof,
        } => {
            w.write_u8(0);
            w.write_bytes32(anchor_root);
            w.write_u32(inputs.len() as u32);
            for sp in inputs {
                write_spend(w, sp);
            }
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(&excess_proof.r_point);
            w.write_bytes32(&excess_proof.s_scalar);
        }
        VeyTx::Mixed {
            anchor_root,
            transparent_in_motes,
            transparent_out_motes,
            shielded_inputs,
            shielded_outputs,
            fee_motes,
            excess_proof,
        } => {
            w.write_u8(1);
            w.write_bytes32(anchor_root);
            w.write_u64(*transparent_in_motes);
            w.write_u64(*transparent_out_motes);
            w.write_u32(shielded_inputs.len() as u32);
            for sp in shielded_inputs {
                write_spend(w, sp);
            }
            w.write_u32(shielded_outputs.len() as u32);
            for out in shielded_outputs {
                write_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(&excess_proof.r_point);
            w.write_bytes32(&excess_proof.s_scalar);
        }
        VeyTx::Slash {
            burn_commitment,
            digest_a,
            sig_a,
            digest_b,
            sig_b,
        } => {
            w.write_u8(2);
            w.write_bytes32(burn_commitment);
            w.write_bytes32(digest_a);
            write_round_sig(w, sig_a);
            w.write_bytes32(digest_b);
            write_round_sig(w, sig_b);
        }
        VeyTx::RingShielded {
            anchor_root,
            inputs,
            outputs,
            fee_motes,
            excess_proof,
        } => {
            w.write_u8(3);
            w.write_bytes32(anchor_root);
            w.write_u32(inputs.len() as u32);
            for sp in inputs {
                write_ring_spend(w, sp);
            }
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(&excess_proof.r_point);
            w.write_bytes32(&excess_proof.s_scalar);
        }
        VeyTx::Transparent {
            from_pubkey,
            nonce,
            outputs,
            fee_motes,
            sig_r,
            sig_s,
        } => {
            w.write_u8(4);
            w.write_bytes32(from_pubkey);
            w.write_u64(*nonce);
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_transparent_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(sig_r);
            w.write_bytes32(sig_s);
        }
        VeyTx::Unshield {
            anchor_root,
            inputs,
            shielded_change,
            transparent_outputs,
            fee_motes,
            excess_proof,
        } => {
            w.write_u8(5);
            w.write_bytes32(anchor_root);
            w.write_u32(inputs.len() as u32);
            for sp in inputs {
                write_ring_spend(w, sp);
            }
            w.write_u32(shielded_change.len() as u32);
            for out in shielded_change {
                write_output(w, out);
            }
            w.write_u32(transparent_outputs.len() as u32);
            for out in transparent_outputs {
                write_transparent_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(&excess_proof.r_point);
            w.write_bytes32(&excess_proof.s_scalar);
        }
        VeyTx::Shield {
            anchor_root,
            from_pubkey,
            nonce,
            transparent_in_motes,
            outputs,
            fee_motes,
            excess_proof,
            sig_r,
            sig_s,
        } => {
            w.write_u8(6);
            w.write_bytes32(anchor_root);
            w.write_bytes32(from_pubkey);
            w.write_u64(*nonce);
            w.write_u64(*transparent_in_motes);
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes32(&excess_proof.r_point);
            w.write_bytes32(&excess_proof.s_scalar);
            w.write_bytes32(sig_r);
            w.write_bytes32(sig_s);
        }
        VeyTx::PqTransparent {
            from_pubkey,
            nonce,
            outputs,
            fee_motes,
            signature,
        } => {
            w.write_u8(7);
            w.write_bytes(from_pubkey.as_bytes());
            w.write_u64(*nonce);
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_transparent_output(w, out);
            }
            w.write_u64(*fee_motes);
            w.write_bytes(signature.as_bytes());
        }
        VeyTx::PqShield {
            anchor_root,
            from_pubkey,
            nonce,
            transparent_in_motes,
            outputs,
            fee_motes,
            proof,
            signature,
        } => {
            w.write_u8(8);
            write_fcmp_digest(w, anchor_root);
            w.write_bytes(from_pubkey.as_bytes());
            w.write_u64(*nonce);
            w.write_u64(*transparent_in_motes);
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_pq_output(w, out);
            }
            w.write_u64(*fee_motes);
            write_note_v2_proof(w, proof);
            w.write_bytes(signature.as_bytes());
        }
        VeyTx::PqShielded {
            anchor_root,
            outputs,
            fee_motes,
            proof,
        } => {
            w.write_u8(9);
            write_fcmp_digest(w, anchor_root);
            w.write_u32(outputs.len() as u32);
            for out in outputs {
                write_pq_output(w, out);
            }
            w.write_u64(*fee_motes);
            write_note_v2_proof(w, proof);
        }
        VeyTx::PqUnshield {
            anchor_root,
            shielded_change,
            transparent_outputs,
            fee_motes,
            proof,
        } => {
            w.write_u8(10);
            write_fcmp_digest(w, anchor_root);
            w.write_u32(shielded_change.len() as u32);
            for out in shielded_change {
                write_pq_output(w, out);
            }
            w.write_u32(transparent_outputs.len() as u32);
            for out in transparent_outputs {
                write_transparent_output(w, out);
            }
            w.write_u64(*fee_motes);
            write_note_v2_proof(w, proof);
        }
        VeyTx::PqSlash {
            validator_id,
            pq_pubkey,
            epoch,
            round,
            digest_a,
            sig_a,
            digest_b,
            sig_b,
        } => {
            w.write_u8(11);
            w.write_bytes32(validator_id);
            w.write_bytes(pq_pubkey.as_bytes());
            w.write_u64(*epoch);
            w.write_u64(*round);
            w.write_bytes32(digest_a);
            w.write_bytes(sig_a.as_bytes());
            w.write_bytes32(digest_b);
            w.write_bytes(sig_b.as_bytes());
        }
        VeyTx::RegisterPqAddress {
            from_pubkey,
            nonce,
            owner_pk,
            kem_pubkey,
            fee_motes,
            signature,
        } => {
            w.write_u8(12);
            w.write_bytes(from_pubkey.as_bytes());
            w.write_u64(*nonce);
            write_fcmp_digest(w, owner_pk);
            w.write_bytes(&kem_pubkey.to_byte_array());
            w.write_u64(*fee_motes);
            w.write_bytes(signature.as_bytes());
        }
    }
}

pub fn write_pq_address_record(w: &mut BinWriter, rec: &PqAddressRecord) {
    w.write_bytes32(&rec.address_id);
    write_fcmp_digest(w, &rec.owner_pk);
    w.write_bytes(&rec.kem_pubkey.to_byte_array());
}

pub fn read_pq_address_record(
    r: &mut BinReader<'_>,
    index: usize,
) -> Result<PqAddressRecord, LedgerError> {
    let address_id = r.read_bytes32()?;
    let owner_pk = read_fcmp_digest(r)?;
    let kem_raw = r.read_bytes(HYBRID_KEM_PUBLIC_KEY_LEN)?;
    let kem_pubkey = HybridKemPublicKey::from_bytes(&kem_raw)
        .map_err(|_| LedgerError::CorruptSnapshot("invalid hybrid KEM pubkey in directory"))?;
    Ok(PqAddressRecord {
        index,
        address_id,
        owner_pk,
        kem_pubkey,
    })
}

pub fn write_fcmp_digest(w: &mut BinWriter, d: &FcmpDigest) {
    for &limb in d {
        w.write_u64(limb);
    }
}

pub fn read_fcmp_digest(r: &mut BinReader<'_>) -> Result<FcmpDigest, LedgerError> {
    let mut out = [0u64; 4];
    for limb in &mut out {
        let v = r.read_u64()?;
        if v >= GOLDILOCKS_MODULUS {
            return Err(LedgerError::CorruptSnapshot(
                "non-canonical Goldilocks limb in FcmpDigest",
            ));
        }
        *limb = v;
    }
    Ok(out)
}

pub fn write_pq_output(w: &mut BinWriter, out: &PqShieldedOutput) {
    write_fcmp_digest(w, &out.note_commitment);
    let ct_raw = out.kem_ct.to_byte_array();
    w.write_bytes(&ct_raw);
    w.write_bytes(&out.memo.ciphertext);
    w.write_bytes32(&out.memo.tag);
}

pub fn read_pq_output(r: &mut BinReader<'_>) -> Result<PqShieldedOutput, LedgerError> {
    let note_commitment = read_fcmp_digest(r)?;
    let ct_bytes = r.read_bytes(HYBRID_KEM_CIPHERTEXT_LEN)?;
    let kem_ct = HybridKemCiphertext::from_bytes(&ct_bytes)
        .map_err(|_| LedgerError::CorruptSnapshot("invalid PQ shielded output KEM ciphertext"))?;
    let ciphertext = r.read_bytes(MAX_BINARY_MEMO_BYTES)?;
    let tag = r.read_bytes32()?;
    Ok(PqShieldedOutput {
        note_commitment,
        kem_ct,
        memo: EncryptedMemo { ciphertext, tag },
    })
}

fn write_note_v2_proof(w: &mut BinWriter, proof: &NoteV2TransferProof) {
    let pi = &proof.public_inputs;
    write_fcmp_digest(w, &pi.fcmp_root);
    write_fcmp_digest(w, &pi.init_nf_digest);
    write_fcmp_digest(w, &pi.final_nf_digest);
    write_fcmp_digest(w, &pi.init_out_digest);
    write_fcmp_digest(w, &pi.final_out_digest);
    w.write_u64(pi.transparent_in_motes);
    w.write_u64(pi.transparent_out_motes);
    w.write_u64(pi.fee_motes);
    w.write_u64(pi.spend_count);
    w.write_u64(pi.output_count);
    write_fcmp_digest(w, &pi.tx_binding_digest);
    w.write_u32(pi.trace_rows as u32);
    w.write_u32(proof.nullifiers.len() as u32);
    for nf in &proof.nullifiers {
        write_fcmp_digest(w, nf);
    }
    w.write_u32(proof.output_commitments.len() as u32);
    for cm in &proof.output_commitments {
        write_fcmp_digest(w, cm);
    }
    w.write_bytes(&proof.proof_json);
}

fn read_note_v2_proof(r: &mut BinReader<'_>) -> Result<NoteV2TransferProof, LedgerError> {
    let fcmp_root = read_fcmp_digest(r)?;
    let init_nf_digest = read_fcmp_digest(r)?;
    let final_nf_digest = read_fcmp_digest(r)?;
    let init_out_digest = read_fcmp_digest(r)?;
    let final_out_digest = read_fcmp_digest(r)?;
    let transparent_in_motes = r.read_u64()?;
    let transparent_out_motes = r.read_u64()?;
    let fee_motes = r.read_u64()?;
    let spend_count = r.read_u64()?;
    let output_count = r.read_u64()?;
    let tx_binding_digest = read_fcmp_digest(r)?;
    let trace_rows = r.read_u32()? as usize;
    let nf_len = r.read_len(MAX_NOTE_V2_SPENDS)?;
    let mut nullifiers = Vec::with_capacity(nf_len);
    for _ in 0..nf_len {
        nullifiers.push(read_fcmp_digest(r)?);
    }
    let out_len = r.read_len(MAX_NOTE_V2_OUTPUTS)?;
    let mut output_commitments = Vec::with_capacity(out_len);
    for _ in 0..out_len {
        output_commitments.push(read_fcmp_digest(r)?);
    }
    let proof_json = r.read_bytes(MAX_PROOF_JSON_BYTES)?;
    Ok(NoteV2TransferProof {
        public_inputs: NoteV2PublicInputs {
            fcmp_root,
            init_nf_digest,
            final_nf_digest,
            init_out_digest,
            final_out_digest,
            transparent_in_motes,
            transparent_out_motes,
            fee_motes,
            spend_count,
            output_count,
            tx_binding_digest,
            trace_rows,
        },
        nullifiers,
        output_commitments,
        proof_json,
    })
}

fn read_mldsa_pk(r: &mut BinReader<'_>) -> Result<MlDsa65PublicKey, LedgerError> {
    let bytes = r.read_bytes(MLDSA65_PUBLIC_KEY_LEN)?;
    MlDsa65PublicKey::from_bytes(&bytes)
        .map_err(|_| LedgerError::CorruptSnapshot("invalid ML-DSA-65 public key"))
}

fn read_mldsa_sig(r: &mut BinReader<'_>) -> Result<MlDsa65Signature, LedgerError> {
    let bytes = r.read_bytes(MLDSA65_SIGNATURE_LEN)?;
    MlDsa65Signature::from_bytes(&bytes)
        .map_err(|_| LedgerError::CorruptSnapshot("invalid ML-DSA-65 signature"))
}

pub fn read_tx(r: &mut BinReader<'_>) -> Result<VeyTx, LedgerError> {
    read_tx_with_policy(r, false)
}

/// Decodes one canonical binary `VeyTx`, rejecting classical v1 variant tags (`0..=6`)
/// at byte 0 before parsing any classical fields when `pq_only` is true.
pub fn read_tx_with_policy(r: &mut BinReader<'_>, pq_only: bool) -> Result<VeyTx, LedgerError> {
    let tag = r.read_u8()?;
    if pq_only && tag < 7 {
        return Err(LedgerError::ClassicalSuiteSunset);
    }
    match tag {
        0 => {
            let anchor_root = r.read_bytes32()?;
            let in_len = r.read_len(MAX_TX_INPUTS)?;
            let mut inputs = Vec::with_capacity(r.bounded_cap(in_len, 160));
            for _ in 0..in_len {
                inputs.push(read_spend(r)?);
            }
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 800));
            for _ in 0..out_len {
                outputs.push(read_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let r_point = r.read_bytes32()?;
            let s_scalar = r.read_bytes32()?;
            Ok(VeyTx::Shielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                excess_proof: ExcessSchnorrProof { r_point, s_scalar },
            })
        }
        1 => {
            let anchor_root = r.read_bytes32()?;
            let transparent_in_motes = r.read_u64()?;
            let transparent_out_motes = r.read_u64()?;
            let in_len = r.read_len(MAX_TX_INPUTS)?;
            let mut shielded_inputs = Vec::with_capacity(r.bounded_cap(in_len, 160));
            for _ in 0..in_len {
                shielded_inputs.push(read_spend(r)?);
            }
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut shielded_outputs = Vec::with_capacity(r.bounded_cap(out_len, 800));
            for _ in 0..out_len {
                shielded_outputs.push(read_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let r_point = r.read_bytes32()?;
            let s_scalar = r.read_bytes32()?;
            Ok(VeyTx::Mixed {
                anchor_root,
                transparent_in_motes,
                transparent_out_motes,
                shielded_inputs,
                shielded_outputs,
                fee_motes,
                excess_proof: ExcessSchnorrProof { r_point, s_scalar },
            })
        }
        2 => Ok(VeyTx::Slash {
            burn_commitment: r.read_bytes32()?,
            digest_a: r.read_bytes32()?,
            sig_a: Box::new(read_round_sig(r)?),
            digest_b: r.read_bytes32()?,
            sig_b: Box::new(read_round_sig(r)?),
        }),
        3 => {
            let anchor_root = r.read_bytes32()?;
            let in_len = r.read_len(MAX_TX_INPUTS)?;
            let mut inputs = Vec::with_capacity(r.bounded_cap(in_len, 512));
            for _ in 0..in_len {
                inputs.push(read_ring_spend(r)?);
            }
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 800));
            for _ in 0..out_len {
                outputs.push(read_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let r_point = r.read_bytes32()?;
            let s_scalar = r.read_bytes32()?;
            Ok(VeyTx::RingShielded {
                anchor_root,
                inputs,
                outputs,
                fee_motes,
                excess_proof: ExcessSchnorrProof { r_point, s_scalar },
            })
        }
        4 => {
            let from_pubkey = r.read_bytes32()?;
            let nonce = r.read_u64()?;
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 41));
            for _ in 0..out_len {
                outputs.push(read_transparent_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let sig_r = r.read_bytes32()?;
            let sig_s = r.read_bytes32()?;
            Ok(VeyTx::Transparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                sig_r,
                sig_s,
            })
        }
        5 => {
            let anchor_root = r.read_bytes32()?;
            let in_len = r.read_len(MAX_TX_INPUTS)?;
            let mut inputs = Vec::with_capacity(r.bounded_cap(in_len, 512));
            for _ in 0..in_len {
                inputs.push(read_ring_spend(r)?);
            }
            let chg_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut shielded_change = Vec::with_capacity(r.bounded_cap(chg_len, 800));
            for _ in 0..chg_len {
                shielded_change.push(read_output(r)?);
            }
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut transparent_outputs = Vec::with_capacity(r.bounded_cap(out_len, 41));
            for _ in 0..out_len {
                transparent_outputs.push(read_transparent_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let r_point = r.read_bytes32()?;
            let s_scalar = r.read_bytes32()?;
            Ok(VeyTx::Unshield {
                anchor_root,
                inputs,
                shielded_change,
                transparent_outputs,
                fee_motes,
                excess_proof: ExcessSchnorrProof { r_point, s_scalar },
            })
        }
        6 => {
            let anchor_root = r.read_bytes32()?;
            let from_pubkey = r.read_bytes32()?;
            let nonce = r.read_u64()?;
            let transparent_in_motes = r.read_u64()?;
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 800));
            for _ in 0..out_len {
                outputs.push(read_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let r_point = r.read_bytes32()?;
            let s_scalar = r.read_bytes32()?;
            let sig_r = r.read_bytes32()?;
            let sig_s = r.read_bytes32()?;
            Ok(VeyTx::Shield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                excess_proof: ExcessSchnorrProof { r_point, s_scalar },
                sig_r,
                sig_s,
            })
        }
        7 => {
            let from_pubkey = Box::new(read_mldsa_pk(r)?);
            let nonce = r.read_u64()?;
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 41));
            for _ in 0..out_len {
                outputs.push(read_transparent_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let signature = Box::new(read_mldsa_sig(r)?);
            Ok(VeyTx::PqTransparent {
                from_pubkey,
                nonce,
                outputs,
                fee_motes,
                signature,
            })
        }
        8 => {
            let anchor_root = read_fcmp_digest(r)?;
            let from_pubkey = Box::new(read_mldsa_pk(r)?);
            let nonce = r.read_u64()?;
            let transparent_in_motes = r.read_u64()?;
            let out_len = r.read_len(MAX_NOTE_V2_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 1_200));
            for _ in 0..out_len {
                outputs.push(read_pq_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let proof = Box::new(read_note_v2_proof(r)?);
            let signature = Box::new(read_mldsa_sig(r)?);
            Ok(VeyTx::PqShield {
                anchor_root,
                from_pubkey,
                nonce,
                transparent_in_motes,
                outputs,
                fee_motes,
                proof,
                signature,
            })
        }
        9 => {
            let anchor_root = read_fcmp_digest(r)?;
            let out_len = r.read_len(MAX_NOTE_V2_OUTPUTS)?;
            let mut outputs = Vec::with_capacity(r.bounded_cap(out_len, 1_200));
            for _ in 0..out_len {
                outputs.push(read_pq_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let proof = Box::new(read_note_v2_proof(r)?);
            Ok(VeyTx::PqShielded {
                anchor_root,
                outputs,
                fee_motes,
                proof,
            })
        }
        10 => {
            let anchor_root = read_fcmp_digest(r)?;
            let chg_len = r.read_len(MAX_NOTE_V2_OUTPUTS)?;
            let mut shielded_change = Vec::with_capacity(r.bounded_cap(chg_len, 1_200));
            for _ in 0..chg_len {
                shielded_change.push(read_pq_output(r)?);
            }
            let out_len = r.read_len(MAX_TX_OUTPUTS)?;
            let mut transparent_outputs = Vec::with_capacity(r.bounded_cap(out_len, 41));
            for _ in 0..out_len {
                transparent_outputs.push(read_transparent_output(r)?);
            }
            let fee_motes = r.read_u64()?;
            let proof = Box::new(read_note_v2_proof(r)?);
            Ok(VeyTx::PqUnshield {
                anchor_root,
                shielded_change,
                transparent_outputs,
                fee_motes,
                proof,
            })
        }
        11 => {
            let validator_id = r.read_bytes32()?;
            let pq_pubkey = Box::new(read_mldsa_pk(r)?);
            let epoch = r.read_u64()?;
            let round = r.read_u64()?;
            let digest_a = r.read_bytes32()?;
            let sig_a = Box::new(read_mldsa_sig(r)?);
            let digest_b = r.read_bytes32()?;
            let sig_b = Box::new(read_mldsa_sig(r)?);
            Ok(VeyTx::PqSlash {
                validator_id,
                pq_pubkey,
                epoch,
                round,
                digest_a,
                sig_a,
                digest_b,
                sig_b,
            })
        }
        12 => {
            let from_pubkey = Box::new(read_mldsa_pk(r)?);
            let nonce = r.read_u64()?;
            let owner_pk = read_fcmp_digest(r)?;
            let kem_raw = r.read_bytes(HYBRID_KEM_PUBLIC_KEY_LEN)?;
            let kem_pubkey = Box::new(
                HybridKemPublicKey::from_bytes(&kem_raw)
                    .map_err(|_| LedgerError::CorruptSnapshot("invalid hybrid KEM pubkey"))?,
            );
            let fee_motes = r.read_u64()?;
            let signature = Box::new(read_mldsa_sig(r)?);
            Ok(VeyTx::RegisterPqAddress {
                from_pubkey,
                nonce,
                owner_pk,
                kem_pubkey,
                fee_motes,
                signature,
            })
        }
        _ => Err(LedgerError::CorruptSnapshot("unknown binary VeyTx tag")),
    }
}
