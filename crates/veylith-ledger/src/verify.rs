use std::collections::HashSet;

use veylith_crypto::pq_kem::HybridKemPublicKey;
use veylith_crypto::pq_sig::{
    is_pq_id, is_valid_account_or_validator_id, MLDSA65_DAG_HEADER_DOMAIN,
    MLDSA65_REGISTER_PQ_ADDR_DOMAIN, MLDSA65_SHIELD_TX_DOMAIN, MLDSA65_TRANSPARENT_TX_DOMAIN,
};
use veylith_crypto::{
    extract_burn_secret, is_valid_non_identity_point, slope_commitment_leaf,
    verify_mixed_pedersen_balance, verify_spend_auth, verify_transparent_sig, AssetId,
    ExcessSchnorrProof, MerkleAccumulator, RangeProof64, ValueCommitment,
};
use veylith_prover::{
    bytes32_to_fcmp_digest, verify_note_v2_transfer, FcmpDigest, NoteV2TransferProof,
    MAX_NOTE_V2_OUTPUTS, MAX_NOTE_V2_SPENDS, MAX_NOTE_V2_VALUE,
};

use crate::{
    dag_header_mldsa_sign_payload, LedgerError, PqShieldedOutput, RingSpend, ShieldedOutput,
    ShieldedSpend, TransparentOutput, VeyTx, MAX_BASE_FEE_MOTES, MAX_RING_SIZE, MAX_TX_INPUTS,
    MAX_TX_OUTPUTS, MIN_RING_SIZE, SHIELD_TX_SIG_DOMAIN, TRANSPARENT_TX_SIG_DOMAIN,
};

/// Statelessly verified transaction proof token ready for fast stateful commit under lock.
///
/// Constructing `VerifiedCryptoTx` proves all heavy cryptographic checks (Merkle membership,
/// DLEQ spend auth, 64-bit Bulletproof range proofs, Pedersen balance excess, and intra-tx uniqueness)
/// without holding any `LedgerState` lock.
#[derive(Clone, Debug)]
pub struct VerifiedCryptoTx {
    tx: VeyTx,
}

impl VerifiedCryptoTx {
    /// Verifies all stateless cryptographic invariants of `tx` without ledger state access.
    pub fn verify(tx: VeyTx) -> Result<Self, LedgerError> {
        verify_tx_stateless(&tx)?;
        Ok(Self { tx })
    }

    /// Parallelizes stateless verification across worker threads while preserving input order.
    pub fn verify_batch_parallel(txs: Vec<VeyTx>) -> Vec<Result<Self, LedgerError>> {
        if txs.len() <= 1 {
            return txs.into_iter().map(Self::verify).collect();
        }
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(txs.len())
            .min(32);
        let chunk_size = txs.len().div_ceil(workers);
        let mut results: Vec<Option<Result<Self, LedgerError>>> = vec![None; txs.len()];
        std::thread::scope(|scope| {
            let mut tx_iter = txs.into_iter().enumerate();
            let mut chunks: Vec<Vec<(usize, VeyTx)>> = Vec::with_capacity(workers);
            for _ in 0..workers {
                let mut chunk = Vec::with_capacity(chunk_size);
                for _ in 0..chunk_size {
                    if let Some(pair) = tx_iter.next() {
                        chunk.push(pair);
                    } else {
                        break;
                    }
                }
                if !chunk.is_empty() {
                    chunks.push(chunk);
                }
            }
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| scope.spawn(move || verify_chunk_with_batch_msm(chunk)))
                .collect();
            for handle in handles {
                if let Ok(done) = handle.join() {
                    for (idx, res) in done {
                        results[idx] = Some(res);
                    }
                }
            }
        });
        results
            .into_iter()
            .map(|slot| {
                slot.unwrap_or(Err(LedgerError::CorruptSnapshot("parallel worker aborted")))
            })
            .collect()
    }

    /// Returns a shared reference to the verified inner transaction.
    pub fn tx(&self) -> &VeyTx {
        &self.tx
    }

    /// Consumes the token and returns the underlying `VeyTx`.
    pub fn into_tx(self) -> VeyTx {
        self.tx
    }
}

pub(crate) fn verify_spend_stateless(
    anchor_root: [u8; 32],
    sp: &ShieldedSpend,
    tx_binding: &[u8],
) -> Result<(), LedgerError> {
    if !is_valid_non_identity_point(&sp.stealth.tx_pubkey) {
        return Err(LedgerError::InvalidStealthKeys);
    }
    let cm = sp.commitment_hash();
    if !MerkleAccumulator::verify(anchor_root, cm, &sp.membership_proof) {
        return Err(LedgerError::InvalidMembershipProof);
    }
    if !verify_spend_auth(
        &sp.stealth.output_pubkey,
        &cm,
        &sp.nullifier,
        tx_binding,
        &sp.spend_auth,
    ) {
        return Err(LedgerError::InvalidSpendAuthorization);
    }
    Ok(())
}

pub(crate) fn sum_transparent_outputs(outputs: &[TransparentOutput]) -> Result<u64, LedgerError> {
    let mut total = 0u64;
    for out in outputs {
        if out.amount_motes == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if !is_valid_account_or_validator_id(&out.to_pubkey) {
            return Err(LedgerError::InvalidTransparentAddress);
        }
        total = total
            .checked_add(out.amount_motes)
            .ok_or(LedgerError::ArithmeticOverflow)?;
    }
    Ok(total)
}

pub(crate) fn validate_ring_spend_shape(sp: &RingSpend) -> Result<usize, LedgerError> {
    let n = sp.ring_indices.len();
    if !(MIN_RING_SIZE..=MAX_RING_SIZE).contains(&n) || !n.is_power_of_two() {
        return Err(LedgerError::InvalidMembershipProof);
    }
    let m = n.trailing_zeros() as usize;
    if usize::from(sp.proof.m) != m
        || sp.proof.x_commits.len() != m
        || sp.proof.y_commits.len() != m
        || sp.proof.z_commits.len() != m
        || sp.proof.f_scalars.len() != m
    {
        return Err(LedgerError::InvalidMembershipProof);
    }
    for pair in sp.ring_indices.windows(2) {
        if pair[0] >= pair[1] {
            return Err(LedgerError::InvalidMembershipProof);
        }
    }
    if !is_valid_non_identity_point(&sp.nullifier) {
        return Err(LedgerError::InvalidSpendAuthorization);
    }
    if sp.pseudo_commit.to_point().is_none() {
        return Err(LedgerError::InvalidBalanceProof);
    }
    Ok(n)
}

pub(crate) fn check_outputs_integrity_and_ranges(
    outputs: &[ShieldedOutput],
    verify_ranges: bool,
) -> Result<(), LedgerError> {
    let mut seen_cms = HashSet::with_capacity(outputs.len());
    let mut seen_pks = HashSet::with_capacity(outputs.len());
    for out in outputs {
        if !seen_cms.insert(out.commitment_hash) || !seen_pks.insert(out.stealth.output_pubkey) {
            return Err(LedgerError::DuplicateNoteOutput);
        }
        out.verify_integrity_without_range()?;
    }
    if verify_ranges && !outputs.is_empty() {
        let items: Vec<(AssetId, ValueCommitment, &RangeProof64)> = outputs
            .iter()
            .map(|o| (o.asset_id, o.value_commit, &o.range_proof))
            .collect();
        if !RangeProof64::verify_batch(&items) {
            return Err(LedgerError::InvalidRangeProof);
        }
    }
    Ok(())
}

struct StatelessIoCheck<'a> {
    anchor_root: [u8; 32],
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    inputs: &'a [ShieldedSpend],
    outputs: &'a [ShieldedOutput],
    fee_motes: u64,
    binding: &'a [u8],
    excess_proof: &'a ExcessSchnorrProof,
}

fn tx_range_proofs(tx: &VeyTx) -> &[ShieldedOutput] {
    match tx {
        VeyTx::Shielded { outputs, .. }
        | VeyTx::Mixed {
            shielded_outputs: outputs,
            ..
        }
        | VeyTx::RingShielded { outputs, .. }
        | VeyTx::Unshield {
            shielded_change: outputs,
            ..
        }
        | VeyTx::Shield { outputs, .. } => outputs,
        VeyTx::Slash { .. }
        | VeyTx::Transparent { .. }
        | VeyTx::PqTransparent { .. }
        | VeyTx::PqShield { .. }
        | VeyTx::PqShielded { .. }
        | VeyTx::PqUnshield { .. }
        | VeyTx::PqSlash { .. }
        | VeyTx::RegisterPqAddress { .. } => &[],
    }
}

fn verify_chunk_with_batch_msm(
    chunk: Vec<(usize, VeyTx)>,
) -> Vec<(usize, Result<VerifiedCryptoTx, LedgerError>)> {
    let mut outcomes: Vec<Option<(usize, Result<VerifiedCryptoTx, LedgerError>)>> =
        vec![None; chunk.len()];
    let mut candidates: Vec<(usize, usize, VeyTx)> = Vec::with_capacity(chunk.len());

    for (pos, (idx, tx)) in chunk.into_iter().enumerate() {
        if let Err(err) = verify_tx_stateless_inner(&tx, false) {
            outcomes[pos] = Some((idx, Err(err)));
        } else {
            candidates.push((pos, idx, tx));
        }
    }

    let total_proofs: usize = candidates
        .iter()
        .map(|(_, _, tx)| tx_range_proofs(tx).len())
        .sum();
    if total_proofs == 0 {
        for (pos, idx, tx) in candidates {
            outcomes[pos] = Some((idx, Ok(VerifiedCryptoTx { tx })));
        }
    } else {
        let mut batch_items = Vec::with_capacity(total_proofs);
        for (_, _, tx) in &candidates {
            for out in tx_range_proofs(tx) {
                batch_items.push((out.asset_id, out.value_commit, &out.range_proof));
            }
        }
        if RangeProof64::verify_batch(&batch_items) {
            for (pos, idx, tx) in candidates {
                outcomes[pos] = Some((idx, Ok(VerifiedCryptoTx { tx })));
            }
        } else {
            for (pos, idx, tx) in candidates {
                let outs = tx_range_proofs(&tx);
                let tx_ok = if outs.is_empty() {
                    true
                } else {
                    let single: Vec<(AssetId, ValueCommitment, &RangeProof64)> = outs
                        .iter()
                        .map(|o| (o.asset_id, o.value_commit, &o.range_proof))
                        .collect();
                    RangeProof64::verify_batch(&single)
                };
                if tx_ok {
                    outcomes[pos] = Some((idx, Ok(VerifiedCryptoTx { tx })));
                } else {
                    outcomes[pos] = Some((idx, Err(LedgerError::InvalidRangeProof)));
                }
            }
        }
    }

    outcomes.into_iter().flatten().collect()
}

fn verify_io_and_balance_stateless(
    chk: StatelessIoCheck<'_>,
    verify_ranges: bool,
) -> Result<(), LedgerError> {
    let mut seen_nf = HashSet::with_capacity(chk.inputs.len());
    for sp in chk.inputs {
        if !seen_nf.insert(sp.nullifier) {
            return Err(LedgerError::DuplicateNullifier);
        }
        verify_spend_stateless(chk.anchor_root, sp, chk.binding)?;
    }
    check_outputs_integrity_and_ranges(chk.outputs, verify_ranges)?;
    let in_commits: Vec<ValueCommitment> = chk.inputs.iter().map(|i| i.value_commit).collect();
    let out_commits: Vec<ValueCommitment> = chk.outputs.iter().map(|o| o.value_commit).collect();
    if !verify_mixed_pedersen_balance(
        chk.transparent_in_motes,
        chk.transparent_out_motes,
        &in_commits,
        &out_commits,
        chk.fee_motes,
        chk.binding,
        chk.excess_proof,
    ) {
        return Err(LedgerError::InvalidBalanceProof);
    }
    Ok(())
}

fn verify_tx_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    verify_tx_stateless_inner(tx, true)
}

fn verify_tx_stateless_inner(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    tx.validate_suite()?;
    match tx {
        VeyTx::Shielded { fee_motes, .. }
        | VeyTx::Mixed { fee_motes, .. }
        | VeyTx::RingShielded { fee_motes, .. }
        | VeyTx::Transparent { fee_motes, .. }
        | VeyTx::Unshield { fee_motes, .. }
        | VeyTx::Shield { fee_motes, .. }
        | VeyTx::PqTransparent { fee_motes, .. }
        | VeyTx::PqShield { fee_motes, .. }
        | VeyTx::PqShielded { fee_motes, .. }
        | VeyTx::PqUnshield { fee_motes, .. }
        | VeyTx::RegisterPqAddress { fee_motes, .. }
            if *fee_motes > MAX_BASE_FEE_MOTES =>
        {
            return Err(LedgerError::ArithmeticOverflow);
        }
        _ => {}
    }
    match tx {
        VeyTx::Shielded { .. } => verify_shielded_stateless(tx, verify_ranges),
        VeyTx::Mixed { .. } => verify_mixed_stateless(tx, verify_ranges),
        VeyTx::RingShielded { .. } => verify_ring_shielded_stateless(tx, verify_ranges),
        VeyTx::Slash { .. } => verify_slash_stateless(tx),
        VeyTx::Transparent { .. } => verify_transparent_stateless(tx),
        VeyTx::Unshield { .. } => verify_unshield_stateless(tx, verify_ranges),
        VeyTx::Shield { .. } => verify_shield_stateless(tx, verify_ranges),
        VeyTx::PqTransparent { .. } => verify_pq_transparent_stateless(tx),
        VeyTx::PqShield { .. } => verify_pq_shield_stateless(tx),
        VeyTx::PqShielded { .. } => verify_pq_shielded_stateless(tx),
        VeyTx::PqUnshield { .. } => verify_pq_unshield_stateless(tx),
        VeyTx::PqSlash { .. } => verify_pq_slash_stateless(tx),
        VeyTx::RegisterPqAddress { .. } => verify_register_pq_address_stateless(tx),
    }
}

fn verify_shielded_stateless(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    let VeyTx::Shielded {
        anchor_root,
        inputs,
        outputs,
        fee_motes,
        excess_proof,
    } = tx
    else {
        return Err(LedgerError::InvalidBalanceProof);
    };
    if inputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidBalanceProof)?;
    verify_io_and_balance_stateless(
        StatelessIoCheck {
            anchor_root: *anchor_root,
            transparent_in_motes: 0,
            transparent_out_motes: 0,
            inputs,
            outputs,
            fee_motes: *fee_motes,
            binding: &binding,
            excess_proof,
        },
        verify_ranges,
    )
}

fn verify_mixed_stateless(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    let VeyTx::Mixed {
        anchor_root,
        transparent_in_motes,
        transparent_out_motes,
        shielded_inputs,
        shielded_outputs,
        fee_motes,
        excess_proof,
    } = tx
    else {
        return Err(LedgerError::InvalidBalanceProof);
    };
    if *transparent_in_motes > 0 && *transparent_out_motes > 0 {
        return Err(LedgerError::MixedPassthroughForbidden);
    }
    if shielded_inputs.len() > MAX_TX_INPUTS || shielded_outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    if *transparent_in_motes == 0
        && *transparent_out_motes == 0
        && shielded_inputs.is_empty()
        && shielded_outputs.is_empty()
        && *fee_motes == 0
    {
        return Err(LedgerError::EmptyInputs);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidBalanceProof)?;
    verify_io_and_balance_stateless(
        StatelessIoCheck {
            anchor_root: *anchor_root,
            transparent_in_motes: *transparent_in_motes,
            transparent_out_motes: *transparent_out_motes,
            inputs: shielded_inputs,
            outputs: shielded_outputs,
            fee_motes: *fee_motes,
            binding: &binding,
            excess_proof,
        },
        verify_ranges,
    )
}

fn verify_ring_io_and_balance_stateless(
    inputs: &[RingSpend],
    transparent_out_motes: u64,
    outputs: &[ShieldedOutput],
    fee_motes: u64,
    binding: &[u8],
    excess_proof: &ExcessSchnorrProof,
    verify_ranges: bool,
) -> Result<(), LedgerError> {
    let mut seen_nf = HashSet::with_capacity(inputs.len());
    for sp in inputs {
        if !seen_nf.insert(sp.nullifier) {
            return Err(LedgerError::DuplicateNullifier);
        }
        validate_ring_spend_shape(sp)?;
    }
    check_outputs_integrity_and_ranges(outputs, verify_ranges)?;
    let in_commits: Vec<ValueCommitment> = inputs.iter().map(|i| i.pseudo_commit).collect();
    let out_commits: Vec<ValueCommitment> = outputs.iter().map(|o| o.value_commit).collect();
    if !verify_mixed_pedersen_balance(
        0,
        transparent_out_motes,
        &in_commits,
        &out_commits,
        fee_motes,
        binding,
        excess_proof,
    ) {
        return Err(LedgerError::InvalidBalanceProof);
    }
    Ok(())
}

fn verify_ring_shielded_stateless(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    let VeyTx::RingShielded {
        inputs,
        outputs,
        fee_motes,
        excess_proof,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidBalanceProof);
    };
    if inputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if inputs.len() > MAX_TX_INPUTS || outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidBalanceProof)?;
    verify_ring_io_and_balance_stateless(
        inputs,
        0,
        outputs,
        *fee_motes,
        &binding,
        excess_proof,
        verify_ranges,
    )
}

fn verify_slash_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::Slash {
        burn_commitment,
        digest_a,
        sig_a,
        digest_b,
        sig_b,
    } = tx
    else {
        return Err(LedgerError::InvalidSlashProof);
    };
    if !is_valid_non_identity_point(burn_commitment)
        || !is_valid_non_identity_point(&sig_a.slope_commitment)
        || sig_a.epoch != sig_b.epoch
        || sig_a.round != sig_b.round
        || sig_a.slope_commitment != sig_b.slope_commitment
        || digest_a >= digest_b
        || sig_a.challenge == sig_b.challenge
    {
        return Err(LedgerError::InvalidSlashProof);
    }
    let depth = sig_a.slope_proof.siblings.len();
    if depth >= 63 || sig_b.slope_proof.siblings.len() != depth {
        return Err(LedgerError::InvalidSlashProof);
    }
    let leaf_a = slope_commitment_leaf(sig_a.epoch, sig_a.round, &sig_a.slope_commitment);
    let leaf_b = slope_commitment_leaf(sig_b.epoch, sig_b.round, &sig_b.slope_commitment);
    let root_a = MerkleAccumulator::reconstruct_root(leaf_a, &sig_a.slope_proof)
        .ok_or(LedgerError::InvalidSlashProof)?;
    let root_b = MerkleAccumulator::reconstruct_root(leaf_b, &sig_b.slope_proof)
        .ok_or(LedgerError::InvalidSlashProof)?;
    if root_a != root_b {
        return Err(LedgerError::InvalidSlashProof);
    }
    let epoch_rounds_bound = 1u64 << depth;
    let _extracted = extract_burn_secret(
        *burn_commitment,
        root_a,
        epoch_rounds_bound,
        *digest_a,
        sig_a,
        *digest_b,
        sig_b,
    )
    .ok_or(LedgerError::InvalidSlashProof)?;
    Ok(())
}

fn verify_transparent_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::Transparent {
        from_pubkey,
        outputs,
        fee_motes,
        sig_r,
        sig_s,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidTransparentSignature);
    };
    if outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    if !is_valid_non_identity_point(from_pubkey) {
        return Err(LedgerError::InvalidTransparentAddress);
    }
    let total_out = sum_transparent_outputs(outputs)?;
    let _ = total_out
        .checked_add(*fee_motes)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidTransparentSignature)?;
    if !verify_transparent_sig(
        from_pubkey,
        TRANSPARENT_TX_SIG_DOMAIN,
        &binding,
        sig_r,
        sig_s,
    ) {
        return Err(LedgerError::InvalidTransparentSignature);
    }
    Ok(())
}

fn verify_unshield_stateless(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    let VeyTx::Unshield {
        inputs,
        shielded_change,
        transparent_outputs,
        fee_motes,
        excess_proof,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidBalanceProof);
    };
    if inputs.is_empty() || transparent_outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if inputs.len() > MAX_TX_INPUTS
        || shielded_change.len() > MAX_TX_OUTPUTS
        || transparent_outputs.len() > MAX_TX_OUTPUTS
    {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let total_t_out = sum_transparent_outputs(transparent_outputs)?;
    let _ = total_t_out
        .checked_add(*fee_motes)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidBalanceProof)?;
    verify_ring_io_and_balance_stateless(
        inputs,
        total_t_out,
        shielded_change,
        *fee_motes,
        &binding,
        excess_proof,
        verify_ranges,
    )
}

fn verify_shield_stateless(tx: &VeyTx, verify_ranges: bool) -> Result<(), LedgerError> {
    let VeyTx::Shield {
        anchor_root,
        from_pubkey,
        transparent_in_motes,
        outputs,
        fee_motes,
        excess_proof,
        sig_r,
        sig_s,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidTransparentSignature);
    };
    if outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    if outputs.iter().any(|o| o.asset_id != AssetId::NATIVE_VYLT) {
        return Err(LedgerError::InvalidAssetId);
    }
    if !is_valid_non_identity_point(from_pubkey) {
        return Err(LedgerError::InvalidTransparentAddress);
    }
    if *transparent_in_motes <= *fee_motes {
        return Err(LedgerError::ZeroAmount);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidTransparentSignature)?;
    if !verify_transparent_sig(from_pubkey, SHIELD_TX_SIG_DOMAIN, &binding, sig_r, sig_s) {
        return Err(LedgerError::InvalidTransparentSignature);
    }
    verify_io_and_balance_stateless(
        StatelessIoCheck {
            anchor_root: *anchor_root,
            transparent_in_motes: *transparent_in_motes,
            transparent_out_motes: 0,
            inputs: &[],
            outputs,
            fee_motes: *fee_motes,
            binding: &binding,
            excess_proof,
        },
        verify_ranges,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_pq_note_v2_statement(
    anchor_root: &FcmpDigest,
    outputs: &[PqShieldedOutput],
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    fee_motes: u64,
    binding: &[u8; 32],
    proof: &NoteV2TransferProof,
    require_spends: bool,
) -> Result<(), LedgerError> {
    if outputs.len() > MAX_NOTE_V2_OUTPUTS || proof.nullifiers.len() > MAX_NOTE_V2_SPENDS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    if require_spends && proof.nullifiers.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if !require_spends && !proof.nullifiers.is_empty() {
        return Err(LedgerError::InvalidPqProof(
            "PqShield must not carry shielded spends",
        ));
    }
    if transparent_in_motes > MAX_NOTE_V2_VALUE
        || transparent_out_motes > MAX_NOTE_V2_VALUE
        || fee_motes > MAX_BASE_FEE_MOTES
    {
        return Err(LedgerError::ArithmeticOverflow);
    }
    let mut seen_nf = HashSet::with_capacity(proof.nullifiers.len());
    for &nf in &proof.nullifiers {
        if !seen_nf.insert(nf) {
            return Err(LedgerError::DuplicateNullifier);
        }
    }
    let mut seen_cm = HashSet::with_capacity(outputs.len());
    for out in outputs {
        out.verify_integrity()?;
        if !seen_cm.insert(out.note_commitment) {
            return Err(LedgerError::DuplicateNoteOutput);
        }
    }
    let pi = &proof.public_inputs;
    if pi.fcmp_root != *anchor_root
        || pi.transparent_in_motes != transparent_in_motes
        || pi.transparent_out_motes != transparent_out_motes
        || pi.fee_motes != fee_motes
        || pi.spend_count != proof.nullifiers.len() as u64
        || pi.output_count != outputs.len() as u64
        || proof.output_commitments.len() != outputs.len()
        || pi.tx_binding_digest != bytes32_to_fcmp_digest(binding)
    {
        return Err(LedgerError::InvalidPqProof(
            "VeyNote v2 public inputs do not match transaction fields",
        ));
    }
    for (out, &cm) in outputs.iter().zip(proof.output_commitments.iter()) {
        if out.note_commitment != cm {
            return Err(LedgerError::InvalidNoteCommitment);
        }
    }
    verify_note_v2_transfer(proof)
        .map_err(|_| LedgerError::InvalidPqProof("VeyNote v2 STARK verification failed"))?;
    Ok(())
}

fn verify_pq_transparent_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::PqTransparent {
        from_pubkey,
        outputs,
        fee_motes,
        signature,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidTransparentSignature);
    };
    if outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if outputs.len() > MAX_TX_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let from_id = from_pubkey.account_id();
    if !is_pq_id(&from_id) {
        return Err(LedgerError::InvalidTransparentAddress);
    }
    let total_out = sum_transparent_outputs(outputs)?;
    let _ = total_out
        .checked_add(*fee_motes)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidTransparentSignature)?;
    if !from_pubkey.verify(MLDSA65_TRANSPARENT_TX_DOMAIN, &binding, signature) {
        return Err(LedgerError::InvalidTransparentSignature);
    }
    Ok(())
}

fn verify_pq_shield_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::PqShield {
        anchor_root,
        from_pubkey,
        transparent_in_motes,
        outputs,
        fee_motes,
        proof,
        signature,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidTransparentSignature);
    };
    if outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if outputs.len() > MAX_NOTE_V2_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let from_id = from_pubkey.account_id();
    if !is_pq_id(&from_id) {
        return Err(LedgerError::InvalidTransparentAddress);
    }
    if *transparent_in_motes <= *fee_motes {
        return Err(LedgerError::ZeroAmount);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidTransparentSignature)?;
    if !from_pubkey.verify(MLDSA65_SHIELD_TX_DOMAIN, &binding, signature) {
        return Err(LedgerError::InvalidTransparentSignature);
    }
    verify_pq_note_v2_statement(
        anchor_root,
        outputs,
        *transparent_in_motes,
        0,
        *fee_motes,
        &binding,
        proof,
        false,
    )
}

fn verify_pq_shielded_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::PqShielded {
        anchor_root,
        outputs,
        fee_motes,
        proof,
    } = tx
    else {
        return Err(LedgerError::InvalidPqProof("expected PqShielded"));
    };
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidPqProof("missing PqShielded binding"))?;
    verify_pq_note_v2_statement(
        anchor_root,
        outputs,
        0,
        0,
        *fee_motes,
        &binding,
        proof,
        true,
    )
}

fn verify_pq_unshield_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::PqUnshield {
        anchor_root,
        shielded_change,
        transparent_outputs,
        fee_motes,
        proof,
    } = tx
    else {
        return Err(LedgerError::InvalidPqProof("expected PqUnshield"));
    };
    if transparent_outputs.is_empty() {
        return Err(LedgerError::EmptyInputs);
    }
    if transparent_outputs.len() > MAX_TX_OUTPUTS || shielded_change.len() > MAX_NOTE_V2_OUTPUTS {
        return Err(LedgerError::TxBatchTooLarge);
    }
    let total_t_out = sum_transparent_outputs(transparent_outputs)?;
    let _ = total_t_out
        .checked_add(*fee_motes)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidPqProof("missing PqUnshield binding"))?;
    verify_pq_note_v2_statement(
        anchor_root,
        shielded_change,
        0,
        total_t_out,
        *fee_motes,
        &binding,
        proof,
        true,
    )
}

fn verify_pq_slash_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::PqSlash {
        validator_id,
        pq_pubkey,
        epoch,
        round,
        digest_a,
        sig_a,
        digest_b,
        sig_b,
    } = tx
    else {
        return Err(LedgerError::InvalidSlashProof);
    };
    if !is_pq_id(validator_id) || pq_pubkey.validator_id() != *validator_id || digest_a >= digest_b
    {
        return Err(LedgerError::InvalidSlashProof);
    }
    let payload_a = dag_header_mldsa_sign_payload(*epoch, *round, digest_a);
    let payload_b = dag_header_mldsa_sign_payload(*epoch, *round, digest_b);
    if !pq_pubkey.verify(MLDSA65_DAG_HEADER_DOMAIN, &payload_a, sig_a)
        || !pq_pubkey.verify(MLDSA65_DAG_HEADER_DOMAIN, &payload_b, sig_b)
    {
        return Err(LedgerError::InvalidSlashProof);
    }
    Ok(())
}

fn verify_register_pq_address_stateless(tx: &VeyTx) -> Result<(), LedgerError> {
    let VeyTx::RegisterPqAddress {
        from_pubkey,
        owner_pk,
        kem_pubkey,
        fee_motes,
        signature,
        ..
    } = tx
    else {
        return Err(LedgerError::InvalidTransparentSignature);
    };
    if *fee_motes < crate::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES {
        return Err(LedgerError::FeeBelowBaseFee {
            paid_motes: *fee_motes,
            required_base_fee_motes: crate::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES,
        });
    }
    let from_id = from_pubkey.account_id();
    if !is_pq_id(&from_id) {
        return Err(LedgerError::InvalidTransparentAddress);
    }
    crate::validate_pq_owner_pk(owner_pk)?;
    if HybridKemPublicKey::from_bytes(&kem_pubkey.to_byte_array()).is_err() {
        return Err(LedgerError::InvalidPqAddressBundle);
    }
    let binding = tx
        .binding_digest()
        .ok_or(LedgerError::InvalidTransparentSignature)?;
    if !from_pubkey.verify(MLDSA65_REGISTER_PQ_ADDR_DOMAIN, &binding, signature) {
        return Err(LedgerError::InvalidTransparentSignature);
    }
    Ok(())
}
