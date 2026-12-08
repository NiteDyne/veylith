//! Dual-lane shielded, ring-shielded, transparent, and disclosure transaction builders.

use std::collections::HashSet;

use curve25519_dalek::scalar::Scalar;
use rand_core::CryptoRngCore;
use veylith_crypto::poseidon2::GOLDILOCKS_MODULUS;
use veylith_crypto::pq_kem::{
    decrypt_pq_note_memo, derive_hybrid_stealth_secret, encrypt_pq_note_memo, HybridKemPublicKey,
};
use veylith_crypto::pq_sig::{
    MlDsa65Keypair, MLDSA65_REGISTER_PQ_ADDR_DOMAIN, MLDSA65_SHIELD_TX_DOMAIN,
    MLDSA65_TRANSPARENT_TX_DOMAIN,
};
use veylith_crypto::{
    decode_hex32, derive_key_image, derive_stealth_output, encrypt_note_memo,
    format_transparent_address, prove_asset_payment_disclosure_as_recipient, prove_blinding_excess,
    prove_spend_auth, random_nonzero_scalar, random_scalar, AssetId, MerkleAccumulator,
    MerkleProof, PaymentDisclosureProof, RangeProof64, RingMember, RingSpendProof, StealthAddress,
    StealthKeypair, TransparentKeypair, ValueCommitment,
};
use veylith_ledger::{
    compute_pq_shield_tx_binding, compute_pq_shielded_tx_binding,
    compute_pq_transparent_tx_binding, compute_pq_unshield_tx_binding,
    compute_register_pq_address_binding, compute_ring_inputs_binding, compute_shield_tx_binding,
    compute_transparent_tx_binding, compute_tx_binding, compute_unshield_inputs_binding,
    PqShieldedOutput, RingSpend, ShieldedOutput, ShieldedSpend, TransparentOutput, VeyTx,
    MAX_RING_SIZE, MIN_RING_SIZE, MOTES_PER_VYLT, SHIELD_TX_SIG_DOMAIN, TRANSPARENT_TX_SIG_DOMAIN,
};
use veylith_node::{
    NotesResponse, PqNotesResponse, SubmitTxResponse, VerifyDisclosureRequest,
    VerifyDisclosureResponse, VerifyPqDisclosureRequest, VerifyPqDisclosureResponse,
};
use veylith_prover::{
    bytes32_to_fcmp_digest, compute_note_commitment, compute_nullifier, prove_note_v2_transfer,
    FcmpDigest, FcmpSpendWitness, FcmpTree, NoteV2OutputWitness, MAX_NOTE_V2_SPENDS,
    MAX_NOTE_V2_VALUE,
};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::scanner::{
    build_local_accumulator, format_vylt, recover_output_with_pq, scan_notes, ScannedNote,
};
use crate::transport::RpcClient;

#[derive(Zeroize, ZeroizeOnDrop)]
struct PreparedRingInput {
    #[zeroize(skip)]
    ring_indices: Vec<u64>,
    #[zeroize(skip)]
    ring: Vec<RingMember>,
    #[zeroize(skip)]
    secret_index: usize,
    spend_sk: Scalar,
    input_blinding: Scalar,
    pseudo_blinding: Scalar,
    #[zeroize(skip)]
    nullifier: [u8; 32],
    #[zeroize(skip)]
    pseudo_commit: ValueCommitment,
}

type PreparedMerkleSpend = (ScannedNote, MerkleProof, Zeroizing<Scalar>);

struct PreparedMerkleBatch {
    spends: Vec<PreparedMerkleSpend>,
    spend_pairs: Vec<([u8; 32], [u8; 32])>,
    in_blind_sum: Scalar,
}

fn sample_uniform_index(rng: &mut impl CryptoRngCore, upper: usize) -> usize {
    if upper <= 1 {
        return 0;
    }
    let upper_u64 = upper as u64;
    let bound = u64::MAX - (u64::MAX % upper_u64);
    loop {
        let r = rng.next_u64();
        if r < bound {
            return (r % upper_u64) as usize;
        }
    }
}

fn validate_amount_and_needed(amount_motes: u64, fee_motes: u64) -> Result<u64, String> {
    if amount_motes == 0 {
        return Err(String::from("amount must be greater than zero"));
    }
    amount_motes
        .checked_add(fee_motes)
        .ok_or_else(|| String::from("amount + fee overflow"))
}

fn select_unspent_vylt_notes(
    sender: &StealthKeypair,
    notes: &NotesResponse,
    needed: u64,
    balance_label: &str,
) -> Result<(Vec<ScannedNote>, u64), String> {
    let owned = scan_notes(sender, notes);
    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for note in owned
        .into_iter()
        .filter(|n| !n.spent && n.asset_id == AssetId::NATIVE_VYLT)
    {
        total_in = total_in
            .checked_add(note.value_motes)
            .ok_or_else(|| String::from("input balance overflow"))?;
        selected.push(note);
        if total_in >= needed {
            break;
        }
    }
    if total_in < needed {
        return Err(format!(
            "insufficient {balance_label}: have {}, need {}",
            format_vylt(total_in),
            format_vylt(needed)
        ));
    }
    Ok((selected, total_in))
}

fn build_stealth_note_output(
    rng: &mut impl CryptoRngCore,
    recipient: &StealthAddress,
    amount_motes: u64,
    memo_text: &str,
    output_index: u32,
    err_msg: &str,
) -> Result<(ShieldedOutput, Scalar), String> {
    let (stealth, shared) = derive_stealth_output(recipient, random_scalar(rng), output_index)
        .ok_or_else(|| String::from(err_msg))?;
    let blind = random_scalar(rng);
    let (commit, range_proof) = RangeProof64::prove(rng, amount_motes, blind);
    let memo = encrypt_note_memo(shared, &stealth, amount_motes, blind, memo_text);
    Ok((
        ShieldedOutput::new(stealth, commit, range_proof, memo),
        blind,
    ))
}

fn build_hybrid_stealth_note_output(
    rng: &mut impl CryptoRngCore,
    recipient: &StealthAddress,
    recipient_kem_pk: &HybridKemPublicKey,
    amount_motes: u64,
    memo_text: &str,
    output_index: u32,
    err_msg: &str,
) -> Result<(ShieldedOutput, Scalar), String> {
    let tx_sk = random_nonzero_scalar(rng);
    let derived =
        derive_hybrid_stealth_secret(rng, recipient, recipient_kem_pk, tx_sk, output_index)
            .map_err(|_| String::from(err_msg))?;
    let blind = random_scalar(rng);
    let (commit, range_proof) = RangeProof64::prove(rng, amount_motes, blind);
    let memo = encrypt_note_memo(
        derived.shared_scalar(),
        &derived.output,
        amount_motes,
        blind,
        memo_text,
    );
    Ok((
        ShieldedOutput::new_hybrid(
            derived.output,
            commit,
            range_proof,
            memo,
            derived.kem_ciphertext.clone(),
        ),
        blind,
    ))
}

pub fn build_canonical_two_outputs(
    rng: &mut impl CryptoRngCore,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    change_motes: u64,
    memo_text: &str,
) -> Result<(Vec<ShieldedOutput>, Scalar), String> {
    build_canonical_two_outputs_with_pq(
        rng,
        sender,
        recipient,
        None,
        amount_motes,
        change_motes,
        memo_text,
    )
}

/// Builds canonical 2-slot shuffled outputs (`recipient` + `change/dummy`).
///
/// Enforces all-or-nothing PQ symmetry: when `recipient_kem_pk` is `Some`, BOTH slots carry
/// `X25519 + ML-KEM-768` (`pq_kem_ct: Some(...)`) so change and recipient remain indistinguishable.
pub fn build_canonical_two_outputs_with_pq(
    rng: &mut impl CryptoRngCore,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    recipient_kem_pk: Option<&HybridKemPublicKey>,
    amount_motes: u64,
    change_motes: u64,
    memo_text: &str,
) -> Result<(Vec<ShieldedOutput>, Scalar), String> {
    let sender_addr = sender.address();
    let sender_kem_pk = match recipient_kem_pk {
        Some(_) => Some(sender.hybrid_kem_public_key().ok_or_else(|| {
            String::from("sender wallet lacks independent PQ KEM seed for hybrid PQ send")
        })?),
        None => None,
    };
    let chg_label = if change_motes > 0 { "change" } else { "dummy" };
    let change_first = (rng.next_u32() & 1) == 1;
    let specs = if change_first {
        [
            (
                &sender_addr,
                sender_kem_pk.as_ref(),
                change_motes,
                chg_label,
                "failed deriving change stealth address",
            ),
            (
                recipient,
                recipient_kem_pk,
                amount_motes,
                memo_text,
                "invalid recipient stealth address",
            ),
        ]
    } else {
        [
            (
                recipient,
                recipient_kem_pk,
                amount_motes,
                memo_text,
                "invalid recipient stealth address",
            ),
            (
                &sender_addr,
                sender_kem_pk.as_ref(),
                change_motes,
                chg_label,
                "failed deriving change stealth address",
            ),
        ]
    };
    let mut outputs = Vec::with_capacity(2);
    let mut blind_sum = Scalar::ZERO;
    for (idx, (addr, kem_opt, motes, label, err_msg)) in specs.into_iter().enumerate() {
        let (out, blind) = if let Some(kem_pk) = kem_opt {
            build_hybrid_stealth_note_output(rng, addr, kem_pk, motes, label, idx as u32, err_msg)?
        } else {
            build_stealth_note_output(rng, addr, motes, label, idx as u32, err_msg)?
        };
        blind_sum += blind;
        outputs.push(out);
    }
    Ok((outputs, blind_sum))
}

fn prepare_merkle_spends(
    sender: &StealthKeypair,
    local_acc: &MerkleAccumulator,
    selected: Vec<ScannedNote>,
) -> Result<PreparedMerkleBatch, String> {
    let mut in_blind_sum = Scalar::ZERO;
    let mut spend_pairs = Vec::with_capacity(selected.len());
    let mut spends = Vec::with_capacity(selected.len());
    for note in selected {
        let (spend_sk, _) = recover_output_with_pq(sender, &note.output)
            .ok_or_else(|| String::from("failed recovering spend scalar"))?;
        let membership_proof = local_acc
            .prove(note.leaf_index)
            .ok_or_else(|| format!("missing local Merkle proof for leaf {}", note.leaf_index))?;
        in_blind_sum += note.blinding;
        spend_pairs.push((note.output.commitment_hash, note.nullifier));
        spends.push((note, membership_proof, Zeroizing::new(spend_sk)));
    }
    Ok(PreparedMerkleBatch {
        spends,
        spend_pairs,
        in_blind_sum,
    })
}

fn finalize_merkle_spends(
    rng: &mut impl CryptoRngCore,
    prepared: Vec<PreparedMerkleSpend>,
    tx_binding: &[u8; 32],
) -> Result<Vec<ShieldedSpend>, String> {
    let mut inputs = Vec::with_capacity(prepared.len());
    for (note, membership_proof, spend_sk) in prepared {
        let (nf, spend_auth) =
            prove_spend_auth(rng, *spend_sk, &note.output.commitment_hash, tx_binding);
        if nf != note.nullifier {
            return Err(String::from("internal nullifier mismatch"));
        }
        inputs.push(ShieldedSpend {
            asset_id: note.output.asset_id,
            stealth: note.output.stealth,
            value_commit: note.output.value_commit,
            memo_digest: note.output.effective_memo_digest(),
            nullifier: nf,
            membership_proof,
            spend_auth,
        });
    }
    Ok(inputs)
}

/// Samples a decoy leaf index with pure-integer cubic skew toward recent outputs (80%)
/// blended with full-history uniform sampling (20%), avoiding floating-point arithmetic.
pub fn sample_recency_weighted_index(rng: &mut impl CryptoRngCore, total_outputs: usize) -> usize {
    if total_outputs <= 1 {
        return 0;
    }
    if sample_uniform_index(rng, 5) != 0 {
        let a = sample_uniform_index(rng, total_outputs);
        let b = sample_uniform_index(rng, total_outputs);
        let c = sample_uniform_index(rng, total_outputs);
        let newest_offset = a.min(b).min(c);
        return (total_outputs - 1) - newest_offset;
    }
    sample_uniform_index(rng, total_outputs)
}

#[cfg(test)]
pub(crate) fn pick_ring_members(
    rng: &mut impl CryptoRngCore,
    notes: &NotesResponse,
    own_leaf_index: usize,
    ring_size: usize,
) -> Result<(Vec<u64>, Vec<RingMember>, usize), String> {
    let empty_excluded = HashSet::new();
    pick_ring_members_excluding(rng, notes, own_leaf_index, ring_size, &empty_excluded)
}

pub(crate) fn pick_ring_members_excluding(
    rng: &mut impl CryptoRngCore,
    notes: &NotesResponse,
    own_leaf_index: usize,
    ring_size: usize,
    excluded_indices: &HashSet<usize>,
) -> Result<(Vec<u64>, Vec<RingMember>, usize), String> {
    let total_outputs = notes.outputs.len();
    if ring_size == 0 || total_outputs < ring_size || own_leaf_index >= total_outputs {
        return Err(format!(
            "invalid ring selection parameters (own_leaf={own_leaf_index}, ring_size={ring_size}, outputs={total_outputs})"
        ));
    }
    let own_item = notes
        .outputs
        .get(own_leaf_index)
        .ok_or_else(|| format!("missing own ring output at index {own_leaf_index}"))?;
    if own_item.leaf_index != own_leaf_index {
        return Err(format!(
            "non-contiguous ring output leaf_index {} (expected {own_leaf_index})",
            own_item.leaf_index
        ));
    }
    let target_asset = own_item.output.asset_id;
    let eligible: Vec<usize> = notes
        .outputs
        .iter()
        .enumerate()
        .filter(|(idx, item)| {
            *idx != own_leaf_index
                && !excluded_indices.contains(idx)
                && item.leaf_index == *idx
                && item.output.asset_id == target_asset
        })
        .map(|(idx, _)| idx)
        .collect();
    if eligible.len() + 1 < ring_size {
        return Err(format!(
            "insufficient eligible ring decoys of matching asset (need {}, found {})",
            ring_size - 1,
            eligible.len()
        ));
    }
    let mut picked = HashSet::with_capacity(ring_size);
    picked.insert(own_leaf_index);
    if ring_size == eligible.len() + 1 {
        picked.extend(eligible.iter().copied());
    } else {
        while picked.len() < ring_size {
            let slot = sample_recency_weighted_index(rng, eligible.len());
            picked.insert(eligible[slot]);
        }
    }
    let mut ring_indices: Vec<u64> = picked.into_iter().map(|i| i as u64).collect();
    ring_indices.sort_unstable();
    let secret_index = ring_indices
        .binary_search(&(own_leaf_index as u64))
        .map_err(|_| String::from("selected leaf index absent from sorted ring"))?;
    let mut ring = Vec::with_capacity(ring_indices.len());
    for &idx in &ring_indices {
        let idx_usize = usize::try_from(idx)
            .map_err(|_| String::from("ring index exceeds platform pointer size"))?;
        let item = notes
            .outputs
            .get(idx_usize)
            .ok_or_else(|| format!("missing ring output at index {idx_usize}"))?;
        if item.leaf_index != idx_usize {
            return Err(format!(
                "non-contiguous ring output leaf_index {} (expected {idx_usize})",
                item.leaf_index
            ));
        }
        ring.push(RingMember {
            output_pubkey: item.output.stealth.output_pubkey,
            value_commit: item.output.value_commit,
        });
    }
    Ok((ring_indices, ring, secret_index))
}

fn select_ring_size_for_selected(
    notes: &NotesResponse,
    selected: &[ScannedNote],
    target_ring_size: usize,
) -> Result<usize, String> {
    let excluded: HashSet<usize> = selected.iter().map(|n| n.leaf_index).collect();
    let eligible_decoys = notes
        .outputs
        .iter()
        .enumerate()
        .filter(|(idx, item)| {
            !excluded.contains(idx)
                && item.leaf_index == *idx
                && item.output.asset_id == AssetId::NATIVE_VYLT
        })
        .count();
    let avail_ring = eligible_decoys.saturating_add(1);
    if avail_ring < MIN_RING_SIZE {
        return Err(format!(
            "need at least {MIN_RING_SIZE} eligible VYLT outputs for ring anonymity set (found {avail_ring})"
        ));
    }
    let capped_target = target_ring_size.clamp(MIN_RING_SIZE, MAX_RING_SIZE);
    let max_avail = avail_ring.min(capped_target);
    Ok(1usize << max_avail.ilog2())
}

fn prepare_ring_inputs(
    rng: &mut impl CryptoRngCore,
    sender: &StealthKeypair,
    notes: &NotesResponse,
    selected: Vec<ScannedNote>,
    ring_size: usize,
) -> Result<(Vec<PreparedRingInput>, Scalar), String> {
    let excluded_indices: HashSet<usize> = selected.iter().map(|n| n.leaf_index).collect();
    let mut prepared = Vec::with_capacity(selected.len());
    let mut pseudo_blind_sum = Scalar::ZERO;
    for note in selected {
        let (spend_sk, _) = recover_output_with_pq(sender, &note.output)
            .ok_or_else(|| String::from("failed recovering spend scalar"))?;
        let pseudo_blinding = random_scalar(rng);
        pseudo_blind_sum += pseudo_blinding;
        let nullifier = derive_key_image(spend_sk);
        if nullifier != note.nullifier {
            return Err(String::from("internal nullifier mismatch"));
        }
        let pseudo_commit =
            ValueCommitment::commit_asset(note.output.asset_id, note.value_motes, pseudo_blinding);
        let (ring_indices, ring, secret_index) =
            pick_ring_members_excluding(rng, notes, note.leaf_index, ring_size, &excluded_indices)?;
        prepared.push(PreparedRingInput {
            ring_indices,
            ring,
            secret_index,
            spend_sk,
            input_blinding: note.blinding,
            pseudo_blinding,
            nullifier,
            pseudo_commit,
        });
    }
    Ok((prepared, pseudo_blind_sum))
}

fn prove_prepared_ring_spends(
    rng: &mut impl CryptoRngCore,
    prepared: Vec<PreparedRingInput>,
    tx_binding: &[u8; 32],
) -> Result<Vec<RingSpend>, String> {
    let mut inputs = Vec::with_capacity(prepared.len());
    for mut item in prepared {
        let (ki, pc, proof) = RingSpendProof::prove(
            rng,
            &item.ring,
            item.secret_index,
            item.spend_sk,
            item.input_blinding,
            item.pseudo_blinding,
            tx_binding,
        )
        .ok_or_else(|| String::from("failed generating Triptych ring spend proof"))?;
        if ki != item.nullifier || pc != item.pseudo_commit {
            return Err(String::from("ring commitment derivation mismatch"));
        }
        inputs.push(RingSpend {
            ring_indices: std::mem::take(&mut item.ring_indices),
            nullifier: ki,
            pseudo_commit: pc,
            proof,
        });
    }
    Ok(inputs)
}

#[allow(clippy::too_many_arguments)]
fn build_ring_shielded_send_tx_with_notes(
    rng: &mut impl CryptoRngCore,
    notes: &NotesResponse,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    recipient_kem_pk: Option<&HybridKemPublicKey>,
    amount_motes: u64,
    needed: u64,
    fee_motes: u64,
    memo_text: &str,
    target_ring_size: usize,
) -> Result<VeyTx, String> {
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let _local_acc = build_local_accumulator(notes)?;
    if notes.outputs.len() < MIN_RING_SIZE {
        return Err(format!(
            "need at least {MIN_RING_SIZE} committed notes on-chain for ring anonymity set (found {})",
            notes.outputs.len()
        ));
    }

    let (selected, total_in) = select_unspent_vylt_notes(sender, notes, needed, "balance")?;
    let ring_size = select_ring_size_for_selected(notes, &selected, target_ring_size)?;
    let change_motes = total_in - needed;
    let (outputs, out_blind_sum) = build_canonical_two_outputs_with_pq(
        rng,
        sender,
        recipient,
        recipient_kem_pk,
        amount_motes,
        change_motes,
        memo_text,
    )?;

    let (prepared, pseudo_blind_sum) =
        prepare_ring_inputs(rng, sender, notes, selected, ring_size)?;

    let binding_refs: Vec<(&[u64], [u8; 32], ValueCommitment)> = prepared
        .iter()
        .map(|p| (p.ring_indices.as_slice(), p.nullifier, p.pseudo_commit))
        .collect();
    let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
    let tx_binding = compute_ring_inputs_binding(anchor_root, fee_motes, &binding_refs, &out_cms);

    let inputs = prove_prepared_ring_spends(rng, prepared, &tx_binding)?;
    let excess_proof = prove_blinding_excess(rng, out_blind_sum - pseudo_blind_sum, &tx_binding);
    Ok(VeyTx::RingShielded {
        anchor_root,
        inputs,
        outputs,
        fee_motes,
        excess_proof,
    })
}

/// Builds a hidden-leaf-index `VeyTx::RingShielded` transfer using logarithmic 1-of-`2^m` Triptych
/// ring proofs (`target_ring_size` clamped to `[2, 64]` power-of-two available on-chain).
#[allow(clippy::too_many_arguments)]
pub fn build_ring_shielded_send_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
    target_ring_size: usize,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let notes = client.fetch_notes()?;
    build_ring_shielded_send_tx_with_notes(
        rng,
        &notes,
        sender,
        recipient,
        None,
        amount_motes,
        needed,
        fee_motes,
        memo_text,
        target_ring_size,
    )
}

/// Builds a `VeyTx::Mixed` shielding `amount_motes` from `OpsGasFloat` to `recipient`.
pub fn build_shield_tx(
    rng: &mut impl CryptoRngCore,
    anchor_root: [u8; 32],
    recipient: &StealthAddress,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let transparent_in = validate_amount_and_needed(amount_motes, fee_motes)?;
    let (out, blind) = build_stealth_note_output(
        rng,
        recipient,
        amount_motes,
        memo_text,
        0,
        "invalid recipient stealth address",
    )?;
    let binding = compute_tx_binding(
        1,
        anchor_root,
        transparent_in,
        0,
        fee_motes,
        &[],
        &[out.commitment_hash],
    );
    let excess_proof = prove_blinding_excess(rng, blind, &binding);

    Ok(VeyTx::Mixed {
        anchor_root,
        transparent_in_motes: transparent_in,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out],
        fee_motes,
        excess_proof,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_shielded_send_tx_with_notes(
    rng: &mut impl CryptoRngCore,
    notes: &NotesResponse,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    recipient_kem_pk: Option<&HybridKemPublicKey>,
    amount_motes: u64,
    needed: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let local_acc = build_local_accumulator(notes)?;

    let (selected, total_in) = select_unspent_vylt_notes(sender, notes, needed, "balance")?;
    let change_motes = total_in - needed;
    let (outputs, out_blind_sum) = build_canonical_two_outputs_with_pq(
        rng,
        sender,
        recipient,
        recipient_kem_pk,
        amount_motes,
        change_motes,
        memo_text,
    )?;

    let prepared = prepare_merkle_spends(sender, &local_acc, selected)?;
    let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
    let tx_binding = compute_tx_binding(
        0,
        anchor_root,
        0,
        0,
        fee_motes,
        &prepared.spend_pairs,
        &out_cms,
    );
    let inputs = finalize_merkle_spends(rng, prepared.spends, &tx_binding)?;
    let excess_proof =
        prove_blinding_excess(rng, out_blind_sum - prepared.in_blind_sum, &tx_binding);

    Ok(VeyTx::Shielded {
        anchor_root,
        inputs,
        outputs,
        fee_motes,
        excess_proof,
    })
}

/// Builds a real `VeyTx::Shielded` spending `sender`'s scanned notes to `recipient` with change.
pub fn build_shielded_send_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let notes = client.fetch_notes()?;
    build_shielded_send_tx_with_notes(
        rng,
        &notes,
        sender,
        recipient,
        None,
        amount_motes,
        needed,
        fee_motes,
        memo_text,
    )
}

/// Builds a private transfer preferring hidden-index `VeyTx::RingShielded` whenever the chain has
/// at least `MIN_RING_SIZE` notes, falling back to `VeyTx::Shielded` on fresh chains.
pub fn build_preferred_private_send_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    build_preferred_private_send_tx_with_pq(
        rng,
        client,
        sender,
        recipient,
        None,
        amount_motes,
        fee_motes,
        memo_text,
    )
}

/// Builds a private transfer with optional hybrid PQ (`X25519 + ML-KEM-768`) encapsulation on both
/// recipient and change/dummy outputs, preferring `VeyTx::RingShielded` when `outputs >= MIN_RING_SIZE`.
#[allow(clippy::too_many_arguments)]
pub fn build_preferred_private_send_tx_with_pq(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    recipient_kem_pk: Option<&HybridKemPublicKey>,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let notes = client.fetch_notes()?;
    if notes.outputs.len() >= MIN_RING_SIZE {
        build_ring_shielded_send_tx_with_notes(
            rng,
            &notes,
            sender,
            recipient,
            recipient_kem_pk,
            amount_motes,
            needed,
            fee_motes,
            memo_text,
            MAX_RING_SIZE,
        )
    } else {
        build_shielded_send_tx_with_notes(
            rng,
            &notes,
            sender,
            recipient,
            recipient_kem_pk,
            amount_motes,
            needed,
            fee_motes,
            memo_text,
        )
    }
}

/// Cross-lane turnstile flow requiring user privacy hygiene notices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TurnstileFlow {
    Unshield,
    ShieldFromPublic,
}

/// Returns concise privacy hygiene warnings for cross-lane unshield or public-to-private shield operations.
pub fn turnstile_privacy_warnings(
    flow: TurnstileFlow,
    amount_motes: u64,
    self_target: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    match flow {
        TurnstileFlow::Unshield => warnings.push(String::from(
            "Turnstile exit: the destination VYLTP address and unshielded amount are publicly visible on-chain.",
        )),
        TurnstileFlow::ShieldFromPublic => warnings.push(String::from(
            "Turnstile entry: the source VYLTP address and shielded amount are publicly visible on-chain.",
        )),
    }
    if amount_motes > 0 && !amount_motes.is_multiple_of(MOTES_PER_VYLT / 100) {
        warnings.push(String::from(
            "Precision correlation risk: amounts finer than 0.01 VYLT increase cross-turnstile linkage risk.",
        ));
    }
    if self_target {
        warnings.push(String::from(
            "Self-transfer timing risk: avoid immediate round-trips or matching amounts across lanes.",
        ));
    }
    warnings
}

/// Builds a hidden-index `VeyTx::Unshield` spending shielded notes owned by `sender` into a public
/// `VYLTP...` destination (`to_pubkey`) with optional exchange `memo_tag` and canonical 1-output shielded change.
pub fn build_unshield_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &StealthKeypair,
    to_pubkey: [u8; 32],
    amount_motes: u64,
    memo_tag: Option<u64>,
    fee_motes: u64,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let notes = client.fetch_notes()?;
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let _local_acc = build_local_accumulator(&notes)?;
    if notes.outputs.len() < MIN_RING_SIZE {
        return Err(format!(
            "need at least {MIN_RING_SIZE} committed notes on-chain for ring unshield anonymity set (found {})",
            notes.outputs.len()
        ));
    }

    let (selected, total_in) =
        select_unspent_vylt_notes(sender, &notes, needed, "private balance")?;
    let ring_size = select_ring_size_for_selected(&notes, &selected, MAX_RING_SIZE)?;
    let change_motes = total_in - needed;
    // Always emit a canonical 1-output shielded change note (real change or 0-mote dummy)
    // to eliminate exact-unshield vs split-unshield output-arity fingerprinting.
    let chg_label = if change_motes > 0 { "change" } else { "dummy" };
    let (chg_out, out_blind_sum) = if let Some(sender_kem_pk) = sender.hybrid_kem_public_key() {
        build_hybrid_stealth_note_output(
            rng,
            &sender.address(),
            &sender_kem_pk,
            change_motes,
            chg_label,
            0,
            "failed deriving hybrid PQ change stealth address",
        )?
    } else {
        build_stealth_note_output(
            rng,
            &sender.address(),
            change_motes,
            chg_label,
            0,
            "failed deriving change stealth address",
        )?
    };
    let shielded_change = vec![chg_out];

    let transparent_outputs = vec![TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    }];
    let (prepared, pseudo_blind_sum) =
        prepare_ring_inputs(rng, sender, &notes, selected, ring_size)?;
    let binding_refs: Vec<(&[u64], [u8; 32], ValueCommitment)> = prepared
        .iter()
        .map(|p| (p.ring_indices.as_slice(), p.nullifier, p.pseudo_commit))
        .collect();
    let chg_cms: Vec<[u8; 32]> = shielded_change.iter().map(|o| o.commitment_hash).collect();
    let binding = compute_unshield_inputs_binding(
        anchor_root,
        &binding_refs,
        &chg_cms,
        &transparent_outputs,
        fee_motes,
    );
    let inputs = prove_prepared_ring_spends(rng, prepared, &binding)?;
    let excess_proof = prove_blinding_excess(rng, out_blind_sum - pseudo_blind_sum, &binding);

    Ok(VeyTx::Unshield {
        anchor_root,
        inputs,
        shielded_change,
        transparent_outputs,
        fee_motes,
        excess_proof,
    })
}

/// Builds a signed `VeyTx::Transparent` public-lane transfer from `sender` to `to_pubkey`.
pub fn build_transparent_send_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &TransparentKeypair,
    to_pubkey: [u8; 32],
    amount_motes: u64,
    memo_tag: Option<u64>,
    fee_motes: u64,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let acct = client.fetch_transparent_account(&sender.address())?;
    if acct.balance_motes < needed {
        return Err(format!(
            "insufficient public balance: have {}, need {}",
            format_vylt(acct.balance_motes),
            format_vylt(needed)
        ));
    }

    let outputs = vec![TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    }];
    let binding =
        compute_transparent_tx_binding(&sender.public_key(), acct.nonce, &outputs, fee_motes);
    let (sig_r, sig_s) = sender.sign(rng, TRANSPARENT_TX_SIG_DOMAIN, &binding);
    Ok(VeyTx::Transparent {
        from_pubkey: sender.public_key(),
        nonce: acct.nonce,
        outputs,
        fee_motes,
        sig_r,
        sig_s,
    })
}

/// Builds a signed `VeyTx::Shield` moving funds from `sender`'s public account into `recipient`'s stealth pool.
pub fn build_shield_from_public_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &TransparentKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let transparent_in_motes = validate_amount_and_needed(amount_motes, fee_motes)?;
    let acct = client.fetch_transparent_account(&sender.address())?;
    if acct.balance_motes < transparent_in_motes {
        return Err(format!(
            "insufficient public balance: have {}, need {}",
            format_vylt(acct.balance_motes),
            format_vylt(transparent_in_motes)
        ));
    }

    let notes = client.fetch_notes()?;
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let (out, blind) = build_stealth_note_output(
        rng,
        recipient,
        amount_motes,
        memo_text,
        0,
        "invalid recipient stealth address",
    )?;
    let binding = compute_shield_tx_binding(
        anchor_root,
        &sender.public_key(),
        acct.nonce,
        transparent_in_motes,
        &[out.commitment_hash],
        fee_motes,
    );
    let excess_proof = prove_blinding_excess(rng, blind, &binding);
    let (sig_r, sig_s) = sender.sign(rng, SHIELD_TX_SIG_DOMAIN, &binding);

    Ok(VeyTx::Shield {
        anchor_root,
        from_pubkey: sender.public_key(),
        nonce: acct.nonce,
        transparent_in_motes,
        outputs: vec![out],
        fee_motes,
        excess_proof,
        sig_r,
        sig_s,
    })
}

/// Generates a scoped payment disclosure proof for `leaf_index` owned by `owner`.
pub fn create_disclosure(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    owner: &StealthKeypair,
    leaf_index: usize,
    auditor: &str,
) -> Result<PaymentDisclosureProof, String> {
    let notes = client.fetch_notes()?;
    let _acc = build_local_accumulator(&notes)?;
    let matched = scan_notes(owner, &notes)
        .into_iter()
        .find(|n| n.leaf_index == leaf_index)
        .ok_or_else(|| format!("wallet does not own committed leaf {leaf_index}"))?;
    if matched.output.pq_kem_ct.is_some() {
        return Err(String::from(
            "classical DLEQ payment disclosure is not supported for hybrid ML-KEM-768 outputs",
        ));
    }

    prove_asset_payment_disclosure_as_recipient(
        rng,
        owner,
        matched.asset_id,
        &matched.output.stealth,
        &matched.output.value_commit,
        matched.value_motes,
        matched.blinding,
        auditor.as_bytes(),
    )
    .ok_or_else(|| String::from("failed constructing payment disclosure proof"))
}

/// Verifies a scoped payment disclosure proof against public chain state on `client`.
pub fn verify_disclosure_via_node(
    client: &RpcClient,
    leaf_index: usize,
    auditor: &str,
    proof: &PaymentDisclosureProof,
) -> Result<VerifyDisclosureResponse, String> {
    client.post_json(
        "/api/verify_disclosure",
        &VerifyDisclosureRequest {
            leaf_index,
            auditor: auditor.to_owned(),
            proof: proof.clone(),
        },
    )
}

/// Builds a scoped `VeyNote v2` post-quantum payment disclosure opening for `leaf_index` owned by
/// `entry` without exposing `spend_sk`.
pub fn create_pq_disclosure(
    client: &RpcClient,
    entry: &crate::WalletEntry,
    leaf_index: usize,
) -> Result<VerifyPqDisclosureRequest, String> {
    let notes = client.fetch_pq_notes()?;
    let owned = scan_pq_notes(entry, &notes)?;
    let target = owned
        .into_iter()
        .find(|n| n.leaf_index == leaf_index)
        .ok_or_else(|| format!("PQ note leaf #{leaf_index} is not owned by this wallet"))?;
    Ok(VerifyPqDisclosureRequest {
        leaf_index,
        owner_pk: entry.pq_note_owner_pk()?,
        value_motes: target.value_motes,
        rho: target.rho,
        rcm: target.rcm,
    })
}

/// Verifies a scoped `VeyNote v2` post-quantum payment disclosure against public chain state on `client`.
pub fn verify_pq_disclosure_via_node(
    client: &RpcClient,
    req: &VerifyPqDisclosureRequest,
) -> Result<VerifyPqDisclosureResponse, String> {
    client.post_json("/api/verify_pq_disclosure", req)
}

/// Shields exact `amount_motes` to `recipient` via `client` using the node's recommended base fee.
pub fn shield_to_address_motes(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    recipient: &StealthAddress,
    amount_motes: u64,
    memo: &str,
) -> Result<SubmitTxResponse, String> {
    let fee_motes = client.recommended_fee_motes()?;
    let notes = client.fetch_notes()?;
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let tx = build_shield_tx(rng, anchor_root, recipient, amount_motes, fee_motes, memo)?;
    client.submit_tx(&tx)
}

/// Shields `amount_vylt` to `recipient` via `client` using `DEFAULT_FEE_MOTES`.
pub fn shield_to_address(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    recipient: &StealthAddress,
    amount_vylt: u64,
    memo: &str,
) -> Result<SubmitTxResponse, String> {
    let amount_motes = amount_vylt
        .checked_mul(MOTES_PER_VYLT)
        .ok_or_else(|| String::from("amount overflow"))?;
    shield_to_address_motes(rng, client, recipient, amount_motes, memo)
}

/// Owned `VeyNote v2` post-quantum shielded note recovered from `/api/pq_notes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedPqNote {
    pub leaf_index: usize,
    pub note_commitment: FcmpDigest,
    pub value_motes: u64,
    pub rho: u64,
    pub rcm: u64,
    pub memo_text: String,
    pub spent: bool,
}

fn random_goldilocks_u64(rng: &mut impl CryptoRngCore) -> u64 {
    loop {
        let v = rng.next_u64();
        if v < GOLDILOCKS_MODULUS {
            return v;
        }
    }
}

/// Reconstructs the local `FcmpTree` from `PqNotesResponse` and verifies its root matches the node.
pub fn build_local_fcmp_tree(notes: &PqNotesResponse) -> Result<FcmpTree, String> {
    let mut tree = FcmpTree::default();
    for (expected_idx, item) in notes.outputs.iter().enumerate() {
        if item.leaf_index != expected_idx {
            return Err(format!(
                "non-contiguous PQ leaf index {} (expected {expected_idx})",
                item.leaf_index
            ));
        }
        tree.append(item.output.note_commitment)
            .map_err(|e| format!("FCMP tree append failed: {e}"))?;
    }
    if tree.root() != notes.fcmp_root {
        return Err(String::from(
            "rebuilt local FCMP tree root mismatches node fcmp_root",
        ));
    }
    Ok(tree)
}

/// Scans `PqNotesResponse` for `VeyNote v2` notes owned by `owner`, verifying local FCMP
/// tree root integrity, deduplicating note commitments, verifying preimages, and marking spent nullifiers.
pub fn scan_pq_notes(
    owner: &crate::WalletEntry,
    notes: &PqNotesResponse,
) -> Result<Vec<ScannedPqNote>, String> {
    let _tree = build_local_fcmp_tree(notes)?;
    let kp = owner.to_keypair()?;
    let kem = kp
        .hybrid_kem_keypair()
        .ok_or_else(|| String::from("wallet entry has no PQ hybrid KEM key"))?;
    let spend_sk = owner.pq_note_spend_sk()?;
    let owner_pk = owner.pq_note_owner_pk()?;
    let spent_set: HashSet<FcmpDigest> = notes.spent_pq_nullifiers.iter().copied().collect();
    let mut seen_commitments: HashSet<FcmpDigest> = HashSet::with_capacity(notes.outputs.len());

    let mut owned = Vec::new();
    for item in &notes.outputs {
        if !seen_commitments.insert(item.output.note_commitment) {
            continue;
        }
        let Some(plain) = decrypt_pq_note_memo(
            kem,
            &item.output.note_commitment,
            &item.output.kem_ct,
            &item.output.memo,
        ) else {
            continue;
        };
        let rho = plain.blinding[0];
        let rcm = plain.blinding[1];
        if plain.value_motes == 0 || plain.value_motes > MAX_NOTE_V2_VALUE {
            continue;
        }
        let expected_cm = compute_note_commitment(owner_pk, plain.value_motes, 0, rho, rcm);
        if expected_cm != item.output.note_commitment {
            continue;
        }
        let nf = compute_nullifier(*spend_sk, item.output.note_commitment, rho);
        owned.push(ScannedPqNote {
            leaf_index: item.leaf_index,
            note_commitment: item.output.note_commitment,
            value_motes: plain.value_motes,
            rho,
            rcm,
            memo_text: plain.memo_text.clone(),
            spent: spent_set.contains(&nf),
        });
    }
    Ok(owned)
}

fn build_pq_output(
    rng: &mut impl CryptoRngCore,
    recipient_owner_pk: FcmpDigest,
    recipient_kem_pk: &HybridKemPublicKey,
    value_motes: u64,
    memo_text: &str,
) -> Result<(PqShieldedOutput, NoteV2OutputWitness), String> {
    if value_motes == 0 || value_motes > MAX_NOTE_V2_VALUE {
        return Err(String::from("PQ output value out of 59-bit range"));
    }
    let rho = random_goldilocks_u64(rng);
    let rcm = random_goldilocks_u64(rng);
    let cm = compute_note_commitment(recipient_owner_pk, value_motes, 0, rho, rcm);
    let (kem_ct, memo) = encrypt_pq_note_memo(
        rng,
        recipient_kem_pk,
        &cm,
        value_motes,
        [rho, rcm, 0, 0],
        memo_text,
    )
    .map_err(|e| format!("PQ note memo encryption failed: {e}"))?;
    Ok((
        PqShieldedOutput {
            note_commitment: cm,
            kem_ct,
            memo,
        },
        NoteV2OutputWitness {
            owner_pk: recipient_owner_pk,
            value: value_motes,
            rho,
            rcm,
        },
    ))
}

/// Builds and signs a post-quantum `VeyTx::PqTransparent` transfer (`ML-DSA-65`, suite v2)
/// completely offline without querying a node (for air-gapped / HSM exchange custody).
pub fn build_pq_transparent_tx_offline(
    rng: &mut impl CryptoRngCore,
    sender: &MlDsa65Keypair,
    nonce: u64,
    to_pubkey: [u8; 32],
    amount_motes: u64,
    fee_motes: u64,
    memo_tag: Option<u64>,
) -> Result<VeyTx, String> {
    let _needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let sender_id = sender.account_id();
    let outputs = vec![TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    }];
    let binding = compute_pq_transparent_tx_binding(&sender_id, nonce, &outputs, fee_motes);
    let sig = sender
        .sign(rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &binding)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
    Ok(VeyTx::PqTransparent {
        from_pubkey: Box::new(sender.public_key()),
        nonce,
        outputs,
        fee_motes,
        signature: Box::new(sig),
    })
}

/// Builds a signed post-quantum `VeyTx::PqTransparent` transfer (`ML-DSA-65`, suite v2).
pub fn build_pq_transparent_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &MlDsa65Keypair,
    to_pubkey: [u8; 32],
    amount_motes: u64,
    fee_motes: u64,
    memo_tag: Option<u64>,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let sender_id = sender.account_id();
    let sender_addr = format_transparent_address(&sender_id);
    let acct = client.fetch_transparent_account(&sender_addr)?;
    if acct.balance_motes < needed {
        return Err(format!(
            "insufficient PQ public balance: have {}, need {}",
            format_vylt(acct.balance_motes),
            format_vylt(needed)
        ));
    }
    build_pq_transparent_tx_offline(
        rng,
        sender,
        acct.nonce,
        to_pubkey,
        amount_motes,
        fee_motes,
        memo_tag,
    )
}

/// Builds a signed `VeyTx::PqShield` moving funds from an `ML-DSA-65` public account into `VeyNote v2`.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shield_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &MlDsa65Keypair,
    recipient_owner_pk: FcmpDigest,
    recipient_kem_pk: &HybridKemPublicKey,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let transparent_in_motes = validate_amount_and_needed(amount_motes, fee_motes)?;
    if transparent_in_motes > MAX_NOTE_V2_VALUE {
        return Err(String::from("PQ shield input exceeds 59-bit range"));
    }
    let sender_id = sender.account_id();
    let acct = client.fetch_transparent_account(&format_transparent_address(&sender_id))?;
    if acct.balance_motes < transparent_in_motes {
        return Err(format!(
            "insufficient PQ public balance: have {}, need {}",
            format_vylt(acct.balance_motes),
            format_vylt(transparent_in_motes)
        ));
    }
    let pq_notes = client.fetch_pq_notes()?;
    let _tree = build_local_fcmp_tree(&pq_notes)?;
    let anchor_root = pq_notes.fcmp_root;
    let (out, witness) = build_pq_output(
        rng,
        recipient_owner_pk,
        recipient_kem_pk,
        amount_motes,
        memo_text,
    )?;
    let outputs = vec![out];
    let binding = compute_pq_shield_tx_binding(
        &anchor_root,
        &sender_id,
        acct.nonce,
        transparent_in_motes,
        &outputs,
        fee_motes,
    );
    let proof = prove_note_v2_transfer(
        &[],
        &[witness],
        anchor_root,
        transparent_in_motes,
        0,
        fee_motes,
        bytes32_to_fcmp_digest(&binding),
    )
    .map_err(|e| format!("VeyNote v2 PqShield proof failed: {e}"))?;
    let sig = sender
        .sign(rng, MLDSA65_SHIELD_TX_DOMAIN, &binding)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
    Ok(VeyTx::PqShield {
        anchor_root,
        from_pubkey: Box::new(sender.public_key()),
        nonce: acct.nonce,
        transparent_in_motes,
        outputs,
        fee_motes,
        proof: Box::new(proof),
        signature: Box::new(sig),
    })
}

fn select_pq_spends(
    owner: &crate::WalletEntry,
    pq_notes: &PqNotesResponse,
    needed_motes: u64,
) -> Result<(FcmpTree, Vec<FcmpSpendWitness>, u64), String> {
    let tree = build_local_fcmp_tree(pq_notes)?;
    let mut unspent: Vec<ScannedPqNote> = scan_pq_notes(owner, pq_notes)?
        .into_iter()
        .filter(|n| !n.spent)
        .collect();
    unspent.sort_by(|a, b| {
        b.value_motes
            .cmp(&a.value_motes)
            .then_with(|| a.leaf_index.cmp(&b.leaf_index))
    });
    let spend_sk = owner.pq_note_spend_sk()?;
    let mut spends = Vec::new();
    let mut total_in = 0u64;
    for note in unspent {
        if spends.len() >= MAX_NOTE_V2_SPENDS {
            break;
        }
        let path = tree
            .prove(note.leaf_index as u32)
            .ok_or_else(|| String::from("FCMP Merkle path missing for owned leaf"))?;
        spends.push(FcmpSpendWitness {
            spend_sk: *spend_sk,
            value: note.value_motes,
            asset_tag: 0,
            rho: note.rho,
            rcm: note.rcm,
            path,
        });
        total_in = total_in
            .checked_add(note.value_motes)
            .ok_or_else(|| String::from("PQ spend total overflow"))?;
        if total_in >= needed_motes {
            break;
        }
    }
    if total_in < needed_motes {
        return Err(format!(
            "insufficient unspent VeyNote v2 balance: have {}, need {}",
            format_vylt(total_in),
            format_vylt(needed_motes)
        ));
    }
    Ok((tree, spends, total_in))
}

/// Builds a pure post-quantum `VeyTx::PqShielded` private transfer (`z_pq -> z_pq`, FRI-STARK only).
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielded_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &crate::WalletEntry,
    recipient_owner_pk: FcmpDigest,
    recipient_kem_pk: &HybridKemPublicKey,
    amount_motes: u64,
    fee_motes: u64,
    memo_text: &str,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    let pq_notes = client.fetch_pq_notes()?;
    let (tree, spends, total_in) = select_pq_spends(sender, &pq_notes, needed)?;
    let anchor_root = tree.root();

    let mut outputs = Vec::new();
    let mut witnesses = Vec::new();
    let (pay_out, pay_w) = build_pq_output(
        rng,
        recipient_owner_pk,
        recipient_kem_pk,
        amount_motes,
        memo_text,
    )?;
    outputs.push(pay_out);
    witnesses.push(pay_w);

    let change_motes = total_in - needed;
    if change_motes > 0 {
        let sender_kp = sender.to_keypair()?;
        let sender_kem_pk = sender_kp
            .hybrid_kem_public_key()
            .ok_or_else(|| String::from("sender wallet lacks PQ KEM key for change"))?;
        let sender_owner_pk = sender.pq_note_owner_pk()?;
        let (chg_out, chg_w) =
            build_pq_output(rng, sender_owner_pk, &sender_kem_pk, change_motes, "change")?;
        outputs.push(chg_out);
        witnesses.push(chg_w);
        // Randomly permute payment and change slots so positional heuristics cannot identify change.
        if (rng.next_u32() & 1) == 1 {
            outputs.swap(0, 1);
            witnesses.swap(0, 1);
        }
    }

    let binding = compute_pq_shielded_tx_binding(&anchor_root, &outputs, fee_motes);
    let proof = prove_note_v2_transfer(
        &spends,
        &witnesses,
        anchor_root,
        0,
        0,
        fee_motes,
        bytes32_to_fcmp_digest(&binding),
    )
    .map_err(|e| format!("VeyNote v2 PqShielded proof failed: {e}"))?;
    Ok(VeyTx::PqShielded {
        anchor_root,
        outputs,
        fee_motes,
        proof: Box::new(proof),
    })
}

/// Builds a pure post-quantum `VeyTx::PqUnshield` withdrawal (`z_pq -> t`, FRI-STARK only).
pub fn build_pq_unshield_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    sender: &crate::WalletEntry,
    to_pubkey: [u8; 32],
    amount_motes: u64,
    fee_motes: u64,
    memo_tag: Option<u64>,
) -> Result<VeyTx, String> {
    let needed = validate_amount_and_needed(amount_motes, fee_motes)?;
    if amount_motes > MAX_NOTE_V2_VALUE {
        return Err(String::from("PQ unshield amount exceeds 59-bit range"));
    }
    let pq_notes = client.fetch_pq_notes()?;
    let (tree, spends, total_in) = select_pq_spends(sender, &pq_notes, needed)?;
    let anchor_root = tree.root();

    let mut shielded_change = Vec::new();
    let mut change_witnesses = Vec::new();
    let change_motes = total_in - needed;
    if change_motes > 0 {
        let sender_kp = sender.to_keypair()?;
        let sender_kem_pk = sender_kp
            .hybrid_kem_public_key()
            .ok_or_else(|| String::from("sender wallet lacks PQ KEM key for change"))?;
        let sender_owner_pk = sender.pq_note_owner_pk()?;
        let (chg_out, chg_w) =
            build_pq_output(rng, sender_owner_pk, &sender_kem_pk, change_motes, "change")?;
        shielded_change.push(chg_out);
        change_witnesses.push(chg_w);
    }

    let transparent_outputs = vec![TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    }];
    let binding = compute_pq_unshield_tx_binding(
        &anchor_root,
        &shielded_change,
        &transparent_outputs,
        fee_motes,
    );
    let proof = prove_note_v2_transfer(
        &spends,
        &change_witnesses,
        anchor_root,
        0,
        amount_motes,
        fee_motes,
        bytes32_to_fcmp_digest(&binding),
    )
    .map_err(|e| format!("VeyNote v2 PqUnshield proof failed: {e}"))?;
    Ok(VeyTx::PqUnshield {
        anchor_root,
        shielded_change,
        transparent_outputs,
        fee_motes,
        proof: Box::new(proof),
    })
}

/// Builds a signed `VeyTx::RegisterPqAddress` publishing `entry`'s 1,248-byte `(owner_pk, kem_pubkey)`
/// bundle on-chain so external senders can pay its compact 66-char suite-v2 `VYLTZ...` address.
pub fn build_register_pq_address_tx(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    entry: &crate::WalletEntry,
    fee_motes: u64,
) -> Result<VeyTx, String> {
    let addr_id = entry.pq_short_private_address_id()?;
    if client.is_pq_address_registered(&addr_id)? {
        return Err(String::from(
            "66-char PQ private address is already registered on-chain",
        ));
    }
    let effective_fee = fee_motes.max(veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES);
    let sender = entry.pq_signing_keypair()?;
    let sender_id = sender.account_id();
    let acct = client.fetch_transparent_account(&format_transparent_address(&sender_id))?;
    if acct.balance_motes < effective_fee {
        return Err(format!(
            "insufficient PQ public balance for registration fee: have {}, need {}",
            format_vylt(acct.balance_motes),
            format_vylt(effective_fee)
        ));
    }
    let owner_pk = entry.pq_note_owner_pk()?;
    let kem_pubkey = entry
        .to_keypair()?
        .hybrid_kem_public_key()
        .ok_or_else(|| String::from("wallet entry is missing hybrid KEM keypair"))?;
    let binding = compute_register_pq_address_binding(
        &sender_id,
        acct.nonce,
        &owner_pk,
        &kem_pubkey,
        effective_fee,
    );
    let sig = sender
        .sign(rng, MLDSA65_REGISTER_PQ_ADDR_DOMAIN, &binding)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
    Ok(VeyTx::RegisterPqAddress {
        from_pubkey: Box::new(sender.public_key()),
        nonce: acct.nonce,
        owner_pk,
        kem_pubkey: Box::new(kem_pubkey),
        fee_motes: effective_fee,
        signature: Box::new(sig),
    })
}
