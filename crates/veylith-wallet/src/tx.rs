//! Dual-lane shielded, ring-shielded, transparent, and disclosure transaction builders.

use std::collections::HashSet;

use curve25519_dalek::scalar::Scalar;
use rand_core::CryptoRngCore;
use veylith_crypto::{
    decode_hex32, derive_key_image, derive_stealth_output, encrypt_note_memo,
    prove_asset_payment_disclosure_as_recipient, prove_blinding_excess, prove_spend_auth,
    random_scalar, AssetId, MerkleAccumulator, MerkleProof, PaymentDisclosureProof, RangeProof64,
    RingMember, RingSpendProof, StealthAddress, StealthKeypair, TransparentKeypair,
    ValueCommitment,
};
use veylith_ledger::{
    compute_ring_inputs_binding, compute_shield_tx_binding, compute_transparent_tx_binding,
    compute_tx_binding, compute_unshield_tx_binding, RingSpend, ShieldedOutput, ShieldedSpend,
    TransparentOutput, VeyTx, MAX_RING_SIZE, MIN_RING_SIZE, MOTES_PER_VYLT, SHIELD_TX_SIG_DOMAIN,
    TRANSPARENT_TX_SIG_DOMAIN,
};
use veylith_node::{
    NotesResponse, SubmitTxResponse, VerifyDisclosureRequest, VerifyDisclosureResponse,
    DEFAULT_FEE_MOTES,
};

use crate::scanner::{build_local_accumulator, format_vylt, scan_notes, ScannedNote};
use crate::transport::RpcClient;

struct PreparedRingInput {
    ring_indices: Vec<u64>,
    ring: Vec<RingMember>,
    secret_index: usize,
    spend_sk: Scalar,
    input_blinding: Scalar,
    pseudo_blinding: Scalar,
    nullifier: [u8; 32],
    pseudo_commit: ValueCommitment,
}

type PreparedMerkleSpend = (ScannedNote, MerkleProof, Scalar);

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

fn build_canonical_two_outputs(
    rng: &mut impl CryptoRngCore,
    sender: &StealthKeypair,
    recipient: &StealthAddress,
    amount_motes: u64,
    change_motes: u64,
    memo_text: &str,
) -> Result<(Vec<ShieldedOutput>, Scalar), String> {
    let (recv_out, recv_blind) = build_stealth_note_output(
        rng,
        recipient,
        amount_motes,
        memo_text,
        0,
        "invalid recipient stealth address",
    )?;
    // Always emit a canonical 2-output transaction (change or 0-mote dummy padding)
    // to eliminate 1-out vs 2-out exact-spend arity fingerprinting.
    let chg_label = if change_motes > 0 { "change" } else { "dummy" };
    let (chg_out, chg_blind) = build_stealth_note_output(
        rng,
        &sender.address(),
        change_motes,
        chg_label,
        1,
        "failed deriving change stealth address",
    )?;
    Ok((vec![recv_out, chg_out], recv_blind + chg_blind))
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
        let (spend_sk, _) = sender
            .recover_output(&note.output.stealth)
            .ok_or_else(|| String::from("failed recovering spend scalar"))?;
        let membership_proof = local_acc
            .prove(note.leaf_index)
            .ok_or_else(|| format!("missing local Merkle proof for leaf {}", note.leaf_index))?;
        in_blind_sum += note.blinding;
        spend_pairs.push((note.output.commitment_hash, note.nullifier));
        spends.push((note, membership_proof, spend_sk));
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
            prove_spend_auth(rng, spend_sk, &note.output.commitment_hash, tx_binding);
        if nf != note.nullifier {
            return Err(String::from("internal nullifier mismatch"));
        }
        inputs.push(ShieldedSpend {
            asset_id: note.output.asset_id,
            stealth: note.output.stealth,
            value_commit: note.output.value_commit,
            memo_digest: note.output.memo.digest(),
            nullifier: nf,
            membership_proof,
            spend_auth,
        });
    }
    Ok(inputs)
}

fn pick_ring_members(
    rng: &mut impl CryptoRngCore,
    notes: &NotesResponse,
    own_leaf_index: usize,
    ring_size: usize,
) -> Result<(Vec<u64>, Vec<RingMember>, usize), String> {
    let total_outputs = notes.outputs.len();
    let mut picked = HashSet::with_capacity(ring_size);
    picked.insert(own_leaf_index);
    if ring_size == total_outputs {
        for idx in 0..total_outputs {
            picked.insert(idx);
        }
    } else {
        while picked.len() < ring_size {
            picked.insert(sample_uniform_index(rng, total_outputs));
        }
    }
    let mut ring_indices: Vec<u64> = picked.into_iter().map(|i| i as u64).collect();
    ring_indices.sort_unstable();
    let secret_index = ring_indices
        .binary_search(&(own_leaf_index as u64))
        .map_err(|_| String::from("selected leaf index absent from sorted ring"))?;
    let ring = ring_indices
        .iter()
        .map(|&idx| {
            let item = &notes.outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    Ok((ring_indices, ring, secret_index))
}

fn prepare_ring_inputs(
    rng: &mut impl CryptoRngCore,
    sender: &StealthKeypair,
    notes: &NotesResponse,
    selected: Vec<ScannedNote>,
    ring_size: usize,
) -> Result<(Vec<PreparedRingInput>, Scalar), String> {
    let mut prepared = Vec::with_capacity(selected.len());
    let mut pseudo_blind_sum = Scalar::ZERO;
    for note in selected {
        let (spend_sk, _) = sender
            .recover_output(&note.output.stealth)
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
            pick_ring_members(rng, notes, note.leaf_index, ring_size)?;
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
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let _local_acc = build_local_accumulator(&notes)?;
    if notes.outputs.len() < MIN_RING_SIZE {
        return Err(format!(
            "need at least {MIN_RING_SIZE} committed notes on-chain for ring anonymity set (found {})",
            notes.outputs.len()
        ));
    }

    let capped_target = target_ring_size.clamp(MIN_RING_SIZE, MAX_RING_SIZE);
    let max_avail = notes.outputs.len().min(capped_target);
    let ring_size = 1usize << max_avail.ilog2();

    let (selected, total_in) = select_unspent_vylt_notes(sender, &notes, needed, "balance")?;
    let change_motes = total_in - needed;
    let (outputs, out_blind_sum) = build_canonical_two_outputs(
        rng,
        sender,
        recipient,
        amount_motes,
        change_motes,
        memo_text,
    )?;

    let (prepared, pseudo_blind_sum) =
        prepare_ring_inputs(rng, sender, &notes, selected, ring_size)?;

    let binding_refs: Vec<(&[u64], [u8; 32], ValueCommitment)> = prepared
        .iter()
        .map(|p| (p.ring_indices.as_slice(), p.nullifier, p.pseudo_commit))
        .collect();
    let out_cms: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment_hash).collect();
    let tx_binding = compute_ring_inputs_binding(anchor_root, fee_motes, &binding_refs, &out_cms);

    let mut inputs = Vec::with_capacity(prepared.len());
    for item in prepared {
        let (ki, pc, proof) = RingSpendProof::prove(
            rng,
            &item.ring,
            item.secret_index,
            item.spend_sk,
            item.input_blinding,
            item.pseudo_blinding,
            &tx_binding,
        )
        .ok_or_else(|| String::from("failed generating Triptych ring spend proof"))?;
        if ki != item.nullifier || pc != item.pseudo_commit {
            return Err(String::from("ring commitment derivation mismatch"));
        }
        inputs.push(RingSpend {
            ring_indices: item.ring_indices,
            nullifier: ki,
            pseudo_commit: pc,
            proof,
        });
    }

    let excess_proof = prove_blinding_excess(rng, out_blind_sum - pseudo_blind_sum, &tx_binding);
    Ok(VeyTx::RingShielded {
        anchor_root,
        inputs,
        outputs,
        fee_motes,
        excess_proof,
    })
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
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let local_acc = build_local_accumulator(&notes)?;

    let (selected, total_in) = select_unspent_vylt_notes(sender, &notes, needed, "balance")?;
    let change_motes = total_in - needed;
    let (outputs, out_blind_sum) = build_canonical_two_outputs(
        rng,
        sender,
        recipient,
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

/// Builds a `VeyTx::Unshield` spending shielded notes owned by `sender` into a public `vylt_t...`
/// destination (`to_pubkey`) with optional exchange `memo_tag` and shielded change back to `sender`.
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
    let local_acc = build_local_accumulator(&notes)?;

    let (selected, total_in) =
        select_unspent_vylt_notes(sender, &notes, needed, "private balance")?;
    let change_motes = total_in - needed;
    let mut shielded_change = Vec::new();
    let mut out_blind_sum = Scalar::ZERO;
    if change_motes > 0 {
        let (chg_out, chg_blind) = build_stealth_note_output(
            rng,
            &sender.address(),
            change_motes,
            "change",
            0,
            "failed deriving change stealth address",
        )?;
        out_blind_sum += chg_blind;
        shielded_change.push(chg_out);
    }

    let transparent_outputs = vec![TransparentOutput {
        to_pubkey,
        amount_motes,
        memo_tag,
    }];
    let prepared = prepare_merkle_spends(sender, &local_acc, selected)?;
    let chg_cms: Vec<[u8; 32]> = shielded_change.iter().map(|o| o.commitment_hash).collect();
    let binding = compute_unshield_tx_binding(
        anchor_root,
        &prepared.spend_pairs,
        &chg_cms,
        &transparent_outputs,
        fee_motes,
    );
    let inputs = finalize_merkle_spends(rng, prepared.spends, &binding)?;
    let excess_proof = prove_blinding_excess(rng, out_blind_sum - prepared.in_blind_sum, &binding);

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

/// Shields exact `amount_motes` to `recipient` via `client` using `DEFAULT_FEE_MOTES`.
pub fn shield_to_address_motes(
    rng: &mut impl CryptoRngCore,
    client: &RpcClient,
    recipient: &StealthAddress,
    amount_motes: u64,
    memo: &str,
) -> Result<SubmitTxResponse, String> {
    let notes = client.fetch_notes()?;
    let anchor_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let tx = build_shield_tx(
        rng,
        anchor_root,
        recipient,
        amount_motes,
        DEFAULT_FEE_MOTES,
        memo,
    )?;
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
