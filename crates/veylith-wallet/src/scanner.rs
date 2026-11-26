//! Amount formatting, note scanning, and local Merkle accumulator verification.

use std::collections::HashSet;

use curve25519_dalek::scalar::Scalar;
use veylith_crypto::{
    decode_hex32, decrypt_note_memo, derive_key_image_nullifier, encode_hex, AssetId,
    MerkleAccumulator, StealthAddress, StealthKeypair, ValueCommitment,
};
use veylith_ledger::{ShieldedOutput, MOTES_PER_VYLT};
use veylith_node::{parse_stealth_address_hex, NotesResponse};

/// Formats `motes` in VYLT (`1 VYLT = 10^9 motes`).
pub fn format_vylt(motes: u64) -> String {
    let whole = motes / MOTES_PER_VYLT;
    let frac = motes % MOTES_PER_VYLT;
    if frac == 0 {
        format!("{whole} VYLT")
    } else {
        let frac_str = format!("{frac:09}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{whole}.{trimmed} VYLT")
    }
}

/// Parses a positive decimal VYLT string (up to 9 decimal places) into exact integer `motes`.
pub fn parse_vylt_motes(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from("amount cannot be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(String::from("amount must be greater than zero"));
    }
    let unsigned = trimmed.strip_prefix('+').unwrap_or(trimmed);
    let (whole_str, frac_str) = match unsigned.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err(String::from(
                    "invalid decimal amount: multiple '.' separators",
                ));
            }
            (w, f)
        }
        None => (unsigned, ""),
    };
    if whole_str.is_empty() && frac_str.is_empty() {
        return Err(String::from("invalid decimal amount"));
    }
    if (!whole_str.is_empty() && !whole_str.bytes().all(|b| b.is_ascii_digit()))
        || (!frac_str.is_empty() && !frac_str.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(String::from(
            "amount must contain only ASCII digits and optional decimal point",
        ));
    }
    if frac_str.len() > 9 {
        return Err(String::from(
            "VYLT precision supports at most 9 decimal places",
        ));
    }

    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| String::from("amount whole part overflows u64"))?
    };

    let mut frac_motes: u64 = 0;
    if !frac_str.is_empty() {
        let padded = format!("{frac_str:0<9}");
        frac_motes = padded
            .parse::<u64>()
            .map_err(|_| String::from("invalid fractional VYLT digits"))?;
    }

    let total = whole
        .checked_mul(MOTES_PER_VYLT)
        .and_then(|v| v.checked_add(frac_motes))
        .ok_or_else(|| String::from("amount overflows u64 motes"))?;
    if total == 0 {
        return Err(String::from("amount must be greater than zero"));
    }
    Ok(total)
}

/// Parses `<view_pk_hex>:<spend_pk_hex>` or concatenated 128-char hex into `StealthAddress`.
pub fn parse_stealth_address(raw: &str) -> Result<StealthAddress, String> {
    parse_stealth_address_hex(raw)
}

/// Decrypted note owned by a scanned wallet.
#[derive(Clone, Debug)]
pub struct ScannedNote {
    pub leaf_index: usize,
    pub asset_id: AssetId,
    pub output: ShieldedOutput,
    pub value_motes: u64,
    pub blinding: Scalar,
    pub memo_text: String,
    pub nullifier: [u8; 32],
    pub spent: bool,
}

/// Scans `NotesResponse` with `keypair`'s view/spend keys, verifying commitment and memo consistency.
pub fn scan_notes(keypair: &StealthKeypair, notes: &NotesResponse) -> Vec<ScannedNote> {
    let spent_set: HashSet<&str> = notes.spent_nullifiers.iter().map(String::as_str).collect();
    let mut found = Vec::new();
    for item in &notes.outputs {
        let expected_cm = ShieldedOutput::compute_commitment(
            item.output.asset_id,
            &item.output.stealth,
            &item.output.value_commit,
            &item.output.memo,
        );
        if expected_cm != item.output.commitment_hash {
            continue;
        }
        let Some((spend_sk, shared)) = keypair.recover_output(&item.output.stealth) else {
            continue;
        };
        let Some(plain) = decrypt_note_memo(shared, &item.output.stealth, &item.output.memo) else {
            continue;
        };
        if plain.value_motes == 0 || plain.asset_id != item.output.asset_id {
            continue;
        }
        if ValueCommitment::commit_asset(plain.asset_id, plain.value_motes, plain.blinding)
            != item.output.value_commit
        {
            continue;
        }
        let nf = derive_key_image_nullifier(spend_sk, &item.output.commitment_hash);
        let nf_hex = encode_hex(&nf);
        let spent = spent_set.contains(nf_hex.as_str());
        found.push(ScannedNote {
            leaf_index: item.leaf_index,
            asset_id: plain.asset_id,
            output: item.output.clone(),
            value_motes: plain.value_motes,
            blinding: plain.blinding,
            memo_text: plain.note_text,
            nullifier: nf,
            spent,
        });
    }
    found
}

/// Reconstructs and authenticates the global Merkle accumulator locally so wallets never
/// query `/api/proof` with a specific `leaf_index` (closing the `lightwalletd` witness leak).
pub fn build_local_accumulator(notes: &NotesResponse) -> Result<MerkleAccumulator, String> {
    let expected_root = decode_hex32(&notes.anchor_root)
        .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
    let mut acc = MerkleAccumulator::default();
    for (expected_idx, item) in notes.outputs.iter().enumerate() {
        if item.leaf_index != expected_idx {
            return Err(format!(
                "non-contiguous note leaf_index {} (expected {expected_idx})",
                item.leaf_index
            ));
        }
        let expected_cm = ShieldedOutput::compute_commitment(
            item.output.asset_id,
            &item.output.stealth,
            &item.output.value_commit,
            &item.output.memo,
        );
        if expected_cm != item.output.commitment_hash {
            return Err(format!(
                "corrupted commitment hash at leaf_index {}",
                item.leaf_index
            ));
        }
        acc.append(item.output.commitment_hash);
    }
    if acc.root() != expected_root {
        return Err(String::from(
            "local accumulator root mismatch against node anchor_root",
        ));
    }
    Ok(acc)
}
