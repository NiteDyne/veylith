//! Amount formatting, note scanning, and local Merkle accumulator verification.

use std::collections::HashSet;

use curve25519_dalek::scalar::Scalar;
use veylith_crypto::pq_kem::recover_hybrid_stealth_secret;
use veylith_crypto::{
    decode_hex32, decrypt_note_memo, derive_key_image_nullifier, encode_hex, AssetId,
    MerkleAccumulator, StealthAddress, StealthKeypair, ValueCommitment,
};
use veylith_ledger::{ShieldedOutput, MOTES_PER_VYLT};
use veylith_node::{
    parse_stealth_address_hex, CommittedOutputDto, NotesResponse, DEFAULT_NOTES_PAGE_LIMIT,
};

use crate::transport::RpcClient;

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

/// Parses native (`VYLTZ...`/`VYTZ...`) or transitional hex stealth addresses into `StealthAddress`.
pub fn parse_stealth_address(raw: &str) -> Result<StealthAddress, String> {
    parse_stealth_address_hex(raw)
}

/// Decrypted note owned by a scanned wallet.
#[derive(Clone, Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ScannedNote {
    pub leaf_index: usize,
    #[zeroize(skip)]
    pub asset_id: AssetId,
    #[zeroize(skip)]
    pub output: ShieldedOutput,
    pub value_motes: u64,
    pub blinding: Scalar,
    pub memo_text: String,
    pub nullifier: [u8; 32],
    pub spent: bool,
}

/// Recovers `(one_time_spend_sk, shared_scalar)` for a classical or hybrid PQ (`ML-KEM-768`) `ShieldedOutput`.
pub fn recover_output_with_pq(
    keypair: &StealthKeypair,
    output: &ShieldedOutput,
) -> Option<(Scalar, Scalar)> {
    if let Some(ref kem_ct) = output.pq_kem_ct {
        let kem_kp = keypair.hybrid_kem_keypair()?;
        recover_hybrid_stealth_secret(keypair, kem_kp, &output.stealth, kem_ct)
            .ok()
            .map(|r| (r.one_time_spend_sk(), r.shared_scalar()))
    } else {
        keypair.recover_output(&output.stealth)
    }
}

/// Scans `outputs` with `keypair`'s view/spend keys, verifying commitment and memo consistency.
pub fn scan_outputs(
    keypair: &StealthKeypair,
    outputs: &[CommittedOutputDto],
    spent_nullifiers: &[String],
) -> Vec<ScannedNote> {
    let spent_set: HashSet<&str> = spent_nullifiers.iter().map(String::as_str).collect();
    let mut found = Vec::new();
    for item in outputs {
        if item.output.compute_commitment_for_output() != item.output.commitment_hash {
            continue;
        }
        let Some((spend_sk, shared)) = recover_output_with_pq(keypair, &item.output) else {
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
            memo_text: plain.note_text.clone(),
            nullifier: nf,
            spent,
        });
    }
    found
}

/// Scans `NotesResponse` with `keypair`'s view/spend keys, verifying commitment and memo consistency.
pub fn scan_notes(keypair: &StealthKeypair, notes: &NotesResponse) -> Vec<ScannedNote> {
    scan_outputs(keypair, &notes.outputs, &notes.spent_nullifiers)
}

/// Client-side incremental note and Merkle accumulator state synchronized across paginated `/api/notes` fetches.
#[derive(Clone, Debug, Default)]
pub struct NoteSyncState {
    accumulator: MerkleAccumulator,
    outputs: Vec<CommittedOutputDto>,
    spent_nullifiers: Vec<String>,
    anchor_root: String,
    generation: u64,
}

impl NoteSyncState {
    /// Creates an empty incremental note sync state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears cached outputs and resets the local Merkle accumulator after a chain reset.
    pub fn reset(&mut self) {
        self.accumulator = MerkleAccumulator::default();
        self.outputs.clear();
        self.spent_nullifiers.clear();
        self.anchor_root.clear();
        self.generation = self.generation.saturating_add(1);
    }

    /// Returns the reset generation counter incremented whenever state resets to genesis.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the number of contiguous outputs already applied to the local accumulator.
    pub fn synced_leaves(&self) -> usize {
        self.outputs.len()
    }

    /// Returns the locally verified incremental Merkle accumulator.
    pub fn accumulator(&self) -> &MerkleAccumulator {
        &self.accumulator
    }

    /// Returns all locally synced committed note DTOs in contiguous leaf order.
    pub fn outputs(&self) -> &[CommittedOutputDto] {
        &self.outputs
    }

    /// Returns the latest set of spent nullifier hex strings reported by the node.
    pub fn spent_nullifiers(&self) -> &[String] {
        &self.spent_nullifiers
    }

    /// Returns the latest node anchor root hex string.
    pub fn anchor_root(&self) -> &str {
        &self.anchor_root
    }

    /// Materializes a full `NotesResponse` snapshot from locally cached sync state.
    pub fn as_notes_response(&self) -> NotesResponse {
        let total_outputs = self.outputs.len();
        NotesResponse {
            anchor_root: self.anchor_root.clone(),
            spent_nullifiers: self.spent_nullifiers.clone(),
            outputs: self.outputs.clone(),
            from_leaf: 0,
            total_outputs,
            has_more: false,
        }
    }

    /// Appends a contiguous `NotesResponse` page into the incremental Merkle accumulator.
    pub fn apply_page(&mut self, page: NotesResponse) -> Result<usize, String> {
        let mut added = 0usize;
        for item in page.outputs {
            let expected_idx = self.outputs.len();
            if item.leaf_index != expected_idx {
                return Err(format!(
                    "non-contiguous note leaf_index {} (expected {expected_idx})",
                    item.leaf_index
                ));
            }
            if item.output.compute_commitment_for_output() != item.output.commitment_hash {
                return Err(format!(
                    "corrupted commitment hash at leaf_index {}",
                    item.leaf_index
                ));
            }
            self.accumulator.append(item.output.commitment_hash);
            self.outputs.push(item);
            added += 1;
        }
        self.anchor_root = page.anchor_root;
        self.spent_nullifiers = page.spent_nullifiers;
        Ok(added)
    }

    /// Verifies that the local incremental accumulator root matches the latest node `anchor_root`.
    pub fn verify_anchor(&self) -> Result<(), String> {
        let expected_root = decode_hex32(&self.anchor_root)
            .ok_or_else(|| String::from("node returned invalid anchor_root hex"))?;
        if self.accumulator.root() != expected_root {
            return Err(String::from(
                "local accumulator root mismatch against node anchor_root",
            ));
        }
        Ok(())
    }

    /// Incrementally synchronizes new committed outputs using `DEFAULT_NOTES_PAGE_LIMIT`.
    pub fn sync_from_client(&mut self, client: &RpcClient) -> Result<usize, String> {
        self.sync_from_client_with_page_size(client, DEFAULT_NOTES_PAGE_LIMIT)
    }

    /// Incrementally synchronizes new committed outputs in chunks of `page_limit`, resetting once on node re-genesis.
    pub fn sync_from_client_with_page_size(
        &mut self,
        client: &RpcClient,
        page_limit: usize,
    ) -> Result<usize, String> {
        const MAX_SYNC_PAGES: usize = 1_024;
        let limit = page_limit.max(1);
        let mut attempt_reset = false;

        loop {
            let had_prior_state = !self.outputs.is_empty();
            let mut total_added = 0usize;
            let mut needs_reset = false;
            let mut pages = 0usize;

            loop {
                if pages >= MAX_SYNC_PAGES {
                    return Err(String::from("exceeded maximum /api/notes pagination depth"));
                }
                pages += 1;
                let cursor = self.outputs.len();
                let page = client.fetch_notes_page(cursor, limit)?;
                if page.total_outputs < cursor {
                    needs_reset = true;
                    break;
                }
                if page.outputs.is_empty() && (page.has_more || cursor < page.total_outputs) {
                    return Err(String::from(
                        "node returned empty non-terminal /api/notes page",
                    ));
                }
                let more = page.has_more;
                let expected_total = page.total_outputs;
                total_added = total_added.saturating_add(self.apply_page(page)?);
                if !more && self.outputs.len() >= expected_total {
                    break;
                }
            }

            if needs_reset {
                if attempt_reset {
                    return Err(String::from(
                        "node note count regressed repeatedly during sync",
                    ));
                }
                self.reset();
                attempt_reset = true;
                continue;
            }

            if let Err(err) = self.verify_anchor() {
                if had_prior_state && !attempt_reset {
                    self.reset();
                    attempt_reset = true;
                    continue;
                }
                return Err(err);
            }

            return Ok(total_added);
        }
    }

    /// Scans all locally synced outputs for `keypair`.
    pub fn scan_for_keypair(&self, keypair: &StealthKeypair) -> Vec<ScannedNote> {
        scan_outputs(keypair, &self.outputs, &self.spent_nullifiers)
    }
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
        if item.output.compute_commitment_for_output() != item.output.commitment_hash {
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
