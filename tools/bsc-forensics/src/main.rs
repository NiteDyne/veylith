//! Deterministic BSC archive indexer CLI for Veylith Genesis restitution.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use bsc_forensics::rpc::{fetch_archive_dataset, RpcFetchConfig};
use bsc_forensics::{
    render_csv, run_forensics, sample_archive_dataset, ArchiveDataset, ExcludedAddress,
};
use veylith_ledger::{LedgerState, MOTES_PER_VYLT};

fn print_usage() {
    println!(
        "Veylith Deterministic BSC Forensics Indexer\n\
         \n\
         USAGE:\n\
         \tcargo run -p bsc-forensics -- (--demo | --input <archive.json> | --rpc <url> --token <0x...> --from-block <u64> --cutoff-block <u64>) [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--demo                 Run deterministic sample dataset + independent verification\n\
         \t--input <path>         Path to archived BSC transfer/presale JSON dataset\n\
         \t--rpc <url>            Live EVM/BSC JSON-RPC HTTP/HTTPS endpoint\n\
         \t--token <0x...>        ERC-20 contract address to scan Transfer logs from\n\
         \t--presale <0x...>      Optional presale contract address\n\
         \t--presale-topic0 <0x>  Optional 32-byte event topic0 hex for presale logs\n\
         \t--from-block <u64>     Start block number for RPC log scan\n\
         \t--cutoff-block <u64>   Abandonment cutoff block number for RPC scan\n\
         \t--chunk-size <u64>     Initial eth_getLogs block range (default: 2000)\n\
         \t--exclusions <path>    JSON array file of ExcludedAddress entries (default: [])\n\
         \t--save-archive <path>  Save fetched ArchiveDataset JSON to disk\n\
         \t--out-csv <path>       Write community-auditable victim CSV table\n\
         \t--out-proofs <path>    Write JSON Merkle claim proofs\n\
         \t-h, --help             Print this help message"
    );
}

fn take_opt_flag(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, String> {
    let Some(pos) = args.iter().position(|a| a == flag) else {
        return Ok(None);
    };
    if pos + 1 >= args.len() {
        return Err(format!("{flag} requires a value"));
    }
    let val = args.remove(pos + 1);
    args.remove(pos);
    Ok(Some(val))
}

fn run_cli() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let is_demo = if let Some(pos) = args.iter().position(|a| a == "--demo") {
        args.remove(pos);
        true
    } else {
        false
    };
    let input_path = take_opt_flag(&mut args, "--input")?;
    let rpc_url = take_opt_flag(&mut args, "--rpc")?;
    let token_contract = take_opt_flag(&mut args, "--token")?;
    let presale_contract = take_opt_flag(&mut args, "--presale")?;
    let presale_topic0 = take_opt_flag(&mut args, "--presale-topic0")?;
    let from_block_raw = take_opt_flag(&mut args, "--from-block")?;
    let cutoff_block_raw = take_opt_flag(&mut args, "--cutoff-block")?;
    let chunk_size_raw = take_opt_flag(&mut args, "--chunk-size")?;
    let exclusions_path = take_opt_flag(&mut args, "--exclusions")?;
    let save_archive_path = take_opt_flag(&mut args, "--save-archive")?;
    let out_csv = take_opt_flag(&mut args, "--out-csv")?;
    let out_proofs = take_opt_flag(&mut args, "--out-proofs")?;

    if !args.is_empty() {
        return Err(format!("unexpected arguments: {}", args.join(" ")));
    }
    let mode_count =
        usize::from(is_demo) + usize::from(input_path.is_some()) + usize::from(rpc_url.is_some());
    if mode_count != 1 {
        return Err(String::from(
            "specify exactly one of --demo, --input <path>, or --rpc <url>",
        ));
    }

    let dataset: ArchiveDataset = if is_demo {
        sample_archive_dataset()
    } else if let Some(path_str) = input_path {
        let path = PathBuf::from(path_str);
        let meta = fs::metadata(&path)
            .map_err(|e| format!("failed inspecting '{}': {e}", path.display()))?;
        if meta.len() > 256 * 1024 * 1024 {
            return Err(format!(
                "archive JSON '{}' exceeds 256 MiB limit",
                path.display()
            ));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid archive JSON: {e}"))?
    } else {
        let url = rpc_url.ok_or_else(|| String::from("missing --rpc"))?;
        let token = token_contract.ok_or_else(|| String::from("--rpc requires --token <0x...>"))?;
        if presale_contract.is_some() && presale_topic0.is_none() {
            return Err(String::from("--presale requires --presale-topic0 <0x...>"));
        }
        let from_block: u64 = from_block_raw
            .ok_or_else(|| String::from("--rpc requires --from-block <u64>"))?
            .parse()
            .map_err(|_| String::from("invalid --from-block u64"))?;
        let cutoff_block: u64 = cutoff_block_raw
            .ok_or_else(|| String::from("--rpc requires --cutoff-block <u64>"))?
            .parse()
            .map_err(|_| String::from("invalid --cutoff-block u64"))?;
        let chunk_size: u64 = match chunk_size_raw {
            Some(s) => s
                .parse()
                .map_err(|_| String::from("invalid --chunk-size u64"))?,
            None => 2_000,
        };
        let exclusions: Vec<ExcludedAddress> = match exclusions_path {
            Some(p) => {
                let meta = fs::metadata(&p)
                    .map_err(|e| format!("failed inspecting exclusions '{p}': {e}"))?;
                if meta.len() > 16 * 1024 * 1024 {
                    return Err(format!("exclusions JSON '{p}' exceeds 16 MiB limit"));
                }
                let raw_ex = fs::read_to_string(&p)
                    .map_err(|e| format!("failed reading exclusions '{p}': {e}"))?;
                serde_json::from_str(&raw_ex)
                    .map_err(|e| format!("invalid exclusions JSON in '{p}': {e}"))?
            }
            None => Vec::new(),
        };
        let cfg = RpcFetchConfig {
            rpc_url: url,
            token_contract: token,
            presale_contract,
            presale_topic0,
            from_block,
            cutoff_block,
            chunk_size,
            max_retries: 3,
        };
        let fetched = fetch_archive_dataset(&cfg, 10_000_000 * MOTES_PER_VYLT, exclusions)?;
        if let Some(save_path) = save_archive_path {
            let body = serde_json::to_string_pretty(&fetched)
                .map_err(|e| format!("serialize fetched archive: {e}"))?;
            fs::write(&save_path, body)
                .map_err(|e| format!("failed writing '{save_path}': {e}"))?;
            println!("Saved fetched BSC archive dataset to {save_path}");
        }
        fetched
    };

    let result = run_forensics(&dataset).map_err(|e| format!("forensics failed: {e}"))?;

    // Independent reproducibility pass with reversed input log order.
    let mut reversed = dataset.clone();
    reversed.events.reverse();
    reversed.exclusions.reverse();
    let check =
        run_forensics(&reversed).map_err(|e| format!("reproducibility check failed: {e}"))?;
    if check.merkle_root != result.merkle_root || check.csv_blake3_hex != result.csv_blake3_hex {
        return Err(String::from(
            "non-deterministic output detected across log permutations",
        ));
    }

    // Verify all emitted Merkle proofs against RestitutionVault directly.
    let mut ledger = LedgerState::bootstrap(100_000_000, result.merkle_root)
        .map_err(|e| format!("failed booting ledger check: {e}"))?;
    for claim in &result.claims {
        ledger
            .restitution
            .record_claim(
                1,
                claim.bsc_address.as_bytes(),
                claim.allocation_motes,
                &claim.proof,
            )
            .map_err(|e| format!("claim proof failed for {}: {e}", claim.bsc_address))?;
    }

    println!("=== Veylith BSC Forensics Audit Report ===");
    println!("  Cutoff Block          : {}", result.cutoff_block);
    println!(
        "  Post-Cutoff Ignored   : {} event(s)",
        result.post_cutoff_events_ignored
    );
    println!(
        "  Excluded Balances     : {} address(es)",
        result.excluded_addresses
    );
    println!("  Eligible Victims      : {}", result.allocations.len());
    println!(
        "  Restitution Pool      : {} VYLT",
        result.total_restitution_motes / MOTES_PER_VYLT
    );
    println!("  Genesis Merkle Root   : {}", result.merkle_root_hex);
    println!("  Audit CSV BLAKE3      : {}", result.csv_blake3_hex);
    println!("  Reproducibility Check : PASSED (2 independent permutations identical)");
    println!(
        "  Vault Proof Check     : PASSED ({}/{} claims verified)",
        result.claims.len(),
        result.claims.len()
    );

    println!("\nAllocations:");
    for row in &result.allocations {
        let whole = row.allocation_motes / MOTES_PER_VYLT;
        let frac = row.allocation_motes % MOTES_PER_VYLT;
        println!(
            "  leaf #{:<3} | {} | {}.{:09} VYLT",
            row.leaf_index, row.bsc_address, whole, frac
        );
    }

    if let Some(csv_path) = out_csv {
        let csv_body = render_csv(&result.allocations);
        fs::write(&csv_path, csv_body)
            .map_err(|e| format!("failed writing CSV to '{csv_path}': {e}"))?;
        println!("\nWrote audit CSV to {csv_path}");
    }
    if let Some(proofs_path) = out_proofs {
        let proofs_json = serde_json::to_string_pretty(&result.claims)
            .map_err(|e| format!("failed serializing proofs: {e}"))?;
        fs::write(&proofs_path, proofs_json)
            .map_err(|e| format!("failed writing proofs to '{proofs_path}': {e}"))?;
        println!("Wrote claim proofs JSON to {proofs_path}");
    }

    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run_cli() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
