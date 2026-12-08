//! Terminal wallet CLI for Veylith connecting to a `veylith-node`.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rand_core::OsRng;
use veylith_crypto::{
    encode_hex, format_stealth_address, AddressNetwork, AssetId, MlDsa65Keypair, ParsedAddress,
    PaymentDisclosureProof, PaymentUri,
};
use veylith_node::VerifyPqDisclosureRequest;
use veylith_wallet::{
    build_local_accumulator, build_pq_shield_tx, build_pq_shielded_tx, build_pq_transparent_tx,
    build_pq_transparent_tx_offline, build_pq_unshield_tx, build_preferred_private_send_tx,
    build_register_pq_address_tx, build_shield_from_public_tx, build_transparent_send_tx,
    build_unshield_tx, create_disclosure, create_pq_disclosure, format_vylt, parse_vylt_motes,
    scan_notes, scan_pq_notes, shield_to_address_motes, turnstile_privacy_warnings,
    verify_disclosure_via_node, verify_pq_disclosure_via_node, RpcClient, TurnstileFlow,
    WalletStore,
};
use zeroize::Zeroizing;

const MAX_PROOF_FILE_BYTES: u64 = 1024 * 1024;

fn print_usage() {
    println!(
        "Veylith Wallet CLI\n\
         \n\
         USAGE:\n\
         \tcargo run -p veylith-wallet -- [GLOBAL OPTIONS] <COMMAND> [ARGS]\n\
         \n\
         GLOBAL OPTIONS:\n\
         \t--node <url|host:port> Node RPC URL (http://, https://, ws://, wss://; default: 127.0.0.1:8787)\n\
         \t--socks5 <host:port>   Optional RFC 1928 SOCKS5/Tor proxy (e.g. 127.0.0.1:9050; or VEYLITH_SOCKS5_PROXY)\n\
         \t--front-domain <host>  Optional CDN/fronting dial target (or VEYLITH_FRONT_DOMAIN)\n\
         \t--tls-ca <path>        Optional custom PEM CA bundle for self-signed HTTPS/WSS nodes (or VEYLITH_TLS_CA)\n\
         \t--file <path>          Wallet JSON file (default: veylith-wallet.json)\n\
         \t--password-stdin       Read keystore passphrase safely from stdin (first line)\n\
         \t--password <pass>      Keystore passphrase (insecure in ps/history; prefer --password-stdin or VEYLITH_WALLET_PASSWORD)\n\
         \t--max-fee <vylt>       Maximum node fee willing to pay per transaction (default: 1 VYLT)\n\
         \t--legacy-v1            Use deprecated classical v1 addresses and transactions\n\
         \t-h, --help             Print this help message\n\
         \n\
         COMMANDS:\n\
         \tkeygen --name <label>\n\
         \taddress --name <label>\n\
         \tshort-address --name <label>\n\
         \tregister-pq-address --name <label>\n\
         \tpublic-address --name <label>\n\
         \tderive-child --name <label> --index <u32> [--testnet]\n\
         \tsign-public-offline --from <label> [--child-index <u32>] --to <label|VYLTP...> --amount <vylt> --nonce <u64> --fee <vylt> [--memo-tag <u64>] [--out <file>]\n\
         \tbroadcast-raw --tx <file>\n\
         \tpayment-uri --name <label> [--public] [--testnet] [--amount <vylt>] [--memo-tag <u64>]\n\
         \tpublic-balance (--name <label> | --address <VYLTP...>)\n\
         \tfaucet --to <label|addr> [--amount <vylt>]\n\
         \tshield --to <label|addr> --amount <vylt> [--memo <text>]\n\
         \tshield-public --from <label> [--to <label|addr>] --amount <vylt> [--memo <text>]\n\
         \tunshield --from <label> --to <label|VYLTP...> --amount <vylt> [--memo-tag <u64>]\n\
         \tsend-public --from <label> --to <label|VYLTP...> --amount <vylt> [--memo-tag <u64>]\n\
         \tbalance --name <label>\n\
         \tsend --from <label> --to <label|addr> --amount <vylt> [--memo <text>]\n\
         \tdisclose --name <label> --leaf <index> --auditor <text> [--out <file>]\n\
         \tverify-disclosure --leaf <index> --auditor <text> --proof <file>"
    );
}

fn take_bool_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        true
    } else {
        false
    }
}

fn read_password_from_stdin() -> Result<Zeroizing<String>, String> {
    let stdin = io::stdin();
    let mut line = Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading passphrase from stdin: {e}"))?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err(String::from("passphrase read from stdin cannot be empty"));
    }
    Ok(Zeroizing::new(trimmed))
}

fn write_restricted_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed creating proof file '{path}': {e}"))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed writing proof to '{path}': {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed setting proof file permissions '{path}': {e}"))?;
    }
    Ok(())
}

fn take_flag_value(args: &mut Vec<String>, flag: &str) -> Result<String, String> {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .ok_or_else(|| format!("missing required flag {flag}"))?;
    if pos + 1 >= args.len() {
        return Err(format!("{flag} requires a value"));
    }
    let val = args.remove(pos + 1);
    args.remove(pos);
    Ok(val)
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

fn load_store_with_password(path: &Path, password: Option<&str>) -> Result<WalletStore, String> {
    if WalletStore::is_encrypted_file(path) {
        let pass = password.ok_or_else(|| {
            String::from(
                "wallet file is encrypted; pass --password <pass> or set VEYLITH_WALLET_PASSWORD",
            )
        })?;
        return WalletStore::load_encrypted(path, pass);
    }
    WalletStore::load(path)
}

fn save_store_with_password(
    store: &WalletStore,
    path: &Path,
    password: Option<&str>,
) -> Result<(), String> {
    match password {
        Some(pass) => store.save_encrypted(&mut OsRng, path, pass),
        None => store.save(path),
    }
}

fn run_cli() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let node_addr =
        take_opt_flag(&mut args, "--node")?.unwrap_or_else(|| String::from("127.0.0.1:8787"));
    let cli_socks5 = take_opt_flag(&mut args, "--socks5")?;
    let env_socks5 = std::env::var("VEYLITH_SOCKS5_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let socks5_proxy = cli_socks5.or(env_socks5);
    let cli_front = take_opt_flag(&mut args, "--front-domain")?;
    let env_front = std::env::var("VEYLITH_FRONT_DOMAIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let front_domain = cli_front.or(env_front);
    let cli_tls_ca = take_opt_flag(&mut args, "--tls-ca")?;
    let env_tls_ca = std::env::var("VEYLITH_TLS_CA")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let tls_ca = cli_tls_ca.or(env_tls_ca);
    let wallet_path = PathBuf::from(
        take_opt_flag(&mut args, "--file")?.unwrap_or_else(|| String::from("veylith-wallet.json")),
    );
    let legacy_v1 = take_bool_flag(&mut args, "--legacy-v1");
    let max_fee_motes = match take_opt_flag(&mut args, "--max-fee")? {
        Some(raw) => parse_vylt_motes(&raw)?,
        None => veylith_ledger::MOTES_PER_VYLT,
    };
    let pass_stdin = take_bool_flag(&mut args, "--password-stdin");
    let cli_pass = take_opt_flag(&mut args, "--password")?.map(Zeroizing::new);
    if pass_stdin && cli_pass.is_some() {
        return Err(String::from(
            "use either --password-stdin or --password, not both",
        ));
    }
    if cli_pass.is_some() {
        eprintln!(
            "warning: --password exposes your passphrase in process arguments; prefer --password-stdin or VEYLITH_WALLET_PASSWORD"
        );
    }
    let env_pass = std::env::var("VEYLITH_WALLET_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
        .map(Zeroizing::new);
    let password = if pass_stdin {
        Some(read_password_from_stdin()?)
    } else {
        cli_pass.or(env_pass)
    };

    if args.is_empty() {
        return Err(String::from("missing subcommand"));
    }
    let cmd = args.remove(0);

    let mut store =
        load_store_with_password(&wallet_path, password.as_deref().map(|s| s.as_str()))?;
    let mut client = RpcClient::with_socks5_proxy(node_addr, socks5_proxy);
    client.set_front_domain(front_domain);
    if let Some(ca_path) = tls_ca {
        client.set_custom_ca_file(Some(Path::new(&ca_path)))?;
    }
    if !client.is_loopback()
        && !client.is_transport_encrypted()
        && !matches!(
            cmd.as_str(),
            "keygen"
                | "address"
                | "short-address"
                | "public-address"
                | "derive-child"
                | "sign-public-offline"
                | "payment-uri"
        )
    {
        eprintln!(
            "warning: connecting over unencrypted HTTP without https://, wss://, or a SOCKS5/Tor proxy to a non-loopback node"
        );
    }

    let use_pq = |rpc: &RpcClient| -> Result<bool, String> {
        if legacy_v1 {
            Ok(false)
        } else {
            rpc.fetch_state().map(|s| s.pq_only_mode)
        }
    };
    let checked_fee_motes = |rpc: &RpcClient, floor_motes: u64| -> Result<u64, String> {
        let fee = rpc.recommended_fee_motes()?.max(floor_motes);
        if fee > max_fee_motes {
            return Err(format!(
                "node fee {} exceeds --max-fee cap {}",
                format_vylt(fee),
                format_vylt(max_fee_motes)
            ));
        }
        Ok(fee)
    };

    match cmd.as_str() {
        "keygen" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let (pub_addr, short_priv_addr, priv_addr) = {
                let entry = store.create_wallet(&mut OsRng, &name)?;
                if legacy_v1 {
                    (entry.public_address()?, None, entry.formatted_address())
                } else {
                    (
                        entry.pq_public_address()?,
                        Some(entry.pq_short_private_address()?),
                        entry.pq_private_address()?,
                    )
                }
            };
            save_store_with_password(
                &store,
                &wallet_path,
                password.as_deref().map(|s| s.as_str()),
            )?;
            println!("Created wallet '{name}' in {}", wallet_path.display());
            println!("Public address        : {pub_addr}");
            if let Some(short) = short_priv_addr {
                println!(
                    "Short private address : {short} (run `register-pq-address --name {name}` once funded)"
                );
                println!("Offline PQ key bundle : {priv_addr}");
            } else {
                println!("Private address       : {priv_addr}");
            }
        }
        "address" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            if legacy_v1 {
                println!("{}", entry.formatted_address());
            } else {
                println!("{}", entry.pq_private_address()?);
            }
        }
        "short-address" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            println!("{}", entry.pq_short_private_address()?);
        }
        "register-pq-address" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            let fee_motes = checked_fee_motes(
                &client,
                veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES,
            )?;
            let tx = build_register_pq_address_tx(&mut OsRng, &client, entry, fee_motes)?;
            let resp = client.submit_tx(&tx)?;
            let short = entry.pq_short_private_address()?;
            println!(
                "Registered 66-char PQ private address {short} -> finalized at epoch {} round {} (tx {})",
                resp.epoch, resp.committed_round, resp.tx_digest
            );
        }
        "public-address" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            let addr = if legacy_v1 {
                entry.public_address()?
            } else {
                entry.pq_public_address()?
            };
            println!("{addr}");
        }
        "payment-uri" => {
            let name = take_flag_value(&mut args, "--name")?;
            let is_public = take_bool_flag(&mut args, "--public");
            let is_testnet = take_bool_flag(&mut args, "--testnet");
            let amount_motes = match take_opt_flag(&mut args, "--amount")? {
                Some(raw) => Some(parse_vylt_motes(&raw)?),
                None => None,
            };
            let memo_tag = match take_opt_flag(&mut args, "--memo-tag")? {
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --memo-tag '{raw}': expected u64"))?,
                ),
                None => None,
            };
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            let network = if is_testnet {
                AddressNetwork::Testnet
            } else {
                AddressNetwork::Mainnet
            };
            let target = if is_public {
                let pubkey = if legacy_v1 {
                    entry.transparent_keypair()?.public_key()
                } else {
                    entry.pq_signing_keypair()?.account_id()
                };
                ParsedAddress::Public { network, pubkey }
            } else if legacy_v1 {
                ParsedAddress::Shielded {
                    network,
                    address: entry.to_keypair()?.address(),
                }
            } else {
                ParsedAddress::PqShielded {
                    network,
                    address_id: entry.pq_short_private_address_id()?,
                }
            };
            let uri = PaymentUri {
                target,
                amount_motes,
                memo_tag,
            };
            println!("{}", uri.encode());
        }
        "public-balance" => {
            let addr = match take_opt_flag(&mut args, "--address")? {
                Some(raw) => raw,
                None => {
                    let name = take_flag_value(&mut args, "--name")?;
                    let entry = store.get_entry(&name)?;
                    if use_pq(&client)? {
                        entry.pq_public_address()?
                    } else {
                        entry.public_address()?
                    }
                }
            };
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let acct = client.fetch_transparent_account(&addr)?;
            println!(
                "Public address {} | balance: {} | nonce: {}",
                acct.address,
                format_vylt(acct.balance_motes),
                acct.nonce
            );
            for tx in acct.recent_txs {
                let short_digest: String = tx.digest.chars().take(12).collect();
                println!(
                    "  round #{:<4} | {:<15} | {:<20} | tag={:?} | tx={}",
                    tx.committed_round,
                    tx.kind,
                    format_vylt(tx.amount_motes),
                    tx.memo_tag,
                    short_digest
                );
            }
        }
        "unshield" => {
            let from = take_flag_value(&mut args, "--from")?;
            let to = take_flag_value(&mut args, "--to")?;
            let amount_raw = take_flag_value(&mut args, "--amount")?;
            let amount_motes = parse_vylt_motes(&amount_raw)?;
            let memo_tag = match take_opt_flag(&mut args, "--memo-tag")? {
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --memo-tag '{raw}': expected u64"))?,
                ),
                None => None,
            };
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let pq = use_pq(&client)?;
            let fee_motes = checked_fee_motes(&client, 0)?;
            let tx = if pq {
                let sender_entry = store.get_entry(&from)?;
                let to_pk = store.resolve_pq_transparent_pubkey(&to)?;
                let self_target = sender_entry
                    .pq_signing_keypair()
                    .map(|kp| kp.account_id() == to_pk)
                    .unwrap_or(false);
                for notice in
                    turnstile_privacy_warnings(TurnstileFlow::Unshield, amount_motes, self_target)
                {
                    eprintln!("privacy notice: {notice}");
                }
                build_pq_unshield_tx(
                    &mut OsRng,
                    &client,
                    sender_entry,
                    to_pk,
                    amount_motes,
                    fee_motes,
                    memo_tag,
                )?
            } else {
                let sender = store.get_keypair(&from)?;
                let to_pk = store.resolve_transparent_pubkey(&to)?;
                let self_target = store
                    .get_entry(&from)
                    .and_then(|e| e.transparent_keypair())
                    .map(|kp| kp.public_key() == to_pk)
                    .unwrap_or(false);
                for notice in
                    turnstile_privacy_warnings(TurnstileFlow::Unshield, amount_motes, self_target)
                {
                    eprintln!("privacy notice: {notice}");
                }
                build_unshield_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    to_pk,
                    amount_motes,
                    memo_tag,
                    fee_motes,
                )?
            };
            let resp = client.submit_tx(&tx)?;
            println!(
                "Unshielded {} from '{from}' -> finalized at epoch {} round {} (tx {})",
                format_vylt(amount_motes),
                resp.epoch,
                resp.committed_round,
                resp.tx_digest
            );
        }
        "send-public" => {
            let from = take_flag_value(&mut args, "--from")?;
            let to = take_flag_value(&mut args, "--to")?;
            let amount_raw = take_flag_value(&mut args, "--amount")?;
            let amount_motes = parse_vylt_motes(&amount_raw)?;
            let memo_tag = match take_opt_flag(&mut args, "--memo-tag")? {
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --memo-tag '{raw}': expected u64"))?,
                ),
                None => None,
            };
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let fee_motes = checked_fee_motes(&client, 0)?;
            let tx = if use_pq(&client)? {
                let sender = store.get_entry(&from)?.pq_signing_keypair()?;
                let to_pk = store.resolve_pq_transparent_pubkey(&to)?;
                build_pq_transparent_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    to_pk,
                    amount_motes,
                    fee_motes,
                    memo_tag,
                )?
            } else {
                let sender = store.get_entry(&from)?.transparent_keypair()?;
                let to_pk = store.resolve_transparent_pubkey(&to)?;
                build_transparent_send_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    to_pk,
                    amount_motes,
                    memo_tag,
                    fee_motes,
                )?
            };
            let resp = client.submit_tx(&tx)?;
            println!(
                "Sent {} publicly from '{from}' -> finalized at epoch {} round {} (tx {})",
                format_vylt(amount_motes),
                resp.epoch,
                resp.committed_round,
                resp.tx_digest
            );
        }
        "shield-public" => {
            let from = take_flag_value(&mut args, "--from")?;
            let to = take_opt_flag(&mut args, "--to")?.unwrap_or_else(|| from.clone());
            let amount_raw = take_flag_value(&mut args, "--amount")?;
            let amount_motes = parse_vylt_motes(&amount_raw)?;
            let memo = take_opt_flag(&mut args, "--memo")?.unwrap_or_default();
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let fee_motes = checked_fee_motes(&client, 0)?;
            let tx = if use_pq(&client)? {
                let sender_entry = store.get_entry(&from)?;
                let sender = sender_entry.pq_signing_keypair()?;
                let (owner_pk, kem_pk) =
                    store.resolve_pq_private_target_with_client(&client, &to)?;
                let self_target = sender_entry
                    .pq_note_owner_pk()
                    .map(|pk| pk == owner_pk)
                    .unwrap_or(false);
                for notice in turnstile_privacy_warnings(
                    TurnstileFlow::ShieldFromPublic,
                    amount_motes,
                    self_target,
                ) {
                    eprintln!("privacy notice: {notice}");
                }
                build_pq_shield_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    owner_pk,
                    &kem_pk,
                    amount_motes,
                    fee_motes,
                    &memo,
                )?
            } else {
                let sender = store.get_entry(&from)?.transparent_keypair()?;
                let recipient = store.resolve_address(&to)?;
                let self_target = store
                    .get_entry(&from)
                    .and_then(|e| e.to_keypair())
                    .map(|kp| kp.address() == recipient)
                    .unwrap_or(false);
                for notice in turnstile_privacy_warnings(
                    TurnstileFlow::ShieldFromPublic,
                    amount_motes,
                    self_target,
                ) {
                    eprintln!("privacy notice: {notice}");
                }
                build_shield_from_public_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    &recipient,
                    amount_motes,
                    fee_motes,
                    &memo,
                )?
            };
            let resp = client.submit_tx(&tx)?;
            println!(
                "Shielded {} from public '{from}' -> finalized at epoch {} round {} (tx {})",
                format_vylt(amount_motes),
                resp.epoch,
                resp.committed_round,
                resp.tx_digest
            );
        }
        "faucet" => {
            let to = take_flag_value(&mut args, "--to")?;
            let amount_vylt = match take_opt_flag(&mut args, "--amount")? {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --amount '{raw}': expected u64"))?,
                None => 100,
            };
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let addr_str = if use_pq(&client)? {
                let pk = store.resolve_pq_transparent_pubkey(&to)?;
                veylith_crypto::format_transparent_address(&pk)
            } else {
                let recipient = store.resolve_address(&to)?;
                format_stealth_address(&recipient)
            };
            let resp = client.request_faucet(&addr_str, amount_vylt)?;
            println!(
                "Faucet funded {amount_vylt} test VYLT -> finalized at epoch {} round {} (tx {})",
                resp.epoch, resp.committed_round, resp.tx_digest
            );
        }
        "shield" => {
            let to = take_flag_value(&mut args, "--to")?;
            let amount_raw = take_flag_value(&mut args, "--amount")?;
            let amount_motes = parse_vylt_motes(&amount_raw)?;
            let memo = take_opt_flag(&mut args, "--memo")?
                .unwrap_or_else(|| String::from("ops-float-shield"));
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            if use_pq(&client)? {
                return Err(String::from(
                    "legacy ops-float shield is disabled in PQ-only mode; fund a PQ public address via `faucet` and move to private via `shield-public`",
                ));
            }
            let recipient = store.resolve_address(&to)?;
            let resp =
                shield_to_address_motes(&mut OsRng, &client, &recipient, amount_motes, &memo)?;
            println!(
                "Shielded {} -> finalized at epoch {} round {} (tx {})",
                format_vylt(amount_motes),
                resp.epoch,
                resp.committed_round,
                resp.tx_digest
            );
        }
        "balance" => {
            let name = take_flag_value(&mut args, "--name")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            if use_pq(&client)? {
                let entry = store.get_entry(&name)?;
                let pq_notes = client.fetch_pq_notes()?;
                let scanned = scan_pq_notes(entry, &pq_notes)?;
                let unspent_total: u64 = scanned
                    .iter()
                    .filter(|n| !n.spent)
                    .fold(0u64, |acc, n| acc.saturating_add(n.value_motes));
                println!(
                    "Wallet '{name}' unspent PQ shielded balance: {}",
                    format_vylt(unspent_total)
                );
                for note in scanned {
                    let status = if note.spent { "spent" } else { "unspent" };
                    println!(
                        "  leaf #{:<3} | {:<7} | {:<22} | memo='{}'",
                        note.leaf_index,
                        status,
                        format_vylt(note.value_motes),
                        note.memo_text
                    );
                }
            } else {
                let kp = store.get_keypair(&name)?;
                let notes = client.fetch_notes()?;
                let _acc = build_local_accumulator(&notes)?;
                let scanned = scan_notes(&kp, &notes);
                let unspent_total: u64 = scanned
                    .iter()
                    .filter(|n| !n.spent && n.asset_id == AssetId::NATIVE_VYLT)
                    .fold(0u64, |acc, n| acc.saturating_add(n.value_motes));
                println!(
                    "Wallet '{name}' unspent balance: {}",
                    format_vylt(unspent_total)
                );
                for note in scanned {
                    let status = if note.spent { "spent" } else { "unspent" };
                    let amount_display = if note.asset_id == AssetId::NATIVE_VYLT {
                        format_vylt(note.value_motes)
                    } else {
                        format!(
                            "{} units (asset {}..)",
                            note.value_motes,
                            &encode_hex(&note.asset_id.0)[..8]
                        )
                    };
                    println!(
                        "  leaf #{:<3} | {:<7} | {:<22} | memo='{}'",
                        note.leaf_index, status, amount_display, note.memo_text
                    );
                }
            }
        }
        "send" => {
            let from = take_flag_value(&mut args, "--from")?;
            let to = take_flag_value(&mut args, "--to")?;
            let amount_raw = take_flag_value(&mut args, "--amount")?;
            let amount_motes = parse_vylt_motes(&amount_raw)?;
            let memo = take_opt_flag(&mut args, "--memo")?.unwrap_or_default();
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let fee_motes = checked_fee_motes(&client, 0)?;
            let tx = if use_pq(&client)? {
                let sender_entry = store.get_entry(&from)?;
                let (owner_pk, kem_pk) =
                    store.resolve_pq_private_target_with_client(&client, &to)?;
                build_pq_shielded_tx(
                    &mut OsRng,
                    &client,
                    sender_entry,
                    owner_pk,
                    &kem_pk,
                    amount_motes,
                    fee_motes,
                    &memo,
                )?
            } else {
                let sender = store.get_keypair(&from)?;
                let recipient = store.resolve_address(&to)?;
                build_preferred_private_send_tx(
                    &mut OsRng,
                    &client,
                    &sender,
                    &recipient,
                    amount_motes,
                    fee_motes,
                    &memo,
                )?
            };
            let resp = client.submit_tx(&tx)?;
            println!(
                "Sent {} from '{from}' -> finalized at epoch {} round {} (tx {})",
                format_vylt(amount_motes),
                resp.epoch,
                resp.committed_round,
                resp.tx_digest
            );
        }
        "derive-child" => {
            let name = take_flag_value(&mut args, "--name")?;
            let idx_raw = take_flag_value(&mut args, "--index")?;
            let index = idx_raw
                .parse::<u32>()
                .map_err(|_| format!("invalid --index '{idx_raw}': expected u32"))?;
            let testnet = take_bool_flag(&mut args, "--testnet");
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&name)?;
            let master_seed = entry.pq_signing_keypair()?.to_seed();
            let child = MlDsa65Keypair::derive_child(&master_seed, index)
                .map_err(|e| format!("ML-DSA-65 child derivation failed: {e}"))?;
            let net = if testnet {
                AddressNetwork::Testnet
            } else {
                AddressNetwork::Mainnet
            };
            println!(
                "child #{index} | address={} | account_id={}",
                child.public_key().transparent_address_for_network(net),
                encode_hex(&child.account_id())
            );
        }
        "sign-public-offline" => {
            let from = take_flag_value(&mut args, "--from")?;
            let child_idx = match take_opt_flag(&mut args, "--child-index")? {
                Some(raw) => Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --child-index '{raw}': expected u32"))?,
                ),
                None => None,
            };
            let to = take_flag_value(&mut args, "--to")?;
            let amount_motes = parse_vylt_motes(&take_flag_value(&mut args, "--amount")?)?;
            let nonce_raw = take_flag_value(&mut args, "--nonce")?;
            let nonce = nonce_raw
                .parse::<u64>()
                .map_err(|_| format!("invalid --nonce '{nonce_raw}': expected u64"))?;
            let fee_motes = parse_vylt_motes(&take_flag_value(&mut args, "--fee")?)?;
            let memo_tag = match take_opt_flag(&mut args, "--memo-tag")? {
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --memo-tag '{raw}': expected u64"))?,
                ),
                None => None,
            };
            let out_file = take_opt_flag(&mut args, "--out")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let entry = store.get_entry(&from)?;
            let sender = if let Some(idx) = child_idx {
                let master_seed = entry.pq_signing_keypair()?.to_seed();
                MlDsa65Keypair::derive_child(&master_seed, idx)
                    .map_err(|e| format!("ML-DSA-65 child derivation failed: {e}"))?
            } else {
                entry.pq_signing_keypair()?
            };
            let to_pubkey = store.resolve_pq_transparent_pubkey(&to)?;
            let tx = build_pq_transparent_tx_offline(
                &mut OsRng,
                &sender,
                nonce,
                to_pubkey,
                amount_motes,
                fee_motes,
                memo_tag,
            )?;
            let json = serde_json::to_string_pretty(&tx)
                .map_err(|e| format!("failed serializing offline tx: {e}"))?;
            if let Some(path) = out_file {
                write_restricted_file(&path, json.as_bytes())?;
                println!(
                    "Signed offline PqTransparent tx (nonce={nonce}, amount={}) -> {path}",
                    format_vylt(amount_motes)
                );
            } else {
                println!("{json}");
            }
        }
        "broadcast-raw" => {
            let tx_file = take_flag_value(&mut args, "--tx")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let meta = fs::metadata(&tx_file)
                .map_err(|e| format!("failed reading tx file metadata '{tx_file}': {e}"))?;
            if meta.len() > 2 * 1024 * 1024 {
                return Err(format!("tx file '{tx_file}' exceeds 2 MiB limit"));
            }
            let raw = fs::read_to_string(&tx_file)
                .map_err(|e| format!("failed reading tx file '{tx_file}': {e}"))?;
            let tx: veylith_ledger::VeyTx =
                serde_json::from_str(&raw).map_err(|e| format!("invalid VeyTx JSON: {e}"))?;
            let resp = client.submit_tx(&tx)?;
            println!(
                "Broadcast raw tx -> epoch {} round {} (tx {})",
                resp.epoch, resp.committed_round, resp.tx_digest
            );
        }
        "disclose" => {
            let name = take_flag_value(&mut args, "--name")?;
            let leaf_raw = take_flag_value(&mut args, "--leaf")?;
            let leaf_index = leaf_raw
                .parse::<usize>()
                .map_err(|_| format!("invalid --leaf '{leaf_raw}': expected usize"))?;
            let auditor = take_opt_flag(&mut args, "--auditor")?;
            let out_file = take_opt_flag(&mut args, "--out")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            if use_pq(&client)? {
                let entry = store.get_entry(&name)?;
                let opening = create_pq_disclosure(&client, entry, leaf_index)?;
                let json = serde_json::to_string_pretty(&opening)
                    .map_err(|e| format!("failed serializing PQ disclosure: {e}"))?;
                if let Some(path) = out_file {
                    write_restricted_file(&path, json.as_bytes())?;
                    println!(
                        "Wrote scoped PQ payment disclosure opening for leaf #{leaf_index} to {path}"
                    );
                } else {
                    println!("{json}");
                }
            } else {
                let auditor = auditor.ok_or_else(|| {
                    String::from("missing --auditor <text> for classical disclosure")
                })?;
                let owner = store.get_keypair(&name)?;
                let proof = create_disclosure(&mut OsRng, &client, &owner, leaf_index, &auditor)?;
                let json = serde_json::to_string_pretty(&proof)
                    .map_err(|e| format!("failed serializing proof: {e}"))?;
                if let Some(path) = out_file {
                    write_restricted_file(&path, json.as_bytes())?;
                    println!(
                        "Wrote scoped payment disclosure proof for leaf #{leaf_index} to {path}"
                    );
                } else {
                    println!("{json}");
                }
            }
        }
        "verify-disclosure" => {
            let leaf_opt = take_opt_flag(&mut args, "--leaf")?;
            let auditor_opt = take_opt_flag(&mut args, "--auditor")?;
            let proof_file = take_flag_value(&mut args, "--proof")?;
            if !args.is_empty() {
                return Err(format!("unexpected arguments: {}", args.join(" ")));
            }
            let meta = fs::metadata(&proof_file)
                .map_err(|e| format!("failed reading proof file metadata '{proof_file}': {e}"))?;
            if meta.len() > MAX_PROOF_FILE_BYTES {
                return Err(format!(
                    "proof file '{proof_file}' exceeds {MAX_PROOF_FILE_BYTES} bytes"
                ));
            }
            let raw = fs::read_to_string(&proof_file)
                .map_err(|e| format!("failed reading proof file '{proof_file}': {e}"))?;
            if let Ok(mut pq_req) = serde_json::from_str::<VerifyPqDisclosureRequest>(&raw) {
                if let Some(leaf_raw) = leaf_opt {
                    pq_req.leaf_index = leaf_raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --leaf '{leaf_raw}': expected usize"))?;
                }
                let resp = verify_pq_disclosure_via_node(&client, &pq_req)?;
                println!(
                    "PQ Disclosure verified={} | leaf #{} | amount={} | owner_pk={:?}",
                    resp.verified,
                    resp.leaf_index,
                    format_vylt(resp.value_motes),
                    resp.owner_pk
                );
                if !resp.verified {
                    return Err(String::from("PQ disclosure verification failed"));
                }
            } else {
                let leaf_raw = leaf_opt
                    .ok_or_else(|| String::from("missing --leaf <index> for classical proof"))?;
                let leaf_index = leaf_raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --leaf '{leaf_raw}': expected usize"))?;
                let auditor = auditor_opt
                    .ok_or_else(|| String::from("missing --auditor <text> for classical proof"))?;
                let proof: PaymentDisclosureProof = serde_json::from_str(&raw)
                    .map_err(|e| format!("invalid disclosure proof JSON: {e}"))?;
                let resp = verify_disclosure_via_node(&client, leaf_index, &auditor, &proof)?;
                println!(
                    "Disclosure verified={} | leaf #{} | amount={} | recipient_address={} | recipient_view_pk={} | recipient_spend_pk={}",
                    resp.verified,
                    resp.leaf_index,
                    format_vylt(resp.amount_motes),
                    resp.recipient_address,
                    resp.recipient_view_pk,
                    resp.recipient_spend_pk
                );
                if !resp.verified {
                    return Err(String::from("disclosure proof verification failed"));
                }
            }
        }
        other => return Err(format!("unknown command '{other}'")),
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
