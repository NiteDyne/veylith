//! Binary entrypoint for the Veylith devnet/testnet validator node & JSON-RPC server.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use veylith_crypto::onion::OnionKeypair;
use veylith_crypto::{
    decode_hex32, encode_hex, format_transparent_address, is_valid_non_identity_point,
    parse_transparent_address, DeterministicRng, TrapdoorValidatorKey,
};
use veylith_net::{
    load_peer_book_filtered, resolve_dns_seeds, DandelionConfig, P2pNode, P2pTransport,
    MAX_PERSISTED_PEERS,
};
use veylith_node::http::{HttpServerOptions, TlsServerConfig};
use veylith_node::{
    load_or_generate_faucet_key, load_or_generate_onion_key, load_or_generate_pq_faucet_key,
    load_or_generate_pq_validator_keys, load_or_generate_validator_keys,
    load_pq_genesis_committee_file, parse_faucet_secret_hex, parse_pq_faucet_secret_hex,
    random_os_seed, run_http_server_with_options, try_spawn_p2p_sync_loop, NodeConfig, NodeEngine,
    NodeMode,
};
use veylith_storage::{FileLedgerStore, LedgerStore, RedbLedgerStore};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageBackend {
    Redb,
    File,
}

struct NodeCliConfig {
    bind: String,
    p2p_bind: Option<String>,
    p2p_transport: P2pTransport,
    peers: Vec<SocketAddr>,
    dns_seeds: Vec<String>,
    bridge_peers: Vec<(SocketAddr, [u8; 32])>,
    tcp_peers: Vec<(SocketAddr, [u8; 32])>,
    quic_peers: Vec<(SocketAddr, [u8; 32])>,
    seed: u64,
    explicit_seed: bool,
    mode: NodeMode,
    enable_faucet: bool,
    faucet_secret: Option<Zeroizing<String>>,
    faucet_pubkey: Option<[u8; 32]>,
    faucet_cooldown_secs: u64,
    data_dir: Option<PathBuf>,
    storage: StorageBackend,
    validator_slots: Option<Vec<usize>>,
    observer: bool,
    genesis_committee: Option<PathBuf>,
    epoch_rounds: Option<u64>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_self_signed: bool,
    allowed_hosts: Vec<String>,
    pq_only_mode: bool,
    show_help: bool,
}

fn print_usage() {
    println!(
        "Veylith Devnet & Alpha Testnet Node\n\
         \n\
         USAGE:\n\
         \tcargo run -p veylith-node -- [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--mode <demo|testnet>      Runtime mode (default: demo; testnet disables demo key routes)\n\
         \t--bind <host:port>         HTTP/HTTPS/WS RPC listen address (default: 127.0.0.1:8787)\n\
         \t--p2p-bind <host:port>          Optional live Dandelion++ P2P socket listen address\n\
         \t--p2p-transport <tcp|quic|obfs> P2P transport (default: tcp; obfs hides wire traffic)\n\
         \t--peer <host:port>              Remote P2P peer address (repeatable)\n\
         \t--dns-seed <host:port>          DNS seed host:port to resolve into P2P peers (repeatable)\n\
         \t--bridge-peer <addr>:<hex_pk>   Authenticated ObfsBridge peer endpoint & static 32B hex pubkey (repeatable)\n\
         \t--tcp-peer <addr>:<hex_pk>      Pinned TCP P2P peer endpoint & static 32B hex onion pubkey (repeatable)\n\
         \t--quic-peer <addr>:<hex_id>     Pinned QUIC peer address & 32B hex mTLS identity fingerprint (repeatable)\n\
         \t--validator-slot <index>        Committee validator index owned by this node (repeatable; multi-operator)\n\
         \t--observer                      Run as a read-only PQ sync/observer node (no validator signing keys)\n\
         \t--genesis-committee <path>      Public-only PQ genesis committee JSON file (required for testnet --observer)\n\
         \t--epoch-rounds <u64>            Consensus rounds per epoch (default: 64 demo, 1024 testnet)\n\
         \t--tls-cert <path>               PEM TLS certificate chain for native HTTPS/WSS (requires --tls-key)\n\
         \t--tls-key <path>                PEM TLS private key for native HTTPS/WSS (requires --tls-cert)\n\
         \t--tls-self-signed               Generate ephemeral self-signed HTTPS/WSS cert (written to data dir if set)\n\
         \t--allowed-host <host>           Additional Host header allowed (CDN/fronting; repeatable)\n\
         \t--enable-faucet                 Enable rate-limited POST /api/faucet in testnet mode\n\
         \t--faucet-secret <hex|@path>     Explicit 32B hex testnet faucet secret (or @file)\n\
         \t--faucet-pubkey <VYLTP|hex>     Explicit testnet OpsGasFloat pubkey override (verify-only)\n\
         \t--faucet-cooldown <secs>        Per-IP cooldown between faucet claims (default: 60)\n\
         \t--seed <u64>                    Deterministic genesis seed (default: 20261125)\n\
         \t--data-dir <path>               Optional persistent storage directory (BLAKE3-verified)\n\
         \t--storage <redb|file>           Storage backend when --data-dir is set (default: redb)\n\
         \t--pq-only                       Enforce post-quantum suite v2 only (default)\n\
         \t--legacy-v1                     Enable deprecated classical v1 Ristretto/Trapdoor fallback\n\
         \t-h, --help                      Print this help message"
    );
}

fn read_faucet_secret_arg(raw: String) -> Result<Zeroizing<String>, String> {
    let raw = Zeroizing::new(raw);
    if let Some(path) = raw.strip_prefix('@') {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("failed reading faucet secret file '{path}' metadata: {e}"))?;
        if meta.len() > 4096 {
            return Err(format!("faucet secret file '{path}' exceeds maximum size"));
        }
        let content = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed reading faucet secret file '{path}': {e}"))?,
        );
        return Ok(Zeroizing::new(content.trim().to_string()));
    }
    Ok(Zeroizing::new(raw.trim().to_string()))
}

fn parse_faucet_pubkey_arg(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let pk = if let Ok(addr_pk) = parse_transparent_address(trimmed) {
        addr_pk
    } else {
        decode_hex32(trimmed).ok_or_else(|| {
            format!("invalid --faucet-pubkey '{trimmed}': expected VYLTP... or 64-char hex")
        })?
    };
    if !veylith_crypto::is_valid_account_or_validator_id(&pk) {
        return Err(String::from(
            "invalid --faucet-pubkey: non-canonical or identity account key",
        ));
    }
    Ok(pk)
}

fn parse_args() -> Result<NodeCliConfig, String> {
    let mut cfg = NodeCliConfig {
        bind: String::from("127.0.0.1:8787"),
        p2p_bind: None,
        p2p_transport: P2pTransport::Tcp,
        peers: Vec::new(),
        dns_seeds: Vec::new(),
        bridge_peers: Vec::new(),
        tcp_peers: Vec::new(),
        quic_peers: Vec::new(),
        seed: 20261125,
        explicit_seed: false,
        mode: NodeMode::Demo,
        enable_faucet: false,
        faucet_secret: None,
        faucet_pubkey: None,
        faucet_cooldown_secs: 60,
        data_dir: None,
        storage: StorageBackend::Redb,
        validator_slots: None,
        observer: false,
        genesis_committee: None,
        epoch_rounds: None,
        tls_cert: None,
        tls_key: None,
        tls_self_signed: false,
        allowed_hosts: Vec::new(),
        pq_only_mode: true,
        show_help: false,
    };
    let mut explicit_pq_only = false;
    let mut explicit_legacy_v1 = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "--pq-only" => {
                cfg.pq_only_mode = true;
                explicit_pq_only = true;
            }
            "--legacy-v1" => {
                cfg.pq_only_mode = false;
                explicit_legacy_v1 = true;
            }
            "--mode" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--mode requires demo or testnet"))?;
                cfg.mode = match raw.as_str() {
                    "demo" => NodeMode::Demo,
                    "testnet" => NodeMode::Testnet,
                    _ => return Err(format!("invalid --mode '{raw}': expected demo or testnet")),
                };
            }
            "--bind" => {
                cfg.bind = args
                    .next()
                    .ok_or_else(|| String::from("--bind requires <host:port>"))?;
            }
            "--p2p-bind" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--p2p-bind requires <host:port>"))?;
                cfg.p2p_bind = Some(raw);
            }
            "--p2p-transport" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--p2p-transport requires tcp, quic, or obfs"))?;
                cfg.p2p_transport = match raw.as_str() {
                    "tcp" => P2pTransport::Tcp,
                    "quic" => P2pTransport::Quic,
                    "obfs" | "obfsbridge" => P2pTransport::ObfsBridge,
                    _ => {
                        return Err(format!(
                            "invalid --p2p-transport '{raw}': expected tcp, quic, or obfs"
                        ))
                    }
                };
            }
            "--peer" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--peer requires <host:port>"))?;
                let parsed: SocketAddr = raw
                    .parse()
                    .map_err(|e| format!("invalid --peer '{raw}': {e}"))?;
                cfg.peers.push(parsed);
            }
            "--bridge-peer" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--bridge-peer requires <host:port>:<hex_pk>"))?;
                let (addr_str, hex_pk) = raw.rsplit_once(':').ok_or_else(|| {
                    format!("invalid --bridge-peer '{raw}': expected <host:port>:<64-hex-pubkey>")
                })?;
                let addr: SocketAddr = addr_str
                    .parse()
                    .map_err(|e| format!("invalid address in --bridge-peer '{raw}': {e}"))?;
                let pk = decode_hex32(hex_pk).ok_or_else(|| {
                    format!("invalid 32-byte hex pubkey in --bridge-peer '{raw}'")
                })?;
                if !is_valid_non_identity_point(&pk) {
                    return Err(format!(
                        "invalid non-identity Ristretto255 bridge pubkey in --bridge-peer '{raw}'"
                    ));
                }
                if !cfg.peers.contains(&addr) {
                    cfg.peers.push(addr);
                }
                cfg.bridge_peers.push((addr, pk));
            }
            "--tcp-peer" => {
                let raw = args.next().ok_or_else(|| {
                    String::from("--tcp-peer requires <host:port>:<64-hex-pubkey>")
                })?;
                let (addr_str, hex_pk) = raw.rsplit_once(':').ok_or_else(|| {
                    format!("invalid --tcp-peer '{raw}': expected <host:port>:<64-hex-pubkey>")
                })?;
                let addr: SocketAddr = addr_str
                    .parse()
                    .map_err(|e| format!("invalid address in --tcp-peer '{raw}': {e}"))?;
                let pk = decode_hex32(hex_pk)
                    .ok_or_else(|| format!("invalid 32-byte hex peer pin in --tcp-peer '{raw}'"))?;
                if pk == [0u8; 32] {
                    return Err(format!("all-zero peer pin rejected in --tcp-peer '{raw}'"));
                }
                if !cfg.peers.contains(&addr) {
                    cfg.peers.push(addr);
                }
                cfg.tcp_peers.push((addr, pk));
            }
            "--quic-peer" => {
                let raw = args.next().ok_or_else(|| {
                    String::from("--quic-peer requires <host:port>:<64-hex-peer-id>")
                })?;
                let (addr_str, hex_id) = raw.rsplit_once(':').ok_or_else(|| {
                    format!("invalid --quic-peer '{raw}': expected <host:port>:<64-hex-peer-id>")
                })?;
                let addr: SocketAddr = addr_str
                    .parse()
                    .map_err(|e| format!("invalid address in --quic-peer '{raw}': {e}"))?;
                let peer_id = decode_hex32(hex_id)
                    .ok_or_else(|| format!("invalid 32-byte hex peer ID in --quic-peer '{raw}'"))?;
                if !cfg.peers.contains(&addr) {
                    cfg.peers.push(addr);
                }
                cfg.quic_peers.push((addr, peer_id));
            }
            "--validator-slot" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--validator-slot requires a usize index"))?;
                let slot = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --validator-slot '{raw}': expected usize"))?;
                let list = cfg.validator_slots.get_or_insert_with(Vec::new);
                if !list.contains(&slot) {
                    list.push(slot);
                }
            }
            "--observer" => {
                cfg.observer = true;
            }
            "--genesis-committee" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--genesis-committee requires <path>"))?;
                cfg.genesis_committee = Some(PathBuf::from(raw));
            }
            "--tls-cert" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--tls-cert requires <path>"))?;
                cfg.tls_cert = Some(PathBuf::from(raw));
            }
            "--tls-key" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--tls-key requires <path>"))?;
                cfg.tls_key = Some(PathBuf::from(raw));
            }
            "--tls-self-signed" => {
                cfg.tls_self_signed = true;
            }
            "--allowed-host" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--allowed-host requires <host>"))?;
                cfg.allowed_hosts.push(raw);
            }
            "--enable-faucet" => {
                cfg.enable_faucet = true;
            }
            "--faucet-cooldown" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--faucet-cooldown requires seconds"))?;
                cfg.faucet_cooldown_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --faucet-cooldown '{raw}': expected u64"))?;
            }
            "--dns-seed" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--dns-seed requires <host:port>"))?;
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
                    return Err(format!("invalid --dns-seed '{raw}': expected <host:port>"));
                }
                cfg.dns_seeds.push(trimmed.to_string());
            }
            "--faucet-secret" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--faucet-secret requires <hex|@path>"))?;
                let secret = read_faucet_secret_arg(raw)?;
                cfg.faucet_secret = Some(secret);
            }
            "--faucet-pubkey" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--faucet-pubkey requires <VYLTP...|hex>"))?;
                cfg.faucet_pubkey = Some(parse_faucet_pubkey_arg(&raw)?);
            }
            "--seed" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--seed requires a u64"))?;
                cfg.seed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed '{raw}': expected u64"))?;
                cfg.explicit_seed = true;
            }
            "--epoch-rounds" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--epoch-rounds requires a u64"))?;
                cfg.epoch_rounds = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --epoch-rounds '{raw}': expected u64"))?,
                );
            }
            "--data-dir" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--data-dir requires <path>"))?;
                cfg.data_dir = Some(PathBuf::from(raw));
            }
            "--storage" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--storage requires redb or file"))?;
                cfg.storage = match raw.as_str() {
                    "redb" => StorageBackend::Redb,
                    "file" => StorageBackend::File,
                    _ => return Err(format!("invalid --storage '{raw}': expected redb or file")),
                };
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }
    if cfg.tls_self_signed && (cfg.tls_cert.is_some() || cfg.tls_key.is_some()) {
        return Err(String::from(
            "--tls-self-signed cannot be combined with --tls-cert or --tls-key",
        ));
    }
    if cfg.tls_cert.is_some() ^ cfg.tls_key.is_some() {
        return Err(String::from(
            "--tls-cert and --tls-key must be provided together",
        ));
    }
    if !cfg.quic_peers.is_empty() && cfg.p2p_transport != P2pTransport::Quic {
        return Err(String::from("--quic-peer requires --p2p-transport quic"));
    }
    if !cfg.tcp_peers.is_empty() && cfg.p2p_transport != P2pTransport::Tcp {
        return Err(String::from("--tcp-peer requires --p2p-transport tcp"));
    }
    if cfg.mode == NodeMode::Demo && (cfg.faucet_secret.is_some() || cfg.faucet_pubkey.is_some()) {
        return Err(String::from(
            "--faucet-secret and --faucet-pubkey require --mode testnet",
        ));
    }
    if cfg.enable_faucet && cfg.faucet_pubkey.is_some() && cfg.faucet_secret.is_none() {
        return Err(String::from(
            "--enable-faucet with --faucet-pubkey requires --faucet-secret",
        ));
    }
    if explicit_pq_only && explicit_legacy_v1 {
        return Err(String::from("--pq-only and --legacy-v1 cannot be combined"));
    }
    if cfg.observer {
        if !cfg.pq_only_mode {
            return Err(String::from(
                "--observer cannot be combined with --legacy-v1",
            ));
        }
        if cfg.validator_slots.is_some() {
            return Err(String::from(
                "--observer cannot be combined with --validator-slot",
            ));
        }
        if cfg.enable_faucet || cfg.faucet_secret.is_some() {
            return Err(String::from(
                "--observer cannot be combined with --enable-faucet or --faucet-secret",
            ));
        }
        if cfg.mode == NodeMode::Testnet && cfg.genesis_committee.is_none() && !cfg.explicit_seed {
            return Err(String::from(
                "--observer in --mode testnet requires --genesis-committee <path>",
            ));
        }
    }
    if cfg.genesis_committee.is_some() && !cfg.observer {
        return Err(String::from(
            "--genesis-committee requires --observer (validators load signing keys from --data-dir)",
        ));
    }
    if let Some(ref secret) = cfg.faucet_secret {
        if cfg.pq_only_mode {
            let _ = parse_pq_faucet_secret_hex(secret)?;
        } else {
            let _ = parse_faucet_secret_hex(secret)?;
        }
    }
    if cfg.p2p_bind.is_none() && (!cfg.peers.is_empty() || !cfg.dns_seeds.is_empty()) {
        cfg.p2p_bind = Some(String::from("0.0.0.0:0"));
    }
    if cfg.mode == NodeMode::Demo && !cfg.observer {
        cfg.enable_faucet = true;
    }
    Ok(cfg)
}

fn write_cert_file(path: &PathBuf, pem_bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating cert directory: {e}"))?;
        }
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
    f.write_all(pem_bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("failed writing '{}': {e}", path.display()))
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n");
            print_usage();
            return ExitCode::from(2);
        }
    };
    if cfg.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let (tls_cfg, generated_cert_path) = if cfg.tls_self_signed {
        let mut sans = cfg.allowed_hosts.clone();
        sans.push(cfg.bind.clone());
        match TlsServerConfig::generate_self_signed(&sans) {
            Ok((tls, cert_pem)) => {
                let cert_path = cfg
                    .data_dir
                    .as_ref()
                    .map(|d| d.join("node-tls-cert.pem"))
                    .unwrap_or_else(|| PathBuf::from("node-tls-cert.pem"));
                if let Err(err) = write_cert_file(&cert_path, &cert_pem) {
                    eprintln!("failed writing self-signed certificate PEM: {err}");
                    return ExitCode::FAILURE;
                }
                (Some(tls), Some(cert_path))
            }
            Err(err) => {
                eprintln!("failed generating self-signed TLS cert: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if let (Some(cert), Some(key)) = (&cfg.tls_cert, &cfg.tls_key) {
        match TlsServerConfig::from_pem_files(cert, key) {
            Ok(tls) => (Some(tls), None),
            Err(err) => {
                eprintln!("failed loading TLS certificate/key: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        (None, None)
    };

    let store: Option<Arc<dyn LedgerStore>> = match &cfg.data_dir {
        Some(dir) => match cfg.storage {
            StorageBackend::Redb => match RedbLedgerStore::open(dir) {
                Ok(s) => Some(Arc::new(s)),
                Err(err) => {
                    eprintln!(
                        "failed opening redb ledger store at '{}': {err}",
                        dir.display()
                    );
                    return ExitCode::FAILURE;
                }
            },
            StorageBackend::File => Some(Arc::new(FileLedgerStore::new(dir))),
        },
        None => None,
    };
    if let Some(ref s) = store {
        match s.load_ledger() {
            Ok(Some(persisted)) => {
                if !cfg.pq_only_mode && persisted.pq_only_mode {
                    eprintln!(
                        "failed to boot Veylith node: persisted ledger is irreversibly in pq_only_mode; omit --legacy-v1 to start this node"
                    );
                    return ExitCode::FAILURE;
                }
                if cfg.pq_only_mode && !persisted.pq_only_mode {
                    let last_epoch = persisted
                        .stakes
                        .iter()
                        .map(|st| st.epoch)
                        .max()
                        .unwrap_or(1);
                    let epoch_has_classical = persisted
                        .stakes
                        .iter()
                        .filter(|st| st.epoch == last_epoch && !st.slashed)
                        .any(|st| !veylith_crypto::is_pq_id(&st.burn_commitment));
                    let has_consensus = matches!(s.load_consensus_state(), Ok(Some(_)));
                    if epoch_has_classical && has_consensus {
                        eprintln!(
                            "failed to boot Veylith node: persisted data directory contains an active classical v1 epoch; pass --legacy-v1 until a PQ epoch boundary or use a fresh PQ data directory"
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("failed loading persisted ledger: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    let node_cfg = NodeConfig {
        seed: cfg.seed,
        mode: cfg.mode,
        enable_faucet: cfg.enable_faucet,
        faucet_cooldown_secs: cfg.faucet_cooldown_secs,
        max_faucet_vylt: 100,
        validator_slots: cfg.validator_slots,
        epoch_rounds: cfg.epoch_rounds,
    };
    let (onion_key, p2p_seed) = if cfg.mode == NodeMode::Testnet && !cfg.explicit_seed {
        match load_or_generate_onion_key(cfg.data_dir.as_deref()) {
            Ok(k) => (k, random_os_seed()),
            Err(err) => {
                eprintln!("failed loading/generating CSPRNG onion identity key: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        (
            OnionKeypair::from_seed(cfg.seed ^ 0x4F4E_494F_4E5F_4B45),
            cfg.seed,
        )
    };
    if !cfg.pq_only_mode {
        eprintln!(
            "warning: --legacy-v1 enables deprecated classical v1 Ristretto/Trapdoor paths; omit --legacy-v1 for default PQ-only mode"
        );
    }
    let mut testnet_faucet_pk: Option<[u8; 32]> = None;
    let mut engine_res = if cfg.observer {
        let observer_boot: Result<veylith_node::ValidatedPqGenesisCommittee, String> =
            if let Some(ref path) = cfg.genesis_committee {
                load_pq_genesis_committee_file(path)
            } else {
                let mut pq_rng = DeterministicRng::from_seed(cfg.seed ^ 0x5051_5641_4C5F_4B45);
                let committee = (0..4)
                    .map(|_| {
                        let kp = veylith_crypto::MlDsa65Keypair::generate(&mut pq_rng);
                        veylith_consensus::EpochValidator {
                            burn_commitment: kp.validator_id(),
                            epoch_slope_root: kp.public_key().pk_commitment(),
                        }
                    })
                    .collect();
                Ok((committee, None, None))
            };
        observer_boot.and_then(|(committee, file_faucet_pk, file_epoch_rounds)| {
            let resolved_faucet = match (cfg.faucet_pubkey, file_faucet_pk) {
                (Some(cli_pk), Some(file_pk)) if cli_pk != file_pk => {
                    return Err(String::from(
                        "--faucet-pubkey mismatches faucet_pubkey in --genesis-committee",
                    ));
                }
                (Some(cli_pk), _) => Some(cli_pk),
                (None, Some(file_pk)) => Some(file_pk),
                (None, None) => None,
            };
            let mut obs_cfg = node_cfg;
            obs_cfg.validator_slots = Some(Vec::new());
            match (obs_cfg.epoch_rounds, file_epoch_rounds) {
                (Some(cli_er), Some(file_er)) if cli_er != file_er => {
                    return Err(format!(
                        "--epoch-rounds {cli_er} mismatches epoch_rounds {file_er} in --genesis-committee"
                    ));
                }
                (None, Some(file_er)) => obs_cfg.epoch_rounds = Some(file_er),
                _ => {}
            }
            testnet_faucet_pk = resolved_faucet;
            NodeEngine::new_pq_observer(obs_cfg, store, committee, resolved_faucet)
        })
    } else if cfg.mode == NodeMode::Testnet {
        let validators = if !cfg.explicit_seed {
            load_or_generate_validator_keys(cfg.data_dir.as_deref())
        } else {
            eprintln!(
                "warning: --seed in testnet mode uses deterministic validator & onion secrets; omit --seed for CSPRNG keys"
            );
            let mut rng = DeterministicRng::from_seed(cfg.seed);
            Ok((0..4)
                .map(|_| TrapdoorValidatorKey::generate(&mut rng))
                .collect())
        };
        let pq_validators = if !cfg.explicit_seed {
            load_or_generate_pq_validator_keys(cfg.data_dir.as_deref())
        } else {
            let mut pq_rng = DeterministicRng::from_seed(cfg.seed ^ 0x5051_5641_4C5F_4B45);
            Ok((0..4)
                .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut pq_rng))
                .collect())
        };
        if cfg.pq_only_mode {
            let pq_faucet_pair: Result<(Option<_>, Option<[u8; 32]>), String> = if let Some(
                secret_raw,
            ) =
                cfg.faucet_secret.as_ref()
            {
                parse_pq_faucet_secret_hex(secret_raw).and_then(|fk| {
                    let pk = fk.account_id();
                    if let Some(expected_pk) = cfg.faucet_pubkey {
                        if pk != expected_pk {
                            return Err(String::from(
                                "--faucet-pubkey does not match --faucet-secret",
                            ));
                        }
                    }
                    Ok((Some(fk), Some(pk)))
                })
            } else if let Some(pk) = cfg.faucet_pubkey {
                if !veylith_crypto::is_pq_id(&pk) {
                    Err(String::from(
                            "--faucet-pubkey must be a suite-v2 PQ VYLTP address in PQ-only mode (or pass --legacy-v1)",
                        ))
                } else {
                    Ok((None, Some(pk)))
                }
            } else if cfg.enable_faucet {
                load_or_generate_pq_faucet_key(cfg.data_dir.as_deref()).map(|fk| {
                    let pk = fk.account_id();
                    (Some(fk), Some(pk))
                })
            } else {
                Ok((None, None))
            };
            match (validators, pq_validators, pq_faucet_pair) {
                (Ok(v), Ok(pq_v), Ok((pq_fk, fpk))) => {
                    testnet_faucet_pk = fpk;
                    NodeEngine::new_with_store_and_faucet_pq_full(
                        node_cfg, store, v, pq_v, None, pq_fk, fpk, true,
                    )
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
            }
        } else {
            let faucet_pair: Result<(Option<_>, Option<[u8; 32]>), String> =
                if let Some(secret_raw) = cfg.faucet_secret.as_ref() {
                    parse_faucet_secret_hex(secret_raw).and_then(|fk| {
                        let pk = fk.public_key();
                        if let Some(expected_pk) = cfg.faucet_pubkey {
                            if pk != expected_pk {
                                return Err(String::from(
                                    "--faucet-pubkey does not match --faucet-secret",
                                ));
                            }
                        }
                        Ok((Some(fk), Some(pk)))
                    })
                } else if let Some(pk) = cfg.faucet_pubkey {
                    Ok((None, Some(pk)))
                } else if cfg.enable_faucet {
                    load_or_generate_faucet_key(cfg.data_dir.as_deref()).map(|fk| {
                        let pk = fk.public_key();
                        (Some(fk), Some(pk))
                    })
                } else {
                    Ok((None, None))
                };
            match (validators, pq_validators, faucet_pair) {
                (Ok(v), Ok(pq_v), Ok((fk, fpk))) => {
                    testnet_faucet_pk = fpk;
                    NodeEngine::new_with_store_and_faucet_pq_full(
                        node_cfg, store, v, pq_v, fk, None, fpk, false,
                    )
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
            }
        }
    } else if cfg.pq_only_mode {
        let mut rng = DeterministicRng::from_seed(cfg.seed);
        let validators: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let mut pq_rng = DeterministicRng::from_seed(cfg.seed ^ 0x5051_5641_4C5F_4B45);
        let pq_validators: Vec<veylith_crypto::MlDsa65Keypair> = (0..4)
            .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut pq_rng))
            .collect();
        NodeEngine::new_with_store_and_faucet_pq(
            node_cfg,
            store,
            validators,
            pq_validators,
            None,
            None,
            true,
        )
    } else {
        NodeEngine::new_with_store_default(node_cfg, store)
    };
    if let Ok(ref mut node_engine) = engine_res {
        node_engine.set_onion_key(onion_key.clone());
    }
    let engine = match engine_res {
        Ok(e) => Arc::new(RwLock::new(e)),
        Err(err) => {
            eprintln!("failed to boot Veylith node: {err}");
            return ExitCode::FAILURE;
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut sync_handle = None;
    let peer_book_path = cfg.data_dir.as_ref().map(|d| d.join("peers.json"));
    if let Some(p2p_bind) = &cfg.p2p_bind {
        let initial_epoch = engine.read().map(|g| g.epoch).unwrap_or(1);
        let mut configured_peers = Vec::with_capacity(cfg.peers.len());
        let mut seen_peers = HashSet::new();
        for addr in &cfg.peers {
            if seen_peers.insert(*addr) && configured_peers.len() < MAX_PERSISTED_PEERS {
                configured_peers.push(*addr);
            }
        }
        let allow_loopback = p2p_bind
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false)
            || configured_peers.iter().any(|p| p.ip().is_loopback());
        let mut discovered_peers = Vec::new();
        if !cfg.dns_seeds.is_empty() {
            discovered_peers.extend(resolve_dns_seeds(&cfg.dns_seeds, MAX_PERSISTED_PEERS));
        }
        if let Some(ref book_path) = peer_book_path {
            match load_peer_book_filtered(book_path, None, allow_loopback) {
                Ok(persisted) => discovered_peers.extend(persisted),
                Err(err) => {
                    eprintln!(
                        "warning: failed loading persisted peers from '{}': {err}",
                        book_path.display()
                    );
                }
            }
        }
        discovered_peers.retain(|addr| seen_peers.insert(*addr));
        if discovered_peers.len() > MAX_PERSISTED_PEERS {
            discovered_peers.truncate(MAX_PERSISTED_PEERS);
        }
        match P2pNode::spawn_with_onion_key(
            p2p_bind,
            cfg.p2p_transport,
            p2p_seed,
            initial_epoch,
            DandelionConfig::default(),
            configured_peers,
            onion_key,
        ) {
            Ok(p2p) => {
                p2p.add_discovered_peers(discovered_peers);
                let initial_peer_count = p2p.peer_count();
                for (addr, pk) in &cfg.bridge_peers {
                    if let Err(err) = p2p.add_bridge_peer(*addr, *pk) {
                        eprintln!("failed registering bridge peer {addr}: {err}");
                        return ExitCode::FAILURE;
                    }
                }
                for (addr, pk) in &cfg.tcp_peers {
                    if let Err(err) = p2p.pin_tcp_peer(*addr, *pk) {
                        eprintln!("failed pinning TCP peer {addr}: {err}");
                        return ExitCode::FAILURE;
                    }
                }
                for (addr, peer_id) in &cfg.quic_peers {
                    p2p.pin_quic_peer(*addr, *peer_id);
                }
                let p2p_addr = p2p.local_addr();
                let onion_pk_hex = encode_hex(&p2p.onion_pubkey());
                let tcp_pin_hex = encode_hex(&p2p.tcp_peer_pin());
                let quic_peer_id_hex = p2p.local_quic_peer_id().map(|id| encode_hex(&id));
                if let Ok(mut guard) = engine.write() {
                    guard.attach_p2p(Arc::new(p2p));
                    guard.set_peer_book_path(peer_book_path.clone());
                }
                match try_spawn_p2p_sync_loop(Arc::clone(&engine), Arc::clone(&shutdown)) {
                    Ok(h) => sync_handle = Some(h),
                    Err(err) => {
                        eprintln!("failed spawning P2P sync thread: {err}");
                        return ExitCode::FAILURE;
                    }
                }
                let t_label = match cfg.p2p_transport {
                    P2pTransport::Tcp => "tcp-ecdh",
                    P2pTransport::Quic => "quic-tls13",
                    P2pTransport::ObfsBridge => "obfs-bridge",
                };
                println!(
                    "P2P Gossip    : {} ({}, {} peer(s))",
                    p2p_addr, t_label, initial_peer_count
                );
                if let Some(quic_id) = quic_peer_id_hex {
                    println!("QUIC Peer ID  : {quic_id}");
                }
                println!("Onion/BridgePK: {onion_pk_hex}");
                println!("TCP Peer Pin  : {tcp_pin_hex}");
            }
            Err(err) => {
                eprintln!("failed starting P2P listener on {p2p_bind}: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let mode_label = match (cfg.mode, cfg.observer) {
        (NodeMode::Demo, true) => "demo-observer (read-only PQ sync node)",
        (NodeMode::Testnet, true) => "testnet-observer (read-only PQ sync node)",
        (NodeMode::Demo, false) => "demo (local devnet + built-in demo UI)",
        (NodeMode::Testnet, false) => "testnet (demo key routes disabled)",
    };
    let scheme = if tls_cfg.is_some() { "https" } else { "http" };
    let ws_scheme = if tls_cfg.is_some() { "wss" } else { "ws" };
    println!("Veylith node booted [mode={mode_label}]");
    if let Some(pk) = testnet_faucet_pk {
        println!("Faucet Float  : {}", format_transparent_address(&pk));
    }
    if let Some(dir) = &cfg.data_dir {
        let backend_label = match cfg.storage {
            StorageBackend::Redb => "redb-acid",
            StorageBackend::File => "file-wal",
        };
        println!("Persistence   : {} ({backend_label})", dir.display());
    }
    if let Some(cert_path) = &generated_cert_path {
        println!("TLS CA Cert   : {}", cert_path.display());
    }
    if cfg.mode == NodeMode::Demo {
        println!("Open local UI : {scheme}://{}", cfg.bind);
    }
    println!("JSON-RPC base : {scheme}://{}/api/state", cfg.bind);
    println!("WebSocket RPC : {ws_scheme}://{}/api/ws", cfg.bind);
    println!(
        "Faucet        : {}",
        if cfg.enable_faucet {
            "enabled (/api/faucet)"
        } else {
            "disabled"
        }
    );
    println!("Press Ctrl+C to stop.");

    let options = HttpServerOptions {
        tls: tls_cfg,
        allowed_hosts: cfg.allowed_hosts,
        ..HttpServerOptions::default()
    };
    let res = run_http_server_with_options(&cfg.bind, options, engine);
    shutdown.store(true, std::sync::atomic::Ordering::Release);
    if let Some(handle) = sync_handle {
        let _ = handle.join();
    }
    if let Err(err) = res {
        eprintln!("node server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
