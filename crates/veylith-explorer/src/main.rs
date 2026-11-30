//! Binary entrypoint for the read-only hosted Veylith block explorer.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use veylith_explorer::{run_explorer_server_with_options, ExplorerProxy};
use veylith_node::http::{HttpServerOptions, TlsServerConfig};
use veylith_wallet::RpcClient;

struct ExplorerCliConfig {
    node: String,
    bind: String,
    cache_ms: u64,
    socks5: Option<String>,
    front_domain: Option<String>,
    tls_ca: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_self_signed: bool,
    allowed_hosts: Vec<String>,
    show_help: bool,
}

fn print_usage() {
    println!(
        "Veylith Read-Only Hosted Block Explorer\n\
         \n\
         USAGE:\n\
         \tcargo run -p veylith-explorer -- [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--node <url|host:port> Upstream archival node RPC (default: 127.0.0.1:8787)\n\
         \t--bind <host:port>     Explorer HTTP/HTTPS listen address (default: 127.0.0.1:8080)\n\
         \t--cache-ms <u64>       Response cache TTL in ms (default: 1000)\n\
         \t--socks5 <host:port>   Optional RFC 1928 SOCKS5 proxy for upstream node\n\
         \t--front-domain <host>  Optional CDN fronting host for upstream node\n\
         \t--tls-ca <path>        Optional custom CA PEM for upstream HTTPS/WSS node\n\
         \t--tls-cert <path>      PEM TLS certificate chain for explorer HTTPS (requires --tls-key)\n\
         \t--tls-key <path>       PEM TLS private key for explorer HTTPS (requires --tls-cert)\n\
         \t--tls-self-signed      Generate self-signed explorer cert (written to explorer-tls-cert.pem)\n\
         \t--allowed-host <host>  Additional allowed Host header (repeatable)\n\
         \t-h, --help             Print this help message"
    );
}

fn parse_args() -> Result<ExplorerCliConfig, String> {
    let mut cfg = ExplorerCliConfig {
        node: String::from("127.0.0.1:8787"),
        bind: String::from("127.0.0.1:8080"),
        cache_ms: 1000,
        socks5: std::env::var("VEYLITH_SOCKS5_PROXY")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        front_domain: std::env::var("VEYLITH_FRONT_DOMAIN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        tls_ca: std::env::var("VEYLITH_TLS_CA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from),
        tls_cert: None,
        tls_key: None,
        tls_self_signed: false,
        allowed_hosts: Vec::new(),
        show_help: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "--node" => {
                cfg.node = args
                    .next()
                    .ok_or_else(|| String::from("--node requires <url|host:port>"))?;
            }
            "--bind" => {
                cfg.bind = args
                    .next()
                    .ok_or_else(|| String::from("--bind requires <host:port>"))?;
            }
            "--cache-ms" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--cache-ms requires u64"))?;
                cfg.cache_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --cache-ms '{raw}': expected u64"))?;
            }
            "--socks5" => {
                cfg.socks5 = Some(
                    args.next()
                        .ok_or_else(|| String::from("--socks5 requires <host:port>"))?,
                );
            }
            "--front-domain" => {
                cfg.front_domain = Some(
                    args.next()
                        .ok_or_else(|| String::from("--front-domain requires <host>"))?,
                );
            }
            "--tls-ca" => {
                cfg.tls_ca = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| String::from("--tls-ca requires <path>"))?,
                ));
            }
            "--tls-cert" => {
                cfg.tls_cert = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| String::from("--tls-cert requires <path>"))?,
                ));
            }
            "--tls-key" => {
                cfg.tls_key = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| String::from("--tls-key requires <path>"))?,
                ));
            }
            "--tls-self-signed" => {
                cfg.tls_self_signed = true;
            }
            "--allowed-host" => {
                cfg.allowed_hosts.push(
                    args.next()
                        .ok_or_else(|| String::from("--allowed-host requires <host>"))?,
                );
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
    Ok(cfg)
}

fn write_cert_file(path: &Path, pem_bytes: &[u8]) -> Result<(), String> {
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

    let mut client = RpcClient::with_socks5_proxy(&cfg.node, cfg.socks5);
    client.set_front_domain(cfg.front_domain);
    if let Some(ca_path) = cfg.tls_ca.as_deref() {
        if let Err(err) = client.set_custom_ca_file(Some(ca_path)) {
            eprintln!("failed loading --tls-ca '{}': {err}", ca_path.display());
            return ExitCode::FAILURE;
        }
    }

    let tls_cfg = if cfg.tls_self_signed {
        let mut sans = cfg.allowed_hosts.clone();
        sans.push(cfg.bind.clone());
        match TlsServerConfig::generate_self_signed(&sans) {
            Ok((tls, cert_pem)) => {
                let p = Path::new("explorer-tls-cert.pem");
                if let Err(err) = write_cert_file(p, &cert_pem) {
                    eprintln!("failed writing explorer self-signed cert: {err}");
                    return ExitCode::FAILURE;
                }
                println!("TLS CA Cert   : {}", p.display());
                Some(tls)
            }
            Err(err) => {
                eprintln!("failed generating explorer TLS cert: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else if let (Some(cert), Some(key)) = (&cfg.tls_cert, &cfg.tls_key) {
        match TlsServerConfig::from_pem_files(cert, key) {
            Ok(tls) => Some(tls),
            Err(err) => {
                eprintln!("failed loading explorer TLS cert/key: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let scheme = if tls_cfg.is_some() { "https" } else { "http" };
    let proxy = Arc::new(ExplorerProxy::from_client(
        client,
        Duration::from_millis(cfg.cache_ms),
    ));
    println!("Veylith Read-Only Block Explorer");
    println!("Upstream Node : {}", cfg.node);
    println!("Explorer URL  : {scheme}://{}", cfg.bind);
    println!(
        "Cache TTL     : {}ms (zero private keys hosted)",
        cfg.cache_ms
    );
    println!("Press Ctrl+C to stop.");

    let opts = HttpServerOptions {
        tls: tls_cfg,
        allowed_hosts: cfg.allowed_hosts,
        ..HttpServerOptions::default()
    };
    if let Err(err) = run_explorer_server_with_options(&cfg.bind, opts, proxy) {
        eprintln!("explorer server error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
