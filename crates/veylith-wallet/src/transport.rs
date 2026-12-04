//! HTTP/HTTPS/WebSocket client transport with TLS pinning, domain fronting, and RFC 1928 SOCKS5 support.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use rustls::pki_types::ServerName;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use veylith_crypto::onion::{build_onion_packet, build_pq_onion_packet, OnionHop, PqOnionHop};
use veylith_crypto::pq_kem::HybridKemPublicKey;
use veylith_crypto::{
    compute_pq_shielded_address_id, decode_hex32, encode_hex, format_transparent_address,
    parse_transparent_address,
};
use veylith_ledger::{
    owner_pk_to_bytes, validate_pq_owner_pk, VeyTx, MAX_PQ_ADDRESS_DIRECTORY_ENTRIES,
};
use veylith_net::{current_unix_secs, BridgeTicket};
use veylith_node::http::ws;
use veylith_node::{
    BatchSubmitResponse, BridgeAnnounceResponse, BridgesResponse, CheckpointSyncBundle,
    FaucetRequest, FinalizedTxRecord, HealthResponse, NodeStateResponse, NotesResponse,
    OnionSubmitResponse, PqKeysResponse, PqNotesResponse, SubmitTxResponse,
    TransparentAccountResponse, DEFAULT_NOTES_PAGE_LIMIT, DEFAULT_PQ_KEYS_PAGE_LIMIT,
    DEFAULT_PQ_NOTES_PAGE_LIMIT,
};
use veylith_prover::FcmpDigest;

const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const MAX_CUSTOM_CA_PEM_BYTES: u64 = 1024 * 1024;
const RPC_TOTAL_DEADLINE: Duration = Duration::from_secs(30);
const WS_CLIENT_MAX_PINGS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcScheme {
    Http,
    Https,
    Ws,
    Wss,
}

impl RpcScheme {
    fn default_port(self) -> u16 {
        match self {
            Self::Http | Self::Ws => 80,
            Self::Https | Self::Wss => 443,
        }
    }

    fn is_tls(self) -> bool {
        matches!(self, Self::Https | Self::Wss)
    }

    fn is_ws(self) -> bool {
        matches!(self, Self::Ws | Self::Wss)
    }
}

#[derive(Clone, Debug)]
struct ParsedEndpoint {
    scheme: RpcScheme,
    host: String,
    port: u16,
    explicit_port: bool,
    ws_path: String,
}

impl ParsedEndpoint {
    fn dial_authority(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn host_header(&self) -> String {
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.explicit_port {
            format!("{host_fmt}:{}", self.port)
        } else {
            host_fmt
        }
    }
}

fn validate_no_ctrl_or_delims(raw: &str, allow_slash: bool, label: &str) -> Result<(), String> {
    if raw.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'\\' | b'@' | b'?' | b'#')
            || (!allow_slash && b == b'/')
    }) {
        return Err(format!("invalid characters in {label}"));
    }
    Ok(())
}

fn parse_target_host_port_with_default(
    host_port: &str,
    default_port: u16,
) -> Result<(String, u16, bool), String> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() {
        return Err(String::from("node address host cannot be empty"));
    }
    validate_no_ctrl_or_delims(trimmed, false, "node RPC host:port")?;
    if let Some(after) = trimmed.strip_prefix('[') {
        let Some((h, rest)) = after.split_once(']') else {
            return Err(String::from("unclosed IPv6 bracket in node address"));
        };
        let (port, explicit_port) = if let Some(p_str) = rest.strip_prefix(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| String::from("invalid port in node address"))?;
            (port, true)
        } else if rest.is_empty() {
            (default_port, false)
        } else {
            return Err(String::from("invalid host:port formatting"));
        };
        if h.is_empty() || h.len() > 255 || port == 0 {
            return Err(String::from("invalid host or port in node address"));
        }
        return Ok((h.to_owned(), port, explicit_port));
    }
    let (host, port, explicit_port) = match trimmed.rsplit_once(':') {
        Some((h, p_str)) => {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| String::from("invalid port in node address"))?;
            (h, port, true)
        }
        None => (trimmed, default_port, false),
    };
    if host.is_empty() || host.len() > 255 || port == 0 {
        return Err(String::from("invalid host or port in node address"));
    }
    Ok((host.to_owned(), port, explicit_port))
}

fn parse_rpc_endpoint(addr: &str) -> Result<ParsedEndpoint, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(String::from("node RPC address cannot be empty"));
    }
    let (scheme, rest) = if let Some(s) = trimmed.strip_prefix("https://") {
        (RpcScheme::Https, s)
    } else if let Some(s) = trimmed.strip_prefix("http://") {
        (RpcScheme::Http, s)
    } else if let Some(s) = trimmed.strip_prefix("wss://") {
        (RpcScheme::Wss, s)
    } else if let Some(s) = trimmed.strip_prefix("ws://") {
        (RpcScheme::Ws, s)
    } else if trimmed.contains("://") {
        return Err(String::from(
            "unsupported node RPC scheme (expected http://, https://, ws://, or wss://)",
        ));
    } else {
        (RpcScheme::Http, trimmed)
    };

    validate_no_ctrl_or_delims(rest, true, "node RPC address")?;
    let (authority, subpath) = match rest.split_once('/') {
        Some((auth, path_part)) => (auth, path_part),
        None => (rest, ""),
    };
    if !scheme.is_ws() && !subpath.is_empty() {
        return Err(String::from(
            "unexpected URL path on HTTP/HTTPS node address; specify only scheme://host[:port]",
        ));
    }
    let (host, port, explicit_port) =
        parse_target_host_port_with_default(authority, scheme.default_port())?;
    let ws_path = if subpath.is_empty() {
        String::from("/api/ws")
    } else {
        format!("/{subpath}")
    };
    Ok(ParsedEndpoint {
        scheme,
        host,
        port,
        explicit_port,
        ws_path,
    })
}

fn base_root_store() -> &'static rustls::RootCertStore {
    static ROOTS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        store
    })
}

fn default_tls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CFG.get_or_init(|| build_tls_client_config(None)).clone()
}

fn build_tls_client_config(
    custom_ca_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = if custom_ca_pem.is_some() {
        rustls::RootCertStore::empty()
    } else {
        base_root_store().clone()
    };
    if let Some(pem) = custom_ca_pem {
        let mut reader = Cursor::new(pem);
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid custom CA PEM: {e}"))?;
        if certs.is_empty() {
            return Err(String::from("custom CA PEM contains no certificates"));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("rejected custom CA certificate: {e}"))?;
        }
    }
    let provider = veylith_node::pq_tls_crypto_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS client version config failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl ClientStream {
    fn set_timeouts(&self, dur: Duration) {
        match self {
            Self::Plain(s) => {
                let _ = s.set_read_timeout(Some(dur));
                let _ = s.set_write_timeout(Some(dur));
            }
            Self::Tls(s) => {
                let _ = s.get_ref().set_read_timeout(Some(dur));
                let _ = s.get_ref().set_write_timeout(Some(dur));
            }
        }
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl ws::DeadlineRead for ClientStream {
    fn clamp_read_timeout(&mut self, remaining: Duration) {
        self.set_timeouts(remaining.max(Duration::from_millis(1)));
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        if let Self::Tls(tls) = self {
            tls.conn.send_close_notify();
            while tls.conn.wants_write() {
                match tls.conn.write_tls(&mut tls.sock) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = tls.sock.flush();
        }
    }
}

fn wrap_client_tls(
    mut tcp: TcpStream,
    tls_cfg: Arc<rustls::ClientConfig>,
    sni_host: &str,
) -> Result<ClientStream, String> {
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| format!("invalid TLS server name '{sni_host}'"))?;
    let mut conn = rustls::ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| format!("failed initializing TLS connection: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while conn.is_handshaking() {
        let now = Instant::now();
        if now >= deadline {
            return Err(String::from("TLS handshake timed out"));
        }
        let rem = deadline.saturating_duration_since(now);
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        match conn.complete_io(&mut tcp) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(String::from("TLS handshake timed out"));
                }
            }
            Err(e) => return Err(format!("TLS handshake failed with '{sni_host}': {e}")),
        }
    }
    Ok(ClientStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, tcp,
    ))))
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(String::from("malformed chunked HTTP response size line"));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| String::from("invalid UTF-8 in HTTP chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(String::from("invalid hex HTTP chunk size"));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| String::from("invalid hex HTTP chunk size"))?;
        pos = pos
            .checked_add(rel_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| String::from("HTTP chunk header offset overflow"))?;
        if chunk_len == 0 {
            break;
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| String::from("HTTP chunk length overflow"))?;
        let chunk_with_crlf_end = chunk_end
            .checked_add(2)
            .ok_or_else(|| String::from("HTTP chunk trailer overflow"))?;
        if chunk_with_crlf_end > raw.len() {
            return Err(String::from("truncated HTTP chunked response body"));
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("decoded HTTP chunked body exceeded limit"));
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = chunk_end;
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err(String::from("missing CRLF after HTTP chunk"));
        }
        pos = chunk_with_crlf_end;
    }
    Ok(out)
}

fn parse_target_host_port(host_port: &str) -> Result<(String, u16), String> {
    let (h, p, _) = parse_target_host_port_with_default(host_port, 80)?;
    Ok((h, p))
}

fn connect_via_socks5(proxy_addr: &str, target_host_port: &str) -> Result<TcpStream, String> {
    let proxy = proxy_addr.trim();
    if proxy.is_empty()
        || proxy
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err(String::from("invalid SOCKS5 proxy host:port"));
    }
    let (target_host, target_port) = parse_target_host_port(target_host_port)?;

    let mut stream = connect_tcp_with_timeout(proxy, "SOCKS5 proxy")?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    // RFC 1928 method negotiation: version 5, 1 method: NO AUTHENTICATION REQUIRED (0x00).
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .and_then(|_| stream.flush())
        .map_err(|e| format!("failed sending SOCKS5 greeting: {e}"))?;
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .map_err(|e| format!("failed reading SOCKS5 greeting reply: {e}"))?;
    if choice != [0x05, 0x00] {
        return Err(format!(
            "SOCKS5 proxy rejected no-auth greeting (reply {:02x} {:02x})",
            choice[0], choice[1]
        ));
    }

    // RFC 1928 CONNECT request using remote hostname ATYP=0x03 (prevents local DNS leaks on .onion/domains).
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            req.push(0x03);
            req.push(target_host.len() as u8);
            req.extend_from_slice(target_host.as_bytes());
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("failed sending SOCKS5 CONNECT request: {e}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("failed reading SOCKS5 CONNECT reply: {e}"))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!(
            "SOCKS5 proxy CONNECT failed (ver={}, rep={})",
            head[0], head[1]
        ));
    }
    let drain_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|e| format!("failed reading SOCKS5 bound domain length: {e}"))?;
            usize::from(l[0]) + 2
        }
        other => {
            return Err(format!("unsupported SOCKS5 reply ATYP {other}"));
        }
    };
    let mut drain = vec![0u8; drain_len];
    stream
        .read_exact(&mut drain)
        .map_err(|e| format!("failed draining SOCKS5 bound address: {e}"))?;
    Ok(stream)
}

fn check_http_status_error(status_code: u16, resp_body: &[u8]) -> Result<(), String> {
    if (200..300).contains(&status_code) {
        return Ok(());
    }
    if let Ok(err_json) = serde_json::from_slice::<ErrorBody>(resp_body) {
        return Err(format!("node error ({status_code}): {}", err_json.error));
    }
    Err(format!(
        "node returned HTTP {status_code}: {}",
        String::from_utf8_lossy(resp_body)
    ))
}

pub(crate) struct ParsedHttpHead {
    split_pos: usize,
    sep_len: usize,
    status_code: u16,
    expected_len: Option<usize>,
    is_chunked: bool,
}

pub(crate) fn try_parse_http_head(resp: &[u8]) -> Result<Option<ParsedHttpHead>, String> {
    let Some((split_pos, sep_len)) = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| resp.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
    else {
        return Ok(None);
    };
    if split_pos > MAX_HTTP_RESPONSE_HEADER_BYTES {
        return Err(String::from(
            "node HTTP response headers exceeded size limit",
        ));
    }

    let head_str = std::str::from_utf8(&resp[..split_pos])
        .map_err(|_| String::from("non-UTF8 HTTP response headers"))?;
    let mut lines = head_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| String::from("empty HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line '{status_line}'"))?;

    let mut expected_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| String::from("invalid node Content-Length header"))?;
                if let Some(prev) = expected_len {
                    if prev != parsed {
                        return Err(String::from("conflicting Content-Length headers from node"));
                    }
                }
                expected_len = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    if expected_len.is_some() && is_chunked {
        return Err(String::from(
            "node returned conflicting Content-Length and Transfer-Encoding: chunked headers",
        ));
    }

    Ok(Some(ParsedHttpHead {
        split_pos,
        sep_len,
        status_code,
        expected_len,
        is_chunked,
    }))
}

/// Synchronous HTTP/HTTPS/WebSocket client targeting `veylith-node` (direct, domain-fronted, or via RFC 1928 SOCKS5/Tor).
#[derive(Clone, Debug)]
pub struct RpcClient {
    addr: String,
    socks5_proxy: Option<String>,
    front_domain: Option<String>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn connect_tcp_with_timeout(addr_spec: &str, label: &str) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(addr_spec)
        .map_err(|e| format!("failed resolving {label} {addr_spec}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "no socket addresses resolved for {label} {addr_spec}"
        ));
    }
    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "failed connecting to {label} {addr_spec}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| String::from("connection failed"))
    ))
}

fn host_is_loopback(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                || v6.to_ipv4().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

impl RpcClient {
    /// Creates an RPC client for `addr` (supports `http://`, `https://`, `ws://`, `wss://`, or `host:port`).
    pub fn new(addr: impl Into<String>) -> Self {
        Self::with_socks5_proxy(addr, None)
    }

    /// Creates an RPC client for `addr` routing through an optional RFC 1928 SOCKS5 / Tor proxy.
    pub fn with_socks5_proxy(addr: impl Into<String>, socks5_proxy: Option<String>) -> Self {
        let proxy = socks5_proxy
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        Self {
            addr: addr.into().trim().to_owned(),
            socks5_proxy: proxy,
            front_domain: None,
            tls_config: None,
        }
    }

    /// Configures a CDN / domain-fronting dial target (`front_host[:port]`) while keeping the logical `Host:` header from `addr`.
    pub fn with_front_domain(mut self, front: Option<String>) -> Self {
        self.set_front_domain(front);
        self
    }

    /// Adds custom PEM-encoded CA trust anchors (for pinned/self-signed nodes) on top of Mozilla WebPKI roots.
    pub fn with_custom_ca_pem(mut self, pem: &[u8]) -> Result<Self, String> {
        self.set_custom_ca_pem(Some(pem))?;
        Ok(self)
    }

    /// Loads custom PEM-encoded CA trust anchors from `path` (`<= 1 MiB`).
    pub fn with_custom_ca_file(mut self, path: &Path) -> Result<Self, String> {
        self.set_custom_ca_file(Some(path))?;
        Ok(self)
    }

    /// Sets or updates the target RPC URL/address while preserving proxy, fronting, and CA settings.
    pub fn set_addr(&mut self, addr: impl Into<String>) {
        self.addr = addr.into().trim().to_owned();
    }

    /// Returns the configured RPC target URL/address string.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Updates or clears the RFC 1928 SOCKS5 / Tor proxy address.
    pub fn set_socks5_proxy(&mut self, socks5_proxy: Option<String>) {
        self.socks5_proxy = socks5_proxy
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
    }

    /// Updates or clears the CDN / domain-fronting dial target (`host[:port]`).
    pub fn set_front_domain(&mut self, front: Option<String>) {
        self.front_domain = front.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    }

    /// Sets or clears custom PEM-encoded CA trust anchors (`None` resets to WebPKI default roots).
    pub fn set_custom_ca_pem(&mut self, pem: Option<&[u8]>) -> Result<(), String> {
        self.tls_config = match pem {
            Some(bytes) if !bytes.is_empty() => Some(build_tls_client_config(Some(bytes))?),
            _ => None,
        };
        Ok(())
    }

    /// Loads custom PEM-encoded CA trust anchors from `path` (`None` resets to WebPKI default roots).
    pub fn set_custom_ca_file(&mut self, path: Option<&Path>) -> Result<(), String> {
        let Some(p) = path else {
            self.tls_config = None;
            return Ok(());
        };
        let meta = fs::metadata(p).map_err(|e| {
            format!(
                "failed reading CA certificate metadata '{}': {e}",
                p.display()
            )
        })?;
        if meta.len() > MAX_CUSTOM_CA_PEM_BYTES {
            return Err(format!(
                "CA file '{}' exceeds maximum size of {MAX_CUSTOM_CA_PEM_BYTES} bytes",
                p.display()
            ));
        }
        let pem = fs::read(p)
            .map_err(|e| format!("failed reading CA certificate '{}': {e}", p.display()))?;
        self.set_custom_ca_pem(Some(&pem))
    }

    /// Returns the configured SOCKS5 proxy address if enabled.
    pub fn socks5_proxy(&self) -> Option<&str> {
        self.socks5_proxy.as_deref()
    }

    /// Returns the configured CDN/fronting dial target if enabled.
    pub fn front_domain(&self) -> Option<&str> {
        self.front_domain.as_deref()
    }

    /// Returns true if the target RPC URL uses TLS (`https://` or `wss://`).
    pub fn is_tls(&self) -> bool {
        parse_rpc_endpoint(&self.addr)
            .map(|ep| ep.scheme.is_tls())
            .unwrap_or(false)
    }

    /// Returns true when RPC traffic is encrypted end-to-end (`https://`, `wss://`, or `.onion` over Tor SOCKS5).
    pub fn is_transport_encrypted(&self) -> bool {
        if self.is_tls() {
            return true;
        }
        self.socks5_proxy.is_some()
            && self.front_domain.is_none()
            && parse_rpc_endpoint(&self.addr)
                .map(|ep| ep.host.to_ascii_lowercase().ends_with(".onion"))
                .unwrap_or(false)
    }

    /// Returns true if the dialed host is on local loopback (`127.0.0.1`, `::1`, `localhost`).
    pub fn is_loopback(&self) -> bool {
        let addr_host = parse_rpc_endpoint(&self.addr)
            .map(|ep| ep.host)
            .unwrap_or_default();
        if !host_is_loopback(&addr_host) {
            return false;
        }
        if let Some(front) = &self.front_domain {
            let trimmed = front
                .trim()
                .strip_prefix("https://")
                .or_else(|| front.trim().strip_prefix("http://"))
                .unwrap_or(front.trim());
            let front_host = parse_target_host_port_with_default(trimmed, 443)
                .map(|(h, _, _)| h)
                .unwrap_or_default();
            if !host_is_loopback(&front_host) {
                return false;
            }
        }
        if let Some(proxy) = &self.socks5_proxy {
            let proxy_host = parse_target_host_port_with_default(proxy.trim(), 1080)
                .map(|(h, _, _)| h)
                .unwrap_or_default();
            if !host_is_loopback(&proxy_host) {
                return false;
            }
        }
        true
    }

    /// Queries `/api/state` and returns the effective network transaction fee (`max(base_fee_motes, DEFAULT_FEE_MOTES)`).
    pub fn recommended_fee_motes(&self) -> Result<u64, String> {
        let state = self.fetch_state()?;
        Ok(state.base_fee_motes.max(veylith_node::DEFAULT_FEE_MOTES))
    }

    fn resolve_dial_plan(&self) -> Result<(ParsedEndpoint, String, String), String> {
        let ep = parse_rpc_endpoint(&self.addr)?;
        let (dial_authority, sni_host) = if let Some(front) = &self.front_domain {
            let trimmed = front
                .trim()
                .strip_prefix("https://")
                .or_else(|| front.trim().strip_prefix("http://"))
                .unwrap_or(front.trim());
            let (fh, fp, _) =
                parse_target_host_port_with_default(trimmed, ep.scheme.default_port())?;
            let auth = if fh.contains(':') && !fh.starts_with('[') {
                format!("[{fh}]:{fp}")
            } else {
                format!("{fh}:{fp}")
            };
            (auth, fh)
        } else {
            (ep.dial_authority(), ep.host.clone())
        };
        Ok((ep, dial_authority, sni_host))
    }

    fn open_stream(
        &self,
        scheme: RpcScheme,
        dial_authority: &str,
        sni_host: &str,
    ) -> Result<ClientStream, String> {
        let tcp = if let Some(proxy) = &self.socks5_proxy {
            connect_via_socks5(proxy, dial_authority)?
        } else {
            connect_tcp_with_timeout(dial_authority, "node")?
        };
        let stream = if scheme.is_tls() {
            let tls_cfg = match &self.tls_config {
                Some(cfg) => Arc::clone(cfg),
                None => default_tls_client_config()?,
            };
            wrap_client_tls(tcp, tls_cfg, sni_host)?
        } else {
            ClientStream::Plain(tcp)
        };
        stream.set_timeouts(Duration::from_secs(10));
        Ok(stream)
    }

    fn request_raw(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        if !path.starts_with('/')
            || method.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(String::from("invalid HTTP method or path"));
        }

        let (ep, dial_authority, sni_host) = self.resolve_dial_plan()?;
        let host_hdr = ep.host_header();
        let mut stream = self.open_stream(ep.scheme, &dial_authority, &sni_host)?;
        let payload = body.unwrap_or(&[]);

        if ep.scheme.is_ws() {
            return Self::request_via_ws(
                &mut stream,
                &host_hdr,
                &ep.ws_path,
                method,
                path,
                content_type,
                payload,
            );
        }

        let header = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n")
        };

        stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.write_all(payload))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("failed writing HTTP request: {e}"))?;

        let deadline = Instant::now() + RPC_TOTAL_DEADLINE;
        let mut resp = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut head_parsed: Option<ParsedHttpHead> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(String::from("HTTP response read exceeded total deadline"));
            }
            stream.set_timeouts(deadline.saturating_duration_since(now));
            if let Some(ParsedHttpHead {
                split_pos,
                sep_len,
                expected_len: Some(exp_len),
                is_chunked: false,
                ..
            }) = head_parsed
            {
                let Some(expected_total) = split_pos
                    .checked_add(sep_len)
                    .and_then(|v| v.checked_add(exp_len))
                else {
                    return Err(String::from("HTTP Content-Length overflow"));
                };
                if expected_total > MAX_HTTP_RESPONSE_BYTES {
                    return Err(String::from("node HTTP response exceeded size limit"));
                }
                if resp.len() >= expected_total {
                    break;
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if resp.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                        return Err(String::from("node HTTP response exceeded size limit"));
                    }
                    resp.extend_from_slice(&chunk[..n]);
                    if head_parsed.is_none() {
                        head_parsed = try_parse_http_head(&resp)?;
                        if head_parsed.is_none() && resp.len() > MAX_HTTP_RESPONSE_HEADER_BYTES {
                            return Err(String::from(
                                "node HTTP response headers exceeded size limit",
                            ));
                        }
                    }
                }
                Err(e) => return Err(format!("failed reading HTTP response: {e}")),
            }
        }

        let head = head_parsed.ok_or_else(|| String::from("malformed HTTP response from node"))?;
        let raw_body = &resp[head.split_pos + head.sep_len..];
        let resp_body = if head.is_chunked {
            decode_chunked_body(raw_body)?
        } else if let Some(len) = head.expected_len {
            if raw_body.len() < len {
                return Err(String::from("truncated HTTP response body from node"));
            }
            raw_body[..len].to_vec()
        } else {
            raw_body.to_vec()
        };

        check_http_status_error(head.status_code, &resp_body)?;
        Ok(resp_body)
    }

    fn request_via_ws(
        stream: &mut ClientStream,
        host_hdr: &str,
        ws_path: &str,
        method: &str,
        rpc_path: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut key_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut key_nonce);
        let ws_key = ws::base64_encode(&key_nonce);
        let expected_accept = ws::compute_websocket_accept(&ws_key);

        let upgrade_req = format!(
            "GET {ws_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(upgrade_req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| format!("failed sending WebSocket upgrade request: {e}"))?;

        let deadline = Instant::now() + RPC_TOTAL_DEADLINE;
        let mut head_buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        let mut split_info: Option<(usize, usize)> = None;
        while split_info.is_none() {
            let now = Instant::now();
            if now >= deadline {
                return Err(String::from("WebSocket upgrade exceeded total deadline"));
            }
            stream.set_timeouts(deadline.saturating_duration_since(now));
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("failed reading WebSocket upgrade response: {e}"))?;
            if n == 0 {
                return Err(String::from("server closed during WebSocket upgrade"));
            }
            if head_buf.len().saturating_add(n) > MAX_HTTP_RESPONSE_HEADER_BYTES {
                return Err(String::from("WebSocket upgrade response headers too large"));
            }
            head_buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                split_info = Some((pos, 4));
            }
        }
        let (head_end, sep_len) = split_info.ok_or_else(|| String::from("malformed upgrade"))?;
        let head_str = std::str::from_utf8(&head_buf[..head_end])
            .map_err(|_| String::from("non-UTF8 WebSocket upgrade headers"))?;
        let mut lines = head_str.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| String::from("missing WebSocket status line"))?;
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("invalid WebSocket upgrade status '{status_line}'"))?;
        if status_code != 101 {
            return Err(format!(
                "WebSocket upgrade rejected with HTTP {status_code}"
            ));
        }
        let mut got_accept = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                    got_accept = Some(v.trim());
                }
            }
        }
        if got_accept != Some(expected_accept.as_str()) {
            return Err(String::from("invalid Sec-WebSocket-Accept from server"));
        }

        let rpc_req = ws::encode_rpc_ws_request(method, rpc_path, content_type, payload)?;
        let mut mask = [0u8; 4];
        OsRng.fill_bytes(&mut mask);
        ws::write_ws_frame(stream, ws::OP_BINARY, &rpc_req, Some(mask))
            .map_err(|e| format!("failed writing WebSocket RPC frame: {e}"))?;

        let leftover = head_buf[head_end + sep_len..].to_vec();
        let (resp_status, resp_body) = {
            let mut reader = Cursor::new(leftover).chain(&mut *stream);
            let mut ping_count = 0usize;
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return Err(String::from(
                        "WebSocket RPC response exceeded total deadline",
                    ));
                }
                reader
                    .get_mut()
                    .1
                    .set_timeouts(deadline.saturating_duration_since(now));
                let frame = ws::read_ws_frame_with_deadline(
                    &mut reader,
                    MAX_HTTP_RESPONSE_BYTES,
                    false,
                    deadline,
                )?;
                match frame.opcode {
                    ws::OP_BINARY => {
                        break ws::decode_rpc_ws_response(&frame.payload, MAX_HTTP_RESPONSE_BYTES)?;
                    }
                    ws::OP_PING => {
                        ping_count = ping_count.saturating_add(1);
                        if ping_count > WS_CLIENT_MAX_PINGS {
                            return Err(String::from(
                                "server exceeded maximum WebSocket ping frames before RPC reply",
                            ));
                        }
                        let mut pong_mask = [0u8; 4];
                        OsRng.fill_bytes(&mut pong_mask);
                        let inner_stream: &mut ClientStream = reader.get_mut().1;
                        let _ = ws::write_ws_frame(
                            inner_stream,
                            ws::OP_PONG,
                            &frame.payload,
                            Some(pong_mask),
                        );
                    }
                    ws::OP_CLOSE => {
                        return Err(String::from("WebSocket closed before RPC response"));
                    }
                    _ => {
                        return Err(String::from(
                            "unexpected WebSocket frame opcode from server",
                        ))
                    }
                }
            }
        };

        let mut close_mask = [0u8; 4];
        OsRng.fill_bytes(&mut close_mask);
        let _ = ws::write_ws_frame(stream, ws::OP_CLOSE, &[], Some(close_mask));

        check_http_status_error(resp_status, &resp_body)?;
        Ok(resp_body)
    }

    /// Executes an HTTP `GET` request and deserializes the JSON body.
    pub fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let bytes = self.request_raw("GET", path, "application/json", None)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from {path}: {e}"))
    }

    /// Executes an HTTP `POST` request with a JSON body and deserializes the response.
    pub fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> Result<Resp, String> {
        let payload =
            serde_json::to_vec(body).map_err(|e| format!("failed serializing request: {e}"))?;
        let bytes = self.request_raw("POST", path, "application/json", Some(&payload))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from {path}: {e}"))
    }

    /// Executes an HTTP `POST` request with compact `application/octet-stream` payload.
    pub fn post_binary<Resp: DeserializeOwned>(
        &self,
        path: &str,
        payload: &[u8],
    ) -> Result<Resp, String> {
        let bytes = self.request_raw("POST", path, "application/octet-stream", Some(payload))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from {path}: {e}"))
    }

    /// Fetches one bounded page of committed notes starting at `from_leaf`.
    pub fn fetch_notes_page(
        &self,
        from_leaf: usize,
        limit: usize,
    ) -> Result<NotesResponse, String> {
        let cap = limit.max(1);
        self.get_json(&format!("/api/notes?from_leaf={from_leaf}&limit={cap}"))
    }

    /// Fetches all committed notes from the node across paginated `/api/notes` requests.
    pub fn fetch_notes(&self) -> Result<NotesResponse, String> {
        const MAX_SYNC_PAGES: usize = 1_024;
        let mut outputs = Vec::new();
        let mut anchor_root;
        let mut spent_nullifiers;
        let mut pages = 0usize;

        loop {
            if pages >= MAX_SYNC_PAGES {
                return Err(String::from("exceeded maximum /api/notes pagination depth"));
            }
            pages += 1;
            let cursor = outputs.len();
            let page = self.fetch_notes_page(cursor, DEFAULT_NOTES_PAGE_LIMIT)?;
            if page.total_outputs < cursor {
                return Err(String::from(
                    "node note count regressed during paginated fetch",
                ));
            }
            if page.outputs.is_empty() && (page.has_more || cursor < page.total_outputs) {
                return Err(String::from(
                    "node returned empty non-terminal /api/notes page",
                ));
            }
            for item in page.outputs {
                if item.leaf_index != outputs.len() {
                    return Err(format!(
                        "non-contiguous note leaf_index {} (expected {})",
                        item.leaf_index,
                        outputs.len()
                    ));
                }
                outputs.push(item);
            }
            anchor_root = page.anchor_root;
            spent_nullifiers = page.spent_nullifiers;
            let total_outputs = page.total_outputs;
            if !page.has_more && outputs.len() >= total_outputs {
                break;
            }
        }

        let total_outputs = outputs.len();
        Ok(NotesResponse {
            anchor_root,
            spent_nullifiers,
            outputs,
            from_leaf: 0,
            total_outputs,
            has_more: false,
        })
    }

    /// Fetches all committed `VeyNote v2` post-quantum shielded outputs using bounded pagination
    /// (`GET /api/pq_notes?from_leaf=...&limit=...`).
    pub fn fetch_pq_notes(&self) -> Result<PqNotesResponse, String> {
        const MAX_SYNC_PAGES: usize = 1_024;
        let mut outputs = Vec::new();
        let mut fcmp_root;
        let mut spent_pq_nullifiers = Vec::new();

        for _ in 0..MAX_SYNC_PAGES {
            let from_leaf = outputs.len();
            let page: PqNotesResponse = self.get_json(&format!(
                "/api/pq_notes?from_leaf={from_leaf}&limit={DEFAULT_PQ_NOTES_PAGE_LIMIT}"
            ))?;
            if page.total_outputs < from_leaf {
                return Err(format!(
                    "node /api/pq_notes reported regressed total_outputs {} < {from_leaf}",
                    page.total_outputs
                ));
            }
            if from_leaf == 0 || !page.spent_pq_nullifiers.is_empty() {
                spent_pq_nullifiers = page.spent_pq_nullifiers;
            }
            if page.outputs.is_empty() {
                fcmp_root = page.fcmp_root;
                if page.total_outputs > outputs.len() {
                    return Err(format!(
                        "node /api/pq_notes returned empty page at leaf {from_leaf} while total_outputs={}",
                        page.total_outputs
                    ));
                }
                let total_outputs = outputs.len();
                return Ok(PqNotesResponse {
                    fcmp_root,
                    spent_pq_nullifiers,
                    outputs,
                    from_leaf: 0,
                    total_outputs,
                    has_more: false,
                });
            }
            for item in page.outputs {
                if item.leaf_index != outputs.len() {
                    return Err(format!(
                        "node /api/pq_notes returned non-contiguous leaf_index {} (expected {})",
                        item.leaf_index,
                        outputs.len()
                    ));
                }
                outputs.push(item);
            }
            fcmp_root = page.fcmp_root;
            let total_outputs = page.total_outputs;
            if !page.has_more && outputs.len() >= total_outputs {
                let total_outputs = outputs.len();
                return Ok(PqNotesResponse {
                    fcmp_root,
                    spent_pq_nullifiers,
                    outputs,
                    from_leaf: 0,
                    total_outputs,
                    has_more: false,
                });
            }
        }
        Err(format!(
            "node /api/pq_notes pagination exceeded safety cap of {MAX_SYNC_PAGES} pages"
        ))
    }

    /// Fetches all on-chain registered 66-char PQ shielded receive bundles using bounded bulk
    /// pagination (`GET /api/pq_keys?from_index=...&limit=...`) so recipient resolution never leaks
    /// target addresses to the RPC node.
    pub fn fetch_pq_keys(&self) -> Result<PqKeysResponse, String> {
        const MAX_KEY_SYNC_PAGES: usize = 512;
        let mut entries = Vec::new();

        for _ in 0..MAX_KEY_SYNC_PAGES {
            let from_index = entries.len();
            let page: PqKeysResponse = self.get_json(&format!(
                "/api/pq_keys?from_index={from_index}&limit={DEFAULT_PQ_KEYS_PAGE_LIMIT}"
            ))?;
            if page.total_entries > MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
                return Err(String::from(
                    "node /api/pq_keys total_entries exceeds protocol directory cap",
                ));
            }
            if page.total_entries < from_index {
                return Err(format!(
                    "node /api/pq_keys reported regressed total_entries {} < {from_index}",
                    page.total_entries
                ));
            }
            if page.entries.is_empty() {
                if page.total_entries > entries.len() {
                    return Err(format!(
                        "node /api/pq_keys returned empty page at index {from_index} while total_entries={}",
                        page.total_entries
                    ));
                }
                let total_entries = entries.len();
                return Ok(PqKeysResponse {
                    entries,
                    from_index: 0,
                    total_entries,
                    has_more: false,
                });
            }
            for rec in page.entries {
                if rec.index != entries.len() {
                    return Err(format!(
                        "node /api/pq_keys returned non-contiguous index {} (expected {})",
                        rec.index,
                        entries.len()
                    ));
                }
                entries.push(rec);
                if entries.len() > MAX_PQ_ADDRESS_DIRECTORY_ENTRIES {
                    return Err(String::from(
                        "node /api/pq_keys exceeded protocol directory cap",
                    ));
                }
            }
            let total_entries = page.total_entries;
            if !page.has_more && entries.len() >= total_entries {
                let total_entries = entries.len();
                return Ok(PqKeysResponse {
                    entries,
                    from_index: 0,
                    total_entries,
                    has_more: false,
                });
            }
        }
        Err(format!(
            "node /api/pq_keys pagination exceeded safety cap of {MAX_KEY_SYNC_PAGES} pages"
        ))
    }

    /// Resolves a 32-byte compact PQ shielded `address_id` from the bulk `/api/pq_keys` directory
    /// and verifies locally that `BLAKE3(owner_pk || hybrid_kem_pk) == address_id`.
    pub fn resolve_pq_address_bundle(
        &self,
        address_id: &[u8; 32],
    ) -> Result<(FcmpDigest, HybridKemPublicKey), String> {
        let dir = self.fetch_pq_keys()?;
        for rec in dir.entries {
            if rec.address_id != *address_id {
                continue;
            }
            validate_pq_owner_pk(&rec.owner_pk)
                .map_err(|e| format!("node returned invalid PQ owner_pk for address: {e}"))?;
            let kem_bytes = rec.kem_pubkey.to_byte_array();
            let kem_pk = HybridKemPublicKey::from_bytes(&kem_bytes)
                .map_err(|e| format!("node returned invalid hybrid KEM pubkey: {e}"))?;
            let actual_id =
                compute_pq_shielded_address_id(&owner_pk_to_bytes(&rec.owner_pk), &kem_bytes);
            if actual_id != *address_id {
                return Err(String::from(
                    "node returned forged PQ address bundle whose hash mismatches address_id",
                ));
            }
            return Ok((rec.owner_pk, kem_pk));
        }
        Err(String::from(
            "66-char VYLTZ PQ address is not registered on-chain yet; recipient must register it or share their offline VYLTPQ:... bundle",
        ))
    }

    /// Returns true if `address_id` is registered on-chain with a hash-verified PQ receive bundle.
    pub fn is_pq_address_registered(&self, address_id: &[u8; 32]) -> Result<bool, String> {
        let dir = self.fetch_pq_keys()?;
        for rec in dir.entries {
            if rec.address_id != *address_id {
                continue;
            }
            if validate_pq_owner_pk(&rec.owner_pk).is_err() {
                return Err(String::from(
                    "node returned invalid PQ owner_pk in /api/pq_keys",
                ));
            }
            let kem_bytes = rec.kem_pubkey.to_byte_array();
            if HybridKemPublicKey::from_bytes(&kem_bytes).is_err() {
                return Err(String::from(
                    "node returned invalid hybrid KEM pubkey in /api/pq_keys",
                ));
            }
            let actual_id =
                compute_pq_shielded_address_id(&owner_pk_to_bytes(&rec.owner_pk), &kem_bytes);
            if actual_id != *address_id {
                return Err(String::from(
                    "node returned forged PQ address bundle in /api/pq_keys",
                ));
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Fetches public network/epoch summary from the node.
    pub fn fetch_state(&self) -> Result<NodeStateResponse, String> {
        self.get_json("/api/state")
    }

    /// Fetches an authenticated checkpoint sync bundle (`GET /api/checkpoint`) from the node.
    pub fn fetch_checkpoint(&self) -> Result<CheckpointSyncBundle, String> {
        self.get_json("/api/checkpoint")
    }

    /// Fetches node health and mode info.
    pub fn fetch_health(&self) -> Result<HealthResponse, String> {
        self.get_json("/api/health")
    }

    /// Fetches public balance, nonce, and recent transparent activity for a `VYLTP...` (or legacy `vylt_t...`) address.
    pub fn fetch_transparent_account(
        &self,
        address: &str,
    ) -> Result<TransparentAccountResponse, String> {
        let pk = parse_transparent_address(address).map_err(str::to_owned)?;
        let canonical = format_transparent_address(&pk);
        self.get_json(&format!("/api/account?address={canonical}"))
    }

    /// Fetches a finalized transaction record by its 64-char hex digest.
    pub fn fetch_tx(&self, digest: &str) -> Result<FinalizedTxRecord, String> {
        let parsed = decode_hex32(digest).ok_or_else(|| String::from("invalid tx digest hex"))?;
        self.get_json(&format!("/api/tx?digest={}", encode_hex(&parsed)))
    }

    /// Requests test VYLT from a faucet-enabled testnet/devnet node.
    pub fn request_faucet(
        &self,
        address: &str,
        amount_vylt: u64,
    ) -> Result<SubmitTxResponse, String> {
        self.post_json(
            "/api/faucet",
            &FaucetRequest {
                address: address.to_owned(),
                amount_vylt: Some(amount_vylt),
            },
        )
    }

    /// Submits a signed `VeyTx` to the node using compact binary encoding (`application/octet-stream`).
    pub fn submit_tx(&self, tx: &VeyTx) -> Result<SubmitTxResponse, String> {
        let bin = tx.encode_binary();
        self.post_binary("/api/tx", &bin)
    }

    /// Submits a batch of signed transactions using compact binary encoding (`POST /api/tx/batch`).
    pub fn submit_tx_batch(&self, txs: &[VeyTx]) -> Result<BatchSubmitResponse, String> {
        let bin = VeyTx::encode_batch_binary(txs).map_err(|e| e.to_string())?;
        self.post_binary("/api/tx/batch", &bin)
    }

    /// Wraps `tx` in a constant-size Sphinx `OnionPacket` over `route` (`1..=4` hops) and submits it to `POST /api/onion`.
    pub fn submit_tx_via_onion(
        &self,
        route: &[OnionHop],
        tx: &VeyTx,
    ) -> Result<OnionSubmitResponse, String> {
        let tx_bytes = tx.encode_binary();
        let pkt = build_onion_packet(&mut OsRng, route, &tx_bytes)
            .map_err(|e| format!("failed building Sphinx onion packet: {e}"))?;
        let wire = pkt
            .encode_bytes()
            .map_err(|e| format!("failed encoding Sphinx onion packet: {e}"))?;
        self.post_binary("/api/onion", &wire)
    }

    /// Wraps `tx` in a constant-size hybrid PQ (`X25519 + ML-KEM-768`) Sphinx v2 `OnionPacket`
    /// over `route` (`1..=4` hops) and submits it as binary to `POST /api/onion`.
    pub fn submit_tx_via_pq_onion(
        &self,
        route: &[PqOnionHop],
        tx: &VeyTx,
    ) -> Result<OnionSubmitResponse, String> {
        let tx_bytes = tx.encode_binary();
        let pkt = build_pq_onion_packet(&mut OsRng, route, &tx_bytes)
            .map_err(|e| format!("failed building hybrid PQ Sphinx onion packet: {e}"))?;
        let wire = pkt
            .encode_bytes()
            .map_err(|e| format!("failed encoding hybrid PQ Sphinx onion packet: {e}"))?;
        self.post_binary("/api/onion", &wire)
    }

    /// Fetches active signed `BridgeTicket`s from `GET /api/bridges` and cryptographically
    /// verifies every signature, timestamp, and expiry client-side before returning them.
    pub fn fetch_bridges(&self) -> Result<Vec<BridgeTicket>, String> {
        let resp: BridgesResponse = self.get_json("/api/bridges")?;
        let now = current_unix_secs();
        Ok(resp
            .bridges
            .into_iter()
            .filter(|ticket| ticket.verify(now))
            .collect())
    }

    /// Submits a signed `BridgeTicket` announcement to `POST /api/bridges/announce`.
    pub fn announce_bridge(&self, ticket: &BridgeTicket) -> Result<BridgeAnnounceResponse, String> {
        self.post_json("/api/bridges/announce", ticket)
    }
}
