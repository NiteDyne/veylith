#![forbid(unsafe_code)]
//! Hardened HTTP/HTTPS (`rustls`) BSC/EVM JSON-RPC `eth_getLogs` archive fetcher.
//!
//! Fetches historical ERC-20 `Transfer(address,address,uint256)` and optional presale purchase
//! logs in adaptive block chunks with retries and strict response-size caps (`32 MiB`).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use veylith_crypto::{decode_hex, encode_hex};

use crate::{ArchiveDataset, ArchiveEvent, BscAddress, ExcludedAddress, ForensicsError};

const ERC20_TRANSFER_TOPIC0: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const MAX_HTTP_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for fetching historical BSC/EVM contract logs via JSON-RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcFetchConfig {
    pub rpc_url: String,
    pub token_contract: String,
    pub presale_contract: Option<String>,
    /// Optional 32-byte `topic0` hex (`0x...`) for presale purchase logs (`indexed address buyer`, `uint256 owed`).
    pub presale_topic0: Option<String>,
    pub from_block: u64,
    pub cutoff_block: u64,
    pub chunk_size: u64,
    pub max_retries: u32,
}

#[derive(Deserialize)]
struct RpcLogEntry {
    #[serde(rename = "blockNumber")]
    block_number: String,
    #[serde(rename = "logIndex")]
    log_index: String,
    address: String,
    topics: Vec<String>,
    data: String,
    #[serde(default)]
    removed: bool,
}

#[derive(Deserialize)]
struct RpcErrorBody {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct RpcEnvelope {
    jsonrpc: Option<String>,
    id: Option<serde_json::Value>,
    result: Option<Vec<RpcLogEntry>>,
    error: Option<RpcErrorBody>,
}

struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_rpc_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    let (is_https, rest) = if let Some(s) = trimmed.strip_prefix("https://") {
        (true, s)
    } else if let Some(s) = trimmed.strip_prefix("http://") {
        (false, s)
    } else {
        return Err(format!(
            "unsupported RPC URL scheme in '{trimmed}' (expected http:// or https://)"
        ));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, String::from("/")),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
        || path_and_query
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return Err(String::from(
            "invalid authority or control character in RPC URL",
        ));
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| String::from("malformed IPv6 bracket in RPC URL"))?;
        let host_part = &authority[1..close];
        let tail = &authority[close + 1..];
        let port = if tail.is_empty() {
            if is_https {
                443
            } else {
                80
            }
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| String::from("invalid TCP port in RPC URL"))?
        } else {
            return Err(String::from("invalid IPv6 port suffix in RPC URL"));
        };
        (host_part.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| String::from("invalid TCP port in RPC URL"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), if is_https { 443 } else { 80 })
    };

    if host.is_empty() || port == 0 {
        return Err(String::from("empty host or zero port in RPC URL"));
    }
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

fn tls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_root_certificates(store)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    })
    .clone()
}

fn read_http_response(stream: &mut dyn Read) -> Result<(u16, Vec<u8>), String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end;
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("HTTP read failed: {e}"))?;
        if n == 0 {
            return Err(String::from("EOF before HTTP response headers"));
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("HTTP response exceeded 32 MiB limit"));
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Err(String::from("HTTP headers exceeded 64 KiB"));
        }
    }

    let head_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| String::from("non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| String::from("missing HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "content-length" {
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| String::from("invalid Content-Length"))?;
                if let Some(prev) = content_len {
                    if prev != parsed {
                        return Err(String::from("conflicting Content-Length headers"));
                    }
                }
                content_len = Some(parsed);
            } else if key == "transfer-encoding" {
                for token in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if token == "chunked" {
                        if is_chunked {
                            return Err(String::from("duplicate chunked Transfer-Encoding"));
                        }
                        is_chunked = true;
                    } else if token != "identity" {
                        return Err(format!("unsupported Transfer-Encoding '{token}'"));
                    }
                }
            }
        }
    }
    if is_chunked && content_len.is_some() {
        return Err(String::from(
            "conflicting Content-Length and Transfer-Encoding headers",
        ));
    }

    let mut body_raw = raw[header_end..].to_vec();
    if let Some(len) = content_len {
        if len > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("HTTP Content-Length exceeds 32 MiB limit"));
        }
        while body_raw.len() < len {
            let n = stream
                .read(&mut buf)
                .map_err(|e| format!("HTTP body read failed: {e}"))?;
            if n == 0 {
                return Err(String::from("unexpected EOF reading Content-Length body"));
            }
            body_raw.extend_from_slice(&buf[..n]);
        }
        body_raw.truncate(len);
        return Ok((status_code, body_raw));
    }

    // Read until EOF (either raw JSON or chunked-encoded payload over Connection: close).
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("HTTP body read failed: {e}"))?;
        if n == 0 {
            break;
        }
        if body_raw.len() + n > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("HTTP body exceeded 32 MiB limit"));
        }
        body_raw.extend_from_slice(&buf[..n]);
    }

    if is_chunked {
        let decoded = decode_chunked_body(&body_raw)?;
        return Ok((status_code, decoded));
    }
    Ok((status_code, body_raw))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| String::from("malformed chunked size header"))?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| String::from("non-UTF8 chunk size"))?;
        let hex_len = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| String::from("invalid hex chunk size"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            let tail = &raw[pos..];
            if tail == b"\r\n" || tail.ends_with(b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(String::from("truncated chunked body terminator"));
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(|| String::from("HTTP chunk size overflow"))?;
        if chunk_end > raw.len() {
            return Err(String::from("truncated HTTP chunk"));
        }
        if &raw[pos + chunk_len..chunk_end] != b"\r\n" {
            return Err(String::from("missing CRLF after HTTP chunk"));
        }
        let next_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| String::from("decoded chunked body overflow"))?;
        if next_total > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("decoded chunked body exceeded 32 MiB"));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos = chunk_end;
    }
}

fn post_json_rpc(url: &ParsedUrl, payload: &[u8]) -> Result<Vec<u8>, String> {
    let formatted_host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let host_header = if (url.is_https && url.port == 443) || (!url.is_https && url.port == 80) {
        formatted_host
    } else {
        format!("{formatted_host}:{}", url.port)
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        url.path_and_query,
        host_header,
        payload.len()
    );

    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {e}", url.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no resolved address for {}:{}", url.host, url.port));
    }
    let mut tcp_opt = None;
    let mut last_conn_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, RPC_TIMEOUT) {
            Ok(stream) => {
                tcp_opt = Some(stream);
                break;
            }
            Err(e) => {
                last_conn_err = format!("TCP connect to {addr} failed: {e}");
            }
        }
    }
    let mut tcp = tcp_opt.ok_or(last_conn_err)?;
    let _ = tcp.set_read_timeout(Some(RPC_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(RPC_TIMEOUT));

    let (status, body) = if url.is_https {
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|_| format!("invalid TLS server name '{}'", url.host))?;
        let conn = rustls::ClientConnection::new(tls_client_config()?, server_name)
            .map_err(|e| format!("TLS connection init failed: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("TLS header write failed: {e}"))?;
        tls.write_all(payload)
            .map_err(|e| format!("TLS body write failed: {e}"))?;
        tls.flush().map_err(|e| format!("TLS flush failed: {e}"))?;
        read_http_response(&mut tls)?
    } else {
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("HTTP header write failed: {e}"))?;
        tcp.write_all(payload)
            .map_err(|e| format!("HTTP body write failed: {e}"))?;
        tcp.flush().map_err(|e| format!("HTTP flush failed: {e}"))?;
        read_http_response(&mut tcp)?
    };

    if !(200..300).contains(&status) {
        return Err(format!("JSON-RPC HTTP status {status}"));
    }
    Ok(body)
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let s = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))?;
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn decode_topic_address(topic: &str) -> Result<String, String> {
    let hex_part = topic
        .trim()
        .strip_prefix("0x")
        .or_else(|| topic.trim().strip_prefix("0X"))
        .ok_or_else(|| format!("topic missing 0x prefix: '{topic}'"))?;
    if hex_part.len() != 64 {
        return Err(format!(
            "expected 32-byte indexed topic, got len {}",
            hex_part.len()
        ));
    }
    let bytes = decode_hex(hex_part).ok_or_else(|| format!("invalid hex in topic '{topic}'"))?;
    if bytes[..12].iter().any(|&b| b != 0) {
        return Err(format!("non-zero address padding in topic '{topic}'"));
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&bytes[12..32]);
    Ok(format!("0x{}", encode_hex(&addr)))
}

fn decode_data_u128(data: &str) -> Result<u128, String> {
    let hex_part = data
        .trim()
        .strip_prefix("0x")
        .or_else(|| data.trim().strip_prefix("0X"))
        .ok_or_else(|| String::from("log data missing 0x prefix"))?;
    if !hex_part.is_ascii() || hex_part.len() != 64 {
        return Err(format!(
            "expected 32-byte ASCII uint256 data word, got {} bytes",
            hex_part.len()
        ));
    }
    let bytes = decode_hex(hex_part).ok_or_else(|| String::from("invalid hex in log data"))?;
    if bytes[..16].iter().any(|&b| b != 0) {
        return Err(String::from("uint256 log amount exceeds 128-bit range"));
    }
    let mut low16 = [0u8; 16];
    low16.copy_from_slice(&bytes[16..32]);
    Ok(u128::from_be_bytes(low16))
}

fn parse_topic0(raw: &str) -> Result<String, String> {
    let hex_part = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .ok_or_else(|| String::from("topic0 missing 0x prefix"))?;
    if hex_part.len() != 64 || decode_hex(hex_part).is_none() {
        return Err(format!("invalid 32-byte topic0 hex '{raw}'"));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

/// Fetch historical contract logs over JSON-RPC from `from_block..=cutoff_block` and return a canonical `ArchiveDataset`.
pub fn fetch_archive_dataset(
    cfg: &RpcFetchConfig,
    total_restitution_motes: u64,
    exclusions: Vec<ExcludedAddress>,
) -> Result<ArchiveDataset, String> {
    if cfg.cutoff_block == 0 || cfg.from_block > cfg.cutoff_block {
        return Err(String::from(
            "invalid block range: ensure 0 < cutoff_block and from_block <= cutoff_block",
        ));
    }
    if cfg.chunk_size == 0 {
        return Err(String::from("chunk_size must be >= 1"));
    }
    if total_restitution_motes == 0 {
        return Err(
            ForensicsError::InvalidConfig("total_restitution_motes must be > 0").to_string(),
        );
    }

    let url = parse_rpc_url(&cfg.rpc_url)?;
    let token_addr = BscAddress::parse(&cfg.token_contract)
        .map_err(|e| format!("invalid token contract: {e}"))?
        .to_canonical_string();
    let presale_addr = match &cfg.presale_contract {
        Some(raw) => Some(
            BscAddress::parse(raw)
                .map_err(|e| format!("invalid presale contract: {e}"))?
                .to_canonical_string(),
        ),
        None => None,
    };
    let presale_topic0 = match (&presale_addr, &cfg.presale_topic0) {
        (Some(_), None) => {
            return Err(String::from(
                "presale_contract requires explicit presale_topic0",
            ));
        }
        (_, Some(t)) => Some(parse_topic0(t)?),
        (None, None) => None,
    };

    let mut addresses = vec![token_addr.clone()];
    if let Some(ref pa) = presale_addr {
        if pa != &token_addr {
            addresses.push(pa.clone());
        }
    }

    let mut events = Vec::new();
    let mut cursor = cfg.from_block;
    let mut cur_chunk = cfg.chunk_size;
    let mut req_id = 1u64;

    while cursor <= cfg.cutoff_block {
        let to_block = cursor.saturating_add(cur_chunk - 1).min(cfg.cutoff_block);
        let sent_req_id = req_id;
        let body_json = serde_json::json!({
            "jsonrpc": "2.0",
            "id": sent_req_id,
            "method": "eth_getLogs",
            "params": [{
                "fromBlock": format!("0x{cursor:x}"),
                "toBlock": format!("0x{to_block:x}"),
                "address": addresses,
            }]
        });
        req_id += 1;
        let payload =
            serde_json::to_vec(&body_json).map_err(|e| format!("serialize RPC request: {e}"))?;

        let mut last_err = String::new();
        let mut fetched: Option<Vec<RpcLogEntry>> = None;
        let mut should_halve_chunk = false;

        for _ in 0..=cfg.max_retries {
            match post_json_rpc(&url, &payload) {
                Ok(bytes) => match serde_json::from_slice::<RpcEnvelope>(&bytes) {
                    Ok(env) => {
                        if env.jsonrpc.as_deref() != Some("2.0")
                            || env.id.as_ref().and_then(serde_json::Value::as_u64)
                                != Some(sent_req_id)
                        {
                            last_err = String::from("JSON-RPC response version or id mismatch");
                        } else if let Some(err) = env.error {
                            let msg_l = err.message.to_ascii_lowercase();
                            if (err.code == -32005
                                || err.code == -32602
                                || msg_l.contains("limit")
                                || msg_l.contains("range")
                                || msg_l.contains("more than"))
                                && cur_chunk > 1
                            {
                                should_halve_chunk = true;
                                last_err = err.message;
                                break;
                            }
                            last_err = format!("RPC error {}: {}", err.code, err.message);
                        } else if let Some(logs) = env.result {
                            fetched = Some(logs);
                            break;
                        } else {
                            last_err =
                                String::from("JSON-RPC response missing both result and error");
                        }
                    }
                    Err(e) => {
                        last_err = format!("invalid JSON-RPC response: {e}");
                    }
                },
                Err(e) => {
                    if e.contains("32 MiB") && cur_chunk > 1 {
                        should_halve_chunk = true;
                        last_err = e;
                        break;
                    }
                    last_err = e;
                }
            }
        }

        if should_halve_chunk {
            cur_chunk = (cur_chunk / 2).max(1);
            continue;
        }
        let logs = fetched.ok_or_else(|| {
            format!("RPC fetch failed for blocks {cursor}..={to_block}: {last_err}")
        })?;

        for log in logs {
            if log.removed {
                continue;
            }
            let block_number = parse_hex_u64(&log.block_number)
                .ok_or_else(|| format!("invalid log blockNumber '{}'", log.block_number))?;
            if block_number < cursor || block_number > to_block {
                return Err(format!(
                    "RPC returned out-of-range log block {block_number} for {cursor}..={to_block}"
                ));
            }
            let log_index = parse_hex_u64(&log.log_index)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("invalid logIndex '{}'", log.log_index))?;
            let log_addr = BscAddress::parse(&log.address)
                .map_err(|e| format!("invalid emitting contract address: {e}"))?
                .to_canonical_string();
            let Some(topic0_raw) = log.topics.first() else {
                continue;
            };
            let topic0 = topic0_raw.to_ascii_lowercase();

            if log_addr == token_addr && topic0 == ERC20_TRANSFER_TOPIC0 {
                if log.topics.len() != 3 {
                    return Err(format!(
                        "ERC-20 Transfer log at block {block_number} has {} topics (expected 3)",
                        log.topics.len()
                    ));
                }
                let from = decode_topic_address(&log.topics[1])?;
                let to = decode_topic_address(&log.topics[2])?;
                let amount = decode_data_u128(&log.data)?;
                events.push(ArchiveEvent::Transfer {
                    block_number,
                    log_index,
                    from,
                    to,
                    amount,
                });
            } else if let (Some(ref pa), Some(ref expected_topic0)) =
                (&presale_addr, &presale_topic0)
            {
                if &log_addr == pa && &topic0 == expected_topic0 {
                    if log.topics.len() != 2 {
                        return Err(format!(
                            "presale event log at block {block_number} has {} topics (expected 2)",
                            log.topics.len()
                        ));
                    }
                    let buyer = decode_topic_address(&log.topics[1])?;
                    let amount = decode_data_u128(&log.data)?;
                    events.push(ArchiveEvent::PresaleOwed {
                        block_number,
                        log_index,
                        buyer,
                        amount,
                    });
                }
            }
        }

        if to_block == cfg.cutoff_block {
            break;
        }
        cursor = to_block + 1;
        cur_chunk = cfg.chunk_size;
    }

    events.sort_by_key(|ev| match ev {
        ArchiveEvent::Transfer {
            block_number,
            log_index,
            ..
        }
        | ArchiveEvent::PresaleOwed {
            block_number,
            log_index,
            ..
        } => (*block_number, *log_index),
    });

    Ok(ArchiveDataset {
        cutoff_block: cfg.cutoff_block,
        total_restitution_motes,
        exclusions,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_forensics, ExclusionReason};
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;
    use veylith_ledger::MOTES_PER_VYLT;

    fn topic_addr(addr: &str) -> String {
        let stripped = addr.strip_prefix("0x").expect("0x").to_ascii_lowercase();
        format!("0x000000000000000000000000{stripped}")
    }

    fn data_u128(val: u128) -> String {
        format!("0x{val:064x}")
    }

    #[test]
    fn rpc_fetcher_paginates_handles_chunk_halving_and_feeds_forensics_deterministically() {
        let token = "0x9999000000000000000000000000000000000001";
        let presale = "0x9999000000000000000000000000000000000002";
        let presale_topic = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let zero = "0x0000000000000000000000000000000000000000";
        let team = "0x2222000000000000000000000000000000000002";
        let victim_a = "0xaaaa000000000000000000000000000000000001";
        let victim_b = "0xbbbb000000000000000000000000000000000002";

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let port = listener.local_addr().expect("addr").port();

        let unit = 1_000_000_000_000_000_000u128;
        let handle = thread::spawn(move || {
            let mut saw_large_range = false;
            for stream_res in listener.incoming().take(3) {
                let mut sock = stream_res.expect("accept");
                let mut reader = BufReader::new(sock.try_clone().expect("clone"));
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("read header");
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                std::io::Read::read_exact(&mut reader, &mut body).expect("read rpc req");
                let req: serde_json::Value = serde_json::from_slice(&body).expect("json");
                let from_hex = req["params"][0]["fromBlock"].as_str().unwrap_or("0x0");
                let to_hex = req["params"][0]["toBlock"].as_str().unwrap_or("0x0");
                let from_b =
                    u64::from_str_radix(from_hex.trim_start_matches("0x"), 16).unwrap_or(0);
                let to_b = u64::from_str_radix(to_hex.trim_start_matches("0x"), 16).unwrap_or(0);

                // Simulate provider query-limit rejection on first wide chunk (100..=103).
                let resp_json = if to_b - from_b >= 3 && !saw_large_range {
                    saw_large_range = true;
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "error": { "code": -32005, "message": "query returned more than 10000 results" }
                    })
                } else if from_b == 100 {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": [
                            {
                                "blockNumber": "0x64",
                                "logIndex": "0x0",
                                "address": token,
                                "topics": [ERC20_TRANSFER_TOPIC0, topic_addr(zero), topic_addr(team)],
                                "data": data_u128(1_000 * unit)
                            },
                            {
                                "blockNumber": "0x65",
                                "logIndex": "0x1",
                                "address": token,
                                "topics": [ERC20_TRANSFER_TOPIC0, topic_addr(team), topic_addr(victim_a)],
                                "data": data_u128(300 * unit)
                            },
                            {
                                "blockNumber": "0x65",
                                "logIndex": "0x2",
                                "address": token,
                                "topics": [ERC20_TRANSFER_TOPIC0, topic_addr(team), topic_addr(victim_b)],
                                "data": data_u128(999 * unit),
                                "removed": true
                            }
                        ]
                    })
                } else {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": [
                            {
                                "blockNumber": "0x67",
                                "logIndex": "0x0",
                                "address": presale,
                                "topics": [presale_topic, topic_addr(victim_b)],
                                "data": data_u128(100 * unit)
                            }
                        ]
                    })
                };

                let resp_bytes = serde_json::to_vec(&resp_json).expect("encode resp");
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                sock.write_all(hdr.as_bytes()).expect("write hdr");
                sock.write_all(&resp_bytes).expect("write body");
            }
        });

        let cfg = RpcFetchConfig {
            rpc_url: format!("http://127.0.0.1:{port}/"),
            token_contract: token.to_owned(),
            presale_contract: Some(presale.to_owned()),
            presale_topic0: Some(presale_topic.to_owned()),
            from_block: 100,
            cutoff_block: 103,
            chunk_size: 4,
            max_retries: 2,
        };
        let dataset = fetch_archive_dataset(
            &cfg,
            10_000_000 * MOTES_PER_VYLT,
            vec![ExcludedAddress {
                address: team.to_owned(),
                reason: ExclusionReason::TeamWallet,
            }],
        )
        .expect("fetch archive logs");
        handle.join().expect("mock rpc server thread");

        let audit = run_forensics(&dataset).expect("run forensics on rpc dataset");
        assert_eq!(audit.allocations.len(), 2);
        assert_eq!(audit.allocations[0].bsc_address, victim_a);
        assert_eq!(
            audit.allocations[0].allocation_motes,
            7_500_000 * MOTES_PER_VYLT
        );
        assert_eq!(audit.allocations[1].bsc_address, victim_b);
        assert_eq!(
            audit.allocations[1].allocation_motes,
            2_500_000 * MOTES_PER_VYLT
        );
    }

    #[test]
    fn rpc_decoders_reject_non_ascii_non_zero_topic_padding_and_bad_chunks() {
        let non_ascii = format!("0x{}", "\u{00e9}".repeat(40));
        assert!(decode_data_u128(&non_ascii).is_err());
        assert!(decode_data_u128(&format!("0x{}", "00".repeat(64))).is_err());

        let dirty_topic = "0x000000000000000000000001aaaa000000000000000000000000000000000001";
        assert!(decode_topic_address(dirty_topic).is_err());

        assert!(decode_chunked_body(b"4\r\nabcdXX0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nabcd\r\n").is_err());
        assert!(decode_chunked_body(b"2\r\nok\r\n0\r\n").is_err());
        assert_eq!(decode_chunked_body(b"2\r\nok\r\n0\r\n\r\n").unwrap(), b"ok");
        assert_eq!(
            decode_chunked_body(b"2\r\nok\r\n0\r\nX-Trailer: 1\r\n\r\n").unwrap(),
            b"ok"
        );

        let mut bad_te = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}".as_slice(),
        );
        assert!(read_http_response(&mut bad_te).is_err());
    }

    #[test]
    fn presale_contract_requires_explicit_presale_topic0() {
        let cfg = RpcFetchConfig {
            rpc_url: String::from("http://127.0.0.1:8545/"),
            token_contract: String::from("0x9999000000000000000000000000000000000001"),
            presale_contract: Some(String::from("0x9999000000000000000000000000000000000002")),
            presale_topic0: None,
            from_block: 100,
            cutoff_block: 103,
            chunk_size: 4,
            max_retries: 0,
        };
        let err = fetch_archive_dataset(&cfg, 1_000, Vec::new()).unwrap_err();
        assert!(err.contains("presale_topic0"));
    }

    #[test]
    fn parse_rpc_url_rejects_ascii_whitespace_and_control_bytes() {
        assert!(parse_rpc_url("http://127.0.0.1:8545/path with space").is_err());
        assert!(parse_rpc_url("http://127.0.0.1:8545/ok\t/tab").is_err());
        assert!(parse_rpc_url("http://127.0.0.1:8545/ok\x00null").is_err());
        assert!(parse_rpc_url("http://127.0.0.1 8545/").is_err());
    }
}
