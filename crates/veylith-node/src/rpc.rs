//! HTTP/HTTPS/WebSocket JSON-RPC transport adapters for `NodeEngine`.

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use veylith_crypto::onion::{peel_onion_packet, OnionPacket, OnionPeelResult};
use veylith_crypto::{decode_hex32, parse_transparent_address};
use veylith_ledger::{VerifiedCryptoTx, VeyTx};
use veylith_net::BridgeTicket;

use crate::engine::{NodeEngine, PendingGossipBatch};
use crate::http;
use crate::types::{
    DemoDiscloseRequest, DemoSendRequest, DemoShieldRequest, FaucetRequest, NodeMode,
    OnionSubmitResponse, VerifyDisclosureRequest, VerifyPqDisclosureRequest,
};
use crate::{MAX_BATCH_TXS, MAX_HTTP_BODY_BYTES};

const EMBEDDED_UI_HTML: &str = include_str!("ui.html");

pub(crate) struct RpcReply {
    status_code: u16,
    pub(crate) status_line: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl RpcReply {
    fn json_err(status_code: u16, status_line: &'static str, msg: &str) -> Self {
        Self {
            status_code,
            status_line,
            content_type: "application/json",
            body: serde_json::json!({ "error": msg }).to_string().into_bytes(),
        }
    }

    fn json_status<T: Serialize>(status_code: u16, status_line: &'static str, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status_code,
                status_line,
                content_type: "application/json",
                body,
            },
            Err(e) => Self::json_err(
                500,
                "500 Internal Server Error",
                &format!("json serialize failed: {e}"),
            ),
        }
    }

    fn json_ok<T: Serialize>(value: &T) -> Self {
        Self::json_status(200, "200 OK", value)
    }

    fn json_accepted<T: Serialize>(value: &T) -> Self {
        Self::json_status(202, "202 Accepted", value)
    }

    fn from_engine_err(status_line: &'static str, msg: String) -> Self {
        Self::json_err(status_code_from_line(status_line), status_line, &msg)
    }

    fn poisoned_lock() -> Self {
        Self::json_err(500, "500 Internal Server Error", "poisoned lock")
    }
}

fn status_code_from_line(status_line: &str) -> u16 {
    status_line
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(400)
}

fn is_binary_content_type(req: &http::HttpRequest) -> bool {
    req.header("content-type")
        .and_then(|v| v.split(';').next())
        .map(|m| m.trim().eq_ignore_ascii_case("application/octet-stream"))
        .unwrap_or(false)
}

fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
    }
}

fn normalize_rate_limit_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match canonical_ip(ip) {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() {
                std::net::IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

fn requester_ip_key(req: &http::HttpRequest) -> String {
    req.peer_addr
        .map(|a| normalize_rate_limit_ip(a.ip()).to_string())
        .unwrap_or_else(|| String::from("local"))
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
}

/// Returns the strict maximum HTTP/WebSocket payload limit for node endpoint `path`.
pub fn node_route_max_body_bytes(path: &str) -> usize {
    match path {
        "/api/tx/batch" => MAX_HTTP_BODY_BYTES,
        "/api/tx" => 2 * 1024 * 1024,
        "/api/onion" => 64 * 1024,
        "/api/verify_disclosure" | "/api/demo/verify_disclosure" => 32 * 1024,
        "/api/verify_pq_disclosure" => 8 * 1024,
        _ => 16 * 1024,
    }
}

fn dispatch_node_rpc(
    req: &http::HttpRequest,
    engine: &Arc<RwLock<NodeEngine>>,
    allowed_hosts: &[String],
) -> RpcReply {
    if let Err((status_line, msg)) = http::validate_post_security_with_hosts(req, allowed_hosts) {
        return RpcReply::json_err(status_code_from_line(status_line), status_line, msg);
    }

    if req.path.starts_with("/api/demo/") && req.path != "/api/demo/verify_disclosure" {
        let is_testnet = engine
            .read()
            .map(|g| g.mode() == NodeMode::Testnet)
            .unwrap_or(true);
        if is_testnet {
            return RpcReply::json_err(
                403,
                "403 Forbidden",
                "demo endpoints are disabled in testnet mode",
            );
        }
    }

    match req.method.as_str() {
        "GET" => dispatch_get_rpc(req, engine),
        "POST" => dispatch_post_rpc(req, engine),
        _ => RpcReply::json_err(404, "404 Not Found", "unknown route"),
    }
}

fn dispatch_get_rpc(req: &http::HttpRequest, engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    let path = req.path.as_str();
    let query = req.query.as_str();
    match path {
        "/" => {
            let mode = engine.read().map(|g| g.mode()).unwrap_or(NodeMode::Testnet);
            match mode {
                NodeMode::Demo => RpcReply {
                    status_code: 200,
                    status_line: "200 OK",
                    content_type: "text/html; charset=utf-8",
                    body: EMBEDDED_UI_HTML.as_bytes().to_vec(),
                },
                NodeMode::Testnet => {
                    let dto = {
                        let Ok(guard) = engine.read() else {
                            return RpcReply::poisoned_lock();
                        };
                        guard.health_snapshot()
                    };
                    RpcReply::json_ok(&dto)
                }
            }
        }
        "/api/health" => {
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.health_snapshot()
            };
            RpcReply::json_ok(&dto)
        }
        "/api/state" => {
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.state_snapshot()
            };
            RpcReply::json_ok(&dto)
        }
        "/api/notes" => {
            let from_leaf = match query_param(query, "from_leaf") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid from_leaf query parameter",
                        );
                    }
                },
                None => 0,
            };
            let limit = match query_param(query, "limit") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid limit query parameter",
                        );
                    }
                },
                None => None,
            };
            let requester_key = requester_ip_key(req);
            {
                let Ok(mut guard) = engine.write() else {
                    return RpcReply::poisoned_lock();
                };
                if let Err((status, msg)) = guard.check_heavy_read_rate_limit(&requester_key) {
                    return RpcReply::from_engine_err(status, msg);
                }
            }
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.notes_snapshot_range(from_leaf, limit)
            };
            RpcReply::json_ok(&dto)
        }
        "/api/pq_notes" => {
            let from_leaf = match query_param(query, "from_leaf") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid from_leaf query parameter",
                        );
                    }
                },
                None => 0,
            };
            let limit = match query_param(query, "limit") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid limit query parameter",
                        );
                    }
                },
                None => None,
            };
            let requester_key = requester_ip_key(req);
            {
                let Ok(mut guard) = engine.write() else {
                    return RpcReply::poisoned_lock();
                };
                if let Err((status, msg)) = guard.check_heavy_read_rate_limit(&requester_key) {
                    return RpcReply::from_engine_err(status, msg);
                }
            }
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.pq_notes_snapshot_range(from_leaf, limit)
            };
            RpcReply::json_ok(&dto)
        }
        "/api/pq_keys" => {
            let from_index = match query_param(query, "from_index") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid from_index query parameter",
                        );
                    }
                },
                None => 0,
            };
            let limit = match query_param(query, "limit") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => {
                        return RpcReply::json_err(
                            400,
                            "400 Bad Request",
                            "invalid limit query parameter",
                        );
                    }
                },
                None => None,
            };
            let requester_key = requester_ip_key(req);
            {
                let Ok(mut guard) = engine.write() else {
                    return RpcReply::poisoned_lock();
                };
                if let Err((status, msg)) = guard.check_heavy_read_rate_limit(&requester_key) {
                    return RpcReply::from_engine_err(status, msg);
                }
            }
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.pq_keys_snapshot_range(from_index, limit)
            };
            RpcReply::json_ok(&dto)
        }
        "/api/proof" => {
            let Some(leaf_index) = query_param(query, "leaf_index").and_then(|s| s.parse().ok())
            else {
                return RpcReply::json_err(400, "400 Bad Request", "missing or invalid leaf_index");
            };
            let res = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.merkle_proof(leaf_index)
            };
            match res {
                Ok(resp) => RpcReply::json_ok(&resp),
                Err(e) => RpcReply::json_err(404, "404 Not Found", &e),
            }
        }
        "/api/account" => {
            let addr_raw = query_param(query, "address").unwrap_or("").trim();
            let pubkey = match parse_transparent_address(addr_raw) {
                Ok(pk) => pk,
                Err(e) => {
                    return RpcReply::json_err(
                        400,
                        "400 Bad Request",
                        &format!("invalid transparent address: {e}"),
                    );
                }
            };
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.transparent_account_snapshot(&pubkey)
            };
            RpcReply::json_ok(&dto)
        }
        "/api/tx" => {
            let digest_raw = query_param(query, "digest").unwrap_or("").trim();
            let Some(digest) = decode_hex32(digest_raw) else {
                return RpcReply::json_err(400, "400 Bad Request", "missing or invalid tx digest");
            };
            let rec_opt = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.tx_by_digest(&digest)
            };
            match rec_opt {
                Some(rec) => RpcReply::json_ok(&rec),
                None => RpcReply::json_err(404, "404 Not Found", "transaction digest not found"),
            }
        }
        "/api/bridges" => {
            let dto = {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                guard.list_bridges()
            };
            RpcReply::json_ok(&dto)
        }
        "/api/checkpoint" => {
            let requester_ip = requester_ip_key(req);
            let force_detach = query_param(&req.query, "detached")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.export_checkpoint_bundle_for_rpc(&requester_ip, force_detach) {
                Ok(bundle) => RpcReply::json_ok(&bundle),
                Err((status_line, msg)) => RpcReply::from_engine_err(status_line, msg),
            }
        }
        _ => RpcReply::json_err(404, "404 Not Found", "unknown route"),
    }
}

pub(crate) fn dispatch_post_rpc(
    req: &http::HttpRequest,
    engine: &Arc<RwLock<NodeEngine>>,
) -> RpcReply {
    match req.path.as_str() {
        "/api/tx" => handle_post_tx(req, engine),
        "/api/tx/batch" => handle_post_tx_batch(req, engine),
        "/api/onion" => handle_post_onion(req, engine),
        "/api/bridges/announce" => handle_post_bridge_announce(req, engine),
        "/api/faucet" => handle_post_faucet(req, engine),
        "/api/verify_disclosure" | "/api/demo/verify_disclosure" => {
            handle_post_verify_disclosure(req, engine)
        }
        "/api/verify_pq_disclosure" => handle_post_verify_pq_disclosure(req, engine),
        "/api/demo/shield"
        | "/api/demo/send"
        | "/api/demo/disclose"
        | "/api/demo/equivocate"
        | "/api/demo/step_round" => handle_demo_post(&req.path, &req.body, engine),
        _ => RpcReply::json_err(404, "404 Not Found", "unknown route"),
    }
}

fn tx_verify_weight(tx: &VeyTx) -> usize {
    match tx {
        VeyTx::Shielded {
            inputs, outputs, ..
        } => inputs.len().saturating_add(outputs.len()).max(1),
        VeyTx::Mixed {
            shielded_inputs,
            shielded_outputs,
            ..
        } => shielded_inputs
            .len()
            .saturating_add(shielded_outputs.len())
            .max(1),
        VeyTx::RingShielded {
            inputs, outputs, ..
        } => inputs
            .len()
            .saturating_mul(2)
            .saturating_add(outputs.len())
            .max(1),
        VeyTx::Unshield {
            inputs,
            shielded_change,
            ..
        } => inputs
            .len()
            .saturating_mul(2)
            .saturating_add(shielded_change.len())
            .max(1),
        VeyTx::Shield { outputs, .. } => outputs.len().max(1),
        VeyTx::Transparent { .. } | VeyTx::Slash { .. } => 1,
        VeyTx::PqTransparent { .. } | VeyTx::PqSlash { .. } | VeyTx::RegisterPqAddress { .. } => 2,
        VeyTx::PqShield { .. } | VeyTx::PqShielded { .. } | VeyTx::PqUnshield { .. } => 8,
    }
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Zero-allocation pre-parse check verifying that a JSON `VeyTx` object begins with a canonical
/// `TX_CRYPTO_SUITE_V2_PQ` variant tag before `serde_json` parses or allocates any classical fields.
fn json_tx_prefix_is_pq(bytes: &[u8]) -> bool {
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return false;
    }
    i = skip_json_ws(bytes, i + 1);
    if bytes.get(i) != Some(&b'"') {
        return false;
    }
    let start = i + 1;
    let mut end = start;
    while end < bytes.len() && end - start <= 24 {
        match bytes[end] {
            b'"' => {
                return matches!(
                    &bytes[start..end],
                    b"PqTransparent"
                        | b"PqShield"
                        | b"PqShielded"
                        | b"PqUnshield"
                        | b"PqSlash"
                        | b"RegisterPqAddress"
                );
            }
            b'\\' => return false,
            _ => end += 1,
        }
    }
    false
}

/// Zero-allocation pre-parse check verifying that every element in a JSON `Vec<VeyTx>` array
/// begins with a canonical `TX_CRYPTO_SUITE_V2_PQ` variant tag before `serde_json` runs.
fn json_batch_all_pq(bytes: &[u8]) -> bool {
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'[') {
        return false;
    }
    i = skip_json_ws(bytes, i + 1);
    if bytes.get(i) == Some(&b']') {
        return true;
    }
    let mut count = 0usize;
    while i < bytes.len() {
        count += 1;
        if count > crate::MAX_BATCH_TXS {
            return false;
        }
        if !json_tx_prefix_is_pq(&bytes[i..]) {
            return false;
        }
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escaped = false;
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            closed = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !closed {
            return false;
        }
        i = skip_json_ws(bytes, i);
        match bytes.get(i) {
            Some(b',') => {
                i = skip_json_ws(bytes, i + 1);
            }
            Some(b']') => {
                i = skip_json_ws(bytes, i + 1);
                return i == bytes.len();
            }
            _ => return false,
        }
    }
    false
}

fn handle_post_tx(req: &http::HttpRequest, engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    let requester_key = requester_ip_key(req);
    let pq_only = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_tx_verify_budget(&requester_key, 1) {
            return RpcReply::from_engine_err(status, msg);
        }
        guard.is_pq_only_mode()
    };
    let tx = if is_binary_content_type(req) {
        match VeyTx::decode_binary_with_policy(&req.body, pq_only) {
            Ok(tx) => tx,
            Err(e) => {
                return RpcReply::json_err(
                    400,
                    "400 Bad Request",
                    &format!("invalid binary VeyTx: {e}"),
                );
            }
        }
    } else {
        if pq_only && !json_tx_prefix_is_pq(&req.body) {
            return RpcReply::json_err(
                400,
                "400 Bad Request",
                "classical v1 transaction variant is disabled under pq_only_mode",
            );
        }
        match serde_json::from_slice::<VeyTx>(&req.body) {
            Ok(tx) => tx,
            Err(_) => return RpcReply::json_err(400, "400 Bad Request", "invalid VeyTx JSON"),
        }
    };
    let extra_units = tx_verify_weight(&tx).saturating_sub(1);
    if extra_units > 0 {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_tx_verify_budget(&requester_key, extra_units) {
            return RpcReply::from_engine_err(status, msg);
        }
    }
    {
        let Ok(guard) = engine.read() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.precheck_tx_cheap(&tx) {
            return RpcReply::from_engine_err(status, msg);
        }
    }
    let vtx = match VerifiedCryptoTx::verify(tx) {
        Ok(v) => v,
        Err(e) => {
            if let Ok(mut guard) = engine.write() {
                guard.penalize_tx_verify_budget(&requester_key, crate::TX_VERIFY_INVALID_PENALTY);
            }
            return RpcReply::json_err(
                400,
                "400 Bad Request",
                &format!("ledger rejected transaction: {e}"),
            );
        }
    };
    submit_verified_tx_rpc(engine, vtx).map_or_else(
        |(status, msg)| RpcReply::from_engine_err(status, msg),
        |(resp, gossip)| reply_with_gossip(&resp, gossip),
    )
}

fn reply_with_gossip<T: Serialize>(resp: &T, gossip: PendingGossipBatch) -> RpcReply {
    let pending = gossip.pending_quorum;
    gossip.flush();
    if pending {
        RpcReply::json_accepted(resp)
    } else {
        RpcReply::json_ok(resp)
    }
}

fn submit_verified_tx_rpc(
    engine: &Arc<RwLock<NodeEngine>>,
    vtx: VerifiedCryptoTx,
) -> Result<(crate::types::SubmitTxResponse, PendingGossipBatch), (&'static str, String)> {
    let Ok(mut guard) = engine.write() else {
        return Err(("500 Internal Server Error", String::from("poisoned lock")));
    };
    guard.submit_public_tx_verified_deferred(vtx)
}

fn handle_post_tx_batch(req: &http::HttpRequest, engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    let requester_key = requester_ip_key(req);
    let pq_only = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_tx_verify_budget(&requester_key, 1) {
            return RpcReply::from_engine_err(status, msg);
        }
        guard.is_pq_only_mode()
    };
    let txs = if is_binary_content_type(req) {
        match VeyTx::decode_batch_binary_with_policy(&req.body, MAX_BATCH_TXS, pq_only) {
            Ok(v) => v,
            Err(e) => {
                return RpcReply::json_err(
                    400,
                    "400 Bad Request",
                    &format!("invalid binary tx batch: {e}"),
                );
            }
        }
    } else {
        if pq_only && !json_batch_all_pq(&req.body) {
            return RpcReply::json_err(
                400,
                "400 Bad Request",
                "classical v1 transaction variant is disabled under pq_only_mode",
            );
        }
        match serde_json::from_slice::<Vec<VeyTx>>(&req.body) {
            Ok(v) if v.len() <= MAX_BATCH_TXS => v,
            Ok(v) => {
                return RpcReply::json_err(
                    400,
                    "400 Bad Request",
                    &format!("batch size {} exceeds maximum {MAX_BATCH_TXS}", v.len()),
                );
            }
            Err(_) => {
                return RpcReply::json_err(400, "400 Bad Request", "invalid VeyTx batch JSON");
            }
        }
    };
    if txs.is_empty() {
        return RpcReply::json_err(400, "400 Bad Request", "tx batch cannot be empty");
    }
    let total_weight: usize = txs
        .iter()
        .map(tx_verify_weight)
        .fold(0usize, usize::saturating_add);
    let extra_units = total_weight.saturating_sub(1);
    if extra_units > 0 {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_tx_verify_budget(&requester_key, extra_units) {
            return RpcReply::from_engine_err(status, msg);
        }
    }
    let mut candidates = Vec::with_capacity(txs.len());
    let mut pre_rejected = 0usize;
    {
        let Ok(guard) = engine.read() else {
            return RpcReply::poisoned_lock();
        };
        if guard.mode() == NodeMode::Testnet
            && txs.iter().any(|tx| matches!(tx, VeyTx::Mixed { .. }))
        {
            return RpcReply::json_err(
                403,
                "403 Forbidden",
                "VeyTx::Mixed is disabled on /api/tx/batch in testnet mode",
            );
        }
        for tx in txs {
            if guard.precheck_tx_cheap(&tx).is_ok() {
                candidates.push(tx);
            } else {
                pre_rejected += 1;
            }
        }
    }
    if candidates.is_empty() {
        return RpcReply::json_err(
            400,
            "400 Bad Request",
            "all transactions in batch failed stateful pre-filter",
        );
    }

    let verified_results = VerifiedCryptoTx::verify_batch_parallel(candidates);
    let mut valid = Vec::with_capacity(verified_results.len());
    let mut crypto_failed = 0usize;
    for res in verified_results {
        match res {
            Ok(v) => valid.push(v),
            Err(_) => crypto_failed += 1,
        }
    }
    if crypto_failed > 0 {
        if let Ok(mut guard) = engine.write() {
            guard.penalize_tx_verify_budget(
                &requester_key,
                crypto_failed.saturating_mul(crate::TX_VERIFY_INVALID_PENALTY),
            );
        }
    }
    pre_rejected = pre_rejected.saturating_add(crypto_failed);
    if valid.is_empty() {
        return RpcReply::json_err(
            400,
            "400 Bad Request",
            "all transactions in batch failed cryptographic verification",
        );
    }

    let result = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        guard.submit_verified_batch_deferred(valid, true, true)
    };
    match result {
        Ok((mut resp, gossip)) => {
            resp.rejected = resp.rejected.saturating_add(pre_rejected);
            reply_with_gossip(&resp, gossip)
        }
        Err((status, msg)) => RpcReply::from_engine_err(status, msg),
    }
}

fn handle_post_onion(req: &http::HttpRequest, engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    let requester_key = requester_ip_key(req);
    let (onion_key, p2p_opt, pq_only) = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_onion_rate_limit(&requester_key) {
            return RpcReply::from_engine_err(status, msg);
        }
        (
            guard.active_onion_keypair(),
            guard.p2p_node(),
            guard.is_pq_only_mode(),
        )
    };

    if !is_binary_content_type(req) {
        return RpcReply::json_err(
            415,
            "415 Unsupported Media Type",
            "POST /api/onion requires Content-Type: application/octet-stream",
        );
    }
    let packet = match OnionPacket::decode_bytes_with_policy(&req.body, pq_only) {
        Ok(pkt) => pkt,
        Err(e) => {
            return RpcReply::json_err(
                400,
                "400 Bad Request",
                &format!("invalid binary onion packet: {e}"),
            );
        }
    };

    let peel_result = match peel_onion_packet(&onion_key, &packet) {
        Ok(res) => res,
        Err(e) => {
            return RpcReply::json_err(
                400,
                "400 Bad Request",
                &format!("onion peel rejected: {e}"),
            );
        }
    };
    let replay_tag = match &peel_result {
        OnionPeelResult::Forward { replay_tag, .. } | OnionPeelResult::Exit { replay_tag, .. } => {
            *replay_tag
        }
    };
    let fresh_tag = if let Some(ref p2p) = p2p_opt {
        p2p.record_onion_replay_tag(replay_tag)
    } else {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        guard.record_onion_tag(replay_tag)
    };
    if !fresh_tag {
        return RpcReply::json_err(409, "409 Conflict", "duplicate onion replay tag rejected");
    }

    match peel_result {
        OnionPeelResult::Forward {
            next_addr,
            packet: inner_pkt,
            ..
        } => {
            let Ok(next_sock) = next_addr.parse::<SocketAddr>() else {
                return RpcReply::json_err(400, "400 Bad Request", "invalid onion next_addr");
            };
            if next_sock.port() == 0
                || next_sock.ip().is_unspecified()
                || next_sock.ip().is_multicast()
            {
                return RpcReply::json_err(
                    400,
                    "400 Bad Request",
                    "invalid onion relay destination address",
                );
            }
            let Some(p2p) = p2p_opt else {
                return RpcReply::json_err(
                    503,
                    "503 Service Unavailable",
                    "P2P relay is disabled on this node",
                );
            };
            if !canonical_ip(p2p.local_addr().ip()).is_loopback()
                && canonical_ip(next_sock.ip()).is_loopback()
            {
                return RpcReply::json_err(
                    400,
                    "400 Bad Request",
                    "loopback onion relay target disallowed on public P2P bind",
                );
            }
            if !p2p.is_known_relay_peer(&next_sock) {
                return RpcReply::json_err(
                    403,
                    "403 Forbidden",
                    "onion relay target is not a registered or discovered peer",
                );
            }
            if let Err(e) = p2p.send_onion_packet(&next_sock, *inner_pkt) {
                return RpcReply::json_err(
                    502,
                    "502 Bad Gateway",
                    &format!("onion relay forward failed: {e}"),
                );
            }
            RpcReply::json_ok(&OnionSubmitResponse::Relayed)
        }
        OnionPeelResult::Exit { payload, .. } => {
            let tx = match VeyTx::decode_binary_with_policy(&payload, pq_only) {
                Ok(tx) => tx,
                Err(e) => {
                    return RpcReply::json_err(
                        400,
                        "400 Bad Request",
                        &format!("invalid binary VeyTx inside onion exit: {e}"),
                    );
                }
            };
            let weight = tx_verify_weight(&tx);
            {
                let Ok(mut guard) = engine.write() else {
                    return RpcReply::poisoned_lock();
                };
                if let Err((status, msg)) = guard.check_tx_verify_budget(&requester_key, weight) {
                    return RpcReply::from_engine_err(status, msg);
                }
            }
            {
                let Ok(guard) = engine.read() else {
                    return RpcReply::poisoned_lock();
                };
                if let Err((status, msg)) = guard.precheck_tx_cheap(&tx) {
                    return RpcReply::from_engine_err(status, msg);
                }
            }
            let vtx = match VerifiedCryptoTx::verify(tx) {
                Ok(v) => v,
                Err(e) => {
                    if let Ok(mut guard) = engine.write() {
                        guard.penalize_tx_verify_budget(
                            &requester_key,
                            crate::TX_VERIFY_INVALID_PENALTY,
                        );
                    }
                    return RpcReply::json_err(
                        400,
                        "400 Bad Request",
                        &format!("ledger rejected onion tx: {e}"),
                    );
                }
            };
            submit_verified_tx_rpc(engine, vtx).map_or_else(
                |(status, msg)| RpcReply::from_engine_err(status, msg),
                |(resp, gossip)| reply_with_gossip(&OnionSubmitResponse::Committed(resp), gossip),
            )
        }
    }
}

fn handle_post_bridge_announce(
    req: &http::HttpRequest,
    engine: &Arc<RwLock<NodeEngine>>,
) -> RpcReply {
    let Ok(ticket) = serde_json::from_slice::<BridgeTicket>(&req.body) else {
        return RpcReply::json_err(400, "400 Bad Request", "invalid BridgeTicket JSON");
    };
    let requester_key = requester_ip_key(req);
    let result = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        guard.announce_bridge_with_limit(&requester_key, ticket)
    };
    match result {
        Ok(resp) => RpcReply::json_ok(&resp),
        Err((status, msg)) => RpcReply::from_engine_err(status, msg),
    }
}

fn handle_post_faucet(req: &http::HttpRequest, engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    let Ok(freq) = serde_json::from_slice::<FaucetRequest>(&req.body) else {
        return RpcReply::json_err(400, "400 Bad Request", "invalid faucet request JSON");
    };
    let requester_key = requester_ip_key(req);
    let amount = freq.amount_vylt.unwrap_or(100);
    let job = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        match guard.prepare_faucet_shield(&requester_key, &freq.address, amount) {
            Ok(job) => job,
            Err((status, msg)) => return RpcReply::from_engine_err(status, msg),
        }
    };
    // Run Bulletproofs proving and verification outside the engine write lock.
    let vtx = match NodeEngine::prove_faucet_shield(&job) {
        Ok(vtx) => vtx,
        Err((status, msg)) => {
            if let Ok(mut guard) = engine.write() {
                guard.abort_faucet_shield(&job);
            }
            return RpcReply::from_engine_err(status, msg);
        }
    };
    let result = {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        guard.commit_faucet_shield(&requester_key, &job, vtx)
    };
    match result {
        Ok((resp, gossip)) => reply_with_gossip(&resp, gossip),
        Err((status, msg)) => RpcReply::from_engine_err(status, msg),
    }
}

fn handle_post_verify_disclosure(
    req: &http::HttpRequest,
    engine: &Arc<RwLock<NodeEngine>>,
) -> RpcReply {
    let Ok(vreq) = serde_json::from_slice::<VerifyDisclosureRequest>(&req.body) else {
        return RpcReply::json_err(400, "400 Bad Request", "invalid verify_disclosure JSON");
    };
    let requester_key = requester_ip_key(req);
    {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_disclosure_rate_limit(&requester_key) {
            return RpcReply::from_engine_err(status, msg);
        }
    }
    let Ok(guard) = engine.read() else {
        return RpcReply::poisoned_lock();
    };
    match guard.verify_disclosure(&vreq) {
        Ok(resp) => RpcReply::json_ok(&resp),
        Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
    }
}

fn handle_post_verify_pq_disclosure(
    req: &http::HttpRequest,
    engine: &Arc<RwLock<NodeEngine>>,
) -> RpcReply {
    let Ok(vreq) = serde_json::from_slice::<VerifyPqDisclosureRequest>(&req.body) else {
        return RpcReply::json_err(400, "400 Bad Request", "invalid verify_pq_disclosure JSON");
    };
    let requester_key = requester_ip_key(req);
    {
        let Ok(mut guard) = engine.write() else {
            return RpcReply::poisoned_lock();
        };
        if let Err((status, msg)) = guard.check_disclosure_rate_limit(&requester_key) {
            return RpcReply::from_engine_err(status, msg);
        }
    }
    let Ok(guard) = engine.read() else {
        return RpcReply::poisoned_lock();
    };
    match guard.verify_pq_disclosure(&vreq) {
        Ok(resp) => RpcReply::json_ok(&resp),
        Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
    }
}

fn handle_demo_post(path: &str, body: &[u8], engine: &Arc<RwLock<NodeEngine>>) -> RpcReply {
    match path {
        "/api/demo/shield" => {
            let Ok(sreq) = serde_json::from_slice::<DemoShieldRequest>(body) else {
                return RpcReply::json_err(400, "400 Bad Request", "invalid shield request JSON");
            };
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.demo_shield(
                &sreq.wallet,
                sreq.amount_vylt,
                sreq.memo.as_deref().unwrap_or("ops-float-shield"),
            ) {
                Ok(resp) => RpcReply::json_ok(&resp),
                Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
            }
        }
        "/api/demo/send" => {
            let Ok(sreq) = serde_json::from_slice::<DemoSendRequest>(body) else {
                return RpcReply::json_err(400, "400 Bad Request", "invalid send request JSON");
            };
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.demo_send(
                &sreq.from,
                &sreq.to,
                sreq.amount_vylt,
                sreq.memo.as_deref().unwrap_or(""),
            ) {
                Ok(resp) => RpcReply::json_ok(&resp),
                Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
            }
        }
        "/api/demo/disclose" => {
            let Ok(dreq) = serde_json::from_slice::<DemoDiscloseRequest>(body) else {
                return RpcReply::json_err(400, "400 Bad Request", "invalid disclose request JSON");
            };
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.demo_disclose(&dreq.wallet, dreq.leaf_index, &dreq.auditor) {
                Ok(resp) => RpcReply::json_ok(&resp),
                Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
            }
        }
        "/api/demo/equivocate" => {
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.trigger_equivocation() {
                Ok(resp) => RpcReply::json_ok(&resp),
                Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
            }
        }
        "/api/demo/step_round" => {
            let Ok(mut guard) = engine.write() else {
                return RpcReply::poisoned_lock();
            };
            match guard.advance_round(&[]) {
                Ok(round) => RpcReply::json_ok(&serde_json::json!({ "round": round })),
                Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
            }
        }
        _ => RpcReply::json_err(404, "404 Not Found", "unknown route"),
    }
}

fn handle_node_ws_upgrade(
    req: &http::HttpRequest,
    stream: &mut http::ServerStream,
    engine: &Arc<RwLock<NodeEngine>>,
    allowed_hosts: &[String],
) -> std::io::Result<()> {
    use std::io::Write;

    let accept_val = match http::validate_ws_upgrade_security(req, allowed_hosts) {
        Ok(a) => a,
        Err((status, msg)) => return http::json_err(stream, status, msg),
    };
    let upgrade_hdr = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_val}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\r\n"
    );
    stream.write_all(upgrade_hdr.as_bytes())?;
    stream.flush()?;

    const WS_MAX_CONSECUTIVE_PINGS: usize = 64;
    let _ = stream.set_read_timeout(Some(http::WS_IDLE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let origin_peer = req.peer_addr;
    let host_hdr = req.header("host").map(str::to_owned);
    let ws_started = Instant::now();
    let mut consecutive_pings = 0usize;

    loop {
        let elapsed = ws_started.elapsed();
        if elapsed >= http::WS_MAX_CONN_LIFETIME {
            let _ = http::ws::write_ws_frame(stream, http::ws::OP_CLOSE, &[], None);
            break;
        }
        let rem_lifetime = http::WS_MAX_CONN_LIFETIME.saturating_sub(elapsed);
        let frame_deadline = Instant::now() + http::WS_IDLE_TIMEOUT.min(rem_lifetime);
        let Ok(frame) = http::ws::read_ws_frame_with_route_limit(
            stream,
            MAX_HTTP_BODY_BYTES,
            true,
            node_route_max_body_bytes,
            frame_deadline,
        ) else {
            break;
        };
        match frame.opcode {
            http::ws::OP_CLOSE => {
                let _ = http::ws::write_ws_frame(stream, http::ws::OP_CLOSE, &[], None);
                break;
            }
            http::ws::OP_PING => {
                consecutive_pings = consecutive_pings.saturating_add(1);
                if consecutive_pings > WS_MAX_CONSECUTIVE_PINGS {
                    let _ = http::ws::write_ws_frame(stream, http::ws::OP_CLOSE, &[], None);
                    break;
                }
                if http::ws::write_ws_frame(stream, http::ws::OP_PONG, &frame.payload, None)
                    .is_err()
                {
                    break;
                }
            }
            http::ws::OP_BINARY => {
                consecutive_pings = 0;
                let reply =
                    match http::ws::decode_rpc_ws_request(&frame.payload, MAX_HTTP_BODY_BYTES) {
                        Ok((inner_method, path_and_query, ct, inner_body)) => {
                            let (inner_path, inner_query) = path_and_query
                                .split_once('?')
                                .unwrap_or((&path_and_query, ""));
                            if inner_path == "/api/ws" {
                                RpcReply::json_err(
                                    400,
                                    "400 Bad Request",
                                    "nested websocket upgrade disallowed",
                                )
                            } else if inner_body.len() > node_route_max_body_bytes(inner_path) {
                                RpcReply::json_err(
                                    413,
                                    "413 Payload Too Large",
                                    "request body too large",
                                )
                            } else {
                                let mut headers = Vec::new();
                                if let Some(h) = &host_hdr {
                                    headers.push((String::from("Host"), h.clone()));
                                }
                                if inner_method == "POST" {
                                    headers.push((String::from("Content-Type"), ct.to_owned()));
                                }
                                let inner_req = http::HttpRequest {
                                    method: inner_method.to_owned(),
                                    path: inner_path.to_owned(),
                                    query: inner_query.to_owned(),
                                    headers,
                                    body: inner_body,
                                    peer_addr: origin_peer,
                                };
                                dispatch_node_rpc(&inner_req, engine, allowed_hosts)
                            }
                        }
                        Err(e) => RpcReply::json_err(400, "400 Bad Request", &e),
                    };
                let Ok(out_payload) =
                    http::ws::encode_rpc_ws_response(reply.status_code, &reply.body)
                else {
                    break;
                };
                if http::ws::write_ws_frame(stream, http::ws::OP_BINARY, &out_payload, None)
                    .is_err()
                {
                    break;
                }
            }
            _ => {
                let _ = http::ws::write_ws_frame(stream, http::ws::OP_CLOSE, &[], None);
                break;
            }
        }
    }
    Ok(())
}

fn handle_node_request(
    req: http::HttpRequest,
    stream: &mut http::ServerStream,
    engine: &Arc<RwLock<NodeEngine>>,
    allowed_hosts: &[String],
) -> std::io::Result<()> {
    if req.method == "GET" && req.path == "/api/ws" {
        return handle_node_ws_upgrade(&req, stream, engine, allowed_hosts);
    }
    let reply = dispatch_node_rpc(&req, engine, allowed_hosts);
    http::write_http_response(stream, reply.status_line, reply.content_type, &reply.body)
}

/// Runs the blocking HTTP/HTTPS/WebSocket node server on `bind_addr` with custom `options`.
pub fn run_http_server_with_options(
    bind_addr: &str,
    mut options: http::HttpServerOptions,
    engine: Arc<RwLock<NodeEngine>>,
) -> std::io::Result<()> {
    options
        .route_body_limit
        .get_or_insert(node_route_max_body_bytes);
    let listener = TcpListener::bind(bind_addr)?;
    let allowed = options.allowed_hosts.clone();
    http::serve_http_with_options(
        listener,
        MAX_HTTP_BODY_BYTES,
        options,
        move |req, stream| handle_node_request(req, stream, &engine, &allowed),
    )
}

/// Spawns the HTTP/HTTPS/WebSocket node server on a background thread with custom `options`.
pub fn spawn_http_server_with_options(
    bind_addr: &str,
    mut options: http::HttpServerOptions,
    engine: Arc<RwLock<NodeEngine>>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    options
        .route_body_limit
        .get_or_insert(node_route_max_body_bytes);
    let allowed = options.allowed_hosts.clone();
    http::spawn_http_with_options(
        bind_addr,
        MAX_HTTP_BODY_BYTES,
        options,
        move |req, stream| handle_node_request(req, stream, &engine, &allowed),
    )
}

/// Runs the blocking HTTP/JSON-RPC node server on `bind_addr`.
pub fn run_http_server(bind_addr: &str, engine: Arc<RwLock<NodeEngine>>) -> std::io::Result<()> {
    run_http_server_with_options(bind_addr, http::HttpServerOptions::default(), engine)
}

/// Spawns the HTTP/JSON-RPC node server on a background thread and returns its bound socket address.
pub fn spawn_http_server(
    bind_addr: &str,
    engine: Arc<RwLock<NodeEngine>>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    spawn_http_server_with_options(bind_addr, http::HttpServerOptions::default(), engine)
}
