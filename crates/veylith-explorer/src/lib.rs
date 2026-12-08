//! Minimal hosted read-only block explorer for Veylith.
//!
//! Proxies strictly read-only network state and public payment-disclosure verification from an
//! upstream archival `veylith-node` with bounded TTL caching and zero private keys on the host.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veylith_crypto::{
    decode_hex32, encode_hex, format_transparent_address, parse_transparent_address,
};
use veylith_node::http;
use veylith_node::{
    FinalizedTxRecord, HealthResponse, NodeStateResponse, NotesResponse,
    TransparentAccountResponse, VerifyDisclosureRequest, VerifyPqDisclosureRequest,
};
use veylith_wallet::{verify_disclosure_via_node, verify_pq_disclosure_via_node, RpcClient};

const EMBEDDED_EXPLORER_HTML: &str = include_str!("explorer.html");
const MAX_EXPLORER_BODY_BYTES: usize = 32 * 1024;
const MAX_DISCLOSURE_BODY_BYTES: usize = 32 * 1024;
const MAX_EXPLORER_GET_BODY_BYTES: usize = 16 * 1024;
const EXPLORER_RATE_WINDOW: Duration = Duration::from_secs(60);
const EXPLORER_VERIFY_MAX_REQS: usize = 30;
const EXPLORER_VERIFY_GLOBAL_MAX_REQS: usize = 50;
const EXPLORER_LOOKUP_MAX_REQS: usize = 120;
const EXPLORER_MAX_RATE_IPS: usize = 4_096;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(1);

fn explorer_route_max_body_bytes(path: &str) -> usize {
    match path {
        "/api/verify_disclosure" => MAX_DISCLOSURE_BODY_BYTES,
        "/api/verify_pq_disclosure" => 8 * 1024,
        _ => MAX_EXPLORER_GET_BODY_BYTES,
    }
}

struct ExplorerIpLimiter {
    window: Duration,
    max_reqs: usize,
    entries: HashMap<String, (Instant, usize)>,
}

impl ExplorerIpLimiter {
    fn new(window: Duration, max_reqs: usize) -> Self {
        Self {
            window,
            max_reqs,
            entries: HashMap::new(),
        }
    }

    fn check_and_record(&mut self, key: &str) -> Result<(), u64> {
        self.entries
            .retain(|_, (started, _)| started.elapsed() < self.window);
        if let Some((started, count)) = self.entries.get_mut(key) {
            if *count >= self.max_reqs {
                let wait = self
                    .window
                    .saturating_sub(started.elapsed())
                    .as_secs()
                    .max(1);
                return Err(wait);
            }
            *count += 1;
            return Ok(());
        }
        if self.entries.len() >= EXPLORER_MAX_RATE_IPS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (started, _))| *started)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key.to_owned(), (Instant::now(), 1));
        Ok(())
    }
}

fn explorer_requester_key(req: &http::HttpRequest) -> String {
    req.peer_addr
        .map(|a| {
            let ip = match a.ip() {
                IpAddr::V4(v4) => IpAddr::V4(v4),
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None if v6.is_loopback() => IpAddr::V6(v6),
                    None => {
                        let s = v6.segments();
                        IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                    }
                },
            };
            ip.to_string()
        })
        .unwrap_or_else(|| String::from("local"))
}

type CachedResult<T> = Mutex<Option<(Instant, Result<T, String>)>>;

/// TTL-cached read-only proxy state backed by an upstream `veylith-node`.
pub struct ExplorerProxy {
    client: RpcClient,
    cache_ttl: Duration,
    state_cache: CachedResult<NodeStateResponse>,
    notes_cache: CachedResult<NotesResponse>,
    health_cache: CachedResult<HealthResponse>,
    state_refresh_lock: Mutex<()>,
    notes_refresh_lock: Mutex<()>,
    health_refresh_lock: Mutex<()>,
    lookup_limiter: Mutex<ExplorerIpLimiter>,
    verify_limiter: Mutex<ExplorerIpLimiter>,
    global_verify_limiter: Mutex<(Instant, usize)>,
}

impl ExplorerProxy {
    /// Creates a new read-only explorer targeting `node_addr` with response caching of `cache_ttl`.
    pub fn new(node_addr: impl Into<String>, cache_ttl: Duration) -> Self {
        Self::from_client(RpcClient::new(node_addr), cache_ttl)
    }

    /// Creates a new read-only explorer from a preconfigured `RpcClient` (supports HTTPS, WSS, SOCKS5, custom CA, fronting).
    pub fn from_client(client: RpcClient, cache_ttl: Duration) -> Self {
        Self {
            client,
            cache_ttl,
            state_cache: Mutex::new(None),
            notes_cache: Mutex::new(None),
            health_cache: Mutex::new(None),
            state_refresh_lock: Mutex::new(()),
            notes_refresh_lock: Mutex::new(()),
            health_refresh_lock: Mutex::new(()),
            lookup_limiter: Mutex::new(ExplorerIpLimiter::new(
                EXPLORER_RATE_WINDOW,
                EXPLORER_LOOKUP_MAX_REQS,
            )),
            verify_limiter: Mutex::new(ExplorerIpLimiter::new(
                EXPLORER_RATE_WINDOW,
                EXPLORER_VERIFY_MAX_REQS,
            )),
            global_verify_limiter: Mutex::new((Instant::now(), 0)),
        }
    }

    fn check_lookup_rate(&self, ip: &str) -> Result<(), u64> {
        let mut guard = match self.lookup_limiter.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.check_and_record(ip)
    }

    fn check_verify_rate(&self, ip: &str) -> Result<(), u64> {
        {
            let mut guard = match self.verify_limiter.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.check_and_record(ip)?;
        }
        let mut global = match self.global_verify_limiter.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if global.0.elapsed() >= EXPLORER_RATE_WINDOW {
            *global = (Instant::now(), 0);
        }
        if global.1 >= EXPLORER_VERIFY_GLOBAL_MAX_REQS {
            let wait = EXPLORER_RATE_WINDOW
                .saturating_sub(global.0.elapsed())
                .as_secs()
                .max(1);
            return Err(wait);
        }
        global.1 = global.1.saturating_add(1);
        Ok(())
    }

    fn cached_fetch<T: Clone>(
        cache: &CachedResult<T>,
        refresh_lock: &Mutex<()>,
        ttl: Duration,
        fetch: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        if ttl.is_zero() {
            return fetch();
        }
        let err_ttl = ttl.min(NEGATIVE_CACHE_TTL);
        let check_cached =
            |guard: &Option<(Instant, Result<T, String>)>| -> Option<Result<T, String>> {
                let (ts, res) = guard.as_ref()?;
                let limit = if res.is_ok() { ttl } else { err_ttl };
                (ts.elapsed() < limit).then(|| res.clone())
            };
        {
            let guard = match cache.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(cached) = check_cached(&guard) {
                return cached;
            }
        }
        // Single-flight refresh lock prevents thundering-herd upstream stampedes on TTL expiry.
        let _refresh_guard = match refresh_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        {
            let guard = match cache.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(cached) = check_cached(&guard) {
                return cached;
            }
        }
        let fresh = fetch();
        let mut guard = match cache.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Returns cached or fresh `GET /api/state` from the upstream node.
    pub fn fetch_state(&self) -> Result<NodeStateResponse, String> {
        Self::cached_fetch(
            &self.state_cache,
            &self.state_refresh_lock,
            self.cache_ttl,
            || self.client.fetch_state(),
        )
    }

    /// Returns cached or fresh `GET /api/notes` from the upstream node.
    pub fn fetch_notes(&self) -> Result<NotesResponse, String> {
        Self::cached_fetch(
            &self.notes_cache,
            &self.notes_refresh_lock,
            self.cache_ttl,
            || self.client.fetch_notes(),
        )
    }

    /// Returns one bounded `GET /api/notes?from_leaf=...&limit=...` page, slicing from the
    /// TTL-cached `notes_cache` when it covers the requested window.
    pub fn fetch_notes_page(
        &self,
        from_leaf: usize,
        limit: usize,
    ) -> Result<NotesResponse, String> {
        let cap = limit.clamp(1, veylith_node::MAX_NOTES_PAGE_LIMIT);
        if !self.cache_ttl.is_zero() {
            let cached = self.fetch_notes()?;
            let cached_end = cached.from_leaf.saturating_add(cached.outputs.len());
            let want_end = from_leaf.saturating_add(cap).min(cached.total_outputs);
            if from_leaf >= cached.from_leaf
                && (want_end <= cached_end || cached_end >= cached.total_outputs)
            {
                let rel_start = from_leaf
                    .saturating_sub(cached.from_leaf)
                    .min(cached.outputs.len());
                let rel_end = want_end
                    .saturating_sub(cached.from_leaf)
                    .min(cached.outputs.len());
                let outputs = cached.outputs[rel_start..rel_end].to_vec();
                let next_leaf = from_leaf
                    .min(cached.total_outputs)
                    .saturating_add(outputs.len());
                return Ok(NotesResponse {
                    anchor_root: cached.anchor_root,
                    spent_nullifiers: cached.spent_nullifiers,
                    outputs,
                    from_leaf: from_leaf.min(cached.total_outputs),
                    total_outputs: cached.total_outputs,
                    has_more: next_leaf < cached.total_outputs,
                });
            }
        }
        self.client.fetch_notes_page(from_leaf, cap)
    }

    /// Returns cached or fresh `GET /api/health` from the upstream node.
    pub fn fetch_health(&self) -> Result<HealthResponse, String> {
        Self::cached_fetch(
            &self.health_cache,
            &self.health_refresh_lock,
            self.cache_ttl,
            || self.client.fetch_health(),
        )
    }

    /// Forwards a public `VerifyDisclosureRequest` without modifying upstream ledger state.
    pub fn verify_disclosure(
        &self,
        req: &VerifyDisclosureRequest,
    ) -> Result<veylith_node::VerifyDisclosureResponse, String> {
        verify_disclosure_via_node(&self.client, req.leaf_index, &req.auditor, &req.proof)
    }

    /// Forwards a public `VerifyPqDisclosureRequest` without modifying upstream ledger state.
    pub fn verify_pq_disclosure(
        &self,
        req: &VerifyPqDisclosureRequest,
    ) -> Result<veylith_node::VerifyPqDisclosureResponse, String> {
        verify_pq_disclosure_via_node(&self.client, req)
    }

    /// Reads an unshielded public/exchange account snapshot from the upstream node.
    pub fn fetch_transparent_account(
        &self,
        address: &str,
    ) -> Result<TransparentAccountResponse, String> {
        let pk = parse_transparent_address(address).map_err(str::to_owned)?;
        let canonical = format_transparent_address(&pk);
        self.client.fetch_transparent_account(&canonical)
    }

    /// Reads a finalized transaction summary by digest from the upstream node.
    pub fn fetch_tx(&self, digest: &str) -> Result<FinalizedTxRecord, String> {
        let parsed = decode_hex32(digest).ok_or_else(|| String::from("invalid tx digest hex"))?;
        self.client.fetch_tx(&encode_hex(&parsed))
    }
}

fn explorer_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
}

fn handle_explorer_request(
    req: http::HttpRequest,
    stream: &mut http::ServerStream,
    proxy: &Arc<ExplorerProxy>,
    allowed_hosts: &[String],
) -> std::io::Result<()> {
    if let Err((status, msg)) = http::validate_post_security_with_hosts(&req, allowed_hosts) {
        return http::json_err(stream, status, msg);
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => http::write_http_response(
            stream,
            "200 OK",
            "text/html; charset=utf-8",
            EMBEDDED_EXPLORER_HTML.as_bytes(),
        ),
        ("GET", "/api/health") => match proxy.fetch_health() {
            Ok(h) => http::json_ok(stream, &h),
            Err(e) => http::json_err(stream, "502 Bad Gateway", &e),
        },
        ("GET", "/api/state") => match proxy.fetch_state() {
            Ok(s) => http::json_ok(stream, &s),
            Err(e) => http::json_err(stream, "502 Bad Gateway", &e),
        },
        ("GET", "/api/notes") => {
            let from_leaf_param = match explorer_query_param(&req.query, "from_leaf") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return http::json_err(
                            stream,
                            "400 Bad Request",
                            "invalid from_leaf query parameter",
                        );
                    }
                },
                None => None,
            };
            let limit_param = match explorer_query_param(&req.query, "limit") {
                Some(raw) => match raw.parse::<usize>() {
                    Ok(v) if v > 0 => Some(v),
                    _ => {
                        return http::json_err(
                            stream,
                            "400 Bad Request",
                            "invalid limit query parameter",
                        );
                    }
                },
                None => None,
            };
            if let Err(wait) = proxy.check_lookup_rate(&explorer_requester_key(&req)) {
                return http::json_err(
                    stream,
                    "429 Too Many Requests",
                    &format!("explorer lookup rate limit exceeded; retry in {wait}s"),
                );
            }
            let res = if from_leaf_param.is_some() || limit_param.is_some() {
                proxy.fetch_notes_page(
                    from_leaf_param.unwrap_or(0),
                    limit_param.unwrap_or(veylith_node::DEFAULT_NOTES_PAGE_LIMIT),
                )
            } else {
                proxy.fetch_notes()
            };
            match res {
                Ok(n) => http::json_ok(stream, &n),
                Err(e) => http::json_err(stream, "502 Bad Gateway", &e),
            }
        }
        ("GET", "/api/account") => {
            let addr = explorer_query_param(&req.query, "address")
                .unwrap_or("")
                .trim();
            if parse_transparent_address(addr).is_err() {
                return http::json_err(
                    stream,
                    "400 Bad Request",
                    "missing or invalid VYLTP/VYTTP/vylt_t transparent address",
                );
            }
            if let Err(wait) = proxy.check_lookup_rate(&explorer_requester_key(&req)) {
                return http::json_err(
                    stream,
                    "429 Too Many Requests",
                    &format!("explorer lookup rate limit exceeded; retry in {wait}s"),
                );
            }
            match proxy.fetch_transparent_account(addr) {
                Ok(acct) => http::json_ok(stream, &acct),
                Err(e) => http::json_err(stream, "502 Bad Gateway", &e),
            }
        }
        ("GET", "/api/tx") => {
            let digest = explorer_query_param(&req.query, "digest")
                .unwrap_or("")
                .trim();
            if decode_hex32(digest).is_none() {
                return http::json_err(
                    stream,
                    "400 Bad Request",
                    "missing or invalid 64-hex tx digest",
                );
            }
            if let Err(wait) = proxy.check_lookup_rate(&explorer_requester_key(&req)) {
                return http::json_err(
                    stream,
                    "429 Too Many Requests",
                    &format!("explorer lookup rate limit exceeded; retry in {wait}s"),
                );
            }
            match proxy.fetch_tx(digest) {
                Ok(rec) => http::json_ok(stream, &rec),
                Err(e) if e.contains("404") => http::json_err(stream, "404 Not Found", &e),
                Err(e) => http::json_err(stream, "502 Bad Gateway", &e),
            }
        }
        ("POST", "/api/verify_disclosure") => {
            if req.body.len() > MAX_DISCLOSURE_BODY_BYTES {
                return http::json_err(
                    stream,
                    "413 Payload Too Large",
                    "verify_disclosure request body too large",
                );
            }
            if let Err(wait) = proxy.check_verify_rate(&explorer_requester_key(&req)) {
                return http::json_err(
                    stream,
                    "429 Too Many Requests",
                    &format!("explorer disclosure verify rate limit exceeded; retry in {wait}s"),
                );
            }
            let Ok(vreq) = serde_json::from_slice::<VerifyDisclosureRequest>(&req.body) else {
                return http::json_err(stream, "400 Bad Request", "invalid verify_disclosure JSON");
            };
            match proxy.verify_disclosure(&vreq) {
                Ok(resp) => http::json_ok(stream, &resp),
                Err(e) if e.contains("429") => http::json_err(stream, "429 Too Many Requests", &e),
                Err(e) => http::json_err(stream, "400 Bad Request", &e),
            }
        }
        ("POST", "/api/verify_pq_disclosure") => {
            if req.body.len() > 8 * 1024 {
                return http::json_err(
                    stream,
                    "413 Payload Too Large",
                    "verify_pq_disclosure request body too large",
                );
            }
            if let Err(wait) = proxy.check_verify_rate(&explorer_requester_key(&req)) {
                return http::json_err(
                    stream,
                    "429 Too Many Requests",
                    &format!("explorer disclosure verify rate limit exceeded; retry in {wait}s"),
                );
            }
            let Ok(vreq) = serde_json::from_slice::<VerifyPqDisclosureRequest>(&req.body) else {
                return http::json_err(
                    stream,
                    "400 Bad Request",
                    "invalid verify_pq_disclosure JSON",
                );
            };
            match proxy.verify_pq_disclosure(&vreq) {
                Ok(resp) => http::json_ok(stream, &resp),
                Err(e) if e.contains("429") => http::json_err(stream, "429 Too Many Requests", &e),
                Err(e) => http::json_err(stream, "400 Bad Request", &e),
            }
        }
        _ => http::json_err(stream, "404 Not Found", "unknown read-only explorer route"),
    }
}

/// Runs the blocking read-only hosted explorer HTTP/HTTPS server on `bind_addr` with custom `options`.
pub fn run_explorer_server_with_options(
    bind_addr: &str,
    mut options: http::HttpServerOptions,
    proxy: Arc<ExplorerProxy>,
) -> std::io::Result<()> {
    if options.route_body_limit.is_none() {
        options.route_body_limit = Some(explorer_route_max_body_bytes);
    }
    let listener = TcpListener::bind(bind_addr)?;
    let allowed = options.allowed_hosts.clone();
    http::serve_http_with_options(
        listener,
        MAX_EXPLORER_BODY_BYTES,
        options,
        move |req, stream| handle_explorer_request(req, stream, &proxy, &allowed),
    )
}

/// Spawns the read-only hosted explorer server with custom `options` on a background thread.
pub fn spawn_explorer_server_with_options(
    bind_addr: &str,
    mut options: http::HttpServerOptions,
    proxy: Arc<ExplorerProxy>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    if options.route_body_limit.is_none() {
        options.route_body_limit = Some(explorer_route_max_body_bytes);
    }
    let allowed = options.allowed_hosts.clone();
    http::spawn_http_with_options(
        bind_addr,
        MAX_EXPLORER_BODY_BYTES,
        options,
        move |req, stream| handle_explorer_request(req, stream, &proxy, &allowed),
    )
}

/// Runs the blocking read-only hosted explorer HTTP server on `bind_addr`.
pub fn run_explorer_server(bind_addr: &str, proxy: Arc<ExplorerProxy>) -> std::io::Result<()> {
    run_explorer_server_with_options(bind_addr, http::HttpServerOptions::default(), proxy)
}

/// Spawns the read-only hosted explorer server on a background thread and returns its address.
pub fn spawn_explorer_server(
    bind_addr: &str,
    proxy: Arc<ExplorerProxy>,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)> {
    spawn_explorer_server_with_options(bind_addr, http::HttpServerOptions::default(), proxy)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use super::*;
    use veylith_crypto::DeterministicRng;
    use veylith_node::{
        spawn_http_server, spawn_http_server_with_options, NodeConfig, NodeEngine, NodeMode,
    };
    use veylith_wallet::{create_disclosure, scan_notes, WalletStore};

    fn http_raw(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
        };
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = String::new();
        let _ = stream.read_to_string(&mut raw);
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, raw)
    }

    #[test]
    fn explorer_proxies_testnet_state_verifies_disclosure_and_blocks_mutations() {
        let engine = Arc::new(std::sync::RwLock::new(
            NodeEngine::new_with_config(
                NodeConfig {
                    seed: 20261125,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    max_faucet_vylt: 100,
                    validator_slots: None,
                    ..NodeConfig::default()
                },
                None,
            )
            .expect("boot testnet node"),
        ));
        let (node_addr, _nh) = spawn_http_server("127.0.0.1:0", engine).expect("bind node");

        let mut rng = DeterministicRng::from_seed(404);
        let mut wstore = WalletStore::default();
        wstore.create_wallet(&mut rng, "alice").unwrap();
        let alice_kp = wstore.get_keypair("alice").unwrap();
        let alice_addr = wstore.get_entry("alice").unwrap().formatted_address();

        let client = RpcClient::new(node_addr.to_string());
        client
            .request_faucet(&alice_addr, 50)
            .expect("faucet claim");
        let notes = client.fetch_notes().unwrap();
        let owned = scan_notes(&alice_kp, &notes);
        let proof = create_disclosure(
            &mut rng,
            &client,
            &alice_kp,
            owned[0].leaf_index,
            "public-explorer-check",
        )
        .unwrap();

        let proxy = Arc::new(ExplorerProxy::new(
            node_addr.to_string(),
            Duration::from_millis(50),
        ));
        let (exp_addr, _eh) = spawn_explorer_server("127.0.0.1:0", proxy).expect("bind explorer");

        let (s_html, html_resp) = http_raw(exp_addr, "GET", "/", None);
        assert_eq!(s_html, 200);
        assert!(html_resp.contains("Veylith Explorer"));

        let (s_state, state_resp) = http_raw(exp_addr, "GET", "/api/state", None);
        assert_eq!(s_state, 200);
        assert!(state_resp.contains("shielded_pool_motes"));

        let (s_notes, notes_resp) = http_raw(exp_addr, "GET", "/api/notes", None);
        assert_eq!(s_notes, 200);
        assert!(notes_resp.contains("commitment_hash"));

        // Verify paginated /api/notes respects TTL cache and refreshes after expiry.
        client
            .request_faucet(&alice_addr, 10)
            .expect("second claim");
        std::thread::sleep(Duration::from_millis(65));
        let (s_page, page_resp) = http_raw(exp_addr, "GET", "/api/notes?from_leaf=0&limit=1", None);
        assert_eq!(s_page, 200);
        let page_body = page_resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(&page_resp);
        let parsed_page: NotesResponse = serde_json::from_str(page_body).unwrap();
        assert_eq!(parsed_page.outputs.len(), 1);
        assert_eq!(parsed_page.from_leaf, 0);
        assert_eq!(parsed_page.total_outputs, 2);
        assert!(parsed_page.has_more);

        let (s_bad_limit, _) = http_raw(exp_addr, "GET", "/api/notes?limit=0", None);
        assert_eq!(s_bad_limit, 400);

        let verify_body = serde_json::to_string(&VerifyDisclosureRequest {
            leaf_index: owned[0].leaf_index,
            auditor: String::from("public-explorer-check"),
            proof,
        })
        .unwrap();
        let (s_ver, ver_resp) = http_raw(
            exp_addr,
            "POST",
            "/api/verify_disclosure",
            Some(&verify_body),
        );
        assert_eq!(s_ver, 200);
        let ver_body = ver_resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(&ver_resp);
        let ver_parsed: veylith_node::VerifyDisclosureResponse =
            serde_json::from_str(ver_body).unwrap();
        assert!(ver_parsed.verified);
        assert_eq!(
            ver_parsed.recipient_view_pk,
            encode_hex(&alice_kp.address().view_pk)
        );
        assert_eq!(
            ver_parsed.recipient_spend_pk,
            encode_hex(&alice_kp.address().spend_pk)
        );
        assert_eq!(ver_parsed.recipient_address, alice_addr);

        // Hosted explorer rejects any mutation or demo route.
        let (s_mut, _) = http_raw(exp_addr, "POST", "/api/demo/equivocate", Some("{}"));
        assert_eq!(s_mut, 404);
        let (s_tx, _) = http_raw(exp_addr, "POST", "/api/tx", Some("{}"));
        assert_eq!(s_tx, 404);

        // Hosted explorer exposes read-only /api/account and /api/tx lookups.
        let kp = veylith_crypto::TransparentKeypair::derive_from_spend_key(&alice_kp.spend_sk);
        let alice_pub = kp.address();
        let (s_acct, acct_resp) = http_raw(
            exp_addr,
            "GET",
            &format!("/api/account?address={alice_pub}"),
            None,
        );
        assert_eq!(s_acct, 200, "acct resp: {acct_resp}");
        assert!(acct_resp.contains(&alice_pub));
        let legacy_alice_pub = format!("vylt_t{}", encode_hex(&kp.public_key()));
        let (s_acct_legacy, acct_legacy_resp) = http_raw(
            exp_addr,
            "GET",
            &format!("/api/account?address={legacy_alice_pub}"),
            None,
        );
        assert_eq!(s_acct_legacy, 200, "legacy acct resp: {acct_legacy_resp}");
        assert!(acct_legacy_resp.contains(&alice_pub));
        let (s_bad, _) = http_raw(exp_addr, "GET", "/api/account?address=bad", None);
        assert_eq!(s_bad, 400);
        let (s_tx_nf, _) = http_raw(
            exp_addr,
            "GET",
            "/api/tx?digest=0000000000000000000000000000000000000000000000000000000000000000",
            None,
        );
        assert_eq!(s_tx_nf, 404);
    }

    #[test]
    fn explorer_serves_native_https_and_proxies_https_node() {
        let engine = Arc::new(std::sync::RwLock::new(
            NodeEngine::new_with_config(
                NodeConfig {
                    seed: 20261125,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    max_faucet_vylt: 100,
                    validator_slots: None,
                    ..NodeConfig::default()
                },
                None,
            )
            .expect("boot testnet node"),
        ));
        let (node_tls, node_cert_pem) = http::TlsServerConfig::generate_self_signed(&[]).unwrap();
        let (node_addr, _nh) = spawn_http_server_with_options(
            "127.0.0.1:0",
            http::HttpServerOptions {
                tls: Some(node_tls),
                allowed_hosts: Vec::new(),
                ..http::HttpServerOptions::default()
            },
            engine,
        )
        .unwrap();

        let mut rng = DeterministicRng::from_seed(818);
        let mut wstore = WalletStore::default();
        wstore.create_wallet(&mut rng, "alice").unwrap();
        let alice_kp = wstore.get_keypair("alice").unwrap();
        let alice_addr = wstore.get_entry("alice").unwrap().formatted_address();

        let node_client = RpcClient::new(format!("https://{node_addr}"))
            .with_custom_ca_pem(&node_cert_pem)
            .unwrap();
        node_client.request_faucet(&alice_addr, 30).unwrap();
        let notes = node_client.fetch_notes().unwrap();
        let owned = scan_notes(&alice_kp, &notes);
        let proof = create_disclosure(
            &mut rng,
            &node_client,
            &alice_kp,
            owned[0].leaf_index,
            "https-explorer-audit",
        )
        .unwrap();

        let proxy = Arc::new(ExplorerProxy::from_client(
            node_client,
            Duration::from_millis(250),
        ));
        let (exp_tls, exp_cert_pem) = http::TlsServerConfig::generate_self_signed(&[]).unwrap();
        let (exp_addr, _eh) = spawn_explorer_server_with_options(
            "127.0.0.1:0",
            http::HttpServerOptions {
                tls: Some(exp_tls),
                allowed_hosts: Vec::new(),
                ..http::HttpServerOptions::default()
            },
            proxy,
        )
        .unwrap();

        assert!(
            RpcClient::new(format!("https://{exp_addr}"))
                .fetch_health()
                .is_err(),
            "unpinned client must reject self-signed explorer"
        );
        let exp_client = RpcClient::new(format!("https://{exp_addr}"))
            .with_custom_ca_pem(&exp_cert_pem)
            .unwrap();
        assert_eq!(exp_client.fetch_health().unwrap().status, "ok");
        let st = exp_client.fetch_state().unwrap();
        assert_eq!(st.shielded_pool_motes, 30_000_000_000);
        let ver = verify_disclosure_via_node(
            &exp_client,
            owned[0].leaf_index,
            "https-explorer-audit",
            &proof,
        )
        .unwrap();
        assert!(ver.verified);
        assert_eq!(
            ver.recipient_view_pk,
            encode_hex(&alice_kp.address().view_pk)
        );
        assert_eq!(
            ver.recipient_spend_pk,
            encode_hex(&alice_kp.address().spend_pk)
        );
        assert_eq!(ver.recipient_address, alice_addr);
    }

    #[test]
    fn explorer_enforces_per_ip_verify_and_lookup_rate_limits() {
        let proxy = ExplorerProxy::new("127.0.0.1:9", Duration::from_secs(1));
        for _ in 0..EXPLORER_VERIFY_MAX_REQS {
            assert!(proxy.check_verify_rate("198.51.100.40").is_ok());
        }
        assert!(proxy.check_verify_rate("198.51.100.40").is_err());
        assert!(proxy.check_verify_rate("198.51.100.41").is_ok());

        for _ in 0..EXPLORER_LOOKUP_MAX_REQS {
            assert!(proxy.check_lookup_rate("2001:db8:1:2::").is_ok());
        }
        assert!(proxy.check_lookup_rate("2001:db8:1:2::").is_err());
        assert!(proxy.check_lookup_rate("2001:db8:1:3::").is_ok());

        // Global verify_disclosure cap across distinct IPs prevents distributed upstream exhaustion.
        let global_proxy = ExplorerProxy::new("127.0.0.1:9", Duration::from_secs(1));
        for i in 0..EXPLORER_VERIFY_GLOBAL_MAX_REQS {
            assert!(global_proxy
                .check_verify_rate(&format!("198.51.100.{}", i % 250))
                .is_ok());
        }
        assert!(
            global_proxy.check_verify_rate("203.0.113.99").is_err(),
            "global verify cap must throttle even fresh source IPs"
        );

        // Negative TTL cache prevents repeated upstream dial attempts while upstream is down.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let cache: CachedResult<u64> = Mutex::new(None);
        let lock = Mutex::new(());
        let r1 = ExplorerProxy::cached_fetch(&cache, &lock, Duration::from_secs(5), || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(String::from("upstream down"))
        });
        let r2 = ExplorerProxy::cached_fetch(&cache, &lock, Duration::from_secs(5), || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(42)
        });
        assert!(r1.is_err());
        assert!(r2.is_err());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "negative TTL cache must short-circuit second fetch within 1s"
        );

        // Single abusive IP exceeding per-IP verify cap must NOT burn global slots for other IPs.
        let iso_proxy = ExplorerProxy::new("127.0.0.1:9", Duration::from_secs(1));
        for i in 0..EXPLORER_VERIFY_GLOBAL_MAX_REQS {
            let res = iso_proxy.check_verify_rate("198.51.100.1");
            if i < EXPLORER_VERIFY_MAX_REQS {
                assert!(res.is_ok());
            } else {
                assert!(res.is_err());
            }
        }
        assert!(
            iso_proxy.check_verify_rate("198.51.100.2").is_ok(),
            "per-IP rejected requests must not exhaust global verify allowance for other IPs"
        );
    }
}
