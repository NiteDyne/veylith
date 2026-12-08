//! Dandelion++ transaction relay, encrypted binary framing, bounded Peer Exchange (PEX),
//! anti-DoS cryptographic pre-verification, and peer reputation scoring for Veylith.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veylith_consensus::{compute_batch_root, BatchManifestEntry, DagHeader, MAX_BATCH_TX_DIGESTS};
use veylith_crypto::onion::{peel_onion_packet, OnionKeypair, OnionPacket, OnionPeelResult};
use veylith_crypto::{hash32, is_valid_non_identity_point};
use veylith_ledger::{IndexedPqOutput, VeyTx};

mod bridge;
mod dandelion;
mod discovery;
mod obfs;
mod peer;
mod pq_tls;
mod quic;
#[cfg(test)]
mod tests;
mod wire;

pub use bridge::{
    current_unix_secs, BridgeDirectory, BridgeTicket, ALLOWED_BRIDGE_TRANSPORTS,
    BRIDGE_TICKET_VERSION, MAX_BRIDGE_CLOCK_SKEW_SECS, MAX_BRIDGE_ENDPOINT_LEN, MAX_BRIDGE_TICKETS,
    MAX_BRIDGE_TICKET_TTL_SECS,
};
pub use dandelion::*;
pub use discovery::*;
pub use obfs::{BridgeKeypair, ObfsBridgeStream, ObfsReplayFilter};
pub use peer::*;
pub use pq_tls::{pq_only_tls_crypto_provider, pq_tls_crypto_provider};
pub(crate) use wire::{
    apply_frame_cipher, compute_frame_mac, read_exact_with_deadline, MAX_P2P_FRAME_DURATION,
    WIRE_MAC_LEN,
};
pub use wire::{
    decode_wire_message, decode_wire_message_with_policy, encode_wire_message, EncryptedPeerStream,
    P2pCheckpointAttestation, WireMessage, MAX_P2P_CHECKPOINT_BUNDLE_BYTES, MAX_P2P_FRAME_BYTES,
    MAX_P2P_PQ_NOTES_PAGE,
};

/// Callback supplied by the host node engine to serve bounded `SyncRequest` frames over P2P.
pub type SyncResponder = Arc<dyn Fn(u64, u64) -> Vec<WireMessage> + Send + Sync>;
/// Callback supplied by the host node engine to serve paginated `PqNotesRequest` slices over P2P.
pub type PqNotesResponder = Arc<dyn Fn(u64, usize) -> (u64, Vec<IndexedPqOutput>) + Send + Sync>;

/// Verified consensus frames and optional checkpoint bundle returned by `P2pNode::pull_sync_from_peer`.
#[derive(Clone, Debug, Default)]
pub struct PullSyncOutcome {
    pub checkpoint_bundle: Option<Vec<u8>>,
    pub manifests: Vec<BatchManifestEntry>,
    pub txs: Vec<VeyTx>,
    pub headers: Vec<DagHeader>,
    pub attestations: Vec<P2pCheckpointAttestation>,
}

/// Maximum response frames written or read in a single P2P pull-sync exchange.
pub const MAX_SYNC_RESPONSE_FRAMES: usize = 96;
/// Minimum interval enforced per source IP between `SyncRequest` responses.
const SYNC_REQUEST_COOLDOWN: Duration = Duration::from_millis(400);
/// Minimum interval enforced per source IP between `PqNotesRequest` page responses.
const PQ_NOTES_REQUEST_COOLDOWN: Duration = Duration::from_millis(40);
/// Maximum pages fetched in a single `pull_pq_notes_range` call (`256 * 256 = 65,536` notes).
pub const MAX_PQ_NOTES_PULL_PAGES: usize = 256;
/// Maximum wall-clock duration permitted for a single `pull_pq_notes_range` transfer.
const PULL_PQ_NOTES_DEADLINE: Duration = Duration::from_secs(15);
/// Maximum wall-clock duration permitted for a single client `pull_sync_from_peer` round-trip.
const PULL_SYNC_DEADLINE: Duration = Duration::from_secs(5);

/// Wire transport protocol used by `P2pNode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum P2pTransport {
    /// Length-prefixed encrypted Ristretto255-ECDH + BLAKE3 TCP frames.
    #[default]
    Tcp,
    /// Multiplexed TLS 1.3 QUIC streams via `quinn`.
    Quic,
    /// Active-probe-resistant obfuscated TCP bridge (`ObfsBridgeStream`).
    ObfsBridge,
}

/// Maximum concurrent inbound P2P connections accepted per node.
pub const MAX_P2P_CONNS: usize = 32;
/// Maximum concurrent inbound connections permitted from a single non-loopback IP.
pub(crate) const MAX_P2P_CONNS_PER_IP: usize = 8;
/// Bounded deduplication ring capacity.
pub const DEFAULT_DEDUP_CAPACITY: usize = 16_384;
/// Maximum tracked received transactions retained in node memory.
const MAX_TRACKED_TXS: usize = 16_384;
/// Maximum tracked fluffed digests retained in node memory.
const MAX_FLUFF_DIGESTS: usize = 32_768;
/// Maximum tracked DAG headers retained in node memory.
const MAX_TRACKED_HEADERS: usize = 4_096;
const MAX_TRACKED_MANIFESTS: usize = 4_096;
/// Maximum tracked checkpoint attestations retained in node memory.
const MAX_TRACKED_ATTESTATIONS: usize = 1_024;
/// Maximum peer addresses advertised in a single `PeerExchange` message.
pub const MAX_PEX_PEERS: usize = 32;
/// Maximum discovered peers retained by `P2pNode`.
pub(crate) const MAX_KNOWN_PEERS: usize = 128;
/// Maximum unauthenticated PEX-discovered peers retained so explicitly configured peers cannot be starved.
const MAX_PEX_DISCOVERED_PEERS: usize = 96;
/// Maximum idle duration permitted for silent P2P peer connections before teardown.
pub(crate) const MAX_TCP_IDLE_DURATION: Duration = Duration::from_secs(30);
/// Maximum consecutive 150ms idle read timeouts permitted in `handle_peer_stream`.
const MAX_TCP_IDLE_TIMEOUTS: usize = 200;
/// Periodic interval for background `PeerExchange` gossip.
const PEX_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);
/// Minimum interval accepted between inbound `PeerExchange` messages per peer IP.
const MIN_PEX_INBOUND_INTERVAL: Duration = Duration::from_secs(1);
/// Cooldown duration preventing evicted failing PEX peers from being re-injected immediately.
const PEX_EVICTION_COOLDOWN: Duration = Duration::from_secs(300);
/// Maximum entries retained in the PEX negative cooldown cache.
const MAX_PEX_COOLDOWN_ENTRIES: usize = 512;
/// Maximum bounded onion replay-tag cache entries per node.
const MAX_ONION_REPLAY_TAGS: usize = 32_768;
/// Maximum concurrent non-blocking outbound TCP/ObfsBridge relay workers reserved for configured/pinned peers.
const MAX_TCP_INFLIGHT_OUTBOUND: usize = 64;
/// Outbound worker slots reserved exclusively for consensus frames (`DagHeaderBroadcast` / `CheckpointAttest`).
const CONSENSUS_RESERVED_OUTBOUND_SLOTS: usize = 16;
/// Separate smaller outbound TCP/ObfsBridge worker pool for unauthenticated PEX peers.
const MAX_PEX_INFLIGHT_OUTBOUND: usize = 16;
/// Separate smaller outbound TCP/ObfsBridge worker pool for `OnionRelay` forwarding.
const MAX_ONION_INFLIGHT_OUTBOUND: usize = 16;
/// Consecutive dial/timeout failures before an unauthenticated PEX peer is evicted.
const MAX_PEX_CONSECUTIVE_FAILURES: u8 = 3;
/// Maximum consecutive duplicate/no-op/rate-limited frames permitted on an inbound connection before teardown.
pub(crate) const MAX_CONSECUTIVE_NOOP_FRAMES: u32 = 128;
/// Sliding window duration for per-peer inbound manifest, onion, and consensus rate limits.
const PEER_MSG_RATE_WINDOW: Duration = Duration::from_secs(10);
/// Maximum `BatchManifest` frames accepted per peer IP within `PEER_MSG_RATE_WINDOW`.
const MAX_MANIFESTS_PER_PEER_WINDOW: u32 = 32;
/// Maximum `OnionRelay` packets peeled per peer IP within `PEER_MSG_RATE_WINDOW`.
const MAX_ONION_RELAYS_PER_PEER_WINDOW: u32 = 32;
/// Maximum consensus frames (`DagHeaderBroadcast` + `CheckpointAttest`) accepted per validator author per window.
const MAX_CONSENSUS_MSGS_PER_AUTHOR_WINDOW: u32 = 128;

/// Typed errors returned by P2P framing, pre-verification, and reputation gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Io(String),
    Timeout,
    FrameTooLarge { len: usize, max: usize },
    EmptyFrame,
    Serialization(String),
    PeerBanned(SocketAddr),
    DuplicateMessage([u8; 32]),
    InvalidHandshake,
    InvalidTransaction(String),
    InvalidHeader(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "network I/O error: {msg}"),
            Self::Timeout => f.write_str("socket read timed out"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "P2P frame size {len} exceeds maximum {max} bytes")
            }
            Self::EmptyFrame => f.write_str("received empty P2P frame"),
            Self::Serialization(msg) => write!(f, "P2P serialization error: {msg}"),
            Self::PeerBanned(addr) => write!(f, "peer {addr} is banned"),
            Self::DuplicateMessage(_) => f.write_str("duplicate P2P message"),
            Self::InvalidHandshake => f.write_str("peer authentication handshake failed"),
            Self::InvalidTransaction(msg) => write!(f, "stateless tx pre-verify failed: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "stateless header pre-verify failed: {msg}"),
        }
    }
}

impl std::error::Error for NetError {}

pub(crate) struct NodeInner {
    epoch: u64,
    local_addr: SocketAddr,
    start: Instant,
    configured_peers: HashSet<SocketAddr>,
    peers: Vec<SocketAddr>,
    pex_failures: HashMap<SocketAddr, u8>,
    pex_cooldown: HashMap<SocketAddr, Instant>,
    pex_last_from: HashMap<IpAddr, Instant>,
    peer_msg_rate: HashMap<IpAddr, (Instant, u32, u32)>,
    consensus_peer_rate: HashMap<IpAddr, (Instant, u32)>,
    consensus_author_rate: HashMap<[u8; 32], (Instant, u32)>,
    committee_keys: HashSet<[u8; 32]>,
    bridge_keys: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    router: DandelionRouter,
    gate: PreVerifyGate,
    pub(crate) peer_table: PeerTable,
    onion_key: OnionKeypair,
    onion_tag_order: VecDeque<[u8; 32]>,
    onion_tags: HashSet<[u8; 32]>,
    received_tx_base: usize,
    received_txs: VecDeque<VeyTx>,
    stem_hops_seen: usize,
    fluff_order: VecDeque<[u8; 32]>,
    fluffed_digests: HashSet<[u8; 32]>,
    received_header_base: usize,
    received_headers: VecDeque<DagHeader>,
    received_manifest_base: usize,
    received_manifests: VecDeque<BatchManifestEntry>,
    received_attestation_base: usize,
    received_attestations: VecDeque<P2pCheckpointAttestation>,
    sync_responder: Option<SyncResponder>,
    sync_req_last_from: HashMap<IpAddr, Instant>,
    pq_notes_responder: Option<PqNotesResponder>,
    pq_notes_req_last_from: HashMap<IpAddr, Instant>,
    pub(crate) pq_only_mode: Arc<AtomicBool>,
}

fn manifest_seen_key(batch_root: [u8; 32]) -> [u8; 32] {
    hash32(b"veylith.p2p.manifest_seen.v1", &[&batch_root])
}

fn push_bounded<T>(queue: &mut VecDeque<T>, base: &mut usize, cap: usize, item: T) {
    if queue.len() >= cap {
        queue.pop_front();
        *base = base.saturating_add(1);
    }
    queue.push_back(item);
}

fn is_known_relay_peer_with(
    inner: &Mutex<NodeInner>,
    bridge_keys: &Mutex<HashMap<SocketAddr, [u8; 32]>>,
    tcp_pinned: Option<&Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    quic: Option<&Arc<quic::QuicTransport>>,
    target: &SocketAddr,
) -> bool {
    let norm = canonical_sock_addr(*target);
    let (in_configured, is_banned) = inner
        .lock()
        .map(|g| {
            (
                g.configured_peers.contains(&norm),
                g.peer_table.is_banned(&norm),
            )
        })
        .unwrap_or((false, true));
    if is_banned {
        return false;
    }
    if in_configured {
        return true;
    }
    if bridge_keys
        .lock()
        .map(|bk| bk.contains_key(&norm))
        .unwrap_or(false)
    {
        return true;
    }
    if tcp_pinned.is_some_and(|pins| pins.lock().map(|m| m.contains_key(&norm)).unwrap_or(false)) {
        return true;
    }
    quic.is_some_and(|q| q.is_pinned_peer(&norm))
}

impl NodeInner {
    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn non_banned_peers(&self) -> Vec<SocketAddr> {
        self.peers
            .iter()
            .copied()
            .filter(|p| !self.peer_table.is_banned(p))
            .collect()
    }

    fn build_pex_payload(&self) -> Vec<SocketAddr> {
        let mut out = Vec::with_capacity(MAX_PEX_PEERS);
        if is_valid_peer_addr(&self.local_addr) {
            out.push(self.local_addr);
        }
        for p in &self.peers {
            if out.len() >= MAX_PEX_PEERS {
                break;
            }
            if *p != self.local_addr
                && is_valid_peer_addr(p)
                && !self.peer_table.is_banned(p)
                && !out.contains(p)
            {
                out.push(*p);
            }
        }
        out
    }

    fn add_discovered_peers(&mut self, incoming: Vec<SocketAddr>) -> usize {
        let mut added = 0usize;
        let now = Instant::now();
        self.pex_cooldown.retain(|_, evicted_at| {
            now.saturating_duration_since(*evicted_at) < PEX_EVICTION_COOLDOWN
        });
        let local_norm = canonical_sock_addr(self.local_addr);
        let local_loopback = is_loopback_ip(&local_norm.ip());
        let mut pex_count = self
            .peers
            .iter()
            .filter(|p| !self.configured_peers.contains(p))
            .count();
        for raw_addr in incoming {
            if self.peers.len() >= MAX_KNOWN_PEERS || pex_count >= MAX_PEX_DISCOVERED_PEERS {
                break;
            }
            let addr = canonical_sock_addr(raw_addr);
            if !is_valid_peer_addr(&addr)
                || addr == local_norm
                || is_private_or_internal_ip(&addr.ip())
                || (!local_loopback && is_loopback_ip(&addr.ip()))
                || self.peer_table.is_banned(&addr)
                || self.pex_cooldown.contains_key(&addr)
                || self.peers.contains(&addr)
            {
                continue;
            }
            self.peers.push(addr);
            self.pex_failures.remove(&addr);
            pex_count += 1;
            added += 1;
        }
        added
    }

    fn allow_pex_from(&mut self, peer: SocketAddr) -> bool {
        let ip = conn_rate_limit_ip(peer.ip());
        if is_loopback_ip(&ip) {
            return true;
        }
        let now = Instant::now();
        if let Some(prev) = self.pex_last_from.get(&ip) {
            if now.saturating_duration_since(*prev) < MIN_PEX_INBOUND_INTERVAL {
                return false;
            }
        }
        if !self.pex_last_from.contains_key(&ip)
            && self.pex_last_from.len() >= MAX_PEX_COOLDOWN_ENTRIES
        {
            self.pex_last_from
                .retain(|_, ts| now.saturating_duration_since(*ts) < MIN_PEX_INBOUND_INTERVAL);
            if self.pex_last_from.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                if let Some(evict) = self.pex_last_from.keys().next().copied() {
                    self.pex_last_from.remove(&evict);
                }
            }
        }
        self.pex_last_from.insert(ip, now);
        true
    }

    fn allow_peer_msg_rate(&mut self, peer: SocketAddr, is_onion_exit: bool) -> bool {
        let ip = conn_rate_limit_ip(peer.ip());
        if is_loopback_ip(&ip) {
            return true;
        }
        let now = Instant::now();
        if !self.peer_msg_rate.contains_key(&ip)
            && self.peer_msg_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES
        {
            self.peer_msg_rate
                .retain(|_, (ts, _, _)| now.saturating_duration_since(*ts) < PEER_MSG_RATE_WINDOW);
            if self.peer_msg_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                if let Some(evict) = self.peer_msg_rate.keys().next().copied() {
                    self.peer_msg_rate.remove(&evict);
                }
            }
        }
        let entry = self.peer_msg_rate.entry(ip).or_insert((now, 0, 0));
        if now.saturating_duration_since(entry.0) >= PEER_MSG_RATE_WINDOW {
            *entry = (now, 0, 0);
        }
        if is_onion_exit {
            if entry.2 >= MAX_ONION_RELAYS_PER_PEER_WINDOW {
                return false;
            }
            entry.2 += 1;
        } else {
            if entry.1 >= MAX_MANIFESTS_PER_PEER_WINDOW {
                return false;
            }
            entry.1 += 1;
        }
        true
    }

    fn allow_consensus_peer_rate(&mut self, peer_addr: SocketAddr) -> bool {
        const MAX_CONSENSUS_MSGS_PER_PEER_WINDOW: u32 = 256;
        let ip = conn_rate_limit_ip(peer_addr.ip());
        let now = Instant::now();
        if !self.consensus_peer_rate.contains_key(&ip)
            && self.consensus_peer_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES
        {
            self.consensus_peer_rate
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < PEER_MSG_RATE_WINDOW);
            if self.consensus_peer_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                if let Some(evict) = self.consensus_peer_rate.keys().next().copied() {
                    self.consensus_peer_rate.remove(&evict);
                }
            }
        }
        let entry = self.consensus_peer_rate.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= PEER_MSG_RATE_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_CONSENSUS_MSGS_PER_PEER_WINDOW {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn allow_consensus_author_rate(&mut self, author: [u8; 32]) -> bool {
        let now = Instant::now();
        if !self.consensus_author_rate.contains_key(&author)
            && self.consensus_author_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES
        {
            self.consensus_author_rate
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < PEER_MSG_RATE_WINDOW);
            if self.consensus_author_rate.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                if let Some(evict) = self.consensus_author_rate.keys().next().copied() {
                    self.consensus_author_rate.remove(&evict);
                }
            }
        }
        let entry = self.consensus_author_rate.entry(author).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= PEER_MSG_RATE_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_CONSENSUS_MSGS_PER_AUTHOR_WINDOW {
            return false;
        }
        entry.1 += 1;
        true
    }

    pub(crate) fn record_dial_result(&mut self, addr: SocketAddr, ok: bool) {
        let norm = canonical_sock_addr(addr);
        if ok {
            self.pex_failures.remove(&norm);
            return;
        }
        if self.configured_peers.contains(&norm) {
            return;
        }
        let fails = self.pex_failures.entry(norm).or_insert(0);
        *fails = fails.saturating_add(1);
        if *fails >= MAX_PEX_CONSECUTIVE_FAILURES {
            self.pex_failures.remove(&norm);
            self.peers.retain(|p| *p != norm);
            let now = Instant::now();
            if self.pex_cooldown.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                self.pex_cooldown
                    .retain(|_, ts| now.saturating_duration_since(*ts) < PEX_EVICTION_COOLDOWN);
                if self.pex_cooldown.len() >= MAX_PEX_COOLDOWN_ENTRIES {
                    if let Some(evict) = self.pex_cooldown.keys().next().copied() {
                        self.pex_cooldown.remove(&evict);
                    }
                }
            }
            self.pex_cooldown.insert(norm, now);
        }
    }

    fn push_tx(&mut self, tx: VeyTx) {
        push_bounded(
            &mut self.received_txs,
            &mut self.received_tx_base,
            MAX_TRACKED_TXS,
            tx,
        );
    }

    fn record_fluffed(&mut self, digest: [u8; 32]) -> bool {
        if !self.fluffed_digests.insert(digest) {
            return false;
        }
        if self.fluff_order.len() >= MAX_FLUFF_DIGESTS {
            if let Some(evicted) = self.fluff_order.pop_front() {
                self.fluffed_digests.remove(&evicted);
            }
        }
        self.fluff_order.push_back(digest);
        true
    }

    fn push_header(&mut self, hdr: DagHeader) {
        push_bounded(
            &mut self.received_headers,
            &mut self.received_header_base,
            MAX_TRACKED_HEADERS,
            hdr,
        );
    }

    fn push_manifest(&mut self, batch_root: [u8; 32], tx_digests: Vec<[u8; 32]>) {
        push_bounded(
            &mut self.received_manifests,
            &mut self.received_manifest_base,
            MAX_TRACKED_MANIFESTS,
            (batch_root, tx_digests),
        );
    }

    fn push_attestation(&mut self, att: P2pCheckpointAttestation) {
        push_bounded(
            &mut self.received_attestations,
            &mut self.received_attestation_base,
            MAX_TRACKED_ATTESTATIONS,
            att,
        );
    }

    fn record_onion_tag(&mut self, tag: [u8; 32]) -> bool {
        if !self.onion_tags.insert(tag) {
            return false;
        }
        if self.onion_tag_order.len() >= MAX_ONION_REPLAY_TAGS {
            if let Some(evicted) = self.onion_tag_order.pop_front() {
                self.onion_tags.remove(&evicted);
            }
        }
        self.onion_tag_order.push_back(tag);
        true
    }
}

pub(crate) struct P2pConnGuard {
    total: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for P2pConnGuard {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                if *cnt <= 1 {
                    map.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

struct OutboundSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for OutboundSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_outbound_slot(
    counter: &Arc<AtomicUsize>,
    limit: usize,
) -> Option<OutboundSlotGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(OutboundSlotGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

pub(crate) fn penalize_identity_mismatch(
    inner: &Mutex<NodeInner>,
    pinned_peers: &Mutex<HashMap<SocketAddr, [u8; 32]>>,
    target: SocketAddr,
) {
    let norm = canonical_sock_addr(target);
    let target_bucket = conn_rate_limit_ip(norm.ip());
    let is_pinned = pinned_peers
        .lock()
        .map(|m| {
            m.contains_key(&norm)
                || (!is_loopback_ip(&target_bucket)
                    && m.keys()
                        .any(|k| conn_rate_limit_ip(k.ip()) == target_bucket))
        })
        .unwrap_or(false);
    if let Ok(mut guard) = inner.lock() {
        let is_bridge = guard
            .bridge_keys
            .lock()
            .map(|m| {
                m.contains_key(&norm)
                    || (!is_loopback_ip(&target_bucket)
                        && m.keys()
                            .any(|k| conn_rate_limit_ip(k.ip()) == target_bucket))
            })
            .unwrap_or(false);
        let is_configured = guard.configured_peers.contains(&norm)
            || (!is_loopback_ip(&target_bucket)
                && guard
                    .configured_peers
                    .iter()
                    .any(|p| conn_rate_limit_ip(p.ip()) == target_bucket));
        let protected = is_pinned || is_bridge || is_configured;
        if protected {
            // Record negative score telemetry without permanently banning a configured/pinned peer
            // or its shared NAT IPv4 / IPv6 /64 prefix on transient MitM, key rotation, or spoofed handshakes.
            guard.peer_table.adjust_with_floor(
                target,
                PENALTY_INVALID_PAYLOAD,
                BAN_SCORE_THRESHOLD + 1,
            );
        } else {
            guard.peer_table.adjust(target, PENALTY_INVALID_PAYLOAD);
        }
    }
}

/// Maximum idle duration for a pooled outbound TCP peer stream before rotation (well below server 30s idle cap).
const MAX_POOLED_TCP_IDLE: Duration = Duration::from_secs(10);
/// Maximum frames sent over a single pooled outbound TCP peer stream before rotation (well below server 128-noop cap).
const MAX_POOLED_TCP_FRAMES: u64 = 64;

struct PooledTcpConn {
    stream: EncryptedPeerStream,
    last_used: Instant,
}

#[derive(Clone)]
pub(crate) enum OutboundSender {
    Tcp {
        identity: Arc<OnionKeypair>,
        pinned_peers: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
        tofu_peers: Arc<Mutex<quic::TofuCache>>,
        inner: Arc<Mutex<NodeInner>>,
        conn_pool: Arc<Mutex<HashMap<SocketAddr, PooledTcpConn>>>,
        inflight_outbound: Arc<AtomicUsize>,
        pex_inflight_outbound: Arc<AtomicUsize>,
        onion_inflight_outbound: Arc<AtomicUsize>,
    },
    Quic(Arc<quic::QuicTransport>),
    ObfsBridge {
        bridge_keys: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
        inner: Arc<Mutex<NodeInner>>,
        inflight_outbound: Arc<AtomicUsize>,
        pex_inflight_outbound: Arc<AtomicUsize>,
        onion_inflight_outbound: Arc<AtomicUsize>,
    },
}

impl OutboundSender {
    pub(crate) fn clear_pool(&self) {
        if let Self::Tcp { conn_pool, .. } = self {
            if let Ok(mut pool) = conn_pool.lock() {
                pool.clear();
            }
        }
    }

    pub(crate) fn evict_pooled_peer(&self, target: &SocketAddr) {
        if let Self::Tcp { conn_pool, .. } = self {
            let norm = canonical_sock_addr(*target);
            if let Ok(mut pool) = conn_pool.lock() {
                pool.remove(&norm);
            }
        }
    }

    pub(crate) fn retain_pooled_peers(&self, allowed: &[SocketAddr]) {
        if let Self::Tcp { conn_pool, .. } = self {
            if let Ok(mut pool) = conn_pool.lock() {
                pool.retain(|addr, _| allowed.contains(addr));
            }
        }
    }

    pub(crate) fn peer_matches_pin(&self, target: &SocketAddr, pin: [u8; 32]) -> bool {
        let Self::Tcp {
            pinned_peers,
            tofu_peers,
            ..
        } = self
        else {
            return false;
        };
        let norm = canonical_sock_addr(*target);
        if pinned_peers.lock().ok().and_then(|m| m.get(&norm).copied()) == Some(pin) {
            return true;
        }
        tofu_peers.lock().ok().and_then(|t| t.get(&norm)) == Some(pin)
    }

    pub(crate) fn send_wire(&self, target: &SocketAddr, msg: &WireMessage) -> Result<(), NetError> {
        self.send_wires(target, std::slice::from_ref(msg))
    }

    pub(crate) fn send_wires(
        &self,
        target: &SocketAddr,
        msgs: &[WireMessage],
    ) -> Result<(), NetError> {
        if msgs.is_empty() {
            return Ok(());
        }
        match self {
            Self::Tcp {
                identity,
                pinned_peers,
                tofu_peers,
                inner,
                conn_pool,
                ..
            } => {
                let norm = canonical_sock_addr(*target);
                let expected_pin = pinned_peers
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&norm).copied());
                let cached = conn_pool
                    .lock()
                    .ok()
                    .and_then(|mut pool| pool.remove(&norm));
                if let Some(mut pooled) = cached {
                    let pin_ok = expected_pin.is_none_or(|p| pooled.stream.peer_v4_pin() == p);
                    let fresh = pooled.last_used.elapsed() < MAX_POOLED_TCP_IDLE
                        && pooled
                            .stream
                            .sent_frame_count()
                            .saturating_add(msgs.len() as u64)
                            <= MAX_POOLED_TCP_FRAMES
                        && pin_ok
                        && pooled.stream.is_peer_alive();
                    if fresh {
                        let mut res = Ok(());
                        for msg in msgs {
                            res = pooled.stream.write_msg(msg);
                            if res.is_err() {
                                break;
                            }
                        }
                        if res.is_ok() {
                            if pooled.stream.sent_frame_count() < MAX_POOLED_TCP_FRAMES {
                                if let Ok(mut pool) = conn_pool.lock() {
                                    if pool.len() < MAX_KNOWN_PEERS || pool.contains_key(&norm) {
                                        pool.insert(
                                            norm,
                                            PooledTcpConn {
                                                stream: pooled.stream,
                                                last_used: Instant::now(),
                                            },
                                        );
                                    }
                                }
                            }
                            if let Ok(mut g) = inner.lock() {
                                g.record_dial_result(*target, true);
                            }
                            return Ok(());
                        }
                    }
                }
                let mut peer = match EncryptedPeerStream::connect_authenticated(
                    target,
                    identity,
                    expected_pin,
                ) {
                    Ok(s) => s,
                    Err(NetError::InvalidHandshake) => {
                        penalize_identity_mismatch(inner, pinned_peers, *target);
                        if let Ok(mut g) = inner.lock() {
                            g.record_dial_result(*target, false);
                        }
                        return Err(NetError::InvalidHandshake);
                    }
                    Err(e) => {
                        if matches!(e, NetError::Io(_) | NetError::Timeout) {
                            if let Ok(mut g) = inner.lock() {
                                g.record_dial_result(*target, false);
                            }
                        }
                        return Err(e);
                    }
                };
                if let Err(err) = quic::check_peer_identity_against_pins(
                    *target,
                    peer.peer_v4_pin(),
                    pinned_peers,
                    tofu_peers,
                    true,
                ) {
                    penalize_identity_mismatch(inner, pinned_peers, *target);
                    if let Ok(mut g) = inner.lock() {
                        g.record_dial_result(*target, false);
                    }
                    return Err(err);
                }
                let mut res = Ok(());
                for msg in msgs {
                    res = peer.write_msg(msg);
                    if res.is_err() {
                        break;
                    }
                }
                if res.is_ok() && peer.sent_frame_count() < MAX_POOLED_TCP_FRAMES {
                    if let Ok(mut pool) = conn_pool.lock() {
                        if pool.len() >= MAX_KNOWN_PEERS && !pool.contains_key(&norm) {
                            let now = Instant::now();
                            pool.retain(|_, c| {
                                now.duration_since(c.last_used) < MAX_POOLED_TCP_IDLE
                            });
                            if pool.len() >= MAX_KNOWN_PEERS {
                                if let Some(evict) = pool
                                    .iter()
                                    .min_by_key(|(_, c)| c.last_used)
                                    .map(|(k, _)| *k)
                                {
                                    pool.remove(&evict);
                                }
                            }
                        }
                        pool.insert(
                            norm,
                            PooledTcpConn {
                                stream: peer,
                                last_used: Instant::now(),
                            },
                        );
                    }
                }
                if let Ok(mut g) = inner.lock() {
                    g.record_dial_result(*target, res.is_ok());
                }
                res
            }
            Self::Quic(q) => {
                for msg in msgs {
                    q.send_wire(target, msg)?;
                }
                Ok(())
            }
            Self::ObfsBridge {
                bridge_keys, inner, ..
            } => {
                let norm = canonical_sock_addr(*target);
                let pk = bridge_keys
                    .lock()
                    .map_err(|_| NetError::Io(String::from("bridge key registry poisoned")))?
                    .get(&norm)
                    .copied()
                    .ok_or_else(|| {
                        NetError::InvalidHeader(format!(
                            "missing static bridge public key for obfuscated peer {target}"
                        ))
                    })?;
                let mut stream = match ObfsBridgeStream::connect(target, &pk) {
                    Ok(s) => s,
                    Err(e) => {
                        if matches!(e, NetError::Io(_) | NetError::Timeout) {
                            if let Ok(mut g) = inner.lock() {
                                g.record_dial_result(*target, false);
                            }
                        }
                        return Err(e);
                    }
                };
                let mut res = Ok(());
                for msg in msgs {
                    res = stream.write_msg(msg);
                    if res.is_err() {
                        break;
                    }
                }
                if let Ok(mut g) = inner.lock() {
                    g.record_dial_result(*target, res.is_ok());
                }
                res
            }
        }
    }

    pub(crate) fn relay_wire(&self, target: &SocketAddr, msg: &WireMessage) {
        self.relay_wires(target, vec![msg.clone()]);
    }

    pub(crate) fn relay_wires(&self, target: &SocketAddr, msgs: Vec<WireMessage>) {
        if msgs.is_empty() {
            return;
        }
        let is_consensus = msgs.iter().any(|msg| {
            matches!(
                msg,
                WireMessage::DagHeaderBroadcast(_) | WireMessage::CheckpointAttest(_)
            )
        });
        let is_onion = msgs
            .iter()
            .all(|msg| matches!(msg, WireMessage::OnionRelay(_)));
        match self {
            Self::Quic(q) => {
                for msg in &msgs {
                    q.send_wire_nonblocking(*target, msg);
                }
            }
            Self::Tcp {
                pinned_peers,
                inner,
                inflight_outbound,
                pex_inflight_outbound,
                onion_inflight_outbound,
                ..
            } => {
                let (pool, limit) = if is_onion {
                    (onion_inflight_outbound, MAX_ONION_INFLIGHT_OUTBOUND)
                } else {
                    let norm = canonical_sock_addr(*target);
                    let is_protected = pinned_peers
                        .lock()
                        .map(|m| m.contains_key(&norm))
                        .unwrap_or(false)
                        || inner
                            .lock()
                            .map(|g| g.configured_peers.contains(&norm))
                            .unwrap_or(false);
                    if is_protected {
                        let cap = if is_consensus {
                            MAX_TCP_INFLIGHT_OUTBOUND
                        } else {
                            MAX_TCP_INFLIGHT_OUTBOUND - CONSENSUS_RESERVED_OUTBOUND_SLOTS
                        };
                        (inflight_outbound, cap)
                    } else {
                        (pex_inflight_outbound, MAX_PEX_INFLIGHT_OUTBOUND)
                    }
                };
                let Some(slot_guard) = try_acquire_outbound_slot(pool, limit) else {
                    return;
                };
                let sender = self.clone();
                let addr = *target;
                let _ = std::thread::Builder::new()
                    .name(String::from("veylith-p2p-relay"))
                    .spawn(move || {
                        let _guard = slot_guard;
                        let _ = sender.send_wires(&addr, &msgs);
                    });
            }
            Self::ObfsBridge {
                bridge_keys,
                inner,
                inflight_outbound,
                pex_inflight_outbound,
                onion_inflight_outbound,
            } => {
                let (pool, limit) = if is_onion {
                    (onion_inflight_outbound, MAX_ONION_INFLIGHT_OUTBOUND)
                } else {
                    let norm = canonical_sock_addr(*target);
                    let is_protected = bridge_keys
                        .lock()
                        .map(|m| m.contains_key(&norm))
                        .unwrap_or(false)
                        || inner
                            .lock()
                            .map(|g| g.configured_peers.contains(&norm))
                            .unwrap_or(false);
                    if is_protected {
                        let cap = if is_consensus {
                            MAX_TCP_INFLIGHT_OUTBOUND
                        } else {
                            MAX_TCP_INFLIGHT_OUTBOUND - CONSENSUS_RESERVED_OUTBOUND_SLOTS
                        };
                        (inflight_outbound, cap)
                    } else {
                        (pex_inflight_outbound, MAX_PEX_INFLIGHT_OUTBOUND)
                    }
                };
                let Some(slot_guard) = try_acquire_outbound_slot(pool, limit) else {
                    return;
                };
                let sender = self.clone();
                let addr = *target;
                let _ = std::thread::Builder::new()
                    .name(String::from("veylith-p2p-relay"))
                    .spawn(move || {
                        let _guard = slot_guard;
                        let _ = sender.send_wires(&addr, &msgs);
                    });
            }
        }
    }

    pub(crate) fn broadcast_fluff(&self, peers: &[SocketAddr], tx: &VeyTx) {
        let msg = WireMessage::TxFluff(Box::new(tx.clone()));
        for peer in peers {
            self.relay_wire(peer, &msg);
        }
    }
}

/// Live encrypted P2P mesh node executing Dandelion++ Stem/Fluff propagation, PEX, Sphinx onion ingress, and header gossip over TCP, QUIC, or ObfsBridge.
pub struct P2pNode {
    local_addr: SocketAddr,
    transport: P2pTransport,
    onion_key: OnionKeypair,
    bridge_keys: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    tcp_pinned_peers: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    tcp_tofu_peers: Arc<Mutex<quic::TofuCache>>,
    sender: OutboundSender,
    quic: Option<Arc<quic::QuicTransport>>,
    inner: Arc<Mutex<NodeInner>>,
    pq_only_mode: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    accept_handle: Option<std::thread::JoinHandle<()>>,
    embargo_handle: Option<std::thread::JoinHandle<()>>,
}

impl P2pNode {
    /// Spawns a live TCP P2P listener on `bind_addr` with the given Dandelion++ configuration.
    pub fn spawn(
        bind_addr: &str,
        seed: u64,
        epoch: u64,
        config: DandelionConfig,
        peers: Vec<SocketAddr>,
    ) -> Result<Self, NetError> {
        Self::spawn_with_transport(bind_addr, P2pTransport::Tcp, seed, epoch, config, peers)
    }

    /// Spawns a live P2P listener over `P2pTransport::Tcp`, `P2pTransport::Quic`, or `P2pTransport::ObfsBridge`.
    pub fn spawn_with_transport(
        bind_addr: &str,
        transport: P2pTransport,
        seed: u64,
        epoch: u64,
        config: DandelionConfig,
        peers: Vec<SocketAddr>,
    ) -> Result<Self, NetError> {
        let onion_key = OnionKeypair::from_seed(seed ^ 0x4F4E_494F_4E5F_4B45);
        Self::spawn_with_onion_key(bind_addr, transport, seed, epoch, config, peers, onion_key)
    }

    /// Spawns a live P2P listener using an explicit caller-provided `onion_key` (CSPRNG recommended in production).
    pub fn spawn_with_onion_key(
        bind_addr: &str,
        transport: P2pTransport,
        seed: u64,
        epoch: u64,
        config: DandelionConfig,
        peers: Vec<SocketAddr>,
        onion_key: OnionKeypair,
    ) -> Result<Self, NetError> {
        let bridge_keys = Arc::new(Mutex::new(HashMap::new()));
        let tcp_pinned_peers = Arc::new(Mutex::new(HashMap::new()));
        let tcp_tofu_peers = Arc::new(Mutex::new(quic::TofuCache::default()));
        let obfs_replay = ObfsReplayFilter::default();
        let initial_peers = filter_peer_addrs(&peers, None, true, MAX_KNOWN_PEERS)
            .into_iter()
            .map(canonical_sock_addr)
            .collect::<Vec<_>>();
        let configured_peers: HashSet<SocketAddr> = initial_peers.iter().copied().collect();
        let inner = Arc::new(Mutex::new(NodeInner {
            epoch,
            local_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            start: Instant::now(),
            configured_peers,
            peers: initial_peers,
            pex_failures: HashMap::new(),
            pex_cooldown: HashMap::new(),
            pex_last_from: HashMap::new(),
            peer_msg_rate: HashMap::new(),
            consensus_peer_rate: HashMap::new(),
            consensus_author_rate: HashMap::new(),
            committee_keys: HashSet::new(),
            bridge_keys: Arc::clone(&bridge_keys),
            router: DandelionRouter::new(seed, config),
            gate: PreVerifyGate::default(),
            peer_table: PeerTable::default(),
            onion_key: onion_key.clone(),
            onion_tag_order: VecDeque::new(),
            onion_tags: HashSet::new(),
            received_tx_base: 0,
            received_txs: VecDeque::new(),
            stem_hops_seen: 0,
            fluff_order: VecDeque::new(),
            fluffed_digests: HashSet::new(),
            received_header_base: 0,
            received_headers: VecDeque::new(),
            received_manifest_base: 0,
            received_manifests: VecDeque::new(),
            received_attestation_base: 0,
            received_attestations: VecDeque::new(),
            sync_responder: None,
            sync_req_last_from: HashMap::new(),
            pq_notes_responder: None,
            pq_notes_req_last_from: HashMap::new(),
            pq_only_mode: Arc::new(AtomicBool::new(false)),
        }));
        let pq_only_mode = inner
            .lock()
            .map(|g| Arc::clone(&g.pq_only_mode))
            .unwrap_or_else(|_| Arc::new(AtomicBool::new(false)));
        let shutdown = Arc::new(AtomicBool::new(false));

        let inflight_outbound = Arc::new(AtomicUsize::new(0));
        let pex_inflight_outbound = Arc::new(AtomicUsize::new(0));
        let onion_inflight_outbound = Arc::new(AtomicUsize::new(0));
        let (local_addr, sender, quic, accept_handle) = match transport {
            P2pTransport::Tcp => {
                let sender = OutboundSender::Tcp {
                    identity: Arc::new(onion_key.clone()),
                    pinned_peers: Arc::clone(&tcp_pinned_peers),
                    tofu_peers: Arc::clone(&tcp_tofu_peers),
                    inner: Arc::clone(&inner),
                    conn_pool: Arc::new(Mutex::new(HashMap::new())),
                    inflight_outbound: Arc::clone(&inflight_outbound),
                    pex_inflight_outbound: Arc::clone(&pex_inflight_outbound),
                    onion_inflight_outbound: Arc::clone(&onion_inflight_outbound),
                };
                let (local_addr, handle) = spawn_tcp_accept_loop(
                    bind_addr,
                    Arc::clone(&inner),
                    Arc::clone(&shutdown),
                    None,
                    ObfsReplayFilter::default(),
                    sender.clone(),
                )?;
                (local_addr, sender, None, Some(handle))
            }
            P2pTransport::ObfsBridge => {
                let sender = OutboundSender::ObfsBridge {
                    bridge_keys: Arc::clone(&bridge_keys),
                    inner: Arc::clone(&inner),
                    inflight_outbound: Arc::clone(&inflight_outbound),
                    pex_inflight_outbound: Arc::clone(&pex_inflight_outbound),
                    onion_inflight_outbound: Arc::clone(&onion_inflight_outbound),
                };
                let (local_addr, handle) = spawn_tcp_accept_loop(
                    bind_addr,
                    Arc::clone(&inner),
                    Arc::clone(&shutdown),
                    Some(onion_key.clone()),
                    obfs_replay,
                    sender.clone(),
                )?;
                (local_addr, sender, None, Some(handle))
            }
            P2pTransport::Quic => {
                let (qt, local_addr) = quic::QuicTransport::spawn(
                    bind_addr,
                    Arc::clone(&inner),
                    Arc::clone(&shutdown),
                )?;
                if let Ok(mut g) = inner.lock() {
                    g.local_addr = local_addr;
                }
                let sender = OutboundSender::Quic(Arc::clone(&qt));
                (local_addr, sender, Some(qt), None)
            }
        };

        if let Ok(mut g) = inner.lock() {
            g.peers.retain(|p| *p != local_addr);
            g.configured_peers.remove(&local_addr);
        }

        let embargo_inner = Arc::clone(&inner);
        let embargo_shutdown = Arc::clone(&shutdown);
        let embargo_sender = sender.clone();
        let embargo_spawn = std::thread::Builder::new()
            .name(String::from("veylith-p2p-embargo"))
            .spawn(move || {
                let mut last_pex = Instant::now();
                while !embargo_shutdown.load(Ordering::Acquire) {
                    let do_pex = last_pex.elapsed() >= PEX_ANNOUNCE_INTERVAL;
                    let (to_fluff, pex_job) = {
                        if let Ok(mut guard) = embargo_inner.lock() {
                            let now_ms = guard.elapsed_ms();
                            let expired = guard.router.expired_embargoes(now_ms);
                            let peers = guard.non_banned_peers();
                            let mut out = Vec::with_capacity(expired.len());
                            for (digest, tx) in expired {
                                if guard.record_fluffed(digest) {
                                    out.push((tx, peers.clone()));
                                }
                            }
                            let pex = if do_pex && !peers.is_empty() {
                                Some((peers, guard.build_pex_payload()))
                            } else {
                                None
                            };
                            (out, pex)
                        } else {
                            (Vec::new(), None)
                        }
                    };
                    for (tx, peers) in to_fluff {
                        embargo_sender.broadcast_fluff(&peers, &tx);
                    }
                    if let Some((peers, payload)) = pex_job {
                        last_pex = Instant::now();
                        let msg = WireMessage::PeerExchange(payload);
                        for peer in peers {
                            embargo_sender.relay_wire(&peer, &msg);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });
        let embargo_handle = match embargo_spawn {
            Ok(h) => h,
            Err(err) => {
                shutdown.store(true, Ordering::Release);
                if let Some(q) = quic {
                    q.shutdown();
                }
                if let Some(h) = accept_handle {
                    let _ = h.join();
                }
                return Err(NetError::Io(format!(
                    "failed spawning P2P embargo thread: {err}"
                )));
            }
        };

        Ok(Self {
            local_addr,
            transport,
            onion_key,
            bridge_keys,
            tcp_pinned_peers,
            tcp_tofu_peers,
            sender,
            quic,
            inner,
            pq_only_mode,
            shutdown,
            accept_handle,
            embargo_handle: Some(embargo_handle),
        })
    }

    /// Returns the socket address this node is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the active wire transport (`Tcp`, `Quic`, or `ObfsBridge`).
    pub fn transport(&self) -> P2pTransport {
        self.transport
    }

    /// Returns this node's 32-byte static Ristretto255 Sphinx onion / obfuscated-bridge public key.
    pub fn onion_pubkey(&self) -> [u8; 32] {
        self.onion_key.public()
    }

    /// Returns this node's 32-byte post-quantum v4 TCP peer pin (`BLAKE3(static_pk || mldsa_pk_commitment)`).
    pub fn tcp_peer_pin(&self) -> [u8; 32] {
        self.onion_key.peer_v4_pin()
    }

    /// Returns a cloned handle to this node's Sphinx onion / bridge keypair for local HTTP onion ingress peeling.
    pub fn onion_keypair(&self) -> OnionKeypair {
        self.onion_key.clone()
    }

    /// Registers an authenticated static bridge public key for outbound `ObfsBridge` connections to `addr`.
    pub fn add_bridge_peer(&self, addr: SocketAddr, bridge_pk: [u8; 32]) -> Result<(), NetError> {
        if !is_valid_non_identity_point(&bridge_pk) {
            return Err(NetError::InvalidHeader(String::from(
                "invalid bridge peer public key",
            )));
        }
        let mut guard = self
            .bridge_keys
            .lock()
            .map_err(|_| NetError::Io(String::from("bridge key registry poisoned")))?;
        guard.insert(canonical_sock_addr(addr), bridge_pk);
        Ok(())
    }

    /// Dispatches a pre-built Sphinx `OnionPacket` to the designated first-hop relay node.
    pub fn send_onion_packet(
        &self,
        first_hop: &SocketAddr,
        packet: OnionPacket,
    ) -> Result<(), NetError> {
        if self.is_banned(first_hop) {
            return Err(NetError::PeerBanned(*first_hop));
        }
        self.sender
            .send_wire(first_hop, &WireMessage::OnionRelay(Box::new(packet)))
    }

    /// Returns `true` if `addr` is an explicitly configured/pinned/bridge relay peer and not banned.
    pub fn is_known_relay_peer(&self, addr: &SocketAddr) -> bool {
        is_known_relay_peer_with(
            &self.inner,
            &self.bridge_keys,
            Some(&self.tcp_pinned_peers),
            self.quic.as_ref(),
            addr,
        )
    }

    /// Pins an expected 32-byte post-quantum v4 peer identity pin (`tcp_peer_pin`) for TCP P2P peer `peer`.
    pub fn pin_tcp_peer(&self, peer: SocketAddr, peer_pin: [u8; 32]) -> Result<(), NetError> {
        if peer_pin == [0u8; 32] {
            return Err(NetError::InvalidHandshake);
        }
        let norm = canonical_sock_addr(peer);
        let mut pins = self
            .tcp_pinned_peers
            .lock()
            .map_err(|_| NetError::Io(String::from("TCP peer pin table poisoned")))?;
        pins.insert(norm, peer_pin);
        if let Ok(mut tofu) = self.tcp_tofu_peers.lock() {
            tofu.remove(&norm);
        }
        self.sender.evict_pooled_peer(&norm);
        Ok(())
    }

    /// Returns `true` if `peer` has an explicit static public key pin for TCP P2P transport.
    pub fn is_pinned_tcp_peer(&self, peer: &SocketAddr) -> bool {
        let norm = canonical_sock_addr(*peer);
        self.tcp_pinned_peers
            .lock()
            .map(|pins| pins.contains_key(&norm))
            .unwrap_or(false)
    }

    /// Returns the local QUIC mTLS identity fingerprint (`[u8; 32]`) when running `P2pTransport::Quic`.
    pub fn local_quic_peer_id(&self) -> Option<[u8; 32]> {
        self.quic.as_ref().map(|q| q.local_peer_id())
    }

    /// Pins an expected 32-byte mTLS certificate fingerprint for QUIC peer `peer`.
    pub fn pin_quic_peer(&self, peer: SocketAddr, peer_id: [u8; 32]) {
        if let Some(q) = &self.quic {
            q.pin_peer(peer, peer_id);
        }
    }

    /// Updates the epoch counter used by Dandelion++ stem relay rotation.
    pub fn set_epoch(&self, epoch: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.epoch = epoch;
        }
    }

    /// Configures the active committee validator burn-commitment allowlist enforced at P2P ingress
    /// for `DagHeaderBroadcast` and `CheckpointAttest` messages.
    pub fn set_committee_keys(&self, keys: HashSet<[u8; 32]>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.committee_keys = keys;
        }
    }

    /// Adds discovered (non-configured) peers subject to PEX filtering and capacity bounds.
    pub fn add_discovered_peers(&self, peers: Vec<SocketAddr>) -> usize {
        self.inner
            .lock()
            .map(|mut guard| guard.add_discovered_peers(peers))
            .unwrap_or(0)
    }

    /// Records a Sphinx onion replay tag in the node's shared P2P replay filter; returns `false` on replay.
    pub fn record_onion_replay_tag(&self, tag: [u8; 32]) -> bool {
        self.inner
            .lock()
            .map(|mut guard| guard.record_onion_tag(tag))
            .unwrap_or(false)
    }

    /// Updates the peer list after all mesh nodes have bound ephemeral ports.
    pub fn set_peers(&self, peers: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.inner.lock() {
            let local = canonical_sock_addr(guard.local_addr);
            let mut filtered = Vec::new();
            for p in filter_peer_addrs(&peers, None, true, MAX_KNOWN_PEERS) {
                let norm = canonical_sock_addr(p);
                if norm != local && !filtered.contains(&norm) {
                    filtered.push(norm);
                }
            }
            guard.configured_peers = filtered.iter().copied().collect();
            guard.peers = filtered.clone();
            drop(guard);
            self.sender.retain_pooled_peers(&filtered);
        }
    }

    /// Returns a snapshot of currently known non-banned peers.
    pub fn known_peers(&self) -> Vec<SocketAddr> {
        self.inner
            .lock()
            .map(|g| g.non_banned_peers())
            .unwrap_or_default()
    }

    /// Broadcasts this node's listening address and known non-banned peers via `PeerExchange`.
    pub fn announce_peers(&self) {
        let (peers, payload) = {
            let Ok(guard) = self.inner.lock() else {
                return;
            };
            (guard.non_banned_peers(), guard.build_pex_payload())
        };
        if peers.is_empty() {
            return;
        }
        let msg = WireMessage::PeerExchange(payload);
        for peer in peers {
            self.sender.relay_wire(&peer, &msg);
        }
    }

    /// Pre-verifies and broadcasts a locally produced `DagHeader` to peers.
    pub fn broadcast_header(&self, header: DagHeader) -> Result<[u8; 32], NetError> {
        let digest = PreVerifyGate::preverify_header(&header)?;
        let peers = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NetError::Io(String::from("node state poisoned")))?;
            if !guard.gate.record_seen(digest) {
                return Ok(digest);
            }
            guard.push_header(header.clone());
            guard.non_banned_peers()
        };
        let msg = WireMessage::DagHeaderBroadcast(Box::new(header));
        for peer in peers {
            self.sender.relay_wire(&peer, &msg);
        }
        Ok(digest)
    }

    fn send_messages_to_known_peers<I>(&self, msgs: I)
    where
        I: IntoIterator<Item = WireMessage>,
    {
        let peers = self.known_peers();
        if peers.is_empty() {
            return;
        }
        let batch: Vec<WireMessage> = msgs.into_iter().collect();
        if batch.is_empty() {
            return;
        }
        for peer in &peers {
            self.sender.relay_wires(peer, batch.clone());
        }
    }

    /// Rebroadcasts local headers to currently connected non-banned peers without deduplicating locally.
    pub fn rebroadcast_headers(&self, headers: &[DagHeader]) {
        if headers.is_empty() {
            return;
        }
        self.send_messages_to_known_peers(
            headers
                .iter()
                .map(|hdr| WireMessage::DagHeaderBroadcast(Box::new(hdr.clone()))),
        );
    }

    /// Rebroadcasts local batch manifests to currently connected non-banned peers without deduplicating locally.
    pub fn rebroadcast_manifests(&self, manifests: &[BatchManifestEntry]) {
        if manifests.is_empty() {
            return;
        }
        self.send_messages_to_known_peers(manifests.iter().filter_map(
            |(batch_root, tx_digests)| {
                if tx_digests.is_empty()
                    || tx_digests.len() > MAX_BATCH_TX_DIGESTS
                    || compute_batch_root(tx_digests) != *batch_root
                {
                    return None;
                }
                Some(WireMessage::BatchManifest {
                    batch_root: *batch_root,
                    tx_digests: tx_digests.clone(),
                })
            },
        ));
    }

    /// Rebroadcasts pending transactions to currently connected non-banned peers without deduplicating locally.
    pub fn rebroadcast_txs(&self, txs: &[VeyTx]) {
        if txs.is_empty() {
            return;
        }
        self.send_messages_to_known_peers(
            txs.iter()
                .map(|tx| WireMessage::TxFluff(Box::new(tx.clone()))),
        );
    }

    /// Submits a locally originated transaction; always enters Dandelion++ Stem phase first.
    pub fn submit_local_tx(&self, tx: VeyTx) -> Result<[u8; 32], NetError> {
        let digest = PreVerifyGate::preverify_tx(&tx)?;
        dispatch_origin_tx(digest, tx, &self.inner, &self.sender, false)?;
        Ok(digest)
    }

    /// Returns a snapshot of unique validated transactions received by this node.
    pub fn received_txs(&self) -> Vec<VeyTx> {
        self.inner
            .lock()
            .map(|g| g.received_txs.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns unique validated transactions received starting at cursor `offset`.
    pub fn received_txs_since(&self, offset: usize) -> Vec<VeyTx> {
        self.received_txs_since_with_cursor(offset).0
    }

    /// Returns unique validated transactions from `offset`, the updated cursor, and whether
    /// earlier ring-buffered items were evicted before `offset`.
    pub fn received_txs_since_with_cursor(&self, offset: usize) -> (Vec<VeyTx>, usize, bool) {
        self.inner
            .lock()
            .map(|g| Self::slice_queue_with_cursor(&g.received_txs, g.received_tx_base, offset))
            .unwrap_or_else(|_| (Vec::new(), offset, false))
    }

    /// Returns unique validated DAG headers received starting at cursor `offset`.
    pub fn received_headers_since(&self, offset: usize) -> Vec<DagHeader> {
        self.received_headers_since_with_cursor(offset).0
    }

    /// Returns unique validated DAG headers from `offset`, the updated cursor, and whether
    /// earlier ring-buffered headers were evicted before `offset`.
    pub fn received_headers_since_with_cursor(
        &self,
        offset: usize,
    ) -> (Vec<DagHeader>, usize, bool) {
        self.inner
            .lock()
            .map(|g| {
                Self::slice_queue_with_cursor(&g.received_headers, g.received_header_base, offset)
            })
            .unwrap_or_else(|_| (Vec::new(), offset, false))
    }

    /// Pre-verifies and broadcasts a batch manifest `(batch_root, tx_digests)` to peers.
    pub fn broadcast_manifest(
        &self,
        batch_root: [u8; 32],
        tx_digests: Vec<[u8; 32]>,
    ) -> Result<(), NetError> {
        if tx_digests.is_empty() || tx_digests.len() > MAX_BATCH_TX_DIGESTS {
            return Err(NetError::Serialization(format!(
                "BatchManifest digest count {} out of range 1..={MAX_BATCH_TX_DIGESTS}",
                tx_digests.len()
            )));
        }
        if compute_batch_root(&tx_digests) != batch_root {
            return Err(NetError::Serialization(String::from(
                "BatchManifest batch_root mismatch",
            )));
        }
        let seen_key = manifest_seen_key(batch_root);
        let peers = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NetError::Io(String::from("node state poisoned")))?;
            if !guard.gate.record_seen(seen_key) {
                return Ok(());
            }
            guard.push_manifest(batch_root, tx_digests.clone());
            guard.non_banned_peers()
        };
        let msg = WireMessage::BatchManifest {
            batch_root,
            tx_digests,
        };
        for peer in peers {
            self.sender.relay_wire(&peer, &msg);
        }
        Ok(())
    }

    /// Returns unique validated batch manifests from `offset`, the updated cursor, and whether
    /// earlier ring-buffered manifests were evicted before `offset`.
    pub fn received_manifests_since_with_cursor(
        &self,
        offset: usize,
    ) -> (Vec<BatchManifestEntry>, usize, bool) {
        self.inner
            .lock()
            .map(|g| {
                Self::slice_queue_with_cursor(
                    &g.received_manifests,
                    g.received_manifest_base,
                    offset,
                )
            })
            .unwrap_or_else(|_| (Vec::new(), offset, false))
    }

    /// Pre-verifies and broadcasts a locally signed `P2pCheckpointAttestation` to peers.
    pub fn broadcast_checkpoint_attestation(
        &self,
        att: P2pCheckpointAttestation,
    ) -> Result<[u8; 32], NetError> {
        let key = PreVerifyGate::preverify_checkpoint_attestation(&att)?;
        let peers = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| NetError::Io(String::from("node state poisoned")))?;
            if !guard.gate.record_seen(key) {
                return Ok(key);
            }
            guard.push_attestation(att.clone());
            guard.non_banned_peers()
        };
        let msg = WireMessage::CheckpointAttest(att);
        for peer in peers {
            self.sender.relay_wire(&peer, &msg);
        }
        Ok(key)
    }

    /// Permanently enables irreversible `pq_only_mode` on this P2P node, rejecting classical v1
    /// transactions, v1 DAG headers, v1 classical onions, and classical Schnorr checkpoint
    /// attestations at frame decode (byte 0/1) and dispatch.
    pub fn enable_pq_only_mode(&self) {
        self.pq_only_mode.store(true, Ordering::Release);
    }

    /// Returns whether `pq_only_mode` is active on this P2P node.
    pub fn is_pq_only_mode(&self) -> bool {
        self.pq_only_mode.load(Ordering::Acquire)
    }

    /// Rebroadcasts locally signed checkpoint attestations to currently connected non-banned peers.
    pub fn rebroadcast_checkpoint_attestations(&self, atts: &[P2pCheckpointAttestation]) {
        if atts.is_empty() {
            return;
        }
        self.send_messages_to_known_peers(atts.iter().cloned().map(WireMessage::CheckpointAttest));
    }

    /// Rebroadcasts manifests, transactions, headers, and checkpoint attestations in a single
    /// batched connection per peer to avoid redundant hybrid PQ handshakes.
    pub fn rebroadcast_consensus_bundle(
        &self,
        manifests: &[BatchManifestEntry],
        txs: &[VeyTx],
        headers: &[DagHeader],
        atts: &[P2pCheckpointAttestation],
    ) {
        let mut batch = Vec::with_capacity(
            manifests
                .len()
                .saturating_add(txs.len())
                .saturating_add(headers.len())
                .saturating_add(atts.len()),
        );
        // Send checkpoint attestations first so fresh quorum signatures are never dropped behind
        // large already-seen catch-up header/manifest batches on the peer's noop-frame budget.
        for att in atts {
            batch.push(WireMessage::CheckpointAttest(att.clone()));
        }
        for (batch_root, tx_digests) in manifests {
            if !tx_digests.is_empty()
                && tx_digests.len() <= MAX_BATCH_TX_DIGESTS
                && compute_batch_root(tx_digests) == *batch_root
            {
                batch.push(WireMessage::BatchManifest {
                    batch_root: *batch_root,
                    tx_digests: tx_digests.clone(),
                });
            }
        }
        for tx in txs {
            batch.push(WireMessage::TxFluff(Box::new(tx.clone())));
        }
        for hdr in headers {
            batch.push(WireMessage::DagHeaderBroadcast(Box::new(hdr.clone())));
        }
        if !batch.is_empty() {
            self.send_messages_to_known_peers(batch);
        }
    }

    /// Pre-verifies, records locally, and broadcasts newly produced manifests, headers, and
    /// checkpoint attestations in one batched connection per peer.
    pub fn broadcast_consensus_batch(
        &self,
        manifests: Vec<BatchManifestEntry>,
        headers: Vec<DagHeader>,
        atts: Vec<P2pCheckpointAttestation>,
    ) {
        let mut valid_manifests = Vec::new();
        for (batch_root, tx_digests) in manifests {
            if !tx_digests.is_empty()
                && tx_digests.len() <= MAX_BATCH_TX_DIGESTS
                && compute_batch_root(&tx_digests) == batch_root
            {
                valid_manifests.push((manifest_seen_key(batch_root), batch_root, tx_digests));
            }
        }
        let mut valid_headers = Vec::new();
        for hdr in headers {
            if let Ok(digest) = PreVerifyGate::preverify_header(&hdr) {
                valid_headers.push((digest, hdr));
            }
        }
        let mut valid_atts = Vec::new();
        for att in atts {
            if let Ok(key) = PreVerifyGate::preverify_checkpoint_attestation(&att) {
                valid_atts.push((key, att));
            }
        }
        if valid_manifests.is_empty() && valid_headers.is_empty() && valid_atts.is_empty() {
            return;
        }
        let (peers, batch) = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            let mut msgs = Vec::with_capacity(
                valid_manifests
                    .len()
                    .saturating_add(valid_headers.len())
                    .saturating_add(valid_atts.len()),
            );
            for (seen_key, batch_root, tx_digests) in valid_manifests {
                if guard.gate.record_seen(seen_key) {
                    guard.push_manifest(batch_root, tx_digests.clone());
                    msgs.push(WireMessage::BatchManifest {
                        batch_root,
                        tx_digests,
                    });
                }
            }
            for (digest, hdr) in valid_headers {
                if guard.gate.record_seen(digest) {
                    guard.push_header(hdr.clone());
                    msgs.push(WireMessage::DagHeaderBroadcast(Box::new(hdr)));
                }
            }
            for (key, att) in valid_atts {
                if guard.gate.record_seen(key) {
                    guard.push_attestation(att.clone());
                    msgs.push(WireMessage::CheckpointAttest(att));
                }
            }
            (guard.non_banned_peers(), msgs)
        };
        if peers.is_empty() || batch.is_empty() {
            return;
        }
        for peer in &peers {
            self.sender.relay_wires(peer, batch.clone());
        }
    }

    /// Registers a bounded callback invoked to answer inbound `WireMessage::SyncRequest` polls.
    pub fn set_sync_responder(&self, responder: SyncResponder) {
        if let Ok(mut g) = self.inner.lock() {
            g.sync_responder = Some(responder);
        }
    }

    /// Registers a bounded callback invoked to answer inbound `WireMessage::PqNotesRequest` polls.
    pub fn set_pq_notes_responder(&self, responder: PqNotesResponder) {
        if let Ok(mut g) = self.inner.lock() {
            g.pq_notes_responder = Some(responder);
        }
    }

    /// Pulls missing consensus delta frames or a compact checkpoint bundle from `peer` over an
    /// outbound mutually-authenticated TCP connection (works through NAT without port forwarding).
    pub fn pull_sync_from_peer(
        &self,
        peer: SocketAddr,
        epoch: u64,
        from_round: u64,
    ) -> Result<PullSyncOutcome, NetError> {
        let OutboundSender::Tcp {
            identity,
            pinned_peers,
            tofu_peers,
            inner,
            ..
        } = &self.sender
        else {
            return Ok(PullSyncOutcome::default());
        };
        let norm = canonical_sock_addr(peer);
        let expected_pin = pinned_peers
            .lock()
            .ok()
            .and_then(|map| map.get(&norm).copied());
        let mut conn =
            match EncryptedPeerStream::connect_authenticated(&peer, identity, expected_pin) {
                Ok(s) => s,
                Err(NetError::InvalidHandshake) => {
                    penalize_identity_mismatch(inner, pinned_peers, peer);
                    if let Ok(mut g) = inner.lock() {
                        g.record_dial_result(peer, false);
                    }
                    return Err(NetError::InvalidHandshake);
                }
                Err(e) => {
                    if matches!(e, NetError::Io(_) | NetError::Timeout) {
                        if let Ok(mut g) = inner.lock() {
                            g.record_dial_result(peer, false);
                        }
                    }
                    return Err(e);
                }
            };
        if let Err(err) = quic::check_peer_identity_against_pins(
            peer,
            conn.peer_v4_pin(),
            pinned_peers,
            tofu_peers,
            true,
        ) {
            penalize_identity_mismatch(inner, pinned_peers, peer);
            if let Ok(mut g) = inner.lock() {
                g.record_dial_result(peer, false);
            }
            return Err(err);
        }
        conn.write_msg(&WireMessage::SyncRequest { epoch, from_round })?;

        let pq_only = self.pq_only_mode.load(Ordering::Acquire);
        let deadline = Instant::now() + PULL_SYNC_DEADLINE;
        let mut out = PullSyncOutcome::default();
        let mut frames_read = 0usize;
        while frames_read <= MAX_SYNC_RESPONSE_FRAMES && Instant::now() < deadline {
            match conn.read_msg_with_policy(pq_only) {
                Ok(WireMessage::SyncEnd) => break,
                Ok(WireMessage::CheckpointBundle(bytes)) => {
                    frames_read += 1;
                    if out.checkpoint_bundle.is_none() {
                        out.checkpoint_bundle = Some(bytes);
                    }
                }
                Ok(WireMessage::BatchManifest {
                    batch_root,
                    tx_digests,
                }) => {
                    frames_read += 1;
                    if !tx_digests.is_empty()
                        && tx_digests.len() <= MAX_BATCH_TX_DIGESTS
                        && compute_batch_root(&tx_digests) == batch_root
                    {
                        out.manifests.push((batch_root, tx_digests));
                    }
                }
                Ok(WireMessage::TxFluff(tx)) | Ok(WireMessage::TxStem(tx)) => {
                    frames_read += 1;
                    if (!pq_only || tx.tx_suite_version() >= veylith_ledger::TX_CRYPTO_SUITE_V2_PQ)
                        && PreVerifyGate::preverify_tx(&tx).is_ok()
                    {
                        out.txs.push(*tx);
                    }
                }
                Ok(WireMessage::DagHeaderBroadcast(hdr)) => {
                    frames_read += 1;
                    if (!pq_only
                        || hdr.crypto_suite >= veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA)
                        && PreVerifyGate::preverify_header(&hdr).is_ok()
                    {
                        out.headers.push(*hdr);
                    }
                }
                Ok(WireMessage::CheckpointAttest(att)) => {
                    frames_read += 1;
                    if (!pq_only || att.pq_sig.is_some())
                        && PreVerifyGate::preverify_checkpoint_attestation(&att).is_ok()
                    {
                        out.attestations.push(att);
                    }
                }
                Ok(
                    WireMessage::PeerExchange(_)
                    | WireMessage::OnionRelay(_)
                    | WireMessage::SyncRequest { .. }
                    | WireMessage::PqNotesRequest { .. }
                    | WireMessage::PqNotesPage { .. },
                ) => {
                    frames_read += 1;
                }
                Err(NetError::Timeout) => continue,
                Err(NetError::Io(_)) => break,
                Err(e) => return Err(e),
            }
        }
        if let Ok(mut g) = inner.lock() {
            g.record_dial_result(peer, true);
        }
        Ok(out)
    }

    /// Pulls contiguous committed PQ notes in `start_leaf..target_count` from `peer` over a single
    /// mutually-authenticated TCP connection for hydrating a verified detached checkpoint.
    pub fn pull_pq_notes_range(
        &self,
        peer: SocketAddr,
        start_leaf: u64,
        target_count: usize,
    ) -> Result<Vec<IndexedPqOutput>, NetError> {
        let start_usize = usize::try_from(start_leaf)
            .map_err(|_| NetError::Serialization(String::from("start_leaf overflow")))?;
        if start_usize >= target_count {
            return Ok(Vec::new());
        }
        let needed = target_count - start_usize;
        let max_notes = MAX_PQ_NOTES_PULL_PAGES.saturating_mul(MAX_P2P_PQ_NOTES_PAGE);
        if needed > max_notes {
            return Err(NetError::Serialization(format!(
                "requested PQ note span {needed} exceeds pull cap {max_notes}"
            )));
        }
        let OutboundSender::Tcp {
            identity,
            pinned_peers,
            tofu_peers,
            inner,
            ..
        } = &self.sender
        else {
            return Err(NetError::Serialization(String::from(
                "PQ note range pull requires TCP P2P transport",
            )));
        };
        let norm = canonical_sock_addr(peer);
        let expected_pin = pinned_peers
            .lock()
            .ok()
            .and_then(|map| map.get(&norm).copied());
        let mut conn =
            match EncryptedPeerStream::connect_authenticated(&peer, identity, expected_pin) {
                Ok(s) => s,
                Err(NetError::InvalidHandshake) => {
                    penalize_identity_mismatch(inner, pinned_peers, peer);
                    return Err(NetError::InvalidHandshake);
                }
                Err(e) => return Err(e),
            };
        if let Err(err) = quic::check_peer_identity_against_pins(
            peer,
            conn.peer_v4_pin(),
            pinned_peers,
            tofu_peers,
            true,
        ) {
            penalize_identity_mismatch(inner, pinned_peers, peer);
            return Err(err);
        }

        let pq_only = self.pq_only_mode.load(Ordering::Acquire);
        let deadline = Instant::now() + PULL_PQ_NOTES_DEADLINE;
        let mut collected = Vec::with_capacity(needed);
        let mut cursor = start_leaf;
        let mut pages = 0usize;
        while usize::try_from(cursor).is_ok_and(|c| c < target_count)
            && pages < MAX_PQ_NOTES_PULL_PAGES
        {
            if Instant::now() >= deadline {
                return Err(NetError::Timeout);
            }
            let remaining = target_count - (cursor as usize);
            let limit = remaining.min(MAX_P2P_PQ_NOTES_PAGE) as u32;
            conn.write_msg(&WireMessage::PqNotesRequest {
                from_leaf: cursor,
                limit,
            })?;
            let page = loop {
                if Instant::now() >= deadline {
                    return Err(NetError::Timeout);
                }
                match conn.read_msg_with_policy(pq_only) {
                    Ok(WireMessage::PqNotesPage {
                        from_leaf,
                        total_outputs,
                        outputs,
                    }) => break (from_leaf, total_outputs, outputs),
                    Err(NetError::Timeout) => continue,
                    Err(e) => return Err(e),
                    Ok(_) => {
                        return Err(NetError::Serialization(String::from(
                            "unexpected wire message while awaiting PqNotesPage",
                        )));
                    }
                }
            };
            let (resp_from, total_outputs, outputs) = page;
            if resp_from != cursor
                || u128::from(total_outputs) < (target_count as u128)
                || outputs.is_empty()
                || outputs.len() > remaining
            {
                return Err(NetError::Serialization(String::from(
                    "peer returned incomplete or misaligned PqNotesPage",
                )));
            }
            cursor = cursor.saturating_add(outputs.len() as u64);
            collected.extend(outputs);
            pages += 1;
        }
        if collected.len() != needed {
            return Err(NetError::Serialization(String::from(
                "incomplete PQ notes range fetch",
            )));
        }
        Ok(collected)
    }

    /// Pulls missing state from the next non-banned peer in round-robin order.
    pub fn pull_sync_from_any_peer(
        &self,
        epoch: u64,
        from_round: u64,
        cursor: &mut usize,
    ) -> Option<(SocketAddr, Result<PullSyncOutcome, NetError>)> {
        let peers = self
            .inner
            .lock()
            .map(|g| g.non_banned_peers())
            .unwrap_or_default();
        if peers.is_empty() {
            return None;
        }
        let idx = *cursor % peers.len();
        *cursor = cursor.wrapping_add(1);
        let peer = peers[idx];
        Some((peer, self.pull_sync_from_peer(peer, epoch, from_round)))
    }

    /// Returns unique validated checkpoint attestations from `offset`, the updated cursor, and
    /// whether earlier ring-buffered attestations were evicted before `offset`.
    pub fn received_checkpoint_attestations_since_with_cursor(
        &self,
        offset: usize,
    ) -> (Vec<P2pCheckpointAttestation>, usize, bool) {
        self.inner
            .lock()
            .map(|g| {
                Self::slice_queue_with_cursor(
                    &g.received_attestations,
                    g.received_attestation_base,
                    offset,
                )
            })
            .unwrap_or_else(|_| (Vec::new(), offset, false))
    }

    fn slice_queue_with_cursor<T: Clone>(
        queue: &VecDeque<T>,
        base: usize,
        offset: usize,
    ) -> (Vec<T>, usize, bool) {
        let next_cursor = base.saturating_add(queue.len());
        let dropped_gap = offset < base;
        let rel = offset.saturating_sub(base);
        let items = queue.iter().skip(rel).cloned().collect();
        (items, next_cursor, dropped_gap)
    }

    /// Returns the number of configured peer addresses.
    pub fn peer_count(&self) -> usize {
        self.inner.lock().map(|g| g.peers.len()).unwrap_or(0)
    }

    /// Returns how many `TxStem` hops this node observed.
    pub fn stem_hops_seen(&self) -> usize {
        self.inner.lock().map(|g| g.stem_hops_seen).unwrap_or(0)
    }

    /// Returns the reputation score for `peer`.
    pub fn peer_score(&self, peer: &SocketAddr) -> i32 {
        self.inner
            .lock()
            .map(|g| g.peer_table.score(peer))
            .unwrap_or(0)
    }

    /// Returns true if `peer` is currently auto-banned.
    pub fn is_banned(&self, peer: &SocketAddr) -> bool {
        self.inner
            .lock()
            .map(|g| g.peer_table.is_banned(peer))
            .unwrap_or(false)
    }

    /// Stops listener, QUIC transport (if any), and background threads.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.sender.clear_pool();
        if let Some(q) = self.quic.take() {
            q.shutdown();
        }
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.embargo_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn penalize_peer(inner: &Mutex<NodeInner>, peer_addr: SocketAddr, delta: i32) {
    if let Ok(mut guard) = inner.lock() {
        guard.peer_table.adjust(peer_addr, delta);
    }
}

fn dispatch_origin_tx(
    digest: [u8; 32],
    tx: VeyTx,
    inner: &Mutex<NodeInner>,
    sender: &OutboundSender,
    nonblocking: bool,
) -> Result<(), NetError> {
    let decision = {
        let mut guard = inner
            .lock()
            .map_err(|_| NetError::Io(String::from("node state poisoned")))?;
        if guard.gate.record_seen(digest) {
            guard.push_tx(tx.clone());
        }
        let epoch = guard.epoch;
        let now_ms = guard.elapsed_ms();
        let peers = guard.non_banned_peers();
        match guard.router.origin_stem_relay(&digest, epoch, &peers) {
            RouteAction::Stem(target) => {
                guard.router.track_embargo(digest, tx.clone(), now_ms);
                (RouteAction::Stem(target), peers)
            }
            RouteAction::Fluff => {
                guard.record_fluffed(digest);
                (RouteAction::Fluff, peers)
            }
        }
    };
    forward_stem_or_fluff(digest, &tx, decision, inner, sender, nonblocking);
    Ok(())
}

fn forward_stem_or_fluff(
    digest: [u8; 32],
    tx: &VeyTx,
    decision: (RouteAction, Vec<SocketAddr>),
    inner: &Mutex<NodeInner>,
    sender: &OutboundSender,
    nonblocking: bool,
) {
    match decision.0 {
        RouteAction::Stem(target) => {
            let msg = WireMessage::TxStem(Box::new(tx.clone()));
            if nonblocking {
                sender.relay_wire(&target, &msg);
                return;
            }
            if sender.send_wire(&target, &msg).is_err() {
                let peers = if let Ok(mut guard) = inner.lock() {
                    guard.router.clear_embargo(&digest);
                    guard.record_fluffed(digest);
                    guard.non_banned_peers()
                } else {
                    Vec::new()
                };
                sender.broadcast_fluff(&peers, tx);
            }
        }
        RouteAction::Fluff => {
            sender.broadcast_fluff(&decision.1, tx);
        }
    }
}

/// Dispatches one verified inbound wire message, returning `true` iff it was novel and accepted.
pub(crate) fn dispatch_inbound_wire_message(
    msg: WireMessage,
    peer_addr: SocketAddr,
    inner: &Arc<Mutex<NodeInner>>,
    sender: &OutboundSender,
) -> bool {
    dispatch_inbound_wire_message_with_pin(msg, peer_addr, None, inner, sender)
}

fn dispatch_inbound_wire_message_with_pin(
    msg: WireMessage,
    peer_addr: SocketAddr,
    sender_pin: Option<[u8; 32]>,
    inner: &Arc<Mutex<NodeInner>>,
    sender: &OutboundSender,
) -> bool {
    let is_sender_peer = |p: &SocketAddr| {
        *p == peer_addr || sender_pin.is_some_and(|pin| sender.peer_matches_pin(p, pin))
    };
    let pq_only = inner
        .lock()
        .map(|g| g.pq_only_mode.load(Ordering::Acquire))
        .unwrap_or(false);
    match msg {
        WireMessage::TxStem(tx_box) => {
            let tx = *tx_box;
            if pq_only && tx.tx_suite_version() < veylith_ledger::TX_CRYPTO_SUITE_V2_PQ {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let Ok(digest) = PreVerifyGate::tx_digest(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            if inner
                .lock()
                .map(|g| g.gate.has_seen(&digest))
                .unwrap_or(false)
            {
                return false;
            }
            let Ok(verified_digest) = PreVerifyGate::preverify_tx(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            let forward = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                guard.stem_hops_seen = guard.stem_hops_seen.saturating_add(1);
                if !guard.gate.record_seen(verified_digest) {
                    return false;
                }
                guard.push_tx(tx.clone());
                let epoch = guard.epoch;
                let now_ms = guard.elapsed_ms();
                let mut peers = guard.non_banned_peers();
                peers.retain(|p| !is_sender_peer(p));
                match guard
                    .router
                    .decide_stem_action(&verified_digest, epoch, &peers)
                {
                    RouteAction::Stem(target) => {
                        guard
                            .router
                            .track_embargo(verified_digest, tx.clone(), now_ms);
                        (RouteAction::Stem(target), peers)
                    }
                    RouteAction::Fluff => {
                        guard.router.clear_embargo(&verified_digest);
                        guard.record_fluffed(verified_digest);
                        (RouteAction::Fluff, peers)
                    }
                }
            };
            forward_stem_or_fluff(verified_digest, &tx, forward, inner, sender, true);
            true
        }
        WireMessage::TxFluff(tx_box) => {
            let tx = *tx_box;
            if pq_only && tx.tx_suite_version() < veylith_ledger::TX_CRYPTO_SUITE_V2_PQ {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let Ok(digest) = PreVerifyGate::tx_digest(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            if inner
                .lock()
                .map(|g| g.gate.has_seen(&digest) && g.fluffed_digests.contains(&digest))
                .unwrap_or(false)
            {
                return false;
            }
            let Ok(verified_digest) = PreVerifyGate::preverify_tx(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                guard.router.clear_embargo(&verified_digest);
                if guard.gate.record_seen(verified_digest) {
                    guard.push_tx(tx.clone());
                }
                guard.record_fluffed(verified_digest).then(|| {
                    guard
                        .non_banned_peers()
                        .into_iter()
                        .filter(|p| !is_sender_peer(p))
                        .collect::<Vec<_>>()
                })
            };
            if let Some(peers) = relay_peers {
                sender.broadcast_fluff(&peers, &tx);
                true
            } else {
                false
            }
        }
        WireMessage::DagHeaderBroadcast(hdr_box) => {
            let hdr = *hdr_box;
            if pq_only && hdr.crypto_suite < veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let pre_digest = hdr.digest();
            let (already_seen, committee_rejected, epoch_out_of_window, peer_rate_ok) = inner
                .lock()
                .map(|mut g| {
                    let seen = g.gate.has_seen(&pre_digest);
                    let has_committee = !g.committee_keys.is_empty();
                    let bad_comm =
                        has_committee && !g.committee_keys.contains(&hdr.author_burn_commitment);
                    let bad_epoch = has_committee
                        && (hdr.epoch < g.epoch || hdr.epoch > g.epoch.saturating_add(1));
                    let rate = if !seen && !bad_comm && !bad_epoch {
                        g.allow_consensus_peer_rate(peer_addr)
                    } else {
                        true
                    };
                    (seen, bad_comm, bad_epoch, rate)
                })
                .unwrap_or((false, false, false, false));
            if committee_rejected {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            if already_seen || epoch_out_of_window || !peer_rate_ok {
                return false;
            }
            let Ok(digest) = PreVerifyGate::preverify_header(&hdr) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                if guard.gate.has_seen(&digest)
                    || !guard.allow_consensus_author_rate(hdr.author_burn_commitment)
                    || !guard.gate.record_seen(digest)
                {
                    None
                } else {
                    guard.push_header(hdr.clone());
                    Some(
                        guard
                            .non_banned_peers()
                            .into_iter()
                            .filter(|p| !is_sender_peer(p))
                            .collect::<Vec<_>>(),
                    )
                }
            };
            if let Some(peers) = relay_peers {
                let out = WireMessage::DagHeaderBroadcast(Box::new(hdr));
                for peer in peers {
                    sender.relay_wire(&peer, &out);
                }
                true
            } else {
                false
            }
        }
        WireMessage::PeerExchange(addrs) => {
            if addrs.len() > MAX_PEX_PEERS {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            if addrs.is_empty() {
                return false;
            }
            if let Ok(mut guard) = inner.lock() {
                if !guard.allow_pex_from(peer_addr) {
                    return false;
                }
                guard.add_discovered_peers(addrs) > 0
            } else {
                false
            }
        }
        WireMessage::BatchManifest {
            batch_root,
            tx_digests,
        } => {
            if tx_digests.is_empty()
                || tx_digests.len() > MAX_BATCH_TX_DIGESTS
                || compute_batch_root(&tx_digests) != batch_root
            {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let seen_key = manifest_seen_key(batch_root);
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                if guard.gate.has_seen(&seen_key)
                    || !guard.allow_peer_msg_rate(peer_addr, false)
                    || !guard.gate.record_seen(seen_key)
                {
                    None
                } else {
                    guard.push_manifest(batch_root, tx_digests.clone());
                    Some(
                        guard
                            .non_banned_peers()
                            .into_iter()
                            .filter(|p| !is_sender_peer(p))
                            .collect::<Vec<_>>(),
                    )
                }
            };
            if let Some(peers) = relay_peers {
                let out = WireMessage::BatchManifest {
                    batch_root,
                    tx_digests,
                };
                for peer in peers {
                    sender.relay_wire(&peer, &out);
                }
                true
            } else {
                false
            }
        }
        WireMessage::OnionRelay(pkt_box) => {
            if pq_only && pkt_box.version < veylith_crypto::onion::ONION_VERSION_PQ {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let (onion_key, local_addr, bridge_keys, rate_ok) = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                let ok = guard.allow_peer_msg_rate(peer_addr, true);
                (
                    guard.onion_key.clone(),
                    guard.local_addr,
                    Arc::clone(&guard.bridge_keys),
                    ok,
                )
            };
            if !rate_ok {
                return false;
            }
            let Ok(peel_result) = peel_onion_packet(&onion_key, &pkt_box) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            let replay_tag = match &peel_result {
                OnionPeelResult::Forward { replay_tag, .. }
                | OnionPeelResult::Exit { replay_tag, .. } => *replay_tag,
            };
            let fresh_tag = inner
                .lock()
                .map(|mut guard| guard.record_onion_tag(replay_tag))
                .unwrap_or(false);
            if !fresh_tag {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            match peel_result {
                OnionPeelResult::Forward {
                    next_addr, packet, ..
                } => {
                    let Ok(next_sock) = next_addr.parse::<SocketAddr>() else {
                        return false;
                    };
                    let tcp_pins_ref = match sender {
                        OutboundSender::Tcp { pinned_peers, .. } => Some(pinned_peers.as_ref()),
                        _ => None,
                    };
                    let quic_ref = match sender {
                        OutboundSender::Quic(q) => Some(q),
                        _ => None,
                    };
                    if !is_valid_peer_addr(&next_sock)
                        || next_sock == local_addr
                        || (!is_loopback_ip(&local_addr.ip()) && is_loopback_ip(&next_sock.ip()))
                        || !is_known_relay_peer_with(
                            inner,
                            &bridge_keys,
                            tcp_pins_ref,
                            quic_ref,
                            &next_sock,
                        )
                    {
                        return false;
                    }
                    sender.relay_wire(&next_sock, &WireMessage::OnionRelay(packet));
                    true
                }
                OnionPeelResult::Exit { payload, .. } => {
                    let Ok(tx) = VeyTx::decode_binary_with_policy(&payload, pq_only) else {
                        return false;
                    };
                    let Ok(pre_digest) = PreVerifyGate::tx_digest(&tx) else {
                        return false;
                    };
                    if inner
                        .lock()
                        .map(|g| g.gate.has_seen(&pre_digest))
                        .unwrap_or(false)
                    {
                        return false;
                    }
                    let Ok(digest) = PreVerifyGate::preverify_tx(&tx) else {
                        return false;
                    };
                    dispatch_origin_tx(digest, tx, inner, sender, true).is_ok()
                }
            }
        }
        WireMessage::CheckpointAttest(att) => {
            if pq_only && att.pq_sig.is_none() {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            let pre_key = PreVerifyGate::checkpoint_attestation_key(&att);
            let (already_seen, committee_rejected, epoch_out_of_window, peer_rate_ok) = inner
                .lock()
                .map(|mut g| {
                    let seen = g.gate.has_seen(&pre_key);
                    let has_committee = !g.committee_keys.is_empty();
                    let bad_comm =
                        has_committee && !g.committee_keys.contains(&att.validator_burn_commitment);
                    let bad_epoch = has_committee
                        && (att.epoch < g.epoch || att.epoch > g.epoch.saturating_add(1));
                    let rate = if !seen && !bad_comm && !bad_epoch {
                        g.allow_consensus_peer_rate(peer_addr)
                    } else {
                        true
                    };
                    (seen, bad_comm, bad_epoch, rate)
                })
                .unwrap_or((false, false, false, false));
            if committee_rejected {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            }
            if already_seen || epoch_out_of_window || !peer_rate_ok {
                return false;
            }
            let Ok(key) = PreVerifyGate::preverify_checkpoint_attestation(&att) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return false;
            };
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return false;
                };
                if guard.gate.has_seen(&key)
                    || !guard.allow_consensus_author_rate(att.validator_burn_commitment)
                    || !guard.gate.record_seen(key)
                {
                    None
                } else {
                    guard.push_attestation(att.clone());
                    Some(
                        guard
                            .non_banned_peers()
                            .into_iter()
                            .filter(|p| !is_sender_peer(p))
                            .collect::<Vec<_>>(),
                    )
                }
            };
            if let Some(peers) = relay_peers {
                let out = WireMessage::CheckpointAttest(att);
                for peer in peers {
                    sender.relay_wire(&peer, &out);
                }
                true
            } else {
                false
            }
        }
        WireMessage::SyncRequest { .. }
        | WireMessage::SyncEnd
        | WireMessage::CheckpointBundle(_)
        | WireMessage::PqNotesRequest { .. }
        | WireMessage::PqNotesPage { .. } => false,
    }
}

enum InboundStream {
    Tcp(EncryptedPeerStream),
    Obfs(ObfsBridgeStream),
}

impl InboundStream {
    fn peer_v4_pin(&self) -> Option<[u8; 32]> {
        match self {
            Self::Tcp(s) => Some(s.peer_v4_pin()),
            Self::Obfs(_) => None,
        }
    }

    fn read_msg_with_policy(&mut self, pq_only: bool) -> Result<WireMessage, NetError> {
        match self {
            Self::Tcp(s) => s.read_msg_with_policy(pq_only),
            Self::Obfs(s) => s.read_msg_with_policy(pq_only),
        }
    }

    fn write_msg(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        match self {
            Self::Tcp(s) => s.write_msg(msg),
            Self::Obfs(s) => s.write_msg(msg),
        }
    }
}

fn spawn_tcp_accept_loop(
    bind_addr: &str,
    inner: Arc<Mutex<NodeInner>>,
    shutdown: Arc<AtomicBool>,
    bridge_key: Option<OnionKeypair>,
    obfs_replay: ObfsReplayFilter,
    sender: OutboundSender,
) -> Result<(SocketAddr, std::thread::JoinHandle<()>), NetError> {
    let listener = TcpListener::bind(bind_addr).map_err(|e| NetError::Io(e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| NetError::Io(e.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| NetError::Io(e.to_string()))?;
    if let Ok(mut g) = inner.lock() {
        g.local_addr = local_addr;
    }
    let active = Arc::new(AtomicUsize::new(0));
    let active_per_ip = Arc::new(Mutex::new(HashMap::<IpAddr, usize>::new()));

    let accept_inner = Arc::clone(&inner);
    let accept_shutdown = Arc::clone(&shutdown);
    let accept_active = Arc::clone(&active);
    let accept_per_ip = Arc::clone(&active_per_ip);
    let accept_handle = std::thread::Builder::new()
        .name(String::from("veylith-p2p-accept"))
        .spawn(move || {
            while !accept_shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        let peer_ip = conn_rate_limit_ip(peer_addr.ip());
                        if accept_inner
                            .lock()
                            .map(|g| g.peer_table.is_banned(&peer_addr))
                            .unwrap_or(true)
                        {
                            continue;
                        }
                        if !is_loopback_ip(&peer_ip) {
                            if let Ok(map) = accept_per_ip.lock() {
                                if map.get(&peer_ip).copied().unwrap_or(0) >= MAX_P2P_CONNS_PER_IP {
                                    continue;
                                }
                            }
                        }
                        let _ = stream.set_nonblocking(false);
                        let prev = accept_active.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_P2P_CONNS {
                            accept_active.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                        if let Ok(mut map) = accept_per_ip.lock() {
                            *map.entry(peer_ip).or_insert(0) += 1;
                        }
                        let guard = P2pConnGuard {
                            total: Arc::clone(&accept_active),
                            per_ip: Arc::clone(&accept_per_ip),
                            ip: peer_ip,
                        };
                        let conn_inner = Arc::clone(&accept_inner);
                        let conn_shutdown = Arc::clone(&accept_shutdown);
                        let conn_key = bridge_key.clone();
                        let conn_replay = obfs_replay.clone();
                        let conn_sender = sender.clone();
                        let _ = std::thread::Builder::new()
                            .name(String::from("veylith-p2p-peer"))
                            .spawn(move || {
                                let _guard = guard;
                                handle_peer_stream(
                                    stream,
                                    peer_addr,
                                    conn_inner,
                                    conn_shutdown,
                                    conn_key,
                                    conn_replay,
                                    conn_sender,
                                );
                            });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|e| NetError::Io(format!("failed spawning P2P accept thread: {e}")))?;
    Ok((local_addr, accept_handle))
}

fn handle_peer_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    inner: Arc<Mutex<NodeInner>>,
    shutdown: Arc<AtomicBool>,
    bridge_key: Option<OnionKeypair>,
    obfs_replay: ObfsReplayFilter,
    sender: OutboundSender,
) {
    handle_peer_stream_with_idle_limit(
        stream,
        peer_addr,
        inner,
        shutdown,
        bridge_key,
        obfs_replay,
        sender,
        MAX_TCP_IDLE_DURATION,
        MAX_TCP_IDLE_TIMEOUTS,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_peer_stream_with_idle_limit(
    stream: TcpStream,
    peer_addr: SocketAddr,
    inner: Arc<Mutex<NodeInner>>,
    shutdown: Arc<AtomicBool>,
    bridge_key: Option<OnionKeypair>,
    obfs_replay: ObfsReplayFilter,
    sender: OutboundSender,
    idle_timeout: Duration,
    max_idle_timeouts: usize,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let accepted = match bridge_key.as_ref() {
        Some(key) => ObfsBridgeStream::accept_with_replay_filter(stream, key, Some(&obfs_replay))
            .map(InboundStream::Obfs),
        None => {
            let Ok(local_id) = inner.lock().map(|g| g.onion_key.clone()) else {
                return;
            };
            EncryptedPeerStream::accept_authenticated(stream, &local_id).and_then(|s| {
                if let OutboundSender::Tcp {
                    pinned_peers,
                    tofu_peers,
                    ..
                } = &sender
                {
                    quic::check_peer_identity_against_pins(
                        peer_addr,
                        s.peer_v4_pin(),
                        pinned_peers,
                        tofu_peers,
                        false,
                    )?;
                }
                Ok(InboundStream::Tcp(s))
            })
        }
    };
    let mut encrypted = match accepted {
        Ok(s) => s,
        Err(NetError::InvalidHandshake) => {
            match &sender {
                OutboundSender::Tcp { pinned_peers, .. } => {
                    penalize_identity_mismatch(&inner, pinned_peers, peer_addr);
                }
                OutboundSender::ObfsBridge { bridge_keys, .. } => {
                    penalize_identity_mismatch(&inner, bridge_keys, peer_addr);
                }
                OutboundSender::Quic(_) => {
                    penalize_peer(&inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                }
            }
            return;
        }
        Err(NetError::Serialization(_) | NetError::InvalidHeader(_)) => {
            penalize_peer(&inner, peer_addr, PENALTY_INVALID_PAYLOAD);
            return;
        }
        Err(_) => return,
    };
    let pq_only_flag = inner
        .lock()
        .map(|g| Arc::clone(&g.pq_only_mode))
        .unwrap_or_else(|_| Arc::new(AtomicBool::new(false)));
    let mut last_activity = Instant::now();
    let mut consecutive_timeouts = 0usize;
    let mut consecutive_noops = 0u32;
    while !shutdown.load(Ordering::Acquire) {
        if inner
            .lock()
            .map(|g| g.peer_table.is_banned(&peer_addr))
            .unwrap_or(true)
        {
            break;
        }
        if last_activity.elapsed() >= idle_timeout
            || consecutive_noops >= MAX_CONSECUTIVE_NOOP_FRAMES
        {
            break;
        }

        let pq_only = pq_only_flag.load(Ordering::Acquire);
        let msg = match encrypted.read_msg_with_policy(pq_only) {
            Ok(m) => {
                consecutive_timeouts = 0;
                m
            }
            Err(NetError::Timeout) => {
                consecutive_timeouts = consecutive_timeouts.saturating_add(1);
                if consecutive_timeouts >= max_idle_timeouts
                    || last_activity.elapsed() >= idle_timeout
                {
                    break;
                }
                continue;
            }
            Err(NetError::Io(_)) => break,
            Err(NetError::FrameTooLarge { .. }) => {
                penalize_peer(&inner, peer_addr, PENALTY_OVERSIZED_FRAME);
                break;
            }
            Err(NetError::EmptyFrame | NetError::Serialization(_)) => {
                penalize_peer(&inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                break;
            }
            Err(_) => break,
        };

        if let WireMessage::PqNotesRequest { from_leaf, limit } = msg {
            let responder_opt = {
                let Ok(mut guard) = inner.lock() else {
                    break;
                };
                let ip = canonical_ip(peer_addr.ip());
                let now = Instant::now();
                let allowed = is_loopback_ip(&ip)
                    || guard
                        .pq_notes_req_last_from
                        .get(&ip)
                        .is_none_or(|prev| now.duration_since(*prev) >= PQ_NOTES_REQUEST_COOLDOWN);
                if allowed {
                    if !is_loopback_ip(&ip) {
                        if guard.pq_notes_req_last_from.len() >= MAX_KNOWN_PEERS * 4 {
                            guard.pq_notes_req_last_from.retain(|_, ts| {
                                now.duration_since(*ts) < PQ_NOTES_REQUEST_COOLDOWN * 20
                            });
                        }
                        guard.pq_notes_req_last_from.insert(ip, now);
                    }
                    guard.pq_notes_responder.clone()
                } else {
                    None
                }
            };
            let clamped = (limit as usize).min(MAX_P2P_PQ_NOTES_PAGE);
            let (total_outputs, outputs) = responder_opt
                .map(|cb| cb(from_leaf, clamped))
                .unwrap_or((0, Vec::new()));
            let reply = WireMessage::PqNotesPage {
                from_leaf,
                total_outputs,
                outputs,
            };
            if encrypted.write_msg(&reply).is_err() {
                break;
            }
            last_activity = Instant::now();
            consecutive_noops = 0;
            continue;
        }

        if let WireMessage::SyncRequest { epoch, from_round } = msg {
            let responder_opt = {
                let Ok(mut guard) = inner.lock() else {
                    break;
                };
                let ip = canonical_ip(peer_addr.ip());
                let now = Instant::now();
                let allowed = is_loopback_ip(&ip)
                    || guard
                        .sync_req_last_from
                        .get(&ip)
                        .is_none_or(|prev| now.duration_since(*prev) >= SYNC_REQUEST_COOLDOWN);
                if allowed {
                    if !is_loopback_ip(&ip) {
                        if guard.sync_req_last_from.len() >= MAX_KNOWN_PEERS * 4 {
                            guard.sync_req_last_from.retain(|_, ts| {
                                now.duration_since(*ts) < SYNC_REQUEST_COOLDOWN * 10
                            });
                        }
                        guard.sync_req_last_from.insert(ip, now);
                    }
                    guard.sync_responder.clone()
                } else {
                    None
                }
            };
            let frames = responder_opt
                .map(|cb| cb(epoch, from_round))
                .unwrap_or_default();
            let mut write_failed = false;
            for frame in frames.into_iter().take(MAX_SYNC_RESPONSE_FRAMES) {
                if encrypted.write_msg(&frame).is_err() {
                    write_failed = true;
                    break;
                }
            }
            if !write_failed && encrypted.write_msg(&WireMessage::SyncEnd).is_err() {
                break;
            }
            if write_failed {
                break;
            }
            last_activity = Instant::now();
            consecutive_noops = 0;
            continue;
        }

        if dispatch_inbound_wire_message_with_pin(
            msg,
            peer_addr,
            encrypted.peer_v4_pin(),
            &inner,
            &sender,
        ) {
            last_activity = Instant::now();
            consecutive_noops = 0;
        } else {
            consecutive_noops = consecutive_noops.saturating_add(1);
        }
    }
}
