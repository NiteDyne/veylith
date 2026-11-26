//! Dandelion++ transaction relay, encrypted binary framing, bounded Peer Exchange (PEX),
//! anti-DoS cryptographic pre-verification, and peer reputation scoring for Veylith.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veylith_consensus::DagHeader;
use veylith_crypto::is_valid_non_identity_point;
use veylith_crypto::onion::{peel_onion_packet, OnionKeypair, OnionPacket, OnionPeelResult};
use veylith_ledger::VeyTx;

mod bridge;
mod dandelion;
mod obfs;
mod peer;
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
pub use obfs::{BridgeKeypair, ObfsBridgeStream, ObfsReplayFilter};
pub use peer::*;
pub(crate) use wire::{
    apply_frame_cipher, compute_frame_mac, read_exact_with_deadline, MAX_P2P_FRAME_DURATION,
    WIRE_MAC_LEN,
};
pub use wire::{
    decode_wire_message, encode_wire_message, EncryptedPeerStream, WireMessage, MAX_P2P_FRAME_BYTES,
};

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
/// Maximum peer addresses advertised in a single `PeerExchange` message.
pub const MAX_PEX_PEERS: usize = 32;
/// Maximum discovered peers retained by `P2pNode`.
pub(crate) const MAX_KNOWN_PEERS: usize = 128;
/// Periodic interval for background `PeerExchange` gossip.
const PEX_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);
/// Maximum bounded onion replay-tag cache entries per node.
const MAX_ONION_REPLAY_TAGS: usize = 32_768;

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
    peers: Vec<SocketAddr>,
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
}

fn is_known_relay_peer_with(
    inner: &Mutex<NodeInner>,
    bridge_keys: &Mutex<HashMap<SocketAddr, [u8; 32]>>,
    target: &SocketAddr,
) -> bool {
    let (in_peers, is_banned) = inner
        .lock()
        .map(|g| (g.peers.contains(target), g.peer_table.is_banned(target)))
        .unwrap_or((false, true));
    if is_banned {
        return false;
    }
    if in_peers {
        return true;
    }
    bridge_keys
        .lock()
        .map(|bk| bk.contains_key(target))
        .unwrap_or(false)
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
        out.push(self.local_addr);
        for p in &self.peers {
            if out.len() >= MAX_PEX_PEERS {
                break;
            }
            if *p != self.local_addr && !self.peer_table.is_banned(p) && !out.contains(p) {
                out.push(*p);
            }
        }
        out
    }

    fn add_discovered_peers(&mut self, incoming: Vec<SocketAddr>) -> usize {
        let mut added = 0usize;
        for addr in incoming {
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || addr == self.local_addr
                || (!self.local_addr.ip().is_loopback() && addr.ip().is_loopback())
                || self.peer_table.is_banned(&addr)
                || self.peers.contains(&addr)
            {
                continue;
            }
            if self.peers.len() >= MAX_KNOWN_PEERS {
                break;
            }
            self.peers.push(addr);
            added += 1;
        }
        added
    }

    fn push_tx(&mut self, tx: VeyTx) {
        if self.received_txs.len() >= MAX_TRACKED_TXS {
            self.received_txs.pop_front();
            self.received_tx_base = self.received_tx_base.saturating_add(1);
        }
        self.received_txs.push_back(tx);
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
        if self.received_headers.len() >= MAX_TRACKED_HEADERS {
            self.received_headers.pop_front();
            self.received_header_base = self.received_header_base.saturating_add(1);
        }
        self.received_headers.push_back(hdr);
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

#[derive(Clone)]
pub(crate) enum OutboundSender {
    Tcp,
    Quic(Arc<quic::QuicTransport>),
    ObfsBridge {
        bridge_keys: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    },
}

impl OutboundSender {
    pub(crate) fn send_wire(&self, target: &SocketAddr, msg: &WireMessage) -> Result<(), NetError> {
        match self {
            Self::Tcp => send_wire(target, msg),
            Self::Quic(q) => q.send_wire(target, msg),
            Self::ObfsBridge { bridge_keys } => {
                let pk = bridge_keys
                    .lock()
                    .map_err(|_| NetError::Io(String::from("bridge key registry poisoned")))?
                    .get(target)
                    .copied()
                    .ok_or_else(|| {
                        NetError::InvalidHeader(format!(
                            "missing static bridge public key for obfuscated peer {target}"
                        ))
                    })?;
                let mut stream = ObfsBridgeStream::connect(target, &pk)?;
                stream.write_msg(msg)
            }
        }
    }

    pub(crate) fn broadcast_fluff(&self, peers: &[SocketAddr], tx: &VeyTx) {
        let msg = WireMessage::TxFluff(Box::new(tx.clone()));
        for peer in peers {
            let _ = self.send_wire(peer, &msg);
        }
    }
}

/// Live encrypted P2P mesh node executing Dandelion++ Stem/Fluff propagation, PEX, Sphinx onion ingress, and header gossip over TCP, QUIC, or ObfsBridge.
pub struct P2pNode {
    local_addr: SocketAddr,
    transport: P2pTransport,
    onion_key: OnionKeypair,
    bridge_keys: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    sender: OutboundSender,
    quic: Option<Arc<quic::QuicTransport>>,
    inner: Arc<Mutex<NodeInner>>,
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
        let obfs_replay = ObfsReplayFilter::default();
        let inner = Arc::new(Mutex::new(NodeInner {
            epoch,
            local_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            start: Instant::now(),
            peers,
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
        }));
        let shutdown = Arc::new(AtomicBool::new(false));

        let (local_addr, sender, quic, accept_handle) = match transport {
            P2pTransport::Tcp => {
                let (local_addr, handle) = spawn_tcp_accept_loop(
                    bind_addr,
                    Arc::clone(&inner),
                    Arc::clone(&shutdown),
                    None,
                    ObfsReplayFilter::default(),
                    OutboundSender::Tcp,
                )?;
                (local_addr, OutboundSender::Tcp, None, Some(handle))
            }
            P2pTransport::ObfsBridge => {
                let sender = OutboundSender::ObfsBridge {
                    bridge_keys: Arc::clone(&bridge_keys),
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

        let embargo_inner = Arc::clone(&inner);
        let embargo_shutdown = Arc::clone(&shutdown);
        let embargo_sender = sender.clone();
        let embargo_handle = std::thread::spawn(move || {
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
                        let _ = embargo_sender.send_wire(&peer, &msg);
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });

        Ok(Self {
            local_addr,
            transport,
            onion_key,
            bridge_keys,
            sender,
            quic,
            inner,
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
        guard.insert(addr, bridge_pk);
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

    /// Returns `true` if `addr` is an explicitly configured/discovered or registered bridge peer and not banned.
    pub fn is_known_relay_peer(&self, addr: &SocketAddr) -> bool {
        is_known_relay_peer_with(&self.inner, &self.bridge_keys, addr)
    }

    /// Updates the peer list after all mesh nodes have bound ephemeral ports.
    pub fn set_peers(&self, peers: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.peers = peers;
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
            let _ = self.sender.send_wire(&peer, &msg);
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
            let _ = self.sender.send_wire(&peer, &msg);
        }
        Ok(digest)
    }

    /// Rebroadcasts local headers to currently connected non-banned peers without deduplicating locally.
    pub fn rebroadcast_headers(&self, headers: &[DagHeader]) {
        if headers.is_empty() {
            return;
        }
        let peers = self.known_peers();
        if peers.is_empty() {
            return;
        }
        for hdr in headers {
            let msg = WireMessage::DagHeaderBroadcast(Box::new(hdr.clone()));
            for peer in &peers {
                let _ = self.sender.send_wire(peer, &msg);
            }
        }
    }

    /// Submits a locally originated transaction; always enters Dandelion++ Stem phase first.
    pub fn submit_local_tx(&self, tx: VeyTx) -> Result<[u8; 32], NetError> {
        let digest = PreVerifyGate::preverify_tx(&tx)?;
        dispatch_origin_tx(digest, tx, &self.inner, &self.sender)?;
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
        self.inner
            .lock()
            .map(|g| {
                let rel = offset.saturating_sub(g.received_tx_base);
                g.received_txs.iter().skip(rel).cloned().collect()
            })
            .unwrap_or_default()
    }

    /// Returns unique validated DAG headers received starting at cursor `offset`.
    pub fn received_headers_since(&self, offset: usize) -> Vec<DagHeader> {
        self.inner
            .lock()
            .map(|g| {
                let rel = offset.saturating_sub(g.received_header_base);
                g.received_headers.iter().skip(rel).cloned().collect()
            })
            .unwrap_or_default()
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

    /// Stops listener, QUIC transport (if any), and background threads cleanly.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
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

fn send_wire(target: &SocketAddr, msg: &WireMessage) -> Result<(), NetError> {
    let mut peer = EncryptedPeerStream::connect(target)?;
    peer.write_msg(msg)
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
    forward_stem_or_fluff(digest, &tx, decision, inner, sender);
    Ok(())
}

fn forward_stem_or_fluff(
    digest: [u8; 32],
    tx: &VeyTx,
    decision: (RouteAction, Vec<SocketAddr>),
    inner: &Mutex<NodeInner>,
    sender: &OutboundSender,
) {
    match decision.0 {
        RouteAction::Stem(target) => {
            let msg = WireMessage::TxStem(Box::new(tx.clone()));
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

pub(crate) fn dispatch_inbound_wire_message(
    msg: WireMessage,
    peer_addr: SocketAddr,
    inner: &Arc<Mutex<NodeInner>>,
    sender: &OutboundSender,
) {
    match msg {
        WireMessage::TxStem(tx_box) => {
            let tx = *tx_box;
            let Ok(digest) = PreVerifyGate::preverify_tx(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return;
            };
            let forward = {
                let Ok(mut guard) = inner.lock() else {
                    return;
                };
                guard.stem_hops_seen += 1;
                if !guard.gate.record_seen(digest) {
                    return;
                }
                guard.push_tx(tx.clone());
                let epoch = guard.epoch;
                let now_ms = guard.elapsed_ms();
                let peers = guard.non_banned_peers();
                match guard.router.decide_stem_action(&digest, epoch, &peers) {
                    RouteAction::Stem(target) => {
                        guard.router.track_embargo(digest, tx.clone(), now_ms);
                        (RouteAction::Stem(target), peers)
                    }
                    RouteAction::Fluff => {
                        guard.router.clear_embargo(&digest);
                        guard.record_fluffed(digest);
                        (RouteAction::Fluff, peers)
                    }
                }
            };
            forward_stem_or_fluff(digest, &tx, forward, inner, sender);
        }
        WireMessage::TxFluff(tx_box) => {
            let tx = *tx_box;
            let Ok(digest) = PreVerifyGate::preverify_tx(&tx) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return;
            };
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return;
                };
                guard.router.clear_embargo(&digest);
                if guard.gate.record_seen(digest) {
                    guard.push_tx(tx.clone());
                }
                guard
                    .record_fluffed(digest)
                    .then(|| guard.non_banned_peers())
            };
            if let Some(peers) = relay_peers {
                sender.broadcast_fluff(&peers, &tx);
            }
        }
        WireMessage::DagHeaderBroadcast(hdr_box) => {
            let hdr = *hdr_box;
            let Ok(digest) = PreVerifyGate::preverify_header(&hdr) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return;
            };
            let relay_peers = {
                let Ok(mut guard) = inner.lock() else {
                    return;
                };
                if !guard.gate.record_seen(digest) {
                    None
                } else {
                    guard.push_header(hdr.clone());
                    Some(guard.non_banned_peers())
                }
            };
            if let Some(peers) = relay_peers {
                let out = WireMessage::DagHeaderBroadcast(Box::new(hdr));
                for peer in peers {
                    let _ = sender.send_wire(&peer, &out);
                }
            }
        }
        WireMessage::PeerExchange(addrs) => {
            if addrs.len() > MAX_PEX_PEERS {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return;
            }
            if let Ok(mut guard) = inner.lock() {
                guard.add_discovered_peers(addrs);
            }
        }
        WireMessage::OnionRelay(pkt_box) => {
            let (onion_key, local_addr, bridge_keys) = {
                let Ok(guard) = inner.lock() else {
                    return;
                };
                (
                    guard.onion_key.clone(),
                    guard.local_addr,
                    Arc::clone(&guard.bridge_keys),
                )
            };
            let Ok(peel_result) = peel_onion_packet(&onion_key, &pkt_box) else {
                penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                return;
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
                return;
            }
            match peel_result {
                OnionPeelResult::Forward {
                    next_addr, packet, ..
                } => {
                    let Ok(next_sock) = next_addr.parse::<SocketAddr>() else {
                        penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                        return;
                    };
                    if next_sock.port() == 0
                        || next_sock.ip().is_unspecified()
                        || next_sock.ip().is_multicast()
                        || (!local_addr.ip().is_loopback() && next_sock.ip().is_loopback())
                        || !is_known_relay_peer_with(inner, &bridge_keys, &next_sock)
                    {
                        penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                        return;
                    }
                    let _ = sender.send_wire(&next_sock, &WireMessage::OnionRelay(packet));
                }
                OnionPeelResult::Exit { payload, .. } => {
                    let Ok(tx) = VeyTx::decode_binary(&payload) else {
                        penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                        return;
                    };
                    let Ok(digest) = PreVerifyGate::preverify_tx(&tx) else {
                        penalize_peer(inner, peer_addr, PENALTY_INVALID_PAYLOAD);
                        return;
                    };
                    let _ = dispatch_origin_tx(digest, tx, inner, sender);
                }
            }
        }
    }
}

enum InboundStream {
    Tcp(EncryptedPeerStream),
    Obfs(ObfsBridgeStream),
}

impl InboundStream {
    fn read_msg(&mut self) -> Result<WireMessage, NetError> {
        match self {
            Self::Tcp(s) => s.read_msg(),
            Self::Obfs(s) => s.read_msg(),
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
    let accept_handle = std::thread::spawn(move || {
        while !accept_shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let peer_ip = peer_addr.ip();
                    if accept_inner
                        .lock()
                        .map(|g| g.peer_table.is_banned(&peer_addr))
                        .unwrap_or(true)
                    {
                        continue;
                    }
                    if !peer_ip.is_loopback() {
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
                    std::thread::spawn(move || {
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
                Err(_) => break,
            }
        }
    });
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
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let accepted = match bridge_key.as_ref() {
        Some(key) => ObfsBridgeStream::accept_with_replay_filter(stream, key, Some(&obfs_replay))
            .map(InboundStream::Obfs),
        None => EncryptedPeerStream::accept(stream).map(InboundStream::Tcp),
    };
    let mut encrypted = match accepted {
        Ok(s) => s,
        Err(NetError::Serialization(_) | NetError::InvalidHeader(_)) => {
            penalize_peer(&inner, peer_addr, PENALTY_INVALID_PAYLOAD);
            return;
        }
        Err(_) => return,
    };
    while !shutdown.load(Ordering::Acquire) {
        if inner
            .lock()
            .map(|g| g.peer_table.is_banned(&peer_addr))
            .unwrap_or(true)
        {
            break;
        }

        let msg = match encrypted.read_msg() {
            Ok(m) => m,
            Err(NetError::Timeout) => continue,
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

        dispatch_inbound_wire_message(msg, peer_addr, &inner, &sender);
    }
}
