//! Multiplexed TLS 1.3 QUIC P2P transport backed by `quinn` + `rustls` (`ring`).

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use veylith_crypto::hash32;
use zeroize::Zeroizing;

use crate::discovery::{canonical_ip, canonical_sock_addr, conn_rate_limit_ip, is_loopback_ip};
use crate::{
    decode_wire_message_with_policy, dispatch_inbound_wire_message, encode_wire_message,
    penalize_peer, NetError, NodeInner, OutboundSender, P2pConnGuard, WireMessage, MAX_KNOWN_PEERS,
    MAX_P2P_CONNS, MAX_P2P_CONNS_PER_IP, MAX_P2P_FRAME_BYTES, MAX_P2P_FRAME_DURATION,
    PENALTY_INVALID_PAYLOAD, PENALTY_OVERSIZED_FRAME,
};

const QUIC_ALPN: &[u8] = b"veylith-p2p/1";
const QUIC_IDLE_TIMEOUT_SECS: u64 = 15;
const QUIC_CONNECT_TIMEOUT_MS: u64 = 800;
const QUIC_INBOUND_QUEUE_CAP: usize = 2_048;
const MAX_TOFU_PEERS: usize = 512;

pub(crate) fn quic_cert_fingerprint(cert_der: &[u8]) -> [u8; 32] {
    hash32(b"veylith.quic.peer_id.v1", &[cert_der])
}

fn verify_nonempty_der_cert(end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
    if end_entity.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    ParsedCertificate::try_from(end_entity)?;
    Ok(())
}

#[derive(Debug)]
struct P2pSelfSignedCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl P2pSelfSignedCertVerifier {
    fn new(supported_algs: WebPkiSupportedAlgorithms) -> Self {
        Self { supported_algs }
    }
}

impl ServerCertVerifier for P2pSelfSignedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_nonempty_der_cert(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
struct P2pClientCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl P2pClientCertVerifier {
    fn new(supported_algs: WebPkiSupportedAlgorithms) -> Self {
        Self { supported_algs }
    }
}

impl ClientCertVerifier for P2pClientCertVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        verify_nonempty_der_cert(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn generate_quic_identity_cert() -> Result<(CertificateDer<'static>, Zeroizing<Vec<u8>>), NetError>
{
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| NetError::Io(format!("failed generating QUIC Ed25519 keypair: {e}")))?;
    let params = rcgen::CertificateParams::new(vec![
        String::from("localhost"),
        String::from("127.0.0.1"),
        String::from("::1"),
    ])
    .map_err(|e| NetError::Io(format!("failed creating QUIC cert params: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| NetError::Io(format!("failed self-signing QUIC identity cert: {e}")))?;
    let cert_der = cert.der().clone();
    let key_der_bytes = Zeroizing::new(key_pair.serialize_der());
    Ok((cert_der, key_der_bytes))
}

fn build_quic_configs() -> Result<(quinn::ServerConfig, quinn::ClientConfig, [u8; 32]), NetError> {
    let (cert_der, key_bytes) = generate_quic_identity_cert()?;
    let local_peer_id = quic_cert_fingerprint(cert_der.as_ref());

    let provider = crate::pq_tls::pq_only_tls_crypto_provider();
    let client_verifier = Arc::new(P2pClientCertVerifier::new(
        provider.signature_verification_algorithms,
    ));
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.as_slice().to_vec()));
    let mut tls_server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Io(format!("QUIC server TLS 1.3 setup failed: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![cert_der.clone()], server_key)
        .map_err(|e| NetError::Io(format!("QUIC server cert setup failed: {e}")))?;
    tls_server.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    tls_server.max_early_data_size = 0;

    let quic_server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_server)
        .map_err(|e| NetError::Io(format!("QUIC server crypto setup failed: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));

    let mut server_transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS)) {
        server_transport.max_idle_timeout(Some(idle));
    }
    // Never send server keep-alive PINGs on inbound QUIC connections so silent peers hit idle teardown.
    server_transport.keep_alive_interval(None);
    server_transport.max_concurrent_uni_streams(64u32.into());
    server_transport.max_concurrent_bidi_streams(0u32.into());
    server_cfg.transport_config(Arc::new(server_transport));

    let mut client_transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS)) {
        client_transport.max_idle_timeout(Some(idle));
    }
    client_transport.keep_alive_interval(Some(Duration::from_secs(5)));
    client_transport.max_concurrent_uni_streams(64u32.into());
    client_transport.max_concurrent_bidi_streams(0u32.into());
    let client_transport = Arc::new(client_transport);

    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.as_slice().to_vec()));
    let client_cfg = build_quic_client_config_with_cert(
        provider,
        client_transport,
        Some((cert_der, client_key)),
    )?;
    Ok((server_cfg, client_cfg, local_peer_id))
}

fn build_quic_client_config_with_cert(
    provider: Arc<rustls::crypto::CryptoProvider>,
    transport: Arc<quinn::TransportConfig>,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> Result<quinn::ClientConfig, NetError> {
    let verifier = Arc::new(P2pSelfSignedCertVerifier::new(
        provider.signature_verification_algorithms,
    ));
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Io(format!("QUIC client TLS 1.3 setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut tls_client = match identity {
        Some((cert_der, key_der)) => builder
            .with_client_auth_cert(vec![cert_der], key_der)
            .map_err(|e| NetError::Io(format!("QUIC client mTLS cert setup failed: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    tls_client.alpn_protocols = vec![QUIC_ALPN.to_vec()];

    let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_client)
        .map_err(|e| NetError::Io(format!("QUIC client crypto setup failed: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
    client_cfg.transport_config(transport);
    Ok(client_cfg)
}

#[derive(Default)]
pub(crate) struct TofuCache {
    order: VecDeque<SocketAddr>,
    entries: HashMap<SocketAddr, [u8; 32]>,
}

impl TofuCache {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_key(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(&canonical_sock_addr(*addr))
    }

    pub(crate) fn get(&self, addr: &SocketAddr) -> Option<[u8; 32]> {
        self.entries.get(&canonical_sock_addr(*addr)).copied()
    }

    pub(crate) fn remove(&mut self, addr: &SocketAddr) {
        let norm = canonical_sock_addr(*addr);
        if self.entries.remove(&norm).is_some() {
            if let Some(pos) = self.order.iter().position(|a| *a == norm) {
                self.order.remove(pos);
            }
        }
    }

    fn verify_or_insert(
        &mut self,
        addr: SocketAddr,
        actual_id: [u8; 32],
    ) -> Result<[u8; 32], NetError> {
        let addr = canonical_sock_addr(addr);
        if let Some(prev) = self.entries.get(&addr).copied() {
            if actual_id != prev {
                return Err(NetError::InvalidHandshake);
            }
            if self.order.back() != Some(&addr) {
                if let Some(pos) = self.order.iter().position(|a| *a == addr) {
                    self.order.remove(pos);
                }
                self.order.push_back(addr);
            }
            return Ok(actual_id);
        }

        while self.entries.len() >= MAX_TOFU_PEERS {
            let Some(evicted) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&evicted);
        }
        self.order.push_back(addr);
        self.entries.insert(addr, actual_id);
        Ok(actual_id)
    }
}

pub(crate) fn check_peer_identity_against_pins(
    peer_addr: SocketAddr,
    actual_id: [u8; 32],
    pinned: &Mutex<HashMap<SocketAddr, [u8; 32]>>,
    tofu: &Mutex<TofuCache>,
    enforce_tofu: bool,
) -> Result<[u8; 32], NetError> {
    let peer_addr = canonical_sock_addr(peer_addr);
    {
        let Ok(map) = pinned.lock() else {
            return Err(NetError::InvalidHandshake);
        };
        let exact_pin = map.get(&peer_addr).copied().or_else(|| {
            map.iter()
                .find_map(|(k, v)| (canonical_sock_addr(*k) == peer_addr).then_some(*v))
        });
        if let Some(expected) = exact_pin {
            if actual_id != expected {
                return Err(NetError::InvalidHandshake);
            }
            return Ok(actual_id);
        }
        // Enforce non-loopback IP pins across ports on both inbound and outbound connections.
        if !is_loopback_ip(&peer_addr.ip()) {
            let target_ip = canonical_ip(peer_addr.ip());
            let mut has_ip_pin = false;
            let mut matched_ip_pin = false;
            for (pinned_addr, pinned_id) in map.iter() {
                if canonical_ip(pinned_addr.ip()) == target_ip {
                    has_ip_pin = true;
                    if *pinned_id == actual_id {
                        matched_ip_pin = true;
                        break;
                    }
                }
            }
            if has_ip_pin && !matched_ip_pin {
                return Err(NetError::InvalidHandshake);
            }
        }
    }
    if enforce_tofu {
        let Ok(mut cache) = tofu.lock() else {
            return Err(NetError::InvalidHandshake);
        };
        return cache.verify_or_insert(peer_addr, actual_id);
    }
    Ok(actual_id)
}

fn verify_peer_conn_identity(
    conn: &quinn::Connection,
    peer_addr: SocketAddr,
    pinned: &Mutex<HashMap<SocketAddr, [u8; 32]>>,
    tofu: &Mutex<TofuCache>,
    enforce_tofu: bool,
) -> Result<[u8; 32], NetError> {
    let certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(NetError::InvalidHandshake)?;
    let leaf = certs.first().ok_or(NetError::InvalidHandshake)?;
    if leaf.is_empty() {
        return Err(NetError::InvalidHandshake);
    }
    let actual_id = quic_cert_fingerprint(leaf.as_ref());
    check_peer_identity_against_pins(peer_addr, actual_id, pinned, tofu, enforce_tofu)
}

async fn read_quic_frame(
    mut recv: quinn::RecvStream,
    pq_only: bool,
) -> Result<WireMessage, NetError> {
    let deadline = tokio::time::Instant::now() + MAX_P2P_FRAME_DURATION;
    let mut len_be = [0u8; 4];
    tokio::time::timeout_at(deadline, recv.read_exact(&mut len_be))
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Io(e.to_string()))?;

    let frame_len = u32::from_be_bytes(len_be) as usize;
    if frame_len == 0 {
        return Err(NetError::EmptyFrame);
    }
    if frame_len > MAX_P2P_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            len: frame_len,
            max: MAX_P2P_FRAME_BYTES,
        });
    }

    let mut buf = Zeroizing::new(vec![0u8; frame_len]);
    tokio::time::timeout_at(deadline, recv.read_exact(&mut buf))
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Io(e.to_string()))?;
    decode_wire_message_with_policy(&buf, pq_only)
}

async fn write_quic_payload(conn: &quinn::Connection, payload: &[u8]) -> Result<(), NetError> {
    let len_be = u32::try_from(payload.len())
        .map_err(|_| NetError::FrameTooLarge {
            len: payload.len(),
            max: MAX_P2P_FRAME_BYTES,
        })?
        .to_be_bytes();
    tokio::time::timeout(MAX_P2P_FRAME_DURATION, async {
        let mut send = conn
            .open_uni()
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        send.write_all(&len_be)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        send.write_all(payload)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        send.finish().map_err(|e| NetError::Io(e.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

/// Maximum concurrent non-blocking outbound QUIC relay tasks reserved for configured/pinned peers.
const QUIC_MAX_INFLIGHT_OUTBOUND: usize = 64;
/// Dedicated unstarvable outbound QUIC permit pool reserved for consensus (`DagHeaderBroadcast`, `CheckpointAttest`).
const QUIC_CONSENSUS_RESERVED_OUTBOUND: usize = 16;
/// Separate smaller outbound QUIC permit pool for unauthenticated PEX peers.
const QUIC_PEX_MAX_INFLIGHT_OUTBOUND: usize = 16;
/// Separate smaller outbound QUIC permit pool for `OnionRelay` forwarding so onion ingress cannot starve consensus relays.
const QUIC_ONION_MAX_INFLIGHT_OUTBOUND: usize = 16;
/// Maximum consecutive stream-level I/O failures on an open QUIC connection before closing & penalizing.
const QUIC_MAX_CONSECUTIVE_STREAM_IO_ERRS: u8 = 4;

#[derive(Clone, Debug)]
enum CoalescedDialOutcome {
    Pending,
    Connected,
    Timeout,
    Failed(String),
}

struct DialGuard<'a> {
    map: &'a Mutex<HashMap<SocketAddr, tokio::sync::watch::Receiver<CoalescedDialOutcome>>>,
    key: SocketAddr,
    tx: tokio::sync::watch::Sender<CoalescedDialOutcome>,
    finished: bool,
}

impl DialGuard<'_> {
    fn finish(mut self, outcome: CoalescedDialOutcome) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(&self.key);
        }
        let _ = self.tx.send(outcome);
        self.finished = true;
    }
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut g) = self.map.lock() {
                g.remove(&self.key);
            }
            let _ = self.tx.send(CoalescedDialOutcome::Failed(String::from(
                "coalesced QUIC dial aborted",
            )));
        }
    }
}

/// Asynchronous `quinn` QUIC transport exposed synchronously to `P2pNode`.
pub struct QuicTransport {
    local_peer_id: [u8; 32],
    inner: Arc<Mutex<NodeInner>>,
    pinned_peers: Arc<Mutex<HashMap<SocketAddr, [u8; 32]>>>,
    tofu_peers: Arc<Mutex<TofuCache>>,
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    endpoint: quinn::Endpoint,
    conns: Mutex<HashMap<SocketAddr, quinn::Connection>>,
    dialing_peers: Mutex<HashMap<SocketAddr, tokio::sync::watch::Receiver<CoalescedDialOutcome>>>,
    outbound_permits: Arc<tokio::sync::Semaphore>,
    consensus_outbound_permits: Arc<tokio::sync::Semaphore>,
    pex_outbound_permits: Arc<tokio::sync::Semaphore>,
    onion_outbound_permits: Arc<tokio::sync::Semaphore>,
    worker_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl QuicTransport {
    pub(crate) fn local_peer_id(&self) -> [u8; 32] {
        self.local_peer_id
    }

    pub(crate) fn is_pinned_peer(&self, addr: &SocketAddr) -> bool {
        let norm = canonical_sock_addr(*addr);
        self.pinned_peers
            .lock()
            .map(|pinned| pinned.contains_key(&norm))
            .unwrap_or(false)
    }

    pub(crate) fn pin_peer(&self, addr: SocketAddr, peer_id: [u8; 32]) {
        let norm = canonical_sock_addr(addr);
        if let Ok(mut pinned) = self.pinned_peers.lock() {
            pinned.insert(norm, peer_id);
        }
        if let Ok(mut tofu) = self.tofu_peers.lock() {
            tofu.remove(&norm);
        }
        if let Ok(mut conns) = self.conns.lock() {
            if let Some(prev) = conns.remove(&norm) {
                prev.close(4u32.into(), b"peer_re_pinned");
            }
        }
    }

    /// Spawns a bounded 2-thread QUIC runtime, server/client `Endpoint`, and dispatch worker.
    pub(crate) fn spawn(
        bind_addr: &str,
        inner: Arc<Mutex<NodeInner>>,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(Arc<Self>, SocketAddr), NetError> {
        let sock_addr = bind_addr
            .to_socket_addrs()
            .map_err(|e| NetError::Io(format!("invalid QUIC bind address '{bind_addr}': {e}")))?
            .next()
            .ok_or_else(|| NetError::Io(format!("could not resolve '{bind_addr}'")))?;

        let (server_cfg, client_cfg, local_peer_id) = build_quic_configs()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("veylith-quic")
            .enable_all()
            .build()
            .map_err(|e| NetError::Io(format!("failed creating QUIC tokio runtime: {e}")))?;

        let endpoint = {
            let _guard = runtime.enter();
            let mut ep = quinn::Endpoint::server(server_cfg, sock_addr).map_err(|e| {
                NetError::Io(format!("failed binding QUIC endpoint on {sock_addr}: {e}"))
            })?;
            ep.set_default_client_config(client_cfg);
            ep
        };
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| NetError::Io(e.to_string()))?;

        let (tx_inbound, rx_inbound) = std_mpsc::sync_channel::<(
            SocketAddr,
            WireMessage,
            Arc<std::sync::atomic::AtomicU64>,
            Arc<std::sync::atomic::AtomicU32>,
            std::time::Instant,
        )>(QUIC_INBOUND_QUEUE_CAP);

        let pinned_peers = Arc::new(Mutex::new(HashMap::new()));
        let tofu_peers = Arc::new(Mutex::new(TofuCache::default()));
        let transport = Arc::new(Self {
            local_peer_id,
            inner: Arc::clone(&inner),
            pinned_peers: Arc::clone(&pinned_peers),
            tofu_peers: Arc::clone(&tofu_peers),
            runtime: Mutex::new(Some(runtime)),
            endpoint: endpoint.clone(),
            conns: Mutex::new(HashMap::new()),
            dialing_peers: Mutex::new(HashMap::new()),
            outbound_permits: Arc::new(tokio::sync::Semaphore::new(QUIC_MAX_INFLIGHT_OUTBOUND)),
            consensus_outbound_permits: Arc::new(tokio::sync::Semaphore::new(
                QUIC_CONSENSUS_RESERVED_OUTBOUND,
            )),
            pex_outbound_permits: Arc::new(tokio::sync::Semaphore::new(
                QUIC_PEX_MAX_INFLIGHT_OUTBOUND,
            )),
            onion_outbound_permits: Arc::new(tokio::sync::Semaphore::new(
                QUIC_ONION_MAX_INFLIGHT_OUTBOUND,
            )),
            worker_handle: Mutex::new(None),
        });

        let dispatch_transport = Arc::clone(&transport);
        let dispatch_inner = Arc::clone(&inner);
        let dispatch_shutdown = Arc::clone(&shutdown);
        let worker = std::thread::Builder::new()
            .name(String::from("veylith-quic-dispatch"))
            .spawn(move || {
                let outbound = OutboundSender::Quic(dispatch_transport);
                while !dispatch_shutdown.load(Ordering::Acquire) {
                    match rx_inbound.recv_timeout(Duration::from_millis(50)) {
                        Ok((peer_addr, msg, last_useful_ms, noop_count, conn_start)) => {
                            if dispatch_inbound_wire_message(
                                msg,
                                peer_addr,
                                &dispatch_inner,
                                &outbound,
                            ) {
                                let ms = u64::try_from(conn_start.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                last_useful_ms.store(ms, Ordering::Release);
                                noop_count.store(0, Ordering::Release);
                            } else {
                                noop_count.fetch_add(1, Ordering::AcqRel);
                            }
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|e| NetError::Io(format!("failed spawning QUIC dispatch thread: {e}")))?;

        if let Ok(mut wg) = transport.worker_handle.lock() {
            *wg = Some(worker);
        }

        let accept_inner = Arc::clone(&inner);
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_active = Arc::new(AtomicUsize::new(0));
        let accept_per_ip = Arc::new(Mutex::new(HashMap::new()));
        let accept_ep = endpoint;

        if let Ok(rt_guard) = transport.runtime.lock() {
            if let Some(rt) = rt_guard.as_ref() {
                rt.spawn(async move {
                    while !accept_shutdown.load(Ordering::Acquire) {
                        let incoming_opt =
                            tokio::time::timeout(Duration::from_millis(100), accept_ep.accept())
                                .await;
                        let Some(incoming) = (match incoming_opt {
                            Ok(v) => v,
                            Err(_) => continue,
                        }) else {
                            break;
                        };
                        let peer_addr = incoming.remote_address();
                        let peer_ip = conn_rate_limit_ip(peer_addr.ip());
                        if accept_inner
                            .lock()
                            .map(|g| g.peer_table.is_banned(&peer_addr))
                            .unwrap_or(true)
                        {
                            incoming.refuse();
                            continue;
                        }
                        if !is_loopback_ip(&peer_ip) {
                            if let Ok(map) = accept_per_ip.lock() {
                                if map.get(&peer_ip).copied().unwrap_or(0) >= MAX_P2P_CONNS_PER_IP {
                                    incoming.refuse();
                                    continue;
                                }
                            }
                        }
                        let prev = accept_active.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_P2P_CONNS {
                            accept_active.fetch_sub(1, Ordering::AcqRel);
                            incoming.refuse();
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
                        let conn_pinned = Arc::clone(&pinned_peers);
                        let conn_tofu = Arc::clone(&tofu_peers);
                        let conn_tx = tx_inbound.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            let conn = match tokio::time::timeout(MAX_P2P_FRAME_DURATION, incoming)
                                .await
                            {
                                Ok(Ok(c)) => c,
                                Ok(Err(_)) | Err(_) => return,
                            };
                            if verify_peer_conn_identity(
                                &conn,
                                peer_addr,
                                &conn_pinned,
                                &conn_tofu,
                                false,
                            )
                            .is_err()
                            {
                                crate::penalize_identity_mismatch(
                                    &conn_inner,
                                    &conn_pinned,
                                    peer_addr,
                                );
                                conn.close(4u32.into(), b"unauthenticated_peer");
                                return;
                            }
                            let conn_start = std::time::Instant::now();
                            let last_useful_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
                            let noop_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
                            let mut consecutive_stream_io_errs = 0u8;
                            let max_idle_ms =
                                u64::try_from(crate::MAX_TCP_IDLE_DURATION.as_millis())
                                    .unwrap_or(30_000);
                            while !conn_shutdown.load(Ordering::Acquire) {
                                if conn_inner
                                    .lock()
                                    .map(|g| g.peer_table.is_banned(&peer_addr))
                                    .unwrap_or(true)
                                {
                                    conn.close(1u32.into(), b"banned");
                                    break;
                                }
                                let now_ms = u64::try_from(conn_start.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                let last_ms = last_useful_ms.load(Ordering::Acquire);
                                if now_ms.saturating_sub(last_ms) >= max_idle_ms
                                    || noop_count.load(Ordering::Acquire)
                                        >= crate::MAX_CONSECUTIVE_NOOP_FRAMES
                                {
                                    conn.close(5u32.into(), b"idle_timeout");
                                    break;
                                }
                                let recv = match tokio::time::timeout(
                                    Duration::from_millis(150),
                                    conn.accept_uni(),
                                )
                                .await
                                {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(_)) => break,
                                    Err(_) => continue,
                                };
                                let pq_only = conn_inner
                                    .lock()
                                    .map(|g| g.pq_only_mode.load(Ordering::Acquire))
                                    .unwrap_or(false);
                                match read_quic_frame(recv, pq_only).await {
                                    Ok(msg) => {
                                        consecutive_stream_io_errs = 0;
                                        if conn_tx
                                            .try_send((
                                                peer_addr,
                                                msg,
                                                Arc::clone(&last_useful_ms),
                                                Arc::clone(&noop_count),
                                                conn_start,
                                            ))
                                            .is_err()
                                        {
                                            tokio::time::sleep(Duration::from_millis(5)).await;
                                        }
                                    }
                                    Err(NetError::FrameTooLarge { .. }) => {
                                        if let Ok(mut g) = conn_inner.lock() {
                                            g.peer_table.adjust(peer_addr, PENALTY_OVERSIZED_FRAME);
                                        }
                                        conn.close(2u32.into(), b"frame_too_large");
                                        break;
                                    }
                                    Err(NetError::EmptyFrame)
                                    | Err(NetError::Serialization(_))
                                    | Err(NetError::Timeout) => {
                                        if let Ok(mut g) = conn_inner.lock() {
                                            let (_, banned) = g
                                                .peer_table
                                                .adjust(peer_addr, PENALTY_INVALID_PAYLOAD);
                                            if banned {
                                                conn.close(3u32.into(), b"banned");
                                                break;
                                            }
                                        }
                                    }
                                    Err(NetError::Io(_)) => {
                                        if conn.close_reason().is_some() {
                                            break;
                                        }
                                        consecutive_stream_io_errs =
                                            consecutive_stream_io_errs.saturating_add(1);
                                        if consecutive_stream_io_errs
                                            >= QUIC_MAX_CONSECUTIVE_STREAM_IO_ERRS
                                        {
                                            penalize_peer(
                                                &conn_inner,
                                                peer_addr,
                                                PENALTY_INVALID_PAYLOAD,
                                            );
                                            conn.close(6u32.into(), b"stream_io_abuse");
                                            break;
                                        }
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                        });
                    }
                });
            }
        }

        Ok((transport, local_addr))
    }

    /// Sends one `WireMessage` over a pooled QUIC unidirectional stream (non-head-of-line-blocking).
    pub(crate) fn send_wire(&self, target: &SocketAddr, msg: &WireMessage) -> Result<(), NetError> {
        let payload = encode_wire_message(msg)?;
        if payload.is_empty() {
            return Err(NetError::EmptyFrame);
        }
        if payload.len() > MAX_P2P_FRAME_BYTES {
            return Err(NetError::FrameTooLarge {
                len: payload.len(),
                max: MAX_P2P_FRAME_BYTES,
            });
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(NetError::Io(String::from(
                "QuicTransport::send_wire must not be called synchronously on a tokio worker thread",
            )));
        }

        let rt_guard = self
            .runtime
            .lock()
            .map_err(|_| NetError::Io(String::from("QUIC runtime poisoned")))?;
        let Some(rt) = rt_guard.as_ref() else {
            return Err(NetError::Io(String::from("QUIC runtime shut down")));
        };
        let handle = rt.handle().clone();
        drop(rt_guard);

        let target = *target;
        handle.block_on(self.send_wire_async(target, &payload))
    }

    /// Spawns a bounded non-blocking outbound QUIC relay onto the tokio runtime so a single
    /// blackholed peer cannot stall `veylith-quic-dispatch`.
    pub(crate) fn send_wire_nonblocking(self: &Arc<Self>, target: SocketAddr, msg: &WireMessage) {
        let Ok(payload) = encode_wire_message(msg) else {
            return;
        };
        if payload.is_empty() || payload.len() > MAX_P2P_FRAME_BYTES {
            return;
        }
        let norm = canonical_sock_addr(target);
        let permit = if matches!(msg, WireMessage::OnionRelay(_)) {
            let Ok(p) = Arc::clone(&self.onion_outbound_permits).try_acquire_owned() else {
                return;
            };
            p
        } else {
            let is_protected = self.is_pinned_peer(&norm)
                || self
                    .inner
                    .lock()
                    .map(|g| g.configured_peers.contains(&norm))
                    .unwrap_or(false);
            let is_consensus = matches!(
                msg,
                WireMessage::DagHeaderBroadcast(_) | WireMessage::CheckpointAttest(_)
            );
            if is_protected && is_consensus {
                match Arc::clone(&self.consensus_outbound_permits).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let Ok(p) = Arc::clone(&self.outbound_permits).try_acquire_owned() else {
                            return;
                        };
                        p
                    }
                }
            } else if is_protected {
                let Ok(p) = Arc::clone(&self.outbound_permits).try_acquire_owned() else {
                    return;
                };
                p
            } else {
                let Ok(p) = Arc::clone(&self.pex_outbound_permits).try_acquire_owned() else {
                    return;
                };
                p
            }
        };
        let handle = {
            let Ok(rt_guard) = self.runtime.lock() else {
                return;
            };
            let Some(rt) = rt_guard.as_ref() else {
                return;
            };
            rt.handle().clone()
        };
        let transport = Arc::clone(self);
        handle.spawn(async move {
            let _permit = permit;
            let _ = transport.send_wire_async(target, &payload).await;
        });
    }

    async fn send_wire_async(&self, target: SocketAddr, payload: &[u8]) -> Result<(), NetError> {
        let cache_key = canonical_sock_addr(target);
        let cached = self.conns.lock().ok().and_then(|mut map| {
            let conn = map.get(&cache_key).cloned()?;
            if conn.close_reason().is_some() {
                map.remove(&cache_key);
                None
            } else {
                Some(conn)
            }
        });

        if let Some(conn) = cached {
            if let Err(err) = verify_peer_conn_identity(
                &conn,
                cache_key,
                &self.pinned_peers,
                &self.tofu_peers,
                true,
            ) {
                conn.close(4u32.into(), b"peer_id_mismatch");
                if let Ok(mut map) = self.conns.lock() {
                    map.remove(&cache_key);
                }
                crate::penalize_identity_mismatch(&self.inner, &self.pinned_peers, cache_key);
                return Err(err);
            }
            match write_quic_payload(&conn, payload).await {
                Ok(()) => {
                    if let Ok(mut g) = self.inner.lock() {
                        g.record_dial_result(cache_key, true);
                    }
                    return Ok(());
                }
                Err(NetError::Timeout) => {
                    conn.close(0u32.into(), b"write_timeout");
                    if let Ok(mut map) = self.conns.lock() {
                        map.remove(&cache_key);
                    }
                    if let Ok(mut g) = self.inner.lock() {
                        g.record_dial_result(cache_key, false);
                    }
                    return Err(NetError::Timeout);
                }
                Err(_) => {
                    if let Ok(mut map) = self.conns.lock() {
                        map.remove(&cache_key);
                    }
                }
            }
        }

        // Coalesce concurrent dials to the same peer using a watch channel subscribed before
        // releasing the mutex so waiters never suffer lost wakeups or re-dial serially on failure.
        let role = {
            let Ok(mut map) = self.dialing_peers.lock() else {
                return Err(NetError::Io(String::from("QUIC dial table poisoned")));
            };
            if let Some(existing_rx) = map.get(&cache_key) {
                Err(existing_rx.clone())
            } else {
                let (tx, rx) = tokio::sync::watch::channel(CoalescedDialOutcome::Pending);
                map.insert(cache_key, rx);
                Ok(DialGuard {
                    map: &self.dialing_peers,
                    key: cache_key,
                    tx,
                    finished: false,
                })
            }
        };

        match role {
            Ok(dial_guard) => {
                self.dial_and_send_as_leader(target, cache_key, payload, dial_guard)
                    .await
            }
            Err(mut rx) => {
                let dial_res: Result<(), NetError> = {
                    let outcome = tokio::time::timeout(
                        Duration::from_millis(QUIC_CONNECT_TIMEOUT_MS),
                        rx.wait_for(|v| !matches!(v, CoalescedDialOutcome::Pending)),
                    )
                    .await;
                    match outcome {
                        Ok(Ok(guard)) => match &*guard {
                            CoalescedDialOutcome::Connected => Ok(()),
                            CoalescedDialOutcome::Timeout | CoalescedDialOutcome::Pending => {
                                Err(NetError::Timeout)
                            }
                            CoalescedDialOutcome::Failed(msg) => Err(NetError::Io(msg.clone())),
                        },
                        Ok(Err(_)) | Err(_) => Err(NetError::Timeout),
                    }
                };
                dial_res?;
                let now_cached = self.conns.lock().ok().and_then(|mut map| {
                    let conn = map.get(&cache_key).cloned()?;
                    if conn.close_reason().is_some() {
                        map.remove(&cache_key);
                        None
                    } else {
                        Some(conn)
                    }
                });
                let Some(conn) = now_cached else {
                    return Err(NetError::Io(String::from(
                        "coalesced QUIC connection unavailable",
                    )));
                };
                let res = write_quic_payload(&conn, payload).await;
                if matches!(res, Err(NetError::Timeout)) {
                    conn.close(0u32.into(), b"write_timeout");
                    if let Ok(mut map) = self.conns.lock() {
                        map.remove(&cache_key);
                    }
                }
                if let Ok(mut g) = self.inner.lock() {
                    g.record_dial_result(cache_key, res.is_ok());
                }
                res
            }
        }
    }

    async fn dial_and_send_as_leader(
        &self,
        target: SocketAddr,
        cache_key: SocketAddr,
        payload: &[u8],
        dial_guard: DialGuard<'_>,
    ) -> Result<(), NetError> {
        let connecting = match self.endpoint.connect(target, "localhost") {
            Ok(c) => c,
            Err(e) => {
                let msg = e.to_string();
                dial_guard.finish(CoalescedDialOutcome::Failed(msg.clone()));
                return Err(NetError::Io(msg));
            }
        };
        let conn =
            match tokio::time::timeout(Duration::from_millis(QUIC_CONNECT_TIMEOUT_MS), connecting)
                .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    if let Ok(mut g) = self.inner.lock() {
                        g.record_dial_result(cache_key, false);
                    }
                    let msg = e.to_string();
                    dial_guard.finish(CoalescedDialOutcome::Failed(msg.clone()));
                    return Err(NetError::Io(msg));
                }
                Err(_) => {
                    if let Ok(mut g) = self.inner.lock() {
                        g.record_dial_result(cache_key, false);
                    }
                    dial_guard.finish(CoalescedDialOutcome::Timeout);
                    return Err(NetError::Timeout);
                }
            };

        if let Err(err) =
            verify_peer_conn_identity(&conn, cache_key, &self.pinned_peers, &self.tofu_peers, true)
        {
            conn.close(4u32.into(), b"peer_id_mismatch");
            crate::penalize_identity_mismatch(&self.inner, &self.pinned_peers, cache_key);
            if let Ok(mut g) = self.inner.lock() {
                g.record_dial_result(cache_key, false);
            }
            dial_guard.finish(CoalescedDialOutcome::Failed(err.to_string()));
            return Err(err);
        }

        if let Ok(mut map) = self.conns.lock() {
            if !map.contains_key(&cache_key) && map.len() >= MAX_KNOWN_PEERS {
                if let Some(evict) = map.keys().next().copied() {
                    if let Some(old_conn) = map.remove(&evict) {
                        old_conn.close(0u32.into(), b"cache_evict");
                    }
                }
            }
            if let Some(prev) = map.insert(cache_key, conn.clone()) {
                prev.close(0u32.into(), b"replaced");
            }
        }
        dial_guard.finish(CoalescedDialOutcome::Connected);

        let res = write_quic_payload(&conn, payload).await;
        if matches!(res, Err(NetError::Timeout)) {
            conn.close(0u32.into(), b"write_timeout");
            if let Ok(mut map) = self.conns.lock() {
                map.remove(&cache_key);
            }
        }
        if let Ok(mut g) = self.inner.lock() {
            g.record_dial_result(cache_key, res.is_ok());
        }
        res
    }

    /// Gracefully drains active QUIC connections and stops the runtime within 500ms.
    pub(crate) fn shutdown(&self) {
        if let Ok(mut map) = self.conns.lock() {
            for (_, conn) in map.drain() {
                conn.close(0u32.into(), b"shutdown");
            }
        }
        self.endpoint.close(0u32.into(), b"shutdown");
        if let Ok(mut wg) = self.worker_handle.lock() {
            if let Some(handle) = wg.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut rg) = self.runtime.lock() {
            if let Some(rt) = rg.take() {
                rt.shutdown_timeout(Duration::from_millis(500));
            }
        }
    }
}

impl Drop for QuicTransport {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn raw_client_send_oversized_and_bad_frames(
        target: SocketAddr,
        forged_msgs: &[WireMessage],
        oversized_len: Option<u32>,
    ) -> Result<SocketAddr, NetError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| NetError::Io(e.to_string()))?;
        let provider = crate::pq_tls::pq_only_tls_crypto_provider();
        let mut tcfg = quinn::TransportConfig::default();
        tcfg.max_concurrent_uni_streams(64u32.into());
        let (cert_der, key_bytes) = generate_quic_identity_cert()?;
        let client_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.as_slice().to_vec()));
        let client_cfg = build_quic_client_config_with_cert(
            provider,
            Arc::new(tcfg),
            Some((cert_der, client_key)),
        )?;

        let forged_payloads: Vec<Vec<u8>> = forged_msgs
            .iter()
            .map(encode_wire_message)
            .collect::<Result<_, _>>()?;

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|_| NetError::Timeout)?;
        let res: Result<SocketAddr, NetError> = rt.block_on(async move {
            let mut ep =
                quinn::Endpoint::client(bind_addr).map_err(|e| NetError::Io(e.to_string()))?;
            let local = ep.local_addr().map_err(|e| NetError::Io(e.to_string()))?;
            ep.set_default_client_config(client_cfg);
            let conn = ep
                .connect(target, "localhost")
                .map_err(|e| NetError::Io(e.to_string()))?
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;

            for payload in forged_payloads {
                let _ = write_quic_payload(&conn, &payload).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if let Some(bad_len) = oversized_len {
                if let Ok(mut send) = conn.open_uni().await {
                    let _ = send.write_all(&bad_len.to_be_bytes()).await;
                    let _ = send.finish();
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), ep.wait_idle()).await;
            ep.close(0u32.into(), b"test-done");
            Ok(local)
        });
        rt.shutdown_timeout(Duration::from_millis(200));
        res
    }

    pub(crate) fn raw_unauthenticated_client_connect(target: SocketAddr) -> Result<(), NetError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| NetError::Io(e.to_string()))?;
        let provider = crate::pq_tls::pq_only_tls_crypto_provider();
        let client_cfg = build_quic_client_config_with_cert(
            provider,
            Arc::new(quinn::TransportConfig::default()),
            None,
        )?;
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().map_err(|_| NetError::Timeout)?;
        let res = rt.block_on(async move {
            let mut ep =
                quinn::Endpoint::client(bind_addr).map_err(|e| NetError::Io(e.to_string()))?;
            ep.set_default_client_config(client_cfg);
            let conn = ep
                .connect(target, "localhost")
                .map_err(|e| NetError::Io(e.to_string()))?
                .await
                .map_err(|_| NetError::InvalidHandshake)?;
            let closed = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
            ep.close(0u32.into(), b"probe-done");
            match closed {
                Ok(_) => Err(NetError::InvalidHandshake),
                Err(_) => Ok(()),
            }
        });
        rt.shutdown_timeout(Duration::from_millis(200));
        res
    }
}
