//! Multiplexed TLS 1.3 QUIC P2P transport backed by `quinn` + `rustls` (`ring`).

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::{
    decode_wire_message, dispatch_inbound_wire_message, encode_wire_message, NetError, NodeInner,
    OutboundSender, P2pConnGuard, WireMessage, MAX_KNOWN_PEERS, MAX_P2P_CONNS,
    MAX_P2P_CONNS_PER_IP, MAX_P2P_FRAME_BYTES, MAX_P2P_FRAME_DURATION, PENALTY_INVALID_PAYLOAD,
    PENALTY_OVERSIZED_FRAME,
};

const QUIC_ALPN: &[u8] = b"veylith-p2p/1";
const QUIC_IDLE_TIMEOUT_SECS: u64 = 15;
const QUIC_CONNECT_TIMEOUT_MS: u64 = 800;
const QUIC_INBOUND_QUEUE_CAP: usize = 2_048;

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
        if end_entity.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        // Validate X.509 DER structure; P2P nodes self-sign ephemeral TLS certs and
        // authenticate consensus headers and transactions at the cryptographic layer.
        ParsedCertificate::try_from(end_entity)?;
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

fn build_quic_configs() -> Result<(quinn::ServerConfig, quinn::ClientConfig), NetError> {
    let cert_key = rcgen::generate_simple_self_signed(vec![
        String::from("localhost"),
        String::from("127.0.0.1"),
        String::from("::1"),
    ])
    .map_err(|e| NetError::Io(format!("failed generating QUIC P2P certificate: {e}")))?;
    let cert_der = cert_key.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert_key.signing_key.serialize_der(),
    ));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Io(format!("QUIC server TLS 1.3 setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| NetError::Io(format!("QUIC server cert setup failed: {e}")))?;
    tls_server.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    tls_server.max_early_data_size = 0;

    let quic_server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_server)
        .map_err(|e| NetError::Io(format!("QUIC server crypto setup failed: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));

    let mut transport_cfg = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS)) {
        transport_cfg.max_idle_timeout(Some(idle));
    }
    transport_cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    transport_cfg.max_concurrent_uni_streams(64u32.into());
    let shared_transport = Arc::new(transport_cfg);
    server_cfg.transport_config(Arc::clone(&shared_transport));

    let client_cfg = build_quic_client_config(provider, shared_transport)?;
    Ok((server_cfg, client_cfg))
}

fn build_quic_client_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    transport: Arc<quinn::TransportConfig>,
) -> Result<quinn::ClientConfig, NetError> {
    let verifier = Arc::new(P2pSelfSignedCertVerifier::new(
        provider.signature_verification_algorithms,
    ));
    let mut tls_client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Io(format!("QUIC client TLS 1.3 setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_client.alpn_protocols = vec![QUIC_ALPN.to_vec()];

    let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_client)
        .map_err(|e| NetError::Io(format!("QUIC client crypto setup failed: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
    client_cfg.transport_config(transport);
    Ok(client_cfg)
}

async fn read_quic_frame(mut recv: quinn::RecvStream) -> Result<WireMessage, NetError> {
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

    let mut buf = vec![0u8; frame_len];
    tokio::time::timeout_at(deadline, recv.read_exact(&mut buf))
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Io(e.to_string()))?;
    decode_wire_message(&buf)
}

async fn write_quic_payload(conn: &quinn::Connection, payload: &[u8]) -> Result<(), NetError> {
    let len_be = u32::try_from(payload.len())
        .map_err(|_| NetError::FrameTooLarge {
            len: payload.len(),
            max: MAX_P2P_FRAME_BYTES,
        })?
        .to_be_bytes();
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
}

/// Asynchronous `quinn` QUIC transport exposed synchronously to `P2pNode`.
pub struct QuicTransport {
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    endpoint: quinn::Endpoint,
    conns: Mutex<HashMap<SocketAddr, quinn::Connection>>,
    worker_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl QuicTransport {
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

        let (server_cfg, client_cfg) = build_quic_configs()?;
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

        let (tx_inbound, rx_inbound) =
            std_mpsc::sync_channel::<(SocketAddr, WireMessage)>(QUIC_INBOUND_QUEUE_CAP);

        let transport = Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            endpoint: endpoint.clone(),
            conns: Mutex::new(HashMap::new()),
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
                        Ok((peer_addr, msg)) => {
                            dispatch_inbound_wire_message(
                                msg,
                                peer_addr,
                                &dispatch_inner,
                                &outbound,
                            );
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
                        let peer_ip = peer_addr.ip();
                        if accept_inner
                            .lock()
                            .map(|g| g.peer_table.is_banned(&peer_addr))
                            .unwrap_or(true)
                        {
                            incoming.refuse();
                            continue;
                        }
                        if !peer_ip.is_loopback() {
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
                        let conn_tx = tx_inbound.clone();
                        tokio::spawn(async move {
                            let _guard = guard;
                            let conn = match incoming.await {
                                Ok(c) => c,
                                Err(_) => return,
                            };
                            while !conn_shutdown.load(Ordering::Acquire) {
                                if conn_inner
                                    .lock()
                                    .map(|g| g.peer_table.is_banned(&peer_addr))
                                    .unwrap_or(true)
                                {
                                    conn.close(1u32.into(), b"banned");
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
                                match read_quic_frame(recv).await {
                                    Ok(msg) => {
                                        if conn_tx.try_send((peer_addr, msg)).is_err() {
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
                                    Err(NetError::EmptyFrame) | Err(NetError::Serialization(_)) => {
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
                                    Err(NetError::Timeout) | Err(NetError::Io(_)) => continue,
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

    async fn send_wire_async(&self, target: SocketAddr, payload: &[u8]) -> Result<(), NetError> {
        let cached = self.conns.lock().ok().and_then(|mut map| {
            let conn = map.get(&target).cloned()?;
            if conn.close_reason().is_some() {
                map.remove(&target);
                None
            } else {
                Some(conn)
            }
        });

        if let Some(conn) = cached {
            if write_quic_payload(&conn, payload).await.is_ok() {
                return Ok(());
            }
            if let Ok(mut map) = self.conns.lock() {
                map.remove(&target);
            }
        }

        let connecting = self
            .endpoint
            .connect(target, "localhost")
            .map_err(|e| NetError::Io(e.to_string()))?;
        let conn = tokio::time::timeout(Duration::from_millis(QUIC_CONNECT_TIMEOUT_MS), connecting)
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Io(e.to_string()))?;

        if let Ok(mut map) = self.conns.lock() {
            if !map.contains_key(&target) && map.len() >= MAX_KNOWN_PEERS {
                if let Some(evict) = map.keys().next().copied() {
                    map.remove(&evict);
                }
            }
            map.insert(target, conn.clone());
        }
        write_quic_payload(&conn, payload).await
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
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tcfg = quinn::TransportConfig::default();
        tcfg.max_concurrent_uni_streams(64u32.into());
        let client_cfg = build_quic_client_config(provider, Arc::new(tcfg))?;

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
}
