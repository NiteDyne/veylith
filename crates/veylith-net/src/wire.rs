use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::{CryptoRngCore, OsRng};
use serde::{Deserialize, Serialize};
use veylith_consensus::{compute_batch_root, DagHeader, MAX_BATCH_TX_DIGESTS};
use veylith_crypto::is_valid_non_identity_point;
use veylith_crypto::onion::{verify_schnorr, OnionKeypair, OnionPacket};
use veylith_ledger::codec::{BinReader, BinWriter};
use veylith_ledger::VeyTx;
use zeroize::{Zeroize, Zeroizing};

use crate::{NetError, MAX_PEX_PEERS};

/// Maximum serialized P2P wire frame size in bytes (2 MiB).
pub const MAX_P2P_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum wall-clock time permitted to finish reading a single P2P frame (anti-Slowloris).
pub(crate) const MAX_P2P_FRAME_DURATION: Duration = Duration::from_secs(3);
/// Overhead appended to encrypted wire ciphertext (32-byte keyed BLAKE3 MAC tag).
pub(crate) const WIRE_MAC_LEN: usize = 32;
/// Domain separator for server static identity Schnorr proof in TCP P2P handshake v2.
const TCP_HANDSHAKE_SRV_DOMAIN: &[u8] = b"veylith.p2p.tcp.srv.v2";
/// Domain separator for client static identity Schnorr proof in TCP P2P handshake v2.
const TCP_HANDSHAKE_CLI_DOMAIN: &[u8] = b"veylith.p2p.tcp.cli.v2";

/// Validator Schnorr attestation gossipped over P2P to assemble `2f+1` quorum checkpoint bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCheckpointAttestation {
    pub epoch: u64,
    pub next_round: u64,
    pub bundle_digest: [u8; 32],
    pub validator_burn_commitment: [u8; 32],
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
}

/// Canonical encrypted-binary P2P protocol messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMessage {
    /// Dandelion++ Stem phase transaction (single-relay privacy propagation, zero hop metadata).
    TxStem(Box<VeyTx>),
    /// Dandelion++ Fluff phase transaction (full mesh broadcast).
    TxFluff(Box<VeyTx>),
    /// Uncertified VeyDAG round header broadcast.
    DagHeaderBroadcast(Box<DagHeader>),
    /// Bounded Peer Exchange list (`<= MAX_PEX_PEERS`).
    PeerExchange(Vec<SocketAddr>),
    /// Constant-size 2-to-4-hop Sphinx onion ingress packet (`ONION_PACKET_BYTES` bytes).
    OnionRelay(Box<OnionPacket>),
    /// Ordered transaction-digest manifest matching a `DagHeader::tx_batch_root`.
    BatchManifest {
        batch_root: [u8; 32],
        tx_digests: Vec<[u8; 32]>,
    },
    /// Validator Schnorr attestation for a deterministic `CheckpointSyncBundle` digest.
    CheckpointAttest(P2pCheckpointAttestation),
}

/// Encodes a `WireMessage` into canonical compact binary framing (eliminating ASCII JSON tags).
pub fn encode_wire_message(msg: &WireMessage) -> Result<Vec<u8>, NetError> {
    match msg {
        WireMessage::TxStem(tx) => {
            let body = tx.encode_binary();
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(0);
            out.extend_from_slice(&body);
            Ok(out)
        }
        WireMessage::TxFluff(tx) => {
            let body = tx.encode_binary();
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(1);
            out.extend_from_slice(&body);
            Ok(out)
        }
        WireMessage::DagHeaderBroadcast(hdr) => {
            let body = hdr.encode_binary();
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(2);
            out.extend_from_slice(&body);
            Ok(out)
        }
        WireMessage::PeerExchange(addrs) => {
            if addrs.len() > MAX_PEX_PEERS {
                return Err(NetError::Serialization(format!(
                    "PeerExchange count {} exceeds limit {MAX_PEX_PEERS}",
                    addrs.len()
                )));
            }
            let mut w = BinWriter::with_capacity(5 + addrs.len() * 19);
            w.write_u8(3);
            w.write_u32(addrs.len() as u32);
            for addr in addrs {
                match addr {
                    SocketAddr::V4(v4) => {
                        w.write_u8(4);
                        for &b in &v4.ip().octets() {
                            w.write_u8(b);
                        }
                        w.write_u32(u32::from(v4.port()));
                    }
                    SocketAddr::V6(v6) => {
                        w.write_u8(6);
                        for &b in &v6.ip().octets() {
                            w.write_u8(b);
                        }
                        w.write_u32(u32::from(v6.port()));
                    }
                }
            }
            Ok(w.into_vec())
        }
        WireMessage::OnionRelay(pkt) => {
            let body = pkt
                .encode_bytes()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(4);
            out.extend_from_slice(&body);
            Ok(out)
        }
        WireMessage::BatchManifest {
            batch_root,
            tx_digests,
        } => {
            if tx_digests.is_empty() || tx_digests.len() > MAX_BATCH_TX_DIGESTS {
                return Err(NetError::Serialization(format!(
                    "BatchManifest digest count {} out of range 1..={MAX_BATCH_TX_DIGESTS}",
                    tx_digests.len()
                )));
            }
            if compute_batch_root(tx_digests) != *batch_root {
                return Err(NetError::Serialization(String::from(
                    "BatchManifest batch_root mismatch against tx_digests",
                )));
            }
            let mut w = BinWriter::with_capacity(1 + 32 + 5 + tx_digests.len() * 32);
            w.write_u8(5);
            w.write_bytes32(batch_root);
            w.write_u32(tx_digests.len() as u32);
            for d in tx_digests {
                w.write_bytes32(d);
            }
            Ok(w.into_vec())
        }
        WireMessage::CheckpointAttest(att) => {
            let mut w = BinWriter::with_capacity(1 + 8 + 8 + 32 * 4);
            w.write_u8(6);
            w.write_u64(att.epoch);
            w.write_u64(att.next_round);
            w.write_bytes32(&att.bundle_digest);
            w.write_bytes32(&att.validator_burn_commitment);
            w.write_bytes32(&att.sig_r);
            w.write_bytes32(&att.sig_s);
            Ok(w.into_vec())
        }
    }
}

/// Decodes a canonical compact binary `WireMessage`, enforcing strict size and trailing-byte checks.
pub fn decode_wire_message(bytes: &[u8]) -> Result<WireMessage, NetError> {
    let Some((&tag, body)) = bytes.split_first() else {
        return Err(NetError::EmptyFrame);
    };
    match tag {
        0 => VeyTx::decode_binary(body)
            .map(|tx| WireMessage::TxStem(Box::new(tx)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        1 => VeyTx::decode_binary(body)
            .map(|tx| WireMessage::TxFluff(Box::new(tx)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        2 => DagHeader::decode_binary(body)
            .map(|hdr| WireMessage::DagHeaderBroadcast(Box::new(hdr)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        3 => {
            let mut r = BinReader::new(body);
            let count = r
                .read_len(MAX_PEX_PEERS)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let mut addrs = Vec::with_capacity(count);
            for _ in 0..count {
                let family = r
                    .read_u8()
                    .map_err(|e| NetError::Serialization(e.to_string()))?;
                let ip = match family {
                    4 => {
                        let mut oct = [0u8; 4];
                        for b in &mut oct {
                            *b = r
                                .read_u8()
                                .map_err(|e| NetError::Serialization(e.to_string()))?;
                        }
                        IpAddr::V4(Ipv4Addr::from(oct))
                    }
                    6 => {
                        let mut oct = [0u8; 16];
                        for b in &mut oct {
                            *b = r
                                .read_u8()
                                .map_err(|e| NetError::Serialization(e.to_string()))?;
                        }
                        IpAddr::V6(Ipv6Addr::from(oct))
                    }
                    _ => {
                        return Err(NetError::Serialization(String::from(
                            "invalid IP address family in PeerExchange",
                        )));
                    }
                };
                let port_u32 = r
                    .read_u32()
                    .map_err(|e| NetError::Serialization(e.to_string()))?;
                let port = u16::try_from(port_u32).map_err(|_| {
                    NetError::Serialization(String::from("invalid port in PeerExchange"))
                })?;
                addrs.push(SocketAddr::new(ip, port));
            }
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::PeerExchange(addrs))
        }
        4 => OnionPacket::decode_bytes(body)
            .map(|pkt| WireMessage::OnionRelay(Box::new(pkt)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        5 => {
            let mut r = BinReader::new(body);
            let batch_root = r
                .read_bytes32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let count = r
                .read_len(MAX_BATCH_TX_DIGESTS)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            if count == 0 {
                return Err(NetError::Serialization(String::from(
                    "BatchManifest cannot contain zero tx_digests",
                )));
            }
            let mut tx_digests = Vec::with_capacity(count);
            for _ in 0..count {
                tx_digests.push(
                    r.read_bytes32()
                        .map_err(|e| NetError::Serialization(e.to_string()))?,
                );
            }
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            if compute_batch_root(&tx_digests) != batch_root {
                return Err(NetError::Serialization(String::from(
                    "BatchManifest batch_root verification failed",
                )));
            }
            Ok(WireMessage::BatchManifest {
                batch_root,
                tx_digests,
            })
        }
        6 => {
            let mut r = BinReader::new(body);
            let epoch = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let next_round = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let bundle_digest = r
                .read_bytes32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let validator_burn_commitment = r
                .read_bytes32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let sig_r = r
                .read_bytes32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let sig_s = r
                .read_bytes32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::CheckpointAttest(P2pCheckpointAttestation {
                epoch,
                next_round,
                bundle_digest,
                validator_burn_commitment,
                sig_r,
                sig_s,
            }))
        }
        _ => Err(NetError::Serialization(format!(
            "unknown binary WireMessage tag {tag}"
        ))),
    }
}

pub(crate) fn read_exact_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), NetError> {
    let mut done = 0usize;
    while done < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(NetError::Io(String::from(
                "P2P frame read deadline exceeded",
            )));
        }
        let remaining = deadline.saturating_duration_since(now);
        // Clamp to >= 1ms so sub-millisecond remainders never round to 0 (infinite socket timeout).
        let slice_timeout = remaining.clamp(Duration::from_millis(1), Duration::from_millis(150));
        let _ = stream.set_read_timeout(Some(slice_timeout));
        match stream.read(&mut buf[done..]) {
            Ok(0) => return Err(NetError::Io(String::from("peer closed connection"))),
            Ok(n) => done += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(NetError::Io(String::from("P2P frame slowloris timeout")));
                }
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        }
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    Ok(())
}

fn random_ephemeral_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
    loop {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn derive_session_keys_v2(
    is_initiator: bool,
    transcript: &[u8; 128],
    dh_ee: &[u8; 32],
    dh_es: &[u8; 32],
    dh_se: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let mut kdf = blake3::Hasher::new_derive_key("veylith.p2p.session.v2");
    kdf.update(transcript);
    kdf.update(dh_ee);
    kdf.update(dh_es);
    kdf.update(dh_se);
    let mut block = Zeroizing::new([0u8; 128]);
    kdf.finalize_xof().fill(&mut block[..]);
    let mut c2s_enc = [0u8; 32];
    let mut c2s_mac = [0u8; 32];
    let mut s2c_enc = [0u8; 32];
    let mut s2c_mac = [0u8; 32];
    c2s_enc.copy_from_slice(&block[0..32]);
    c2s_mac.copy_from_slice(&block[32..64]);
    s2c_enc.copy_from_slice(&block[64..96]);
    s2c_mac.copy_from_slice(&block[96..128]);
    if is_initiator {
        (c2s_enc, c2s_mac, s2c_enc, s2c_mac)
    } else {
        (s2c_enc, s2c_mac, c2s_enc, c2s_mac)
    }
}

fn build_handshake_transcript(
    client_ephem: &[u8; 32],
    client_static: &[u8; 32],
    server_ephem: &[u8; 32],
    server_static: &[u8; 32],
) -> [u8; 128] {
    let mut t = [0u8; 128];
    t[0..32].copy_from_slice(client_ephem);
    t[32..64].copy_from_slice(client_static);
    t[64..96].copy_from_slice(server_ephem);
    t[96..128].copy_from_slice(server_static);
    t
}

fn decompress_non_identity(bytes: &[u8; 32]) -> Result<RistrettoPoint, NetError> {
    CompressedRistretto(*bytes)
        .decompress()
        .filter(|_| is_valid_non_identity_point(bytes))
        .ok_or(NetError::InvalidHandshake)
}

pub(crate) fn apply_frame_cipher(key: &[u8; 32], counter: u64, data: &mut [u8]) {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&counter.to_le_bytes());
    let mut xof = h.finalize_xof();
    let mut pad = Zeroizing::new([0u8; 1024]);
    for chunk in data.chunks_mut(1024) {
        let len = chunk.len();
        xof.fill(&mut pad[..len]);
        for (b, k) in chunk.iter_mut().zip(pad[..len].iter()) {
            *b ^= *k;
        }
    }
}

pub(crate) fn compute_frame_mac(
    mac_key: &[u8; 32],
    counter: u64,
    len_be: &[u8; 4],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(&counter.to_le_bytes());
    mac.update(len_be);
    mac.update(ciphertext);
    *mac.finalize().as_bytes()
}

/// Mutually authenticated encrypted TCP P2P transport using static+ephemeral Ristretto255 ECDH,
/// Schnorr identity proofs, and keyed BLAKE3 Encrypt-then-MAC.
pub struct EncryptedPeerStream {
    stream: TcpStream,
    peer_static_pubkey: [u8; 32],
    send_enc: [u8; 32],
    send_mac: [u8; 32],
    recv_enc: [u8; 32],
    recv_mac: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
}

impl Drop for EncryptedPeerStream {
    fn drop(&mut self) {
        self.send_enc.zeroize();
        self.send_mac.zeroize();
        self.recv_enc.zeroize();
        self.recv_mac.zeroize();
    }
}

impl EncryptedPeerStream {
    /// Returns the authenticated 32-byte static Ristretto255 public key of the remote peer.
    pub fn peer_static_pubkey(&self) -> [u8; 32] {
        self.peer_static_pubkey
    }

    /// Connects to `target` using an ephemeral local identity (convenience helper for standalone tests).
    pub fn connect(target: &SocketAddr) -> Result<Self, NetError> {
        let local_id = OnionKeypair::generate(&mut OsRng);
        Self::connect_authenticated(target, &local_id, None)
    }

    /// Connects to `target` and completes the mutual static+ephemeral Ristretto255 v2 handshake.
    /// If `expected_peer_pubkey` is `Some`, fails with `NetError::InvalidHandshake` on mismatch.
    pub fn connect_authenticated(
        target: &SocketAddr,
        local_identity: &OnionKeypair,
        expected_peer_pubkey: Option<[u8; 32]>,
    ) -> Result<Self, NetError> {
        let mut stream = TcpStream::connect_timeout(target, Duration::from_millis(400))
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

        let mut ephem_sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let client_ephem = RistrettoPoint::mul_base(&ephem_sk).compress().to_bytes();
        let client_static = local_identity.public();
        let mut msg1 = [0u8; 64];
        msg1[0..32].copy_from_slice(&client_ephem);
        msg1[32..64].copy_from_slice(&client_static);
        stream
            .write_all(&msg1)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut msg2 = [0u8; 128];
        read_exact_with_deadline(&mut stream, &mut msg2, deadline)?;
        let mut server_ephem = [0u8; 32];
        let mut server_static = [0u8; 32];
        let mut srv_r = [0u8; 32];
        let mut srv_s = [0u8; 32];
        server_ephem.copy_from_slice(&msg2[0..32]);
        server_static.copy_from_slice(&msg2[32..64]);
        srv_r.copy_from_slice(&msg2[64..96]);
        srv_s.copy_from_slice(&msg2[96..128]);

        let server_ephem_pt = decompress_non_identity(&server_ephem)?;
        let server_static_pt = decompress_non_identity(&server_static)?;
        if let Some(expected) = expected_peer_pubkey {
            if server_static != expected {
                return Err(NetError::InvalidHandshake);
            }
        }
        let transcript = build_handshake_transcript(
            &client_ephem,
            &client_static,
            &server_ephem,
            &server_static,
        );
        if !verify_schnorr(
            &server_static,
            TCP_HANDSHAKE_SRV_DOMAIN,
            &transcript,
            &srv_r,
            &srv_s,
        ) {
            return Err(NetError::InvalidHandshake);
        }

        let (cli_r, cli_s) =
            local_identity.sign_schnorr(&mut OsRng, TCP_HANDSHAKE_CLI_DOMAIN, &transcript);
        let mut msg3 = [0u8; 64];
        msg3[0..32].copy_from_slice(&cli_r);
        msg3[32..64].copy_from_slice(&cli_s);
        stream
            .write_all(&msg3)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let dh_ee = Zeroizing::new((*ephem_sk * server_ephem_pt).compress().to_bytes());
        let dh_es = Zeroizing::new((*ephem_sk * server_static_pt).compress().to_bytes());
        let dh_se = Zeroizing::new(local_identity.ecdh_shared(&server_ephem_pt));
        ephem_sk.zeroize();
        let (send_enc, send_mac, recv_enc, recv_mac) =
            derive_session_keys_v2(true, &transcript, &dh_ee, &dh_es, &dh_se);

        Ok(Self {
            stream,
            peer_static_pubkey: server_static,
            send_enc,
            send_mac,
            recv_enc,
            recv_mac,
            send_counter: 0,
            recv_counter: 0,
        })
    }

    /// Accepts an inbound `TcpStream` using an ephemeral local identity (convenience helper for standalone tests).
    pub fn accept(stream: TcpStream) -> Result<Self, NetError> {
        let local_id = OnionKeypair::generate(&mut OsRng);
        Self::accept_authenticated(stream, &local_id)
    }

    /// Accepts an inbound `TcpStream` and completes the responder side of the mutual static+ephemeral v2 handshake.
    pub fn accept_authenticated(
        mut stream: TcpStream,
        local_identity: &OnionKeypair,
    ) -> Result<Self, NetError> {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut msg1 = [0u8; 64];
        read_exact_with_deadline(&mut stream, &mut msg1, deadline)?;
        let mut client_ephem = [0u8; 32];
        let mut client_static = [0u8; 32];
        client_ephem.copy_from_slice(&msg1[0..32]);
        client_static.copy_from_slice(&msg1[32..64]);

        let client_ephem_pt = decompress_non_identity(&client_ephem)?;
        let client_static_pt = decompress_non_identity(&client_static)?;

        let mut ephem_sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let server_ephem = RistrettoPoint::mul_base(&ephem_sk).compress().to_bytes();
        let server_static = local_identity.public();
        let transcript = build_handshake_transcript(
            &client_ephem,
            &client_static,
            &server_ephem,
            &server_static,
        );
        let (srv_r, srv_s) =
            local_identity.sign_schnorr(&mut OsRng, TCP_HANDSHAKE_SRV_DOMAIN, &transcript);
        let mut msg2 = [0u8; 128];
        msg2[0..32].copy_from_slice(&server_ephem);
        msg2[32..64].copy_from_slice(&server_static);
        msg2[64..96].copy_from_slice(&srv_r);
        msg2[96..128].copy_from_slice(&srv_s);
        stream
            .write_all(&msg2)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let mut msg3 = [0u8; 64];
        read_exact_with_deadline(&mut stream, &mut msg3, deadline)?;
        let mut cli_r = [0u8; 32];
        let mut cli_s = [0u8; 32];
        cli_r.copy_from_slice(&msg3[0..32]);
        cli_s.copy_from_slice(&msg3[32..64]);
        if !verify_schnorr(
            &client_static,
            TCP_HANDSHAKE_CLI_DOMAIN,
            &transcript,
            &cli_r,
            &cli_s,
        ) {
            return Err(NetError::InvalidHandshake);
        }

        let dh_ee = Zeroizing::new((*ephem_sk * client_ephem_pt).compress().to_bytes());
        let dh_es = Zeroizing::new(local_identity.ecdh_shared(&client_ephem_pt));
        let dh_se = Zeroizing::new((*ephem_sk * client_static_pt).compress().to_bytes());
        ephem_sk.zeroize();
        let (send_enc, send_mac, recv_enc, recv_mac) =
            derive_session_keys_v2(false, &transcript, &dh_ee, &dh_es, &dh_se);

        Ok(Self {
            stream,
            peer_static_pubkey: client_static,
            send_enc,
            send_mac,
            recv_enc,
            recv_mac,
            send_counter: 0,
            recv_counter: 0,
        })
    }

    /// Encrypts and writes a binary `WireMessage` frame `[u32::be len][ciphertext][32B MAC]`.
    pub fn write_msg(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        let mut buf = Zeroizing::new(encode_wire_message(msg)?);
        if buf.is_empty() {
            return Err(NetError::EmptyFrame);
        }
        if buf.len() > MAX_P2P_FRAME_BYTES {
            return Err(NetError::FrameTooLarge {
                len: buf.len(),
                max: MAX_P2P_FRAME_BYTES,
            });
        }
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or_else(|| NetError::Io(String::from("P2P frame counter exhausted")))?;
        let len_be = u32::try_from(buf.len())
            .map_err(|_| NetError::FrameTooLarge {
                len: buf.len(),
                max: MAX_P2P_FRAME_BYTES,
            })?
            .to_be_bytes();
        apply_frame_cipher(&self.send_enc, counter, &mut buf);
        let mac = compute_frame_mac(&self.send_mac, counter, &len_be, &buf);
        self.stream
            .write_all(&len_be)
            .and_then(|_| self.stream.write_all(&buf))
            .and_then(|_| self.stream.write_all(&mac))
            .and_then(|_| self.stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))
    }

    /// Reads, authenticates, decrypts, and decodes a binary `WireMessage` frame.
    pub fn read_msg(&mut self) -> Result<WireMessage, NetError> {
        let mut probe = [0u8; 1];
        match self.stream.peek(&mut probe) {
            Ok(0) => return Err(NetError::Io(String::from("peer closed connection"))),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(NetError::Timeout);
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        }

        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut len_be = [0u8; 4];
        read_exact_with_deadline(&mut self.stream, &mut len_be, deadline)?;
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
        read_exact_with_deadline(&mut self.stream, &mut buf, deadline)?;
        let mut mac = [0u8; WIRE_MAC_LEN];
        read_exact_with_deadline(&mut self.stream, &mut mac, deadline)?;

        let counter = self.recv_counter;
        let expected_mac = compute_frame_mac(&self.recv_mac, counter, &len_be, &buf);
        if blake3::Hash::from(expected_mac) != blake3::Hash::from(mac) {
            return Err(NetError::Serialization(String::from(
                "encrypted P2P frame MAC mismatch",
            )));
        }
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or_else(|| NetError::Io(String::from("P2P recv counter exhausted")))?;

        apply_frame_cipher(&self.recv_enc, counter, &mut buf);
        decode_wire_message(&buf)
    }

    /// Borrows the underlying raw TCP stream for low-level adversarial framing tests.
    #[cfg(test)]
    pub(crate) fn inner_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }
}
