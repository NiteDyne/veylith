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
use veylith_crypto::onion::OnionPacket;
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

fn derive_session_keys(
    is_initiator: bool,
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
    shared: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let mut kdf = blake3::Hasher::new_derive_key("veylith.p2p.session.v1");
    kdf.update(client_pub);
    kdf.update(server_pub);
    kdf.update(shared);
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

/// Authenticated encrypted TCP P2P transport using ephemeral Ristretto255 ECDH + keyed BLAKE3 Encrypt-then-MAC.
pub struct EncryptedPeerStream {
    stream: TcpStream,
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
    /// Connects to `target` and completes an ephemeral Ristretto255 ECDH session handshake.
    pub fn connect(target: &SocketAddr) -> Result<Self, NetError> {
        let mut stream = TcpStream::connect_timeout(target, Duration::from_millis(400))
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

        let mut sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let client_pub = RistrettoPoint::mul_base(&sk).compress().to_bytes();
        stream
            .write_all(&client_pub)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut server_pub = [0u8; 32];
        read_exact_with_deadline(&mut stream, &mut server_pub, deadline)?;
        let Some(peer_pt) = CompressedRistretto(server_pub)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&server_pub))
        else {
            return Err(NetError::Serialization(String::from(
                "peer sent invalid or identity ephemeral public key",
            )));
        };

        let shared = Zeroizing::new((*sk * peer_pt).compress().to_bytes());
        sk.zeroize();
        let (send_enc, send_mac, recv_enc, recv_mac) =
            derive_session_keys(true, &client_pub, &server_pub, &shared);

        Ok(Self {
            stream,
            send_enc,
            send_mac,
            recv_enc,
            recv_mac,
            send_counter: 0,
            recv_counter: 0,
        })
    }

    /// Accepts an inbound `TcpStream` and completes the responder side of the Ristretto255 ECDH handshake.
    pub fn accept(mut stream: TcpStream) -> Result<Self, NetError> {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut client_pub = [0u8; 32];
        read_exact_with_deadline(&mut stream, &mut client_pub, deadline)?;
        let Some(peer_pt) = CompressedRistretto(client_pub)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&client_pub))
        else {
            return Err(NetError::Serialization(String::from(
                "client sent invalid or identity ephemeral public key",
            )));
        };

        let mut sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let server_pub = RistrettoPoint::mul_base(&sk).compress().to_bytes();
        stream
            .write_all(&server_pub)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let shared = Zeroizing::new((*sk * peer_pt).compress().to_bytes());
        sk.zeroize();
        let (send_enc, send_mac, recv_enc, recv_mac) =
            derive_session_keys(false, &client_pub, &server_pub, &shared);

        Ok(Self {
            stream,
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
