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
use veylith_crypto::onion::{compute_peer_v4_pin, verify_schnorr, OnionKeypair, OnionPacket};
use veylith_crypto::pq_kem::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HYBRID_KEM_CIPHERTEXT_LEN,
    HYBRID_KEM_PUBLIC_KEY_LEN,
};
use veylith_crypto::pq_sig::{
    MlDsa65PublicKey, MlDsa65Signature, MLDSA65_P2P_HANDSHAKE_DOMAIN, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
use veylith_ledger::codec::{read_pq_output, write_pq_output, BinReader, BinWriter};
use veylith_ledger::{IndexedPqOutput, VeyTx};
use zeroize::{Zeroize, Zeroizing};

use crate::{NetError, MAX_PEX_PEERS};

/// Maximum serialized P2P wire frame size in bytes (2 MiB).
pub const MAX_P2P_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum serialized `CheckpointBundle` byte payload inside a single P2P frame.
pub const MAX_P2P_CHECKPOINT_BUNDLE_BYTES: usize = MAX_P2P_FRAME_BYTES - 64;
/// Maximum `IndexedPqOutput` records served in a single P2P `PqNotesPage` frame (`~366 KiB`).
pub const MAX_P2P_PQ_NOTES_PAGE: usize = 256;
/// Maximum wall-clock time permitted to finish reading a single P2P frame (anti-Slowloris).
pub(crate) const MAX_P2P_FRAME_DURATION: Duration = Duration::from_secs(3);
/// Overhead appended to encrypted wire ciphertext (32-byte keyed BLAKE3 MAC tag).
pub(crate) const WIRE_MAC_LEN: usize = 32;
/// Domain separator for server static identity Schnorr proof in hybrid PQ TCP P2P handshake v4.
const TCP_HANDSHAKE_SRV_DOMAIN: &[u8] = b"veylith.p2p.tcp.srv.v4";
/// Domain separator for client static identity Schnorr proof in hybrid PQ TCP P2P handshake v4.
const TCP_HANDSHAKE_CLI_DOMAIN: &[u8] = b"veylith.p2p.tcp.cli.v4";
/// Wire length of TCP P2P handshake message 1 (`client_ephem[32] || client_static[32] || client_kem_pk[1216] || client_mldsa_pk[1952]`).
pub(crate) const TCP_HANDSHAKE_MSG1_LEN: usize =
    32 + 32 + HYBRID_KEM_PUBLIC_KEY_LEN + MLDSA65_PUBLIC_KEY_LEN;
/// Wire length of TCP P2P handshake message 2 (`server_ephem[32] || server_static[32] || kem_ct[1120] || server_mldsa_pk[1952] || srv_schnorr[64] || srv_mldsa_sig[3309] || srv_confirm[32]`).
pub(crate) const TCP_HANDSHAKE_MSG2_LEN: usize =
    32 + 32 + HYBRID_KEM_CIPHERTEXT_LEN + MLDSA65_PUBLIC_KEY_LEN + 64 + MLDSA65_SIGNATURE_LEN + 32;
/// Wire length of TCP P2P handshake message 3 (`cli_schnorr[64] || cli_mldsa_sig[3309] || cli_confirm[32]`).
pub(crate) const TCP_HANDSHAKE_MSG3_LEN: usize = 64 + MLDSA65_SIGNATURE_LEN + 32;

/// Validator attestation (classical Schnorr or post-quantum `ML-DSA-65`) gossipped over P2P
/// to assemble `2f+1` quorum checkpoint bundles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCheckpointAttestation {
    pub epoch: u64,
    pub next_round: u64,
    pub bundle_digest: [u8; 32],
    pub validator_burn_commitment: [u8; 32],
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig: Option<(Box<MlDsa65PublicKey>, Box<MlDsa65Signature>)>,
}

impl P2pCheckpointAttestation {
    /// Constructs a post-quantum `ML-DSA-65` checkpoint attestation (`sig_r`/`sig_s` zeroed).
    pub fn new_pq(
        epoch: u64,
        next_round: u64,
        bundle_digest: [u8; 32],
        validator_id: [u8; 32],
        pq_pubkey: MlDsa65PublicKey,
        pq_signature: MlDsa65Signature,
    ) -> Self {
        Self {
            epoch,
            next_round,
            bundle_digest,
            validator_burn_commitment: validator_id,
            sig_r: [0u8; 32],
            sig_s: [0u8; 32],
            pq_sig: Some((Box::new(pq_pubkey), Box::new(pq_signature))),
        }
    }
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
    /// Outbound pull-sync request asking a peer for missing consensus delta or checkpoint from `(epoch, from_round)`.
    SyncRequest { epoch: u64, from_round: u64 },
    /// End-of-stream marker terminating a `SyncRequest` response burst on the same connection.
    SyncEnd,
    /// Compact verified `CheckpointSyncBundle` JSON payload returned strictly in response to `SyncRequest`.
    CheckpointBundle(Vec<u8>),
    /// Outbound request for a cursor-paginated slice of committed PQ notes (`from_leaf`, `limit`).
    PqNotesRequest { from_leaf: u64, limit: u32 },
    /// Bounded binary page of committed PQ notes returned strictly in response to `PqNotesRequest`.
    PqNotesPage {
        from_leaf: u64,
        total_outputs: u64,
        outputs: Vec<IndexedPqOutput>,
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
        WireMessage::CheckpointAttest(att) => {
            if let Some((pk, sig)) = att.pq_sig.as_ref() {
                let mut w = BinWriter::with_capacity(
                    1 + 8 + 8 + 64 + 8 + MLDSA65_PUBLIC_KEY_LEN + MLDSA65_SIGNATURE_LEN,
                );
                w.write_u8(7);
                w.write_u64(att.epoch);
                w.write_u64(att.next_round);
                w.write_bytes32(&att.bundle_digest);
                w.write_bytes32(&att.validator_burn_commitment);
                w.write_bytes(pk.as_bytes());
                w.write_bytes(sig.as_bytes());
                Ok(w.into_vec())
            } else {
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
        WireMessage::SyncRequest { epoch, from_round } => {
            let mut w = BinWriter::with_capacity(1 + 8 + 8);
            w.write_u8(8);
            w.write_u64(*epoch);
            w.write_u64(*from_round);
            Ok(w.into_vec())
        }
        WireMessage::SyncEnd => Ok(vec![9]),
        WireMessage::CheckpointBundle(payload) => {
            if payload.is_empty() || payload.len() > MAX_P2P_CHECKPOINT_BUNDLE_BYTES {
                return Err(NetError::Serialization(format!(
                    "CheckpointBundle size {} out of range 1..={MAX_P2P_CHECKPOINT_BUNDLE_BYTES}",
                    payload.len()
                )));
            }
            let mut w = BinWriter::with_capacity(1 + 4 + payload.len());
            w.write_u8(10);
            w.write_bytes(payload);
            Ok(w.into_vec())
        }
        WireMessage::PqNotesRequest { from_leaf, limit } => {
            if *limit == 0 || (*limit as usize) > MAX_P2P_PQ_NOTES_PAGE {
                return Err(NetError::Serialization(format!(
                    "PqNotesRequest limit {limit} out of range 1..={MAX_P2P_PQ_NOTES_PAGE}"
                )));
            }
            let mut w = BinWriter::with_capacity(1 + 8 + 4);
            w.write_u8(11);
            w.write_u64(*from_leaf);
            w.write_u32(*limit);
            Ok(w.into_vec())
        }
        WireMessage::PqNotesPage {
            from_leaf,
            total_outputs,
            outputs,
        } => {
            if outputs.len() > MAX_P2P_PQ_NOTES_PAGE {
                return Err(NetError::Serialization(format!(
                    "PqNotesPage outputs {} exceeds maximum {MAX_P2P_PQ_NOTES_PAGE}",
                    outputs.len()
                )));
            }
            let mut w = BinWriter::with_capacity(1 + 8 + 8 + 4 + outputs.len() * 1_500);
            w.write_u8(12);
            w.write_u64(*from_leaf);
            w.write_u64(*total_outputs);
            w.write_u32(outputs.len() as u32);
            for item in outputs {
                w.write_u64(item.leaf_index as u64);
                write_pq_output(&mut w, &item.output);
            }
            Ok(w.into_vec())
        }
    }
}

/// Decodes a canonical compact binary `WireMessage`, enforcing strict size and trailing-byte checks.
pub fn decode_wire_message(bytes: &[u8]) -> Result<WireMessage, NetError> {
    decode_wire_message_with_policy(bytes, false)
}

/// Decodes a canonical compact binary `WireMessage`, rejecting classical v1 transactions,
/// headers, onions, and tag-6 Schnorr checkpoint attestations at byte 0/1 before body parsing
/// when `pq_only` is true.
pub fn decode_wire_message_with_policy(
    bytes: &[u8],
    pq_only: bool,
) -> Result<WireMessage, NetError> {
    let Some((&tag, body)) = bytes.split_first() else {
        return Err(NetError::EmptyFrame);
    };
    match tag {
        0 => VeyTx::decode_binary_with_policy(body, pq_only)
            .map(|tx| WireMessage::TxStem(Box::new(tx)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        1 => VeyTx::decode_binary_with_policy(body, pq_only)
            .map(|tx| WireMessage::TxFluff(Box::new(tx)))
            .map_err(|e| NetError::Serialization(e.to_string())),
        2 => DagHeader::decode_binary_with_policy(body, pq_only)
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
        4 => OnionPacket::decode_bytes_with_policy(body, pq_only)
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
            if pq_only {
                return Err(NetError::Serialization(String::from(
                    "classical v1 checkpoint attestation disabled under pq_only_mode",
                )));
            }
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
                pq_sig: None,
            }))
        }
        7 => {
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
            let pk_bytes = r
                .read_bytes(MLDSA65_PUBLIC_KEY_LEN)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let sig_bytes = r
                .read_bytes(MLDSA65_SIGNATURE_LEN)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let pk = MlDsa65PublicKey::from_bytes(&pk_bytes)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let sig = MlDsa65Signature::from_bytes(&sig_bytes)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::CheckpointAttest(
                P2pCheckpointAttestation::new_pq(
                    epoch,
                    next_round,
                    bundle_digest,
                    validator_burn_commitment,
                    pk,
                    sig,
                ),
            ))
        }
        8 => {
            let mut r = BinReader::new(body);
            let epoch = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let from_round = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::SyncRequest { epoch, from_round })
        }
        9 => {
            if !body.is_empty() {
                return Err(NetError::Serialization(String::from(
                    "SyncEnd must carry empty body",
                )));
            }
            Ok(WireMessage::SyncEnd)
        }
        10 => {
            let mut r = BinReader::new(body);
            let payload = r
                .read_bytes(MAX_P2P_CHECKPOINT_BUNDLE_BYTES)
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            if payload.is_empty() {
                return Err(NetError::Serialization(String::from(
                    "CheckpointBundle cannot be empty",
                )));
            }
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::CheckpointBundle(payload))
        }
        11 => {
            let mut r = BinReader::new(body);
            let from_leaf = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let limit = r
                .read_u32()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            if limit == 0 || (limit as usize) > MAX_P2P_PQ_NOTES_PAGE {
                return Err(NetError::Serialization(format!(
                    "PqNotesRequest limit {limit} out of range 1..={MAX_P2P_PQ_NOTES_PAGE}"
                )));
            }
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::PqNotesRequest { from_leaf, limit })
        }
        12 => {
            let mut r = BinReader::new(body);
            let from_leaf = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let total_outputs = r
                .read_u64()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            let count =
                r.read_u32()
                    .map_err(|e| NetError::Serialization(e.to_string()))? as usize;
            if count > MAX_P2P_PQ_NOTES_PAGE {
                return Err(NetError::Serialization(format!(
                    "PqNotesPage outputs {count} exceeds maximum {MAX_P2P_PQ_NOTES_PAGE}"
                )));
            }
            let Some(end_leaf) = from_leaf.checked_add(count as u64) else {
                return Err(NetError::Serialization(String::from(
                    "PqNotesPage leaf range overflow",
                )));
            };
            if count > 0 && end_leaf > total_outputs {
                return Err(NetError::Serialization(String::from(
                    "PqNotesPage end_leaf exceeds total_outputs",
                )));
            }
            let mut outputs = Vec::with_capacity(count);
            for idx in 0..count {
                let leaf_u64 = r
                    .read_u64()
                    .map_err(|e| NetError::Serialization(e.to_string()))?;
                let expected = from_leaf.saturating_add(idx as u64);
                if leaf_u64 != expected {
                    return Err(NetError::Serialization(String::from(
                        "non-contiguous leaf_index in PqNotesPage",
                    )));
                }
                let leaf_index = usize::try_from(leaf_u64)
                    .map_err(|_| NetError::Serialization(String::from("leaf_index overflow")))?;
                let output =
                    read_pq_output(&mut r).map_err(|e| NetError::Serialization(e.to_string()))?;
                output
                    .verify_integrity()
                    .map_err(|e| NetError::Serialization(e.to_string()))?;
                outputs.push(IndexedPqOutput { leaf_index, output });
            }
            r.finish()
                .map_err(|e| NetError::Serialization(e.to_string()))?;
            Ok(WireMessage::PqNotesPage {
                from_leaf,
                total_outputs,
                outputs,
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

struct HandshakeV4Keys {
    send_enc: [u8; 32],
    send_mac: [u8; 32],
    recv_enc: [u8; 32],
    recv_mac: [u8; 32],
    srv_confirm: [u8; 32],
    cli_confirm: [u8; 32],
}

fn derive_session_keys_v4(
    is_initiator: bool,
    transcript_hash: &[u8; 32],
    dh_ee: &[u8; 32],
    dh_es: &[u8; 32],
    dh_se: &[u8; 32],
    kem_ss: &[u8; 32],
) -> HandshakeV4Keys {
    let mut kdf = blake3::Hasher::new_derive_key("veylith.p2p.session.v4");
    kdf.update(transcript_hash);
    kdf.update(dh_ee);
    kdf.update(dh_es);
    kdf.update(dh_se);
    kdf.update(kem_ss);
    let mut block = Zeroizing::new([0u8; 192]);
    kdf.finalize_xof().fill(&mut block[..]);
    let mut c2s_enc = [0u8; 32];
    let mut c2s_mac = [0u8; 32];
    let mut s2c_enc = [0u8; 32];
    let mut s2c_mac = [0u8; 32];
    let mut srv_confirm = [0u8; 32];
    let mut cli_confirm = [0u8; 32];
    c2s_enc.copy_from_slice(&block[0..32]);
    c2s_mac.copy_from_slice(&block[32..64]);
    s2c_enc.copy_from_slice(&block[64..96]);
    s2c_mac.copy_from_slice(&block[96..128]);
    srv_confirm.copy_from_slice(&block[128..160]);
    cli_confirm.copy_from_slice(&block[160..192]);
    if is_initiator {
        HandshakeV4Keys {
            send_enc: c2s_enc,
            send_mac: c2s_mac,
            recv_enc: s2c_enc,
            recv_mac: s2c_mac,
            srv_confirm,
            cli_confirm,
        }
    } else {
        HandshakeV4Keys {
            send_enc: s2c_enc,
            send_mac: s2c_mac,
            recv_enc: c2s_enc,
            recv_mac: c2s_mac,
            srv_confirm,
            cli_confirm,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_handshake_transcript_hash_v4(
    client_ephem: &[u8; 32],
    client_static: &[u8; 32],
    client_kem_pk: &[u8; HYBRID_KEM_PUBLIC_KEY_LEN],
    client_mldsa_pk: &[u8; MLDSA65_PUBLIC_KEY_LEN],
    server_ephem: &[u8; 32],
    server_static: &[u8; 32],
    kem_ct: &[u8; HYBRID_KEM_CIPHERTEXT_LEN],
    server_mldsa_pk: &[u8; MLDSA65_PUBLIC_KEY_LEN],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"veylith.p2p.tcp.transcript.v4");
    h.update(client_ephem);
    h.update(client_static);
    h.update(client_kem_pk);
    h.update(client_mldsa_pk);
    h.update(server_ephem);
    h.update(server_static);
    h.update(kem_ct);
    h.update(server_mldsa_pk);
    *h.finalize().as_bytes()
}

fn mldsa_handshake_sign_payload(role_tag: u8, transcript_hash: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = role_tag;
    out[1..33].copy_from_slice(transcript_hash);
    out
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
/// hybrid `X25519 + ML-KEM-768` KEM, dual Schnorr + FIPS 204 `ML-DSA-65` static peer authentication,
/// post-KDF key confirmation MACs, and keyed BLAKE3 Encrypt-then-MAC framing.
pub struct EncryptedPeerStream {
    stream: TcpStream,
    peer_static_pubkey: [u8; 32],
    peer_v4_pin: [u8; 32],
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

    /// Returns the authenticated 32-byte post-quantum v4 peer pin (`BLAKE3(static_pk || mldsa_pk_commitment)`).
    pub fn peer_v4_pin(&self) -> [u8; 32] {
        self.peer_v4_pin
    }

    /// Returns the number of encrypted frames sent on this stream so callers can rotate before peer limits.
    pub(crate) fn sent_frame_count(&self) -> u64 {
        self.send_counter
    }

    /// Returns `true` when the underlying TCP socket has not observed peer EOF, error, or unexpected unread bytes.
    pub(crate) fn is_peer_alive(&self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let alive = matches!(
            self.stream.peek(&mut probe),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        );
        let _ = self.stream.set_nonblocking(false);
        alive
    }

    /// Connects to `target` using an ephemeral local identity (convenience helper for standalone tests).
    pub fn connect(target: &SocketAddr) -> Result<Self, NetError> {
        let local_id = OnionKeypair::generate(&mut OsRng);
        Self::connect_authenticated(target, &local_id, None)
    }

    /// Connects to `target` and completes the mutual hybrid PQ v4 handshake (`Ristretto255 + X25519 + ML-KEM-768`,
    /// `ML-DSA-65` peer authentication, and post-KDF key confirmation).
    ///
    /// If `expected_peer_pin` is `Some`, fails with `NetError::InvalidHandshake` on mismatch.
    pub fn connect_authenticated(
        target: &SocketAddr,
        local_identity: &OnionKeypair,
        expected_peer_pin: Option<[u8; 32]>,
    ) -> Result<Self, NetError> {
        let mut stream = TcpStream::connect_timeout(target, Duration::from_millis(1500))
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));

        let mut ephem_sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let client_ephem = RistrettoPoint::mul_base(&ephem_sk).compress().to_bytes();
        let client_static = local_identity.public();
        let client_kem_kp =
            HybridKemKeypair::generate(&mut OsRng).map_err(|_| NetError::InvalidHandshake)?;
        let client_kem_pk_bytes = client_kem_kp.public_key().to_byte_array();
        let client_mldsa_pk = local_identity.peer_mldsa_public();
        let client_mldsa_pk_bytes = client_mldsa_pk.as_bytes();
        let mut msg1 = vec![0u8; TCP_HANDSHAKE_MSG1_LEN];
        let kem_end = 64 + HYBRID_KEM_PUBLIC_KEY_LEN;
        msg1[0..32].copy_from_slice(&client_ephem);
        msg1[32..64].copy_from_slice(&client_static);
        msg1[64..kem_end].copy_from_slice(&client_kem_pk_bytes);
        msg1[kem_end..TCP_HANDSHAKE_MSG1_LEN].copy_from_slice(client_mldsa_pk_bytes);
        stream
            .write_all(&msg1)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut msg2 = vec![0u8; TCP_HANDSHAKE_MSG2_LEN];
        read_exact_with_deadline(&mut stream, &mut msg2, deadline)?;
        let mut server_ephem = [0u8; 32];
        let mut server_static = [0u8; 32];
        let mut kem_ct_bytes = [0u8; HYBRID_KEM_CIPHERTEXT_LEN];
        let mut srv_r = [0u8; 32];
        let mut srv_s = [0u8; 32];
        let mut srv_confirm_got = [0u8; 32];
        let ct_end = 64 + HYBRID_KEM_CIPHERTEXT_LEN;
        let mldsa_pk_end = ct_end + MLDSA65_PUBLIC_KEY_LEN;
        let schnorr_end = mldsa_pk_end + 64;
        let mldsa_sig_end = schnorr_end + MLDSA65_SIGNATURE_LEN;
        server_ephem.copy_from_slice(&msg2[0..32]);
        server_static.copy_from_slice(&msg2[32..64]);
        kem_ct_bytes.copy_from_slice(&msg2[64..ct_end]);
        let server_mldsa_pk = MlDsa65PublicKey::from_bytes(&msg2[ct_end..mldsa_pk_end])
            .map_err(|_| NetError::InvalidHandshake)?;
        srv_r.copy_from_slice(&msg2[mldsa_pk_end..mldsa_pk_end + 32]);
        srv_s.copy_from_slice(&msg2[mldsa_pk_end + 32..schnorr_end]);
        let server_mldsa_sig = MlDsa65Signature::from_bytes(&msg2[schnorr_end..mldsa_sig_end])
            .map_err(|_| NetError::InvalidHandshake)?;
        srv_confirm_got.copy_from_slice(&msg2[mldsa_sig_end..mldsa_sig_end + 32]);

        let server_ephem_pt = decompress_non_identity(&server_ephem)?;
        let server_static_pt = decompress_non_identity(&server_static)?;
        let server_v4_pin = compute_peer_v4_pin(&server_static, &server_mldsa_pk.pk_commitment());
        if let Some(expected) = expected_peer_pin {
            if server_v4_pin != expected {
                return Err(NetError::InvalidHandshake);
            }
        }
        let kem_ct = HybridKemCiphertext::from_bytes(&kem_ct_bytes)
            .map_err(|_| NetError::InvalidHandshake)?;
        let transcript_hash = build_handshake_transcript_hash_v4(
            &client_ephem,
            &client_static,
            &client_kem_pk_bytes,
            client_mldsa_pk_bytes,
            &server_ephem,
            &server_static,
            &kem_ct_bytes,
            server_mldsa_pk.as_bytes(),
        );
        if !verify_schnorr(
            &server_static,
            TCP_HANDSHAKE_SRV_DOMAIN,
            &transcript_hash,
            &srv_r,
            &srv_s,
        ) {
            return Err(NetError::InvalidHandshake);
        }
        let srv_pq_payload = mldsa_handshake_sign_payload(0x01, &transcript_hash);
        if !server_mldsa_pk.verify(
            MLDSA65_P2P_HANDSHAKE_DOMAIN,
            &srv_pq_payload,
            &server_mldsa_sig,
        ) {
            return Err(NetError::InvalidHandshake);
        }
        let kem_ss = client_kem_kp
            .decapsulate(&kem_ct)
            .map_err(|_| NetError::InvalidHandshake)?;

        let dh_ee = Zeroizing::new((*ephem_sk * server_ephem_pt).compress().to_bytes());
        let dh_es = Zeroizing::new((*ephem_sk * server_static_pt).compress().to_bytes());
        let dh_se = Zeroizing::new(local_identity.ecdh_shared(&server_ephem_pt));
        ephem_sk.zeroize();
        let keys = derive_session_keys_v4(true, &transcript_hash, &dh_ee, &dh_es, &dh_se, &kem_ss);
        if blake3::Hash::from(keys.srv_confirm) != blake3::Hash::from(srv_confirm_got) {
            return Err(NetError::InvalidHandshake);
        }

        let (cli_r, cli_s) =
            local_identity.sign_schnorr(&mut OsRng, TCP_HANDSHAKE_CLI_DOMAIN, &transcript_hash);
        let cli_pq_payload = mldsa_handshake_sign_payload(0x02, &transcript_hash);
        let cli_mldsa_sig = local_identity
            .peer_mldsa_keypair()
            .sign(&mut OsRng, MLDSA65_P2P_HANDSHAKE_DOMAIN, &cli_pq_payload)
            .map_err(|_| NetError::InvalidHandshake)?;
        let mut msg3 = vec![0u8; TCP_HANDSHAKE_MSG3_LEN];
        msg3[0..32].copy_from_slice(&cli_r);
        msg3[32..64].copy_from_slice(&cli_s);
        msg3[64..64 + MLDSA65_SIGNATURE_LEN].copy_from_slice(cli_mldsa_sig.as_bytes());
        msg3[64 + MLDSA65_SIGNATURE_LEN..TCP_HANDSHAKE_MSG3_LEN].copy_from_slice(&keys.cli_confirm);
        stream
            .write_all(&msg3)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        Ok(Self {
            stream,
            peer_static_pubkey: server_static,
            peer_v4_pin: server_v4_pin,
            send_enc: keys.send_enc,
            send_mac: keys.send_mac,
            recv_enc: keys.recv_enc,
            recv_mac: keys.recv_mac,
            send_counter: 0,
            recv_counter: 0,
        })
    }

    /// Accepts an inbound `TcpStream` using an ephemeral local identity (convenience helper for standalone tests).
    pub fn accept(stream: TcpStream) -> Result<Self, NetError> {
        let local_id = OnionKeypair::generate(&mut OsRng);
        Self::accept_authenticated(stream, &local_id)
    }

    /// Accepts an inbound `TcpStream` and completes the responder side of the mutual hybrid PQ v4 handshake.
    pub fn accept_authenticated(
        mut stream: TcpStream,
        local_identity: &OnionKeypair,
    ) -> Result<Self, NetError> {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut msg1 = vec![0u8; TCP_HANDSHAKE_MSG1_LEN];
        read_exact_with_deadline(&mut stream, &mut msg1, deadline)?;
        let mut client_ephem = [0u8; 32];
        let mut client_static = [0u8; 32];
        let mut client_kem_pk_bytes = [0u8; HYBRID_KEM_PUBLIC_KEY_LEN];
        let kem_end = 64 + HYBRID_KEM_PUBLIC_KEY_LEN;
        client_ephem.copy_from_slice(&msg1[0..32]);
        client_static.copy_from_slice(&msg1[32..64]);
        client_kem_pk_bytes.copy_from_slice(&msg1[64..kem_end]);
        let client_mldsa_pk = MlDsa65PublicKey::from_bytes(&msg1[kem_end..TCP_HANDSHAKE_MSG1_LEN])
            .map_err(|_| NetError::InvalidHandshake)?;

        let client_ephem_pt = decompress_non_identity(&client_ephem)?;
        let client_static_pt = decompress_non_identity(&client_static)?;
        let client_kem_pk = HybridKemPublicKey::from_bytes(&client_kem_pk_bytes)
            .map_err(|_| NetError::InvalidHandshake)?;

        let mut ephem_sk = Zeroizing::new(random_ephemeral_scalar(&mut OsRng));
        let server_ephem = RistrettoPoint::mul_base(&ephem_sk).compress().to_bytes();
        let server_static = local_identity.public();
        let server_mldsa_pk = local_identity.peer_mldsa_public();
        let (kem_ss, kem_ct) = client_kem_pk
            .encapsulate(&mut OsRng)
            .map_err(|_| NetError::InvalidHandshake)?;
        let kem_ct_bytes = kem_ct.to_byte_array();
        let transcript_hash = build_handshake_transcript_hash_v4(
            &client_ephem,
            &client_static,
            &client_kem_pk_bytes,
            client_mldsa_pk.as_bytes(),
            &server_ephem,
            &server_static,
            &kem_ct_bytes,
            server_mldsa_pk.as_bytes(),
        );
        let dh_ee = Zeroizing::new((*ephem_sk * client_ephem_pt).compress().to_bytes());
        let dh_es = Zeroizing::new(local_identity.ecdh_shared(&client_ephem_pt));
        let dh_se = Zeroizing::new((*ephem_sk * client_static_pt).compress().to_bytes());
        ephem_sk.zeroize();
        let keys = derive_session_keys_v4(false, &transcript_hash, &dh_ee, &dh_es, &dh_se, &kem_ss);

        let (srv_r, srv_s) =
            local_identity.sign_schnorr(&mut OsRng, TCP_HANDSHAKE_SRV_DOMAIN, &transcript_hash);
        let srv_pq_payload = mldsa_handshake_sign_payload(0x01, &transcript_hash);
        let srv_mldsa_sig = local_identity
            .peer_mldsa_keypair()
            .sign(&mut OsRng, MLDSA65_P2P_HANDSHAKE_DOMAIN, &srv_pq_payload)
            .map_err(|_| NetError::InvalidHandshake)?;
        let mut msg2 = vec![0u8; TCP_HANDSHAKE_MSG2_LEN];
        let ct_end = 64 + HYBRID_KEM_CIPHERTEXT_LEN;
        let mldsa_pk_end = ct_end + MLDSA65_PUBLIC_KEY_LEN;
        let schnorr_end = mldsa_pk_end + 64;
        let mldsa_sig_end = schnorr_end + MLDSA65_SIGNATURE_LEN;
        msg2[0..32].copy_from_slice(&server_ephem);
        msg2[32..64].copy_from_slice(&server_static);
        msg2[64..ct_end].copy_from_slice(&kem_ct_bytes);
        msg2[ct_end..mldsa_pk_end].copy_from_slice(server_mldsa_pk.as_bytes());
        msg2[mldsa_pk_end..mldsa_pk_end + 32].copy_from_slice(&srv_r);
        msg2[mldsa_pk_end + 32..schnorr_end].copy_from_slice(&srv_s);
        msg2[schnorr_end..mldsa_sig_end].copy_from_slice(srv_mldsa_sig.as_bytes());
        msg2[mldsa_sig_end..mldsa_sig_end + 32].copy_from_slice(&keys.srv_confirm);
        stream
            .write_all(&msg2)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let mut msg3 = vec![0u8; TCP_HANDSHAKE_MSG3_LEN];
        read_exact_with_deadline(&mut stream, &mut msg3, deadline)?;
        let mut cli_r = [0u8; 32];
        let mut cli_s = [0u8; 32];
        let mut cli_confirm_got = [0u8; 32];
        cli_r.copy_from_slice(&msg3[0..32]);
        cli_s.copy_from_slice(&msg3[32..64]);
        let cli_mldsa_sig = MlDsa65Signature::from_bytes(&msg3[64..64 + MLDSA65_SIGNATURE_LEN])
            .map_err(|_| NetError::InvalidHandshake)?;
        cli_confirm_got.copy_from_slice(&msg3[64 + MLDSA65_SIGNATURE_LEN..TCP_HANDSHAKE_MSG3_LEN]);
        if !verify_schnorr(
            &client_static,
            TCP_HANDSHAKE_CLI_DOMAIN,
            &transcript_hash,
            &cli_r,
            &cli_s,
        ) {
            return Err(NetError::InvalidHandshake);
        }
        let cli_pq_payload = mldsa_handshake_sign_payload(0x02, &transcript_hash);
        if !client_mldsa_pk.verify(
            MLDSA65_P2P_HANDSHAKE_DOMAIN,
            &cli_pq_payload,
            &cli_mldsa_sig,
        ) {
            return Err(NetError::InvalidHandshake);
        }
        if blake3::Hash::from(keys.cli_confirm) != blake3::Hash::from(cli_confirm_got) {
            return Err(NetError::InvalidHandshake);
        }

        let client_v4_pin = compute_peer_v4_pin(&client_static, &client_mldsa_pk.pk_commitment());
        Ok(Self {
            stream,
            peer_static_pubkey: client_static,
            peer_v4_pin: client_v4_pin,
            send_enc: keys.send_enc,
            send_mac: keys.send_mac,
            recv_enc: keys.recv_enc,
            recv_mac: keys.recv_mac,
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
        let mut frame = Vec::with_capacity(4 + buf.len() + WIRE_MAC_LEN);
        frame.extend_from_slice(&len_be);
        frame.extend_from_slice(&buf);
        frame.extend_from_slice(&mac);
        self.stream
            .write_all(&frame)
            .and_then(|_| self.stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))
    }

    /// Reads, authenticates, decrypts, and decodes a binary `WireMessage` frame.
    pub fn read_msg(&mut self) -> Result<WireMessage, NetError> {
        self.read_msg_with_policy(false)
    }

    /// Reads, authenticates, decrypts, and decodes a binary `WireMessage` frame, rejecting
    /// classical v1 frames before body parsing when `pq_only` is true.
    pub fn read_msg_with_policy(&mut self, pq_only: bool) -> Result<WireMessage, NetError> {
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
        decode_wire_message_with_policy(&buf, pq_only)
    }

    /// Borrows the underlying raw TCP stream for low-level adversarial framing tests.
    #[cfg(test)]
    pub(crate) fn inner_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }
}
