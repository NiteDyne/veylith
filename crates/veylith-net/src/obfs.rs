//! Active-probe-resistant obfuscated TCP bridge transport (`obfs4`-class).
//!
//! Uses out-of-band static Ristretto255 bridge public keys for authenticated ephemeral key
//! exchange (`masked_E` + BLAKE3 auth tag + random padding). Any active DPI prober connecting
//! without knowledge of `bridge_pk` receives ZERO bytes before connection teardown, and valid
//! bridge frames mask length prefixes and pad sizes with keyed BLAKE3 Encrypt-then-MAC.

use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use rand_core::{OsRng, RngCore};
use veylith_crypto::onion::OnionKeypair;
use veylith_crypto::pq_kem::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HYBRID_KEM_CIPHERTEXT_LEN,
    HYBRID_KEM_PUBLIC_KEY_LEN,
};
use veylith_crypto::{is_valid_non_identity_point, random_nonzero_scalar};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    apply_frame_cipher, compute_frame_mac, decode_wire_message_with_policy, encode_wire_message,
    read_exact_with_deadline, NetError, WireMessage, MAX_P2P_FRAME_BYTES, MAX_P2P_FRAME_DURATION,
    WIRE_MAC_LEN,
};

const MAX_HANDSHAKE_PAD: usize = 64;
const MAX_FRAME_PAD: usize = 128;
const OBFS_MAX_CLOCK_SKEW_SECS: u64 = 600;
const OBFS_CLIENT_KEY_MATERIAL_LEN: usize = 32 + 8 + HYBRID_KEM_PUBLIC_KEY_LEN;
const OBFS_SERVER_KEY_MATERIAL_LEN: usize = 32 + HYBRID_KEM_CIPHERTEXT_LEN;
pub(crate) const OBFS_CLIENT_HDR_LEN: usize = 16 + OBFS_CLIENT_KEY_MATERIAL_LEN + 16 + 1;
pub(crate) const OBFS_SERVER_HDR_LEN: usize = 16 + OBFS_SERVER_KEY_MATERIAL_LEN + 16 + 1;
const MAX_OBFS_REPLAY_TAGS: usize = 65_536;

/// Alias for static bridge node keypair (`Ristretto255`, zeroized on drop).
pub type BridgeKeypair = OnionKeypair;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
struct ObfsReplayState {
    order: VecDeque<([u8; 16], u64)>,
    set: HashSet<[u8; 16]>,
}

/// Bounded time-windowed replay cache rejecting captured obfuscated client handshakes.
/// Entries are evicted only after their `2 * OBFS_MAX_CLOCK_SKEW_SECS` validity window expires;
/// if the active window is saturated, new handshakes fail closed rather than evicting live tags.
#[derive(Clone, Default)]
pub struct ObfsReplayFilter {
    inner: Arc<Mutex<ObfsReplayState>>,
}

impl ObfsReplayFilter {
    /// Records an authenticated client tag if unseen at the current wall-clock time; returns `false` on replay.
    pub fn record_fresh(&self, tag: [u8; 16]) -> bool {
        self.record_fresh_at(tag, now_unix_secs())
    }

    /// Records an authenticated client tag at `now_secs`, sweeping expired tags before insertion.
    pub fn record_fresh_at(&self, tag: [u8; 16], now_secs: u64) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        while let Some((_, exp)) = guard.order.front() {
            if *exp <= now_secs {
                if let Some((expired_tag, _)) = guard.order.pop_front() {
                    guard.set.remove(&expired_tag);
                }
            } else {
                break;
            }
        }
        if guard.set.contains(&tag) || guard.order.len() >= MAX_OBFS_REPLAY_TAGS {
            return false;
        }
        guard.set.insert(tag);
        let expires_at = now_secs.saturating_add(OBFS_MAX_CLOCK_SKEW_SECS.saturating_mul(2));
        guard.order.push_back((tag, expires_at));
        true
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn compute_obfs_mask_stream(
    bridge_pk: &[u8; 32],
    domain: &[u8],
    nonce: &[u8; 16],
    out_len: usize,
) -> (Vec<u8>, u8) {
    let mut h = blake3::Hasher::new_keyed(bridge_pk);
    h.update(domain);
    h.update(nonce);
    let mut out = vec![0u8; out_len + 1];
    h.finalize_xof().fill(&mut out);
    let pad_mask = out.pop().unwrap_or(0);
    (out, pad_mask)
}

fn client_auth_tag(
    bridge_pk: &[u8; 32],
    nonce: &[u8; 16],
    client_ephem: &[u8; 32],
    ts_secs: u64,
    client_kem_pk: &[u8; HYBRID_KEM_PUBLIC_KEY_LEN],
    masked_pad_len: u8,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(bridge_pk);
    h.update(b"veylith.obfs.client_auth.v4");
    h.update(nonce);
    h.update(client_ephem);
    h.update(&ts_secs.to_le_bytes());
    h.update(client_kem_pk);
    h.update(&[masked_pad_len]);
    let digest = h.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    tag
}

#[allow(clippy::too_many_arguments)]
fn server_auth_tag(
    shared_static: &[u8; 32],
    client_nonce: &[u8; 16],
    client_ephem: &[u8; 32],
    ts_secs: u64,
    client_kem_pk: &[u8; HYBRID_KEM_PUBLIC_KEY_LEN],
    srv_nonce: &[u8; 16],
    srv_ephem: &[u8; 32],
    kem_ct: &[u8; HYBRID_KEM_CIPHERTEXT_LEN],
    masked_srv_pad_len: u8,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(shared_static);
    h.update(b"veylith.obfs.srv_auth.v5");
    h.update(client_nonce);
    h.update(client_ephem);
    h.update(&ts_secs.to_le_bytes());
    h.update(client_kem_pk);
    h.update(srv_nonce);
    h.update(srv_ephem);
    h.update(kem_ct);
    h.update(&[masked_srv_pad_len]);
    let digest = h.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    tag
}

struct BridgeSessionKeys {
    send_enc: [u8; 32],
    send_mac: [u8; 32],
    send_len: [u8; 32],
    recv_enc: [u8; 32],
    recv_mac: [u8; 32],
    recv_len: [u8; 32],
}

impl Drop for BridgeSessionKeys {
    fn drop(&mut self) {
        self.send_enc.zeroize();
        self.send_mac.zeroize();
        self.send_len.zeroize();
        self.recv_enc.zeroize();
        self.recv_mac.zeroize();
        self.recv_len.zeroize();
    }
}

fn derive_bridge_session_keys(
    is_initiator: bool,
    shared_ephem: &[u8; 32],
    shared_static: &[u8; 32],
    kem_ss: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> BridgeSessionKeys {
    let mut kdf = blake3::Hasher::new_derive_key("veylith.obfs.session.v2");
    kdf.update(shared_ephem);
    kdf.update(shared_static);
    kdf.update(kem_ss);
    kdf.update(transcript_hash);
    let mut block = Zeroizing::new([0u8; 192]);
    kdf.finalize_xof().fill(&mut block[..]);

    let mut c2s_enc = [0u8; 32];
    let mut c2s_mac = [0u8; 32];
    let mut c2s_len = [0u8; 32];
    let mut s2c_enc = [0u8; 32];
    let mut s2c_mac = [0u8; 32];
    let mut s2c_len = [0u8; 32];
    c2s_enc.copy_from_slice(&block[0..32]);
    c2s_mac.copy_from_slice(&block[32..64]);
    c2s_len.copy_from_slice(&block[64..96]);
    s2c_enc.copy_from_slice(&block[96..128]);
    s2c_mac.copy_from_slice(&block[128..160]);
    s2c_len.copy_from_slice(&block[160..192]);

    if is_initiator {
        BridgeSessionKeys {
            send_enc: c2s_enc,
            send_mac: c2s_mac,
            send_len: c2s_len,
            recv_enc: s2c_enc,
            recv_mac: s2c_mac,
            recv_len: s2c_len,
        }
    } else {
        BridgeSessionKeys {
            send_enc: s2c_enc,
            send_mac: s2c_mac,
            send_len: s2c_len,
            recv_enc: c2s_enc,
            recv_mac: c2s_mac,
            recv_len: c2s_len,
        }
    }
}

fn mask_u32_len(len_key: &[u8; 32], counter: u64, raw: [u8; 4]) -> [u8; 4] {
    let mut h = blake3::Hasher::new_keyed(len_key);
    h.update(b"veylith.obfs.lenmask.v1");
    h.update(&counter.to_le_bytes());
    let d = h.finalize();
    let mask = d.as_bytes();
    [
        raw[0] ^ mask[0],
        raw[1] ^ mask[1],
        raw[2] ^ mask[2],
        raw[3] ^ mask[3],
    ]
}

/// Active-probe-resistant obfuscated encrypted TCP P2P stream.
pub struct ObfsBridgeStream {
    stream: TcpStream,
    send_enc: [u8; 32],
    send_mac: [u8; 32],
    send_len: [u8; 32],
    recv_enc: [u8; 32],
    recv_mac: [u8; 32],
    recv_len: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
}

impl Drop for ObfsBridgeStream {
    fn drop(&mut self) {
        self.send_enc.zeroize();
        self.send_mac.zeroize();
        self.send_len.zeroize();
        self.recv_enc.zeroize();
        self.recv_mac.zeroize();
        self.recv_len.zeroize();
    }
}

impl ObfsBridgeStream {
    fn from_session(stream: TcpStream, keys: BridgeSessionKeys) -> Self {
        Self {
            stream,
            send_enc: keys.send_enc,
            send_mac: keys.send_mac,
            send_len: keys.send_len,
            recv_enc: keys.recv_enc,
            recv_mac: keys.recv_mac,
            recv_len: keys.recv_len,
            send_counter: 0,
            recv_counter: 0,
        }
    }

    /// Connects to an obfuscated bridge endpoint authenticated by its static `bridge_pk`.
    pub fn connect(target: &SocketAddr, bridge_pk: &[u8; 32]) -> Result<Self, NetError> {
        let Some(bridge_pt) = CompressedRistretto(*bridge_pk)
            .decompress()
            .filter(|_| is_valid_non_identity_point(bridge_pk))
        else {
            return Err(NetError::InvalidHeader(String::from(
                "invalid bridge static public key",
            )));
        };

        let mut stream = TcpStream::connect_timeout(target, Duration::from_millis(1500))
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let e_sk: Zeroizing<Scalar> = Zeroizing::new(random_nonzero_scalar(&mut OsRng));
        let e_pub = (curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT * *e_sk)
            .compress()
            .to_bytes();
        let client_kem_kp = HybridKemKeypair::generate(&mut OsRng).map_err(|_| {
            NetError::Serialization(String::from("failed generating ephemeral bridge KEM key"))
        })?;
        let client_kem_pk_bytes = client_kem_kp.public_key().to_byte_array();

        let ts_secs = now_unix_secs();
        let ts_le = ts_secs.to_le_bytes();
        let (mask_stream, pad_mask) = compute_obfs_mask_stream(
            bridge_pk,
            b"veylith.obfs.client_mask.v3",
            &nonce,
            OBFS_CLIENT_KEY_MATERIAL_LEN,
        );
        let mut masked_km = vec![0u8; OBFS_CLIENT_KEY_MATERIAL_LEN];
        for i in 0..32 {
            masked_km[i] = e_pub[i] ^ mask_stream[i];
        }
        for i in 0..8 {
            masked_km[32 + i] = ts_le[i] ^ mask_stream[32 + i];
        }
        for i in 0..HYBRID_KEM_PUBLIC_KEY_LEN {
            masked_km[40 + i] = client_kem_pk_bytes[i] ^ mask_stream[40 + i];
        }
        let mut rand_byte = [0u8; 1];
        OsRng.fill_bytes(&mut rand_byte);
        let pad_len = usize::from(rand_byte[0] % (MAX_HANDSHAKE_PAD as u8));
        let masked_pad_len = (pad_len as u8) ^ pad_mask;
        let tag = client_auth_tag(
            bridge_pk,
            &nonce,
            &e_pub,
            ts_secs,
            &client_kem_pk_bytes,
            masked_pad_len,
        );
        let mut pad = vec![0u8; pad_len];
        OsRng.fill_bytes(&mut pad);

        let mut hello = Vec::with_capacity(OBFS_CLIENT_HDR_LEN + pad_len);
        hello.extend_from_slice(&nonce);
        hello.extend_from_slice(&masked_km);
        hello.extend_from_slice(&tag);
        hello.push(masked_pad_len);
        hello.extend_from_slice(&pad);
        stream
            .write_all(&hello)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut srv_hdr = vec![0u8; OBFS_SERVER_HDR_LEN];
        read_exact_with_deadline(&mut stream, &mut srv_hdr, deadline)?;
        let mut srv_nonce = [0u8; 16];
        srv_nonce.copy_from_slice(&srv_hdr[0..16]);
        let (srv_mask, srv_pad_mask) = compute_obfs_mask_stream(
            bridge_pk,
            b"veylith.obfs.srv_mask.v2",
            &srv_nonce,
            OBFS_SERVER_KEY_MATERIAL_LEN,
        );
        let mut s_pub = [0u8; 32];
        for i in 0..32 {
            s_pub[i] = srv_hdr[16 + i] ^ srv_mask[i];
        }
        let mut kem_ct_bytes = [0u8; HYBRID_KEM_CIPHERTEXT_LEN];
        for i in 0..HYBRID_KEM_CIPHERTEXT_LEN {
            kem_ct_bytes[i] = srv_hdr[16 + 32 + i] ^ srv_mask[32 + i];
        }
        let tag_off = 16 + OBFS_SERVER_KEY_MATERIAL_LEN;
        let mut got_srv_tag = [0u8; 16];
        got_srv_tag.copy_from_slice(&srv_hdr[tag_off..tag_off + 16]);
        let masked_srv_pad_len = srv_hdr[tag_off + 16];
        let srv_pad_len = usize::from(masked_srv_pad_len ^ srv_pad_mask);

        let shared_static = Zeroizing::new((*e_sk * bridge_pt).compress().to_bytes());
        let exp_srv_tag = server_auth_tag(
            &shared_static,
            &nonce,
            &e_pub,
            ts_secs,
            &client_kem_pk_bytes,
            &srv_nonce,
            &s_pub,
            &kem_ct_bytes,
            masked_srv_pad_len,
        );
        if !ct_eq_16(&exp_srv_tag, &got_srv_tag) || srv_pad_len >= MAX_HANDSHAKE_PAD {
            return Err(NetError::Serialization(String::from(
                "bridge server authentication failed",
            )));
        }
        let Some(s_pt) = CompressedRistretto(s_pub)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&s_pub))
        else {
            return Err(NetError::Serialization(String::from(
                "bridge server returned invalid ephemeral key",
            )));
        };
        let kem_ct = HybridKemCiphertext::from_bytes(&kem_ct_bytes).map_err(|_| {
            NetError::Serialization(String::from("bridge server returned invalid hybrid KEM ct"))
        })?;
        let kem_ss = client_kem_kp.decapsulate(&kem_ct).map_err(|_| {
            NetError::Serialization(String::from(
                "bridge server hybrid KEM decapsulation failed",
            ))
        })?;
        let mut srv_pad = vec![0u8; srv_pad_len];
        if srv_pad_len > 0 {
            read_exact_with_deadline(&mut stream, &mut srv_pad, deadline)?;
        }

        let shared_ephem = Zeroizing::new((*e_sk * s_pt).compress().to_bytes());
        let mut th = blake3::Hasher::new();
        th.update(b"veylith.obfs.transcript.v3");
        th.update(&nonce);
        th.update(&e_pub);
        th.update(&ts_le);
        th.update(&client_kem_pk_bytes);
        th.update(&(pad.len() as u32).to_le_bytes());
        th.update(&pad);
        th.update(&srv_nonce);
        th.update(&s_pub);
        th.update(&kem_ct_bytes);
        th.update(&(srv_pad.len() as u32).to_le_bytes());
        th.update(&srv_pad);
        let transcript_hash = *th.finalize().as_bytes();
        let keys = derive_bridge_session_keys(
            true,
            &shared_ephem,
            &shared_static,
            &kem_ss,
            &transcript_hash,
        );
        Ok(Self::from_session(stream, keys))
    }

    /// Accepts an inbound bridge client stream, closing silently with ZERO response bytes on any prober/auth failure.
    pub fn accept(stream: TcpStream, bridge_key: &BridgeKeypair) -> Result<Self, NetError> {
        Self::accept_with_replay_filter(stream, bridge_key, None)
    }

    /// Accepts an inbound bridge client stream while rejecting replayed client handshakes with ZERO response bytes.
    pub fn accept_with_replay_filter(
        mut stream: TcpStream,
        bridge_key: &BridgeKeypair,
        replay_filter: Option<&ObfsReplayFilter>,
    ) -> Result<Self, NetError> {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
        let bridge_pk = bridge_key.public();
        let deadline = Instant::now() + MAX_P2P_FRAME_DURATION;
        let mut hdr = vec![0u8; OBFS_CLIENT_HDR_LEN];
        read_exact_with_deadline(&mut stream, &mut hdr, deadline).map_err(|e| match e {
            NetError::Io(ref msg) if msg.contains("peer closed connection") => {
                NetError::InvalidHandshake
            }
            other => other,
        })?;

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&hdr[0..16]);
        let (mask_stream, pad_mask) = compute_obfs_mask_stream(
            &bridge_pk,
            b"veylith.obfs.client_mask.v3",
            &nonce,
            OBFS_CLIENT_KEY_MATERIAL_LEN,
        );
        let mut e_pub = [0u8; 32];
        for i in 0..32 {
            e_pub[i] = hdr[16 + i] ^ mask_stream[i];
        }
        let mut ts_le = [0u8; 8];
        for i in 0..8 {
            ts_le[i] = hdr[16 + 32 + i] ^ mask_stream[32 + i];
        }
        let ts_secs = u64::from_le_bytes(ts_le);
        let mut client_kem_pk_bytes = [0u8; HYBRID_KEM_PUBLIC_KEY_LEN];
        for i in 0..HYBRID_KEM_PUBLIC_KEY_LEN {
            client_kem_pk_bytes[i] = hdr[16 + 40 + i] ^ mask_stream[40 + i];
        }
        let tag_off = 16 + OBFS_CLIENT_KEY_MATERIAL_LEN;
        let mut got_tag = [0u8; 16];
        got_tag.copy_from_slice(&hdr[tag_off..tag_off + 16]);
        let masked_pad_len = hdr[tag_off + 16];
        let pad_len = usize::from(masked_pad_len ^ pad_mask);

        // Authenticate client MAC before checking timestamp or decompressing untrusted curve/KEM bytes.
        let exp_tag = client_auth_tag(
            &bridge_pk,
            &nonce,
            &e_pub,
            ts_secs,
            &client_kem_pk_bytes,
            masked_pad_len,
        );
        if !ct_eq_16(&exp_tag, &got_tag) || pad_len >= MAX_HANDSHAKE_PAD {
            return Err(NetError::InvalidHandshake);
        }
        let now_secs = now_unix_secs();
        if now_secs.abs_diff(ts_secs) > OBFS_MAX_CLOCK_SKEW_SECS {
            return Err(NetError::InvalidHandshake);
        }
        let Some(e_pt) = CompressedRistretto(e_pub)
            .decompress()
            .filter(|_| is_valid_non_identity_point(&e_pub))
        else {
            return Err(NetError::InvalidHandshake);
        };
        let client_kem_pk = HybridKemPublicKey::from_bytes(&client_kem_pk_bytes)
            .map_err(|_| NetError::InvalidHandshake)?;
        if let Some(filter) = replay_filter {
            if !filter.record_fresh_at(got_tag, now_secs) {
                return Err(NetError::InvalidHandshake);
            }
        }
        let mut client_pad = vec![0u8; pad_len];
        if pad_len > 0 {
            read_exact_with_deadline(&mut stream, &mut client_pad, deadline)?;
        }

        let mut srv_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut srv_nonce);
        let s_sk: Zeroizing<Scalar> = Zeroizing::new(random_nonzero_scalar(&mut OsRng));
        let s_pub = (curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT * *s_sk)
            .compress()
            .to_bytes();
        let (kem_ss, kem_ct) = client_kem_pk.encapsulate(&mut OsRng).map_err(|_| {
            NetError::Serialization(String::from("bridge hybrid KEM encapsulation failed"))
        })?;
        let kem_ct_bytes = kem_ct.to_byte_array();

        let (srv_mask, srv_pad_mask) = compute_obfs_mask_stream(
            &bridge_pk,
            b"veylith.obfs.srv_mask.v2",
            &srv_nonce,
            OBFS_SERVER_KEY_MATERIAL_LEN,
        );
        let mut masked_srv_km = vec![0u8; OBFS_SERVER_KEY_MATERIAL_LEN];
        for i in 0..32 {
            masked_srv_km[i] = s_pub[i] ^ srv_mask[i];
        }
        for i in 0..HYBRID_KEM_CIPHERTEXT_LEN {
            masked_srv_km[32 + i] = kem_ct_bytes[i] ^ srv_mask[32 + i];
        }
        let mut rand_byte = [0u8; 1];
        OsRng.fill_bytes(&mut rand_byte);
        let srv_pad_len = usize::from(rand_byte[0] % (MAX_HANDSHAKE_PAD as u8));
        let masked_srv_pad_len = (srv_pad_len as u8) ^ srv_pad_mask;
        let shared_static = Zeroizing::new(bridge_key.ecdh_shared(&e_pt));
        let srv_tag = server_auth_tag(
            &shared_static,
            &nonce,
            &e_pub,
            ts_secs,
            &client_kem_pk_bytes,
            &srv_nonce,
            &s_pub,
            &kem_ct_bytes,
            masked_srv_pad_len,
        );
        let mut srv_pad = vec![0u8; srv_pad_len];
        OsRng.fill_bytes(&mut srv_pad);

        let mut reply = Vec::with_capacity(OBFS_SERVER_HDR_LEN + srv_pad_len);
        reply.extend_from_slice(&srv_nonce);
        reply.extend_from_slice(&masked_srv_km);
        reply.extend_from_slice(&srv_tag);
        reply.push(masked_srv_pad_len);
        reply.extend_from_slice(&srv_pad);
        stream
            .write_all(&reply)
            .and_then(|_| stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))?;

        let shared_ephem = Zeroizing::new((*s_sk * e_pt).compress().to_bytes());
        let mut th = blake3::Hasher::new();
        th.update(b"veylith.obfs.transcript.v3");
        th.update(&nonce);
        th.update(&e_pub);
        th.update(&ts_le);
        th.update(&client_kem_pk_bytes);
        th.update(&(client_pad.len() as u32).to_le_bytes());
        th.update(&client_pad);
        th.update(&srv_nonce);
        th.update(&s_pub);
        th.update(&kem_ct_bytes);
        th.update(&(srv_pad.len() as u32).to_le_bytes());
        th.update(&srv_pad);
        let transcript_hash = *th.finalize().as_bytes();
        let keys = derive_bridge_session_keys(
            false,
            &shared_ephem,
            &shared_static,
            &kem_ss,
            &transcript_hash,
        );
        Ok(Self::from_session(stream, keys))
    }

    /// Writes a length-masked, randomly padded, Encrypt-then-MAC `WireMessage` frame.
    pub fn write_msg(&mut self, msg: &WireMessage) -> Result<(), NetError> {
        let payload = Zeroizing::new(encode_wire_message(msg)?);
        if payload.is_empty() {
            return Err(NetError::EmptyFrame);
        }
        if payload.len() > MAX_P2P_FRAME_BYTES {
            return Err(NetError::FrameTooLarge {
                len: payload.len(),
                max: MAX_P2P_FRAME_BYTES,
            });
        }
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or_else(|| NetError::Io(String::from("obfs bridge frame counter exhausted")))?;

        let mut rand_b = [0u8; 1];
        OsRng.fill_bytes(&mut rand_b);
        let pad_len = usize::from(rand_b[0] % (MAX_FRAME_PAD as u8));
        let mut pad = vec![0u8; pad_len];
        OsRng.fill_bytes(&mut pad);

        let inner_len = 4 + 2 + payload.len() + pad_len;
        let len_be = u32::try_from(inner_len)
            .map_err(|_| NetError::FrameTooLarge {
                len: inner_len,
                max: MAX_P2P_FRAME_BYTES,
            })?
            .to_be_bytes();

        let mut inner = Zeroizing::new(Vec::with_capacity(inner_len));
        inner.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        inner.extend_from_slice(&(pad_len as u16).to_be_bytes());
        inner.extend_from_slice(&payload);
        inner.extend_from_slice(&pad);

        apply_frame_cipher(&self.send_enc, counter, &mut inner);
        let mac = compute_frame_mac(&self.send_mac, counter, &len_be, &inner);
        let masked_len = mask_u32_len(&self.send_len, counter, len_be);

        self.stream
            .write_all(&masked_len)
            .and_then(|_| self.stream.write_all(&inner))
            .and_then(|_| self.stream.write_all(&mac))
            .and_then(|_| self.stream.flush())
            .map_err(|e| NetError::Io(e.to_string()))
    }

    /// Returns the local socket address bound to the underlying TCP stream, if available.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr().ok()
    }

    /// Reads, unmasks length, authenticates MAC, decrypts, and decodes a `WireMessage`.
    pub fn read_msg(&mut self) -> Result<WireMessage, NetError> {
        self.read_msg_with_policy(false)
    }

    /// Reads, unmasks length, authenticates MAC, decrypts, and decodes a `WireMessage`, rejecting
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
        let mut masked_len = [0u8; 4];
        read_exact_with_deadline(&mut self.stream, &mut masked_len, deadline)?;
        let counter = self.recv_counter;
        let len_be = mask_u32_len(&self.recv_len, counter, masked_len);
        let inner_len = u32::from_be_bytes(len_be) as usize;
        let max_inner = MAX_P2P_FRAME_BYTES + 6 + MAX_FRAME_PAD;
        if inner_len < 6 {
            return Err(NetError::EmptyFrame);
        }
        if inner_len > max_inner {
            return Err(NetError::FrameTooLarge {
                len: inner_len,
                max: max_inner,
            });
        }

        let mut inner = Zeroizing::new(vec![0u8; inner_len]);
        read_exact_with_deadline(&mut self.stream, &mut inner, deadline)?;
        let mut mac = [0u8; WIRE_MAC_LEN];
        read_exact_with_deadline(&mut self.stream, &mut mac, deadline)?;

        let expected_mac = compute_frame_mac(&self.recv_mac, counter, &len_be, &inner);
        if blake3::Hash::from(expected_mac) != blake3::Hash::from(mac) {
            return Err(NetError::Serialization(String::from(
                "obfuscated bridge frame MAC mismatch",
            )));
        }
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or_else(|| NetError::Io(String::from("obfs bridge recv counter exhausted")))?;

        apply_frame_cipher(&self.recv_enc, counter, &mut inner);
        let msg_len = u32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]) as usize;
        let pad_len = usize::from(u16::from_be_bytes([inner[4], inner[5]]));
        if msg_len == 0
            || msg_len > MAX_P2P_FRAME_BYTES
            || pad_len >= MAX_FRAME_PAD
            || 6usize
                .checked_add(msg_len)
                .and_then(|v| v.checked_add(pad_len))
                != Some(inner_len)
        {
            return Err(NetError::Serialization(String::from(
                "obfuscated bridge padding length mismatch",
            )));
        }
        decode_wire_message_with_policy(&inner[6..6 + msg_len], pq_only)
    }
}
