//! Shared bounded HTTP/1.1, native `rustls` HTTPS, and RFC 6455 WebSocket primitives.

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use serde::Serialize;
use zeroize::Zeroizing;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_CONCURRENT_CONNS: usize = 64;
pub const MAX_CONNS_PER_IP: usize = 8;
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const MAX_TLS_PEM_BYTES: u64 = 1024 * 1024;
pub(crate) const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const WS_MAX_CONN_LIFETIME: Duration = Duration::from_secs(300);

/// Bounded pure-Rust RFC 6455 WebSocket and compact RPC envelope helpers.
pub mod ws {
    use super::*;

    pub const OP_CONT: u8 = 0x0;
    pub const OP_TEXT: u8 = 0x1;
    pub const OP_BINARY: u8 = 0x2;
    pub const OP_CLOSE: u8 = 0x8;
    pub const OP_PING: u8 = 0x9;
    pub const OP_PONG: u8 = 0xA;
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const MAX_WS_PATH_BYTES: usize = 4096;
    const MAX_WS_FRAGMENTS: usize = 64;

    /// Decoded single WebSocket message.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct WsFrame {
        pub opcode: u8,
        pub payload: Vec<u8>,
    }

    /// FIPS 180-4 SHA-1 used strictly for RFC 6455 `Sec-WebSocket-Accept` handshake derivation.
    pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());

        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        for block in msg.chunks_exact(64) {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                    _ => (b ^ c ^ d, 0xCA62_C1D6u32),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Standard RFC 4648 Base64 encoder.
    pub fn base64_encode(input: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TBL[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    /// Computes RFC 6455 Section 1.3 `Sec-WebSocket-Accept` response header value.
    pub fn compute_websocket_accept(sec_key: &str) -> String {
        let trimmed = sec_key.trim();
        let mut preimage = Vec::with_capacity(trimmed.len() + WS_GUID.len());
        preimage.extend_from_slice(trimmed.as_bytes());
        preimage.extend_from_slice(WS_GUID);
        base64_encode(&sha1_digest(&preimage))
    }

    /// Stream reader supporting wall-clock read-timeout clamping during WebSocket frame assembly.
    pub trait DeadlineRead: Read {
        fn clamp_read_timeout(&mut self, _remaining: std::time::Duration) {}
    }

    impl DeadlineRead for super::ServerStream {
        fn clamp_read_timeout(&mut self, remaining: std::time::Duration) {
            let _ = self.set_read_timeout(Some(remaining.max(std::time::Duration::from_millis(1))));
        }
    }

    impl DeadlineRead for std::net::TcpStream {
        fn clamp_read_timeout(&mut self, remaining: std::time::Duration) {
            let _ = self.set_read_timeout(Some(remaining.max(std::time::Duration::from_millis(1))));
        }
    }

    impl DeadlineRead for rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        fn clamp_read_timeout(&mut self, remaining: std::time::Duration) {
            let _ = self
                .get_ref()
                .set_read_timeout(Some(remaining.max(std::time::Duration::from_millis(1))));
        }
    }

    impl<T: AsRef<[u8]>> DeadlineRead for std::io::Cursor<T> {}
    impl DeadlineRead for &[u8] {}

    impl<R: DeadlineRead + ?Sized> DeadlineRead for &mut R {
        fn clamp_read_timeout(&mut self, remaining: std::time::Duration) {
            (**self).clamp_read_timeout(remaining);
        }
    }

    impl<T: Read, U: DeadlineRead> DeadlineRead for std::io::Chain<T, U> {
        fn clamp_read_timeout(&mut self, remaining: std::time::Duration) {
            self.get_mut().1.clamp_read_timeout(remaining);
        }
    }

    fn read_exact_before_deadline<R: DeadlineRead>(
        r: &mut R,
        buf: &mut [u8],
        deadline: std::time::Instant,
    ) -> Result<(), String> {
        let mut read = 0usize;
        while read < buf.len() {
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(String::from("WebSocket frame assembly timeout"));
            }
            r.clamp_read_timeout(deadline.saturating_duration_since(now));
            match r.read(&mut buf[read..]) {
                Ok(0) => return Err(String::from("websocket read failed: unexpected EOF")),
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if std::time::Instant::now() >= deadline {
                        return Err(String::from("WebSocket frame assembly timeout"));
                    }
                    return Err(format!("websocket read failed: {err}"));
                }
                Err(err) => return Err(format!("websocket read failed: {err}")),
            }
        }
        Ok(())
    }

    /// Reads one possibly-fragmented WebSocket message, checking bounds before allocating.
    pub fn read_ws_frame<R: DeadlineRead>(
        reader: &mut R,
        max_payload: usize,
        require_mask: bool,
    ) -> Result<WsFrame, String> {
        read_ws_frame_inner(
            reader,
            max_payload,
            require_mask,
            None,
            std::time::Instant::now() + super::WS_IDLE_TIMEOUT,
        )
    }

    /// Reads one WebSocket message constrained by an explicit wall-clock `deadline`.
    pub fn read_ws_frame_with_deadline<R: DeadlineRead>(
        reader: &mut R,
        max_payload: usize,
        require_mask: bool,
        deadline: std::time::Instant,
    ) -> Result<WsFrame, String> {
        read_ws_frame_inner(reader, max_payload, require_mask, None, deadline)
    }

    /// Reads a WebSocket frame while enforcing a per-route body cap on binary RPC envelopes before reading remaining chunks.
    pub(crate) fn read_ws_frame_with_route_limit<R: DeadlineRead>(
        reader: &mut R,
        max_payload: usize,
        require_mask: bool,
        route_limit: fn(&str) -> usize,
        deadline: std::time::Instant,
    ) -> Result<WsFrame, String> {
        read_ws_frame_inner(
            reader,
            max_payload,
            require_mask,
            Some(route_limit),
            deadline,
        )
    }

    fn check_rpc_envelope_prefix(
        buf: &[u8],
        total_expected: usize,
        max_payload: usize,
        limit_fn: fn(&str) -> usize,
    ) -> Result<Option<usize>, String> {
        if buf.len() < 3 {
            return Ok(None);
        }
        let path_len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
        if path_len == 0 || path_len > MAX_WS_PATH_BYTES {
            return Err(String::from("invalid RPC WebSocket path framing"));
        }
        let header_end = 3 + path_len + 5;
        if buf.len() < header_end {
            return Ok(None);
        }
        let path_raw = std::str::from_utf8(&buf[3..3 + path_len])
            .map_err(|_| String::from("non-UTF8 RPC WebSocket path"))?;
        let (path_only, _) = path_raw.split_once('?').unwrap_or((path_raw, ""));
        let ct_pos = 3 + path_len;
        let body_len = u32::from_be_bytes([
            buf[ct_pos + 1],
            buf[ct_pos + 2],
            buf[ct_pos + 3],
            buf[ct_pos + 4],
        ]) as usize;
        let route_max = limit_fn(path_only).min(max_payload);
        let tightened_limit = header_end
            .checked_add(route_max)
            .ok_or_else(|| String::from("WebSocket payload length overflow"))?
            .min(max_payload);
        if body_len > route_max || total_expected > tightened_limit {
            return Err(String::from("RPC WebSocket request body exceeds limit"));
        }
        Ok(Some(tightened_limit))
    }

    fn read_ws_frame_inner<R: DeadlineRead>(
        reader: &mut R,
        max_payload: usize,
        require_mask: bool,
        route_limit: Option<fn(&str) -> usize>,
        deadline: std::time::Instant,
    ) -> Result<WsFrame, String> {
        let mut effective_max_payload = max_payload;
        let mut assembled_opcode: Option<u8> = None;
        let mut assembled = Vec::new();
        let mut fragments = 0usize;
        let mut checked_envelope = false;
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(String::from("WebSocket frame assembly timeout"));
            }
            let mut head = [0u8; 2];
            read_exact_before_deadline(reader, &mut head, deadline)?;
            let fin = (head[0] & 0x80) != 0;
            if (head[0] & 0x70) != 0 {
                return Err(String::from("unexpected WebSocket RSV bits"));
            }
            let opcode = head[0] & 0x0f;
            let masked = (head[1] & 0x80) != 0;
            if require_mask && !masked {
                return Err(String::from("client WebSocket frame must be masked"));
            }
            let is_control = (opcode & 0x08) != 0;
            if is_control && !fin {
                return Err(String::from("fragmented WebSocket control frame rejected"));
            }
            if route_limit.is_some() && !is_control {
                if assembled_opcode.is_none() && opcode != OP_BINARY {
                    return Err(String::from("RPC WebSocket requires binary frames"));
                }
                if assembled_opcode.is_some() && opcode != OP_CONT {
                    return Err(String::from("unexpected WebSocket data opcode mid-message"));
                }
            }

            let len7 = head[1] & 0x7f;
            let payload_len: usize = match len7 {
                0..=125 => usize::from(len7),
                126 => {
                    let mut ext = [0u8; 2];
                    read_exact_before_deadline(reader, &mut ext, deadline)?;
                    usize::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0u8; 8];
                    read_exact_before_deadline(reader, &mut ext, deadline)?;
                    let raw64 = u64::from_be_bytes(ext);
                    if (raw64 >> 63) != 0 {
                        return Err(String::from("invalid 64-bit WebSocket length MSB"));
                    }
                    usize::try_from(raw64)
                        .map_err(|_| String::from("WebSocket length overflows usize"))?
                }
                _ => unreachable!(),
            };
            if is_control && payload_len > 125 {
                return Err(String::from("oversized WebSocket control frame"));
            }
            let total_next = assembled
                .len()
                .checked_add(payload_len)
                .ok_or_else(|| String::from("WebSocket payload length overflow"))?;
            if total_next > effective_max_payload {
                return Err(String::from("WebSocket payload exceeds limit"));
            }

            let mask_key = if masked {
                let mut m = [0u8; 4];
                read_exact_before_deadline(reader, &mut m, deadline)?;
                Some(m)
            } else {
                None
            };

            const WS_READ_STEP: usize = 64 * 1024;
            let mut chunk = Vec::with_capacity(payload_len.min(WS_READ_STEP));
            if payload_len > 0 {
                let mut step_buf = vec![0u8; payload_len.min(WS_READ_STEP)];
                let mut remaining = payload_len;
                while remaining > 0 {
                    if std::time::Instant::now() >= deadline {
                        return Err(String::from("WebSocket frame assembly timeout"));
                    }
                    let want = remaining.min(step_buf.len());
                    read_exact_before_deadline(reader, &mut step_buf[..want], deadline)?;
                    if let Some(m) = mask_key {
                        let base = chunk.len();
                        for (i, b) in step_buf[..want].iter_mut().enumerate() {
                            *b ^= m[(base + i) % 4];
                        }
                    }
                    chunk.extend_from_slice(&step_buf[..want]);
                    remaining -= want;
                    if !checked_envelope {
                        if let Some(limit_fn) = route_limit {
                            if assembled.is_empty() && opcode == OP_BINARY {
                                if let Some(tightened) = check_rpc_envelope_prefix(
                                    &chunk,
                                    total_next,
                                    effective_max_payload,
                                    limit_fn,
                                )? {
                                    effective_max_payload = tightened;
                                    checked_envelope = true;
                                }
                            } else if opcode == OP_CONT && assembled_opcode == Some(OP_BINARY) {
                                let prefix_cap = MAX_WS_PATH_BYTES + 8;
                                let take_chunk =
                                    prefix_cap.saturating_sub(assembled.len()).min(chunk.len());
                                let mut prefix = Vec::with_capacity(assembled.len() + take_chunk);
                                prefix.extend_from_slice(&assembled);
                                prefix.extend_from_slice(&chunk[..take_chunk]);
                                if let Some(tightened) = check_rpc_envelope_prefix(
                                    &prefix,
                                    total_next,
                                    effective_max_payload,
                                    limit_fn,
                                )? {
                                    effective_max_payload = tightened;
                                    checked_envelope = true;
                                }
                            }
                        }
                    }
                }
            }

            if is_control {
                if assembled_opcode.is_some() {
                    return Err(String::from(
                        "control frame interleaved in fragmented WebSocket message",
                    ));
                }
                return Ok(WsFrame {
                    opcode,
                    payload: chunk,
                });
            }
            fragments = fragments.saturating_add(1);
            if fragments > MAX_WS_FRAGMENTS {
                return Err(String::from("WebSocket fragment count exceeds limit"));
            }

            if opcode == OP_CONT {
                if assembled_opcode.is_none() {
                    return Err(String::from("unexpected WebSocket continuation frame"));
                }
                assembled.extend_from_slice(&chunk);
                if !checked_envelope {
                    if let Some(limit_fn) = route_limit {
                        if assembled_opcode == Some(OP_BINARY) {
                            if let Some(tightened) = check_rpc_envelope_prefix(
                                &assembled,
                                total_next,
                                effective_max_payload,
                                limit_fn,
                            )? {
                                effective_max_payload = tightened;
                                checked_envelope = true;
                            }
                        }
                    }
                }
            } else {
                if assembled_opcode.is_some() {
                    return Err(String::from("interleaved WebSocket data frame"));
                }
                assembled_opcode = Some(opcode);
                assembled = chunk;
                if !checked_envelope {
                    if let Some(limit_fn) = route_limit {
                        if opcode == OP_BINARY {
                            if let Some(tightened) = check_rpc_envelope_prefix(
                                &assembled,
                                total_next,
                                effective_max_payload,
                                limit_fn,
                            )? {
                                effective_max_payload = tightened;
                                checked_envelope = true;
                            }
                        }
                    }
                }
            }

            if fin {
                let final_op = assembled_opcode
                    .ok_or_else(|| String::from("missing WebSocket data opcode"))?;
                return Ok(WsFrame {
                    opcode: final_op,
                    payload: assembled,
                });
            }
        }
    }

    /// Writes a single RFC 6455 frame (masked by clients, unmasked by servers).
    pub fn write_ws_frame<W: Write>(
        writer: &mut W,
        opcode: u8,
        payload: &[u8],
        mask: Option<[u8; 4]>,
    ) -> std::io::Result<()> {
        let mut hdr = Vec::with_capacity(14);
        hdr.push(0x80 | (opcode & 0x0f));
        let mask_bit = if mask.is_some() { 0x80u8 } else { 0x00u8 };
        if payload.len() <= 125 {
            hdr.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            hdr.push(mask_bit | 126);
            hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            hdr.push(mask_bit | 127);
            hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if let Some(m) = mask {
            hdr.extend_from_slice(&m);
            writer.write_all(&hdr)?;
            let mut masked = payload.to_vec();
            for (i, b) in masked.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
            writer.write_all(&masked)?;
        } else {
            writer.write_all(&hdr)?;
            writer.write_all(payload)?;
        }
        writer.flush()
    }

    /// Encodes a compact RPC request envelope carried inside a binary WebSocket frame.
    pub fn encode_rpc_ws_request(
        method: &str,
        path_and_query: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let method_tag = match method {
            "GET" => 0u8,
            "POST" => 1u8,
            _ => return Err(format!("unsupported RPC WebSocket method '{method}'")),
        };
        let path_bytes = path_and_query.as_bytes();
        let path_len = u16::try_from(path_bytes.len())
            .ok()
            .filter(|&l| (l as usize) <= MAX_WS_PATH_BYTES && !path_bytes.is_empty())
            .ok_or_else(|| String::from("invalid RPC WebSocket path length"))?;
        let ct_tag = if content_type.eq_ignore_ascii_case("application/octet-stream") {
            1u8
        } else {
            0u8
        };
        let body_len = u32::try_from(body.len())
            .map_err(|_| String::from("RPC WebSocket body length overflow"))?;
        let mut out = Vec::with_capacity(8 + path_bytes.len() + body.len());
        out.push(method_tag);
        out.extend_from_slice(&path_len.to_be_bytes());
        out.extend_from_slice(path_bytes);
        out.push(ct_tag);
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(body);
        Ok(out)
    }

    /// Decodes a compact RPC request envelope from a client WebSocket binary frame.
    pub fn decode_rpc_ws_request(
        bytes: &[u8],
        max_body: usize,
    ) -> Result<(&'static str, String, &'static str, Vec<u8>), String> {
        if bytes.len() < 8 {
            return Err(String::from("truncated RPC WebSocket request envelope"));
        }
        let method = match bytes[0] {
            0 => "GET",
            1 => "POST",
            _ => return Err(String::from("invalid RPC WebSocket method tag")),
        };
        let path_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        if path_len == 0 || path_len > MAX_WS_PATH_BYTES || bytes.len() < 3 + path_len + 5 {
            return Err(String::from("invalid RPC WebSocket path framing"));
        }
        let path_str = std::str::from_utf8(&bytes[3..3 + path_len])
            .map_err(|_| String::from("non-UTF8 RPC WebSocket path"))?
            .to_owned();
        if !path_str.starts_with('/') || path_str.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(String::from("invalid RPC WebSocket path characters"));
        }
        let ct_pos = 3 + path_len;
        let content_type = match bytes[ct_pos] {
            0 => "application/json",
            1 => "application/octet-stream",
            _ => return Err(String::from("invalid RPC WebSocket content-type tag")),
        };
        let body_len = u32::from_be_bytes([
            bytes[ct_pos + 1],
            bytes[ct_pos + 2],
            bytes[ct_pos + 3],
            bytes[ct_pos + 4],
        ]) as usize;
        if body_len > max_body {
            return Err(String::from("RPC WebSocket request body exceeds limit"));
        }
        let body_start = ct_pos + 5;
        if bytes.len() != body_start + body_len {
            return Err(String::from("RPC WebSocket request body length mismatch"));
        }
        Ok((method, path_str, content_type, bytes[body_start..].to_vec()))
    }

    /// Encodes a compact RPC response envelope returned inside a server WebSocket binary frame.
    pub fn encode_rpc_ws_response(status_code: u16, body: &[u8]) -> Result<Vec<u8>, String> {
        let body_len = u32::try_from(body.len())
            .map_err(|_| String::from("RPC WebSocket response body length overflow"))?;
        let mut out = Vec::with_capacity(6 + body.len());
        out.extend_from_slice(&status_code.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(body);
        Ok(out)
    }

    /// Decodes an RPC response envelope from a server WebSocket binary frame.
    pub fn decode_rpc_ws_response(bytes: &[u8], max_body: usize) -> Result<(u16, Vec<u8>), String> {
        if bytes.len() < 6 {
            return Err(String::from("truncated RPC WebSocket response"));
        }
        let status_code = u16::from_be_bytes([bytes[0], bytes[1]]);
        let body_len = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
        if body_len > max_body {
            return Err(String::from("RPC WebSocket response exceeds limit"));
        }
        if bytes.len() != 6 + body_len {
            return Err(String::from("RPC WebSocket response length mismatch"));
        }
        Ok((status_code, bytes[6..].to_vec()))
    }
}

/// Server-side `rustls` certificate & private key configuration.
#[derive(Clone)]
pub struct TlsServerConfig {
    inner: Arc<rustls::ServerConfig>,
}

impl TlsServerConfig {
    /// Builds TLS server configuration from PEM-encoded certificate chain and PKCS#8/RSA/EC private key bytes.
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let mut cert_reader = Cursor::new(cert_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid TLS certificate PEM: {e}"))?;
        if certs.is_empty() {
            return Err(String::from("TLS certificate PEM contains no certificates"));
        }

        let mut key_reader = Cursor::new(key_pem);
        let key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| format!("invalid TLS private key PEM: {e}"))?
            .ok_or_else(|| String::from("TLS private key PEM contains no private key"))?;

        let provider = veylith_net::pq_tls_crypto_provider();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("TLS 1.3 protocol configuration failed: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("TLS server cert/key mismatch: {e}"))?;
        Ok(Self {
            inner: Arc::new(cfg),
        })
    }

    /// Loads TLS server certificate chain and private key PEM files (`<= 1 MiB` each).
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, String> {
        let read_bounded = |p: &Path, label: &str| -> Result<Vec<u8>, String> {
            let meta = fs::metadata(p)
                .map_err(|e| format!("failed reading {label} metadata '{}': {e}", p.display()))?;
            if meta.len() > MAX_TLS_PEM_BYTES {
                return Err(format!(
                    "{label} exceeds maximum size of {MAX_TLS_PEM_BYTES} bytes"
                ));
            }
            fs::read(p).map_err(|e| format!("failed reading {label} '{}': {e}", p.display()))
        };
        let cert_pem = read_bounded(cert_path, "TLS certificate")?;
        let key_pem = Zeroizing::new(read_bounded(key_path, "TLS private key")?);
        Self::from_pem_bytes(&cert_pem, &key_pem)
    }

    /// Generates an ephemeral self-signed ECDSA certificate including loopback and caller SANs, returning `(TlsServerConfig, cert_pem_bytes)`.
    pub fn generate_self_signed(subject_alt_names: &[String]) -> Result<(Self, Vec<u8>), String> {
        let mut sans = vec![
            String::from("localhost"),
            String::from("127.0.0.1"),
            String::from("::1"),
        ];
        for name in subject_alt_names {
            let host = host_without_port(name);
            if !host.is_empty() && !sans.iter().any(|s| s.eq_ignore_ascii_case(host)) {
                sans.push(host.to_owned());
            }
        }
        let ck = rcgen::generate_simple_self_signed(sans)
            .map_err(|e| format!("failed generating self-signed TLS certificate: {e}"))?;
        let cert_pem = ck.cert.pem().into_bytes();
        let key_pem = Zeroizing::new(ck.signing_key.serialize_pem().into_bytes());
        let tls = Self::from_pem_bytes(&cert_pem, &key_pem)?;
        Ok((tls, cert_pem))
    }
}

/// Optional TLS, CDN/domain-fronting host allowlist, and per-route body limit configuration.
#[derive(Clone, Default)]
pub struct HttpServerOptions {
    pub tls: Option<TlsServerConfig>,
    pub allowed_hosts: Vec<String>,
    pub route_body_limit: Option<fn(&str) -> usize>,
}

/// Unified plain TCP or `rustls` TLS server socket stream.
pub enum ServerStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl ServerStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(s) => s.get_ref().set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::Tls(s) => s.get_ref().set_write_timeout(dur),
        }
    }

    /// Half-close the write side and drain a bounded prefix before dropping the
    /// socket so clients reliably receive early HTTP error responses (e.g. 413)
    /// instead of a TCP RST purging unread response bytes (RFC 9112 section 9.6).
    fn graceful_early_close(&mut self) {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::Tls(tls) => {
                tls.conn.send_close_notify();
                while tls.conn.wants_write() {
                    match tls.conn.write_tls(&mut tls.sock) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = tls.sock.flush();
                &mut tls.sock
            }
        };
        let _ = tcp.shutdown(std::net::Shutdown::Write);
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(25)));
        let deadline = Instant::now() + Duration::from_millis(25);
        let mut drain = [0u8; 4096];
        let mut drained = 0usize;
        const MAX_EARLY_CLOSE_DRAIN_BYTES: usize = 256 * 1024;
        while drained < MAX_EARLY_CLOSE_DRAIN_BYTES && Instant::now() < deadline {
            match tcp.read(&mut drain) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    }
}

impl Read for ServerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ServerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

impl Drop for ServerStream {
    fn drop(&mut self) {
        if let Self::Tls(tls) = self {
            tls.conn.send_close_notify();
            while tls.conn.wants_write() {
                match tls.conn.write_tls(&mut tls.sock) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = tls.sock.flush();
        }
    }
}

/// Parsed inbound HTTP/1.1 request with bounded headers and body.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub peer_addr: Option<SocketAddr>,
}

impl HttpRequest {
    /// Case-insensitive lookup for an HTTP header value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn host_without_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after) = trimmed.strip_prefix('[') {
        let Some((inside, rest)) = after.split_once(']') else {
            return "";
        };
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return "";
            };
            if port_str.parse::<u16>().is_err() {
                return "";
            }
        }
        if inside.parse::<std::net::Ipv6Addr>().is_ok() {
            return inside;
        }
        return "";
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return trimmed;
    }
    if trimmed.matches(':').count() > 1 {
        return "";
    }
    if let Some((h, port_str)) = trimmed.split_once(':') {
        if port_str.parse::<u16>().is_err() {
            return "";
        }
        return h;
    }
    trimmed
}

fn extract_origin_host_port(origin: &str) -> Option<&str> {
    let trimmed = origin.trim();
    let after_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        None
    } else {
        Some(authority)
    }
}

fn is_loopback_host_header(host: &str) -> bool {
    let h = host_without_port(host);
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_allowed_host_header(host: &str, allowed_hosts: &[String]) -> bool {
    let req_host = host_without_port(host);
    !req_host.is_empty()
        && allowed_hosts
            .iter()
            .any(|allowed| host_without_port(allowed).eq_ignore_ascii_case(req_host))
}

fn check_origin_and_fetch_site(
    req: &HttpRequest,
    allowed_hosts: &[String],
) -> Result<(), (&'static str, &'static str)> {
    if let Some(fetch_site) = req.header("sec-fetch-site") {
        let s = fetch_site.trim();
        if !s.eq_ignore_ascii_case("same-origin")
            && !s.eq_ignore_ascii_case("same-site")
            && !s.eq_ignore_ascii_case("none")
        {
            return Err(("403 Forbidden", "cross-site request rejected"));
        }
    }
    if let Some(origin) = req.header("origin") {
        let Some(origin_auth) = extract_origin_host_port(origin) else {
            return Err(("403 Forbidden", "malformed Origin header"));
        };
        if let Some(host) = req.header("host") {
            if !origin_auth.eq_ignore_ascii_case(host.trim()) {
                return Err(("403 Forbidden", "cross-origin request rejected"));
            }
            if !allowed_hosts.is_empty()
                && !is_loopback_host_header(host)
                && !is_allowed_host_header(host, allowed_hosts)
            {
                return Err(("403 Forbidden", "origin host not allowed"));
            }
        } else if !is_loopback_host_header(origin_auth)
            && !is_allowed_host_header(origin_auth, allowed_hosts)
        {
            return Err(("403 Forbidden", "cross-origin request rejected"));
        }
    }
    Ok(())
}

/// Enforces CSRF mitigation (requires `application/json` on `POST`, or `application/octet-stream` on tx ingress routes, blocks cross-site `Origin`/`Sec-Fetch-Site`).
pub fn validate_post_security(req: &HttpRequest) -> Result<(), (&'static str, &'static str)> {
    validate_post_security_with_hosts(req, &[])
}

/// Enforces CSRF mitigation with an explicit `allowed_hosts` list for `Origin` verification.
pub fn validate_post_security_with_hosts(
    req: &HttpRequest,
    allowed_hosts: &[String],
) -> Result<(), (&'static str, &'static str)> {
    if !req.method.eq_ignore_ascii_case("POST") {
        return Ok(());
    }
    let binary_only = req.path == "/api/onion";
    let allow_binary = req.path == "/api/tx" || req.path == "/api/tx/batch" || binary_only;
    let ct_ok = req
        .header("content-type")
        .and_then(|v| v.split(';').next())
        .map(|media| {
            let m = media.trim();
            if binary_only {
                m.eq_ignore_ascii_case("application/octet-stream")
            } else {
                m.eq_ignore_ascii_case("application/json")
                    || (allow_binary && m.eq_ignore_ascii_case("application/octet-stream"))
            }
        })
        .unwrap_or(false);
    if !ct_ok {
        let msg = if binary_only {
            "POST /api/onion requires Content-Type: application/octet-stream"
        } else {
            "POST requests require Content-Type: application/json"
        };
        return Err(("415 Unsupported Media Type", msg));
    }
    check_origin_and_fetch_site(req, allowed_hosts)
}

/// Validates cross-origin and protocol upgrade headers on `/api/ws` handshake requests.
pub fn validate_ws_upgrade_security(
    req: &HttpRequest,
    allowed_hosts: &[String],
) -> Result<String, (&'static str, &'static str)> {
    check_origin_and_fetch_site(req, allowed_hosts)?;
    let is_upgrade = req
        .header("upgrade")
        .map(|v| v.trim().eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let conn_upgrade = req
        .header("connection")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    let ver_ok = req
        .header("sec-websocket-version")
        .map(|v| v.trim() == "13")
        .unwrap_or(false);
    let key_opt = req
        .header("sec-websocket-key")
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 64 && !k.bytes().any(|b| b <= 0x20 || b == 0x7f));
    if !is_upgrade || !conn_upgrade || !ver_ok {
        return Err(("400 Bad Request", "invalid WebSocket upgrade headers"));
    }
    let Some(key) = key_opt else {
        return Err(("400 Bad Request", "missing Sec-WebSocket-Key"));
    };
    Ok(ws::compute_websocket_accept(key))
}

pub fn write_http_response<W: Write>(
    stream: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let csp = if content_type.starts_with("text/html") {
        "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n{csp}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

pub fn json_err<W: Write>(stream: &mut W, status: &str, msg: &str) -> std::io::Result<()> {
    let body = serde_json::json!({ "error": msg }).to_string();
    write_http_response(stream, status, "application/json", body.as_bytes())
}

pub fn json_ok<W: Write, T: Serialize>(stream: &mut W, value: &T) -> std::io::Result<()> {
    let body = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_http_response(stream, "200 OK", "application/json", &body)
}

enum HttpHeadError {
    Io,
    Empty,
    Timeout,
    HeadersTooLarge,
    Unsupported(&'static str),
    Malformed(&'static str),
}

struct HttpHead {
    method: String,
    target: String,
    content_length: usize,
    headers: Vec<(String, String)>,
    initial_body: Vec<u8>,
}

fn read_http_head(stream: &mut ServerStream, deadline: Instant) -> Result<HttpHead, HttpHeadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut split_info: Option<(usize, usize)> = None;

    while split_info.is_none() {
        let now = Instant::now();
        if now >= deadline {
            return Err(HttpHeadError::Timeout);
        }
        let _ = stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let n = stream.read(&mut chunk).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                HttpHeadError::Timeout
            } else {
                HttpHeadError::Io
            }
        })?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpHeadError::Empty);
            }
            return Err(HttpHeadError::Malformed("truncated HTTP headers"));
        }
        if buf.len().saturating_add(n) > MAX_HEADER_BYTES {
            return Err(HttpHeadError::HeadersTooLarge);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            split_info = Some((pos, 4));
        }
    }

    let (head_end, sep_len) = split_info.ok_or(HttpHeadError::HeadersTooLarge)?;
    let head_str = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| HttpHeadError::Malformed("non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpHeadError::Malformed("missing HTTP request line"))?;
    if request_line.is_empty() || request_line.contains(['\r', '\n']) {
        return Err(HttpHeadError::Malformed("malformed HTTP request line"));
    }
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpHeadError::Malformed("missing HTTP method"))?
        .to_owned();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpHeadError::Malformed("missing HTTP target"))?
        .to_owned();
    let version = parts
        .next()
        .ok_or(HttpHeadError::Malformed("missing HTTP version"))?;
    if parts.next().is_some()
        || !version.starts_with("HTTP/1.")
        || method.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(HttpHeadError::Malformed("malformed HTTP request line"));
    }

    let mut content_length: Option<usize> = None;
    let mut seen_host = false;
    let mut seen_origin = false;
    let mut seen_fetch_site = false;
    let mut seen_content_type = false;
    let mut headers = Vec::new();
    for line in lines {
        if line.contains(['\r', '\n']) {
            return Err(HttpHeadError::Malformed("bare CR/LF in HTTP header"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(HttpHeadError::Malformed(
                "obsolete HTTP header line folding",
            ));
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            return Err(HttpHeadError::Malformed("empty HTTP header line"));
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HttpHeadError::HeadersTooLarge);
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(HttpHeadError::Malformed("malformed HTTP header line"));
        };
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(HttpHeadError::Malformed("invalid HTTP header name"));
        }
        let key = k.to_owned();
        let val = v.trim().to_owned();
        if val.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(HttpHeadError::Malformed(
                "invalid control character in HTTP header",
            ));
        }
        if key.eq_ignore_ascii_case("host") {
            if seen_host {
                return Err(HttpHeadError::Malformed("duplicate Host header"));
            }
            seen_host = true;
        }
        if key.eq_ignore_ascii_case("origin") {
            if seen_origin {
                return Err(HttpHeadError::Malformed("duplicate Origin header"));
            }
            seen_origin = true;
        }
        if key.eq_ignore_ascii_case("sec-fetch-site") {
            if seen_fetch_site {
                return Err(HttpHeadError::Malformed("duplicate Sec-Fetch-Site header"));
            }
            seen_fetch_site = true;
        }
        if key.eq_ignore_ascii_case("content-type") {
            if seen_content_type {
                return Err(HttpHeadError::Malformed("duplicate Content-Type header"));
            }
            seen_content_type = true;
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpHeadError::Unsupported(
                "Transfer-Encoding is not supported; send Content-Length",
            ));
        }
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| HttpHeadError::Malformed("invalid Content-Length header"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(HttpHeadError::Malformed(
                        "conflicting Content-Length headers",
                    ));
                }
                return Err(HttpHeadError::Malformed("duplicate Content-Length header"));
            }
            content_length = Some(parsed);
        }
        headers.push((key, val));
    }

    let initial_body = buf[head_end + sep_len..].to_vec();
    Ok(HttpHead {
        method,
        target,
        content_length: content_length.unwrap_or(0),
        headers,
        initial_body,
    })
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

type PerIpConnMap = Arc<Mutex<HashMap<IpAddr, usize>>>;

struct ConnGuard {
    total: Arc<AtomicUsize>,
    per_ip: Option<(PerIpConnMap, IpAddr)>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::AcqRel);
        if let Some((map, ip)) = &self.per_ip {
            if let Ok(mut g) = map.lock() {
                if let Some(cnt) = g.get_mut(ip) {
                    if *cnt <= 1 {
                        g.remove(ip);
                    } else {
                        *cnt -= 1;
                    }
                }
            }
        }
    }
}

fn accept_server_stream(
    mut tcp: TcpStream,
    tls: Option<&TlsServerConfig>,
    deadline: Instant,
) -> Option<ServerStream> {
    let Some(tls_cfg) = tls else {
        return Some(ServerStream::Plain(tcp));
    };
    let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg.inner)).ok()?;
    while conn.is_handshaking() {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline.saturating_duration_since(now);
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        match conn.complete_io(&mut tcp) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    Some(ServerStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, tcp,
    ))))
}

fn normalize_conn_limit_ip(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

/// Serves bounded HTTP/1.1 or native `rustls` HTTPS connections with Slowloris, Host-allowlist, and concurrency guards.
pub fn serve_http_with_options<F>(
    listener: TcpListener,
    max_body_bytes: usize,
    options: HttpServerOptions,
    handler: F,
) -> std::io::Result<()>
where
    F: Fn(HttpRequest, &mut ServerStream) -> std::io::Result<()> + Send + Sync + 'static,
{
    let local_is_loopback = listener
        .local_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    let active = Arc::new(AtomicUsize::new(0));
    let per_ip = Arc::new(Mutex::new(HashMap::<IpAddr, usize>::new()));
    let handler = Arc::new(handler);
    let options = Arc::new(options);

    for incoming in listener.incoming() {
        let mut tcp = match incoming {
            Ok(s) => s,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
        };
        let peer_addr = tcp.peer_addr().ok();
        let peer_ip = peer_addr.map(|p| normalize_conn_limit_ip(p.ip()));
        if let Some(ip) = peer_ip {
            if let Ok(map) = per_ip.lock() {
                if map.get(&ip).copied().unwrap_or(0) >= MAX_CONNS_PER_IP {
                    if options.tls.is_none() {
                        let _ = tcp.set_nonblocking(true);
                        let _ = json_err(
                            &mut tcp,
                            "429 Too Many Requests",
                            "too many concurrent connections from IP",
                        );
                    }
                    continue;
                }
            }
        }
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            if options.tls.is_none() {
                let _ = tcp.set_nonblocking(true);
                let _ = json_err(&mut tcp, "503 Service Unavailable", "server busy");
            }
            continue;
        }
        let per_ip_entry = peer_ip.map(|ip| {
            if let Ok(mut map) = per_ip.lock() {
                *map.entry(ip).or_insert(0) += 1;
            }
            (Arc::clone(&per_ip), ip)
        });
        let guard = ConnGuard {
            total: Arc::clone(&active),
            per_ip: per_ip_entry,
        };
        let handler_ref = Arc::clone(&handler);
        let opt_ref = Arc::clone(&options);
        let spawn_res = std::thread::Builder::new()
            .name(String::from("veylith-http-conn"))
            .spawn(move || {
                let _guard = guard;
                let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
                let _ = tcp.set_read_timeout(Some(HTTP_REQUEST_DEADLINE));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

                let Some(mut stream) = accept_server_stream(tcp, opt_ref.tls.as_ref(), deadline)
                else {
                    return;
                };

                let head = match read_http_head(&mut stream, deadline) {
                    Ok(h) => h,
                    Err(HttpHeadError::Empty) => return,
                    Err(HttpHeadError::Timeout) => {
                        let _ =
                            json_err(&mut stream, "408 Request Timeout", "request read timed out");
                        return;
                    }
                    Err(HttpHeadError::HeadersTooLarge) => {
                        let _ = json_err(
                            &mut stream,
                            "431 Request Header Fields Too Large",
                            "HTTP headers exceed limit",
                        );
                        return;
                    }
                    Err(HttpHeadError::Unsupported(msg)) => {
                        let _ = json_err(&mut stream, "501 Not Implemented", msg);
                        return;
                    }
                    Err(HttpHeadError::Malformed(msg)) => {
                        let _ = json_err(&mut stream, "400 Bad Request", msg);
                        return;
                    }
                    Err(HttpHeadError::Io) => return,
                };

                if local_is_loopback || !opt_ref.allowed_hosts.is_empty() {
                    if let Some((_, host_val)) = head
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    {
                        let allowed = (local_is_loopback && is_loopback_host_header(host_val))
                            || is_allowed_host_header(host_val, &opt_ref.allowed_hosts);
                        if !allowed {
                            let _ = json_err(
                                &mut stream,
                                "403 Forbidden",
                                "invalid Host header for listener",
                            );
                            return;
                        }
                    } else {
                        let _ = json_err(&mut stream, "403 Forbidden", "missing Host header");
                        return;
                    }
                }
                if opt_ref.tls.is_some() {
                    if let Some((_, origin_val)) = head
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                    {
                        if !origin_val
                            .trim()
                            .to_ascii_lowercase()
                            .starts_with("https://")
                        {
                            let _ = json_err(
                                &mut stream,
                                "403 Forbidden",
                                "HTTPS listener requires https:// Origin",
                            );
                            return;
                        }
                    }
                }

                let (req_path, req_query) =
                    head.target.split_once('?').unwrap_or((&head.target, ""));
                let route_limit = opt_ref
                    .route_body_limit
                    .map(|f| f(req_path).min(max_body_bytes))
                    .unwrap_or(max_body_bytes);
                if head.content_length > route_limit || head.initial_body.len() > route_limit {
                    let _ = json_err(
                        &mut stream,
                        "413 Payload Too Large",
                        "request body too large",
                    );
                    stream.graceful_early_close();
                    return;
                }

                let mut body = head.initial_body;
                if body.len() > head.content_length {
                    body.truncate(head.content_length);
                } else if body.len() < head.content_length {
                    const BODY_READ_STEP: usize = 64 * 1024;
                    let mut scratch =
                        vec![0u8; (head.content_length - body.len()).min(BODY_READ_STEP)];
                    while body.len() < head.content_length {
                        let now = Instant::now();
                        if now >= deadline {
                            let _ = json_err(
                                &mut stream,
                                "408 Request Timeout",
                                "request body read timed out",
                            );
                            return;
                        }
                        let _ =
                            stream.set_read_timeout(Some(deadline.saturating_duration_since(now)));
                        let remaining = head.content_length - body.len();
                        let to_read = remaining.min(scratch.len());
                        match stream.read(&mut scratch[..to_read]) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                let next_len = body.len().saturating_add(n);
                                if body.capacity() < next_len {
                                    let grow_to = body
                                        .len()
                                        .saturating_add(BODY_READ_STEP)
                                        .max(next_len)
                                        .min(head.content_length);
                                    body.reserve(grow_to - body.len());
                                }
                                body.extend_from_slice(&scratch[..n]);
                            }
                        }
                    }
                }

                let req = HttpRequest {
                    method: head.method,
                    path: req_path.to_owned(),
                    query: req_query.to_owned(),
                    headers: head.headers,
                    body,
                    peer_addr,
                };
                let _ = handler_ref(req, &mut stream);
            });
        if spawn_res.is_err() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}

/// Serves bounded plaintext HTTP/1.1 connections using `handler`.
pub fn serve_http<F>(
    listener: TcpListener,
    max_body_bytes: usize,
    handler: F,
) -> std::io::Result<()>
where
    F: Fn(HttpRequest, &mut TcpStream) -> std::io::Result<()> + Send + Sync + 'static,
{
    serve_http_with_options(
        listener,
        max_body_bytes,
        HttpServerOptions::default(),
        move |req, stream| match stream {
            ServerStream::Plain(tcp) => handler(req, tcp),
            ServerStream::Tls(_) => Ok(()),
        },
    )
}

/// Spawns a bounded HTTP/HTTPS server on a background thread and returns its bound socket address.
pub fn spawn_http_with_options<F>(
    bind_addr: &str,
    max_body_bytes: usize,
    options: HttpServerOptions,
    handler: F,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)>
where
    F: Fn(HttpRequest, &mut ServerStream) -> std::io::Result<()> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr()?;
    let handle = std::thread::Builder::new()
        .name(String::from("veylith-http-srv"))
        .spawn(move || {
            let _ = serve_http_with_options(listener, max_body_bytes, options, handler);
        })?;
    Ok((addr, handle))
}

/// Spawns a bounded HTTP/1.1 server on a background thread and returns its bound socket address.
pub fn spawn_http<F>(
    bind_addr: &str,
    max_body_bytes: usize,
    handler: F,
) -> std::io::Result<(SocketAddr, std::thread::JoinHandle<()>)>
where
    F: Fn(HttpRequest, &mut TcpStream) -> std::io::Result<()> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr()?;
    let handle = std::thread::Builder::new()
        .name(String::from("veylith-http-srv"))
        .spawn(move || {
            let _ = serve_http(listener, max_body_bytes, handler);
        })?;
    Ok((addr, handle))
}
