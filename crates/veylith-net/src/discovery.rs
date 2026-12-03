//! Bounded persistent peer book storage and DNS seed resolution for `veylith-net`.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{NetError, PeerTable};

/// Maximum peer entries stored or loaded by the persistent peer book.
pub const MAX_PERSISTED_PEERS: usize = 512;
/// Maximum permitted peer book file size on disk before deserialization (64 KiB).
pub const MAX_PEER_BOOK_FILE_BYTES: u64 = 64 * 1024;
const PEER_BOOK_VERSION: u8 = 1;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPeerBook {
    version: u8,
    peers: Vec<SocketAddr>,
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to native `IpAddr::V4`.
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Normalizes IPv4-mapped IPv6 socket addresses to native IPv4 while preserving the port.
pub(crate) fn canonical_sock_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

/// Groups non-loopback IPv6 addresses by `/64` prefix for per-IP connection rate limiting.
pub(crate) fn conn_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let segs = v6.segments();
                IpAddr::V6(Ipv6Addr::new(
                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                ))
            }
        }
    }
}

pub(crate) fn is_unspecified_ip(ip: &IpAddr) -> bool {
    canonical_ip(*ip).is_unspecified()
}

pub(crate) fn is_loopback_ip(ip: &IpAddr) -> bool {
    canonical_ip(*ip).is_loopback()
}

pub(crate) fn is_multicast_ip(ip: &IpAddr) -> bool {
    canonical_ip(*ip).is_multicast()
}

pub(crate) fn is_broadcast_ip(ip: &IpAddr) -> bool {
    matches!(canonical_ip(*ip), IpAddr::V4(v4) if v4.is_broadcast())
}

/// Returns `true` for RFC1918, CGNAT (`100.64/10`), link-local/cloud-metadata (`169.254/16`, `fe80::/10`),
/// IPv6 ULA (`fc00::/7`), `0.0.0.0/8`, benchmarking (`198.18/15`), and reserved (`240/4`) addresses.
pub(crate) fn is_private_or_internal_ip(ip: &IpAddr) -> bool {
    match canonical_ip(*ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            let is_benchmark = oct[0] == 198 && (oct[1] & 0xfe) == 18;
            let is_this_net = oct[0] == 0;
            let is_reserved = (oct[0] & 0xf0) == 240;
            v4.is_private()
                || v4.is_link_local()
                || is_cgnat
                || is_benchmark
                || is_this_net
                || is_reserved
        }
        IpAddr::V6(v6) => {
            if !v6.is_loopback() && !v6.is_unspecified() {
                if let Some(v4) = v6.to_ipv4() {
                    return is_private_or_internal_ip(&IpAddr::V4(v4));
                }
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            // RFC 6052 well-known NAT64 (`64:ff9b::/96`) and RFC 8215 local-use NAT64 (`64:ff9b:1::/48`).
            let is_nat64 = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0)
                    || segs[2] == 0x0001);
            // RFC 3056 / RFC 7526 6to4 (`2002::/16`) and RFC 4380 Teredo (`2001:0::/32`).
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            is_ula || is_link_local || is_nat64 || is_6to4 || is_teredo
        }
    }
}

/// Returns `true` when `addr` has a non-zero port and a non-unspecified, non-multicast, non-broadcast IP.
pub fn is_valid_peer_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0 && !is_unspecified_ip(&ip) && !is_multicast_ip(&ip) && !is_broadcast_ip(&ip)
}

/// Filters `peers` to valid, unique addresses, optionally excluding loopback and banned peers, capped at `max_peers`.
pub fn filter_peer_addrs(
    peers: &[SocketAddr],
    peer_table: Option<&PeerTable>,
    allow_loopback: bool,
    max_peers: usize,
) -> Vec<SocketAddr> {
    if max_peers == 0 || peers.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(peers.len().min(max_peers).min(MAX_PERSISTED_PEERS));
    let mut seen = HashSet::with_capacity(out.capacity());
    for &addr in peers {
        if out.len() >= max_peers {
            break;
        }
        if !is_valid_peer_addr(&addr) {
            continue;
        }
        if !allow_loopback && is_loopback_ip(&addr.ip()) {
            continue;
        }
        if let Some(table) = peer_table {
            if table.is_banned(&addr) {
                continue;
            }
        }
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    out
}

fn temp_peer_book_path(path: &Path) -> Result<PathBuf, NetError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| NetError::Io(String::from("peer book path must specify a file name")))?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    Ok(tmp_path)
}

/// Atomically persists up to `MAX_PERSISTED_PEERS` unique valid public peer socket addresses to `path`.
pub fn save_peer_book(path: &Path, peers: &[SocketAddr]) -> Result<(), NetError> {
    let filtered = filter_peer_addrs(peers, None, false, MAX_PERSISTED_PEERS);
    write_peer_book_file(path, &filtered)
}

/// Filters out invalid, duplicate, banned, and optional loopback peers before atomically persisting to `path`.
pub fn save_peer_book_filtered(
    path: &Path,
    peers: &[SocketAddr],
    peer_table: Option<&PeerTable>,
    allow_loopback: bool,
) -> Result<usize, NetError> {
    let filtered = filter_peer_addrs(peers, peer_table, allow_loopback, MAX_PERSISTED_PEERS);
    write_peer_book_file(path, &filtered)?;
    Ok(filtered.len())
}

fn write_peer_book_file(path: &Path, peers: &[SocketAddr]) -> Result<(), NetError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| NetError::Io(e.to_string()))?;
        }
    }
    let book = PersistedPeerBook {
        version: PEER_BOOK_VERSION,
        peers: peers.to_vec(),
    };
    let encoded =
        serde_json::to_vec_pretty(&book).map_err(|e| NetError::Serialization(e.to_string()))?;
    if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_PEER_BOOK_FILE_BYTES {
        return Err(NetError::Serialization(format!(
            "encoded peer book exceeds maximum size of {MAX_PEER_BOOK_FILE_BYTES} bytes"
        )));
    }

    let tmp_path = temp_peer_book_path(path)?;
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts
            .open(&tmp_path)
            .map_err(|e| NetError::Io(e.to_string()))?;
        if let Err(err) = tmp_file
            .write_all(&encoded)
            .and_then(|_| tmp_file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(NetError::Io(err.to_string()));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(NetError::Io(err.to_string()));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(NetError::Io(err.to_string()));
    }
    Ok(())
}

/// Loads up to `MAX_PERSISTED_PEERS` unique valid peer addresses from `path`, enforcing bounded read size.
pub fn load_peer_book(path: &Path) -> Result<Vec<SocketAddr>, NetError> {
    load_peer_book_filtered(path, None, false)
}

/// Loads up to `MAX_PERSISTED_PEERS` peer addresses from `path`, filtering invalid, banned, private/internal, and optional loopback peers.
pub fn load_peer_book_filtered(
    path: &Path,
    peer_table: Option<&PeerTable>,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, NetError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(NetError::Io(err.to_string())),
    };
    let meta = file.metadata().map_err(|e| NetError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(NetError::Io(String::from(
            "peer book path must reference a regular file",
        )));
    }
    if meta.len() > MAX_PEER_BOOK_FILE_BYTES {
        return Err(NetError::Serialization(format!(
            "peer book file size {} exceeds maximum {MAX_PEER_BOOK_FILE_BYTES} bytes",
            meta.len()
        )));
    }

    let read_cap = usize::try_from(MAX_PEER_BOOK_FILE_BYTES).unwrap_or(64 * 1024);
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(read_cap));
    file.take(MAX_PEER_BOOK_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| NetError::Io(e.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PEER_BOOK_FILE_BYTES {
        return Err(NetError::Serialization(format!(
            "peer book file exceeds maximum {MAX_PEER_BOOK_FILE_BYTES} bytes"
        )));
    }

    let book: PersistedPeerBook =
        serde_json::from_slice(&bytes).map_err(|e| NetError::Serialization(e.to_string()))?;
    if book.version != PEER_BOOK_VERSION {
        return Err(NetError::Serialization(format!(
            "unsupported peer book version {}",
            book.version
        )));
    }
    let normalized: Vec<SocketAddr> = book
        .peers
        .into_iter()
        .map(canonical_sock_addr)
        .filter(|addr| !is_private_or_internal_ip(&addr.ip()))
        .collect();
    Ok(filter_peer_addrs(
        &normalized,
        peer_table,
        allow_loopback,
        MAX_PERSISTED_PEERS,
    ))
}

/// Resolves `host:port` DNS or numeric seeds into bounded, unique, public-routable socket addresses.
pub fn resolve_dns_seeds(seeds: &[String], max_peers: usize) -> Vec<SocketAddr> {
    if max_peers == 0 || seeds.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(max_peers.min(MAX_PERSISTED_PEERS));
    let mut seen = HashSet::with_capacity(out.capacity());
    for seed in seeds {
        if out.len() >= max_peers {
            break;
        }
        let trimmed = seed.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            continue;
        }
        let Ok(resolved) = trimmed.to_socket_addrs() else {
            continue;
        };
        for raw_addr in resolved {
            let addr = canonical_sock_addr(raw_addr);
            if !is_valid_peer_addr(&addr)
                || is_private_or_internal_ip(&addr.ip())
                || is_loopback_ip(&addr.ip())
            {
                continue;
            }
            if seen.insert(addr) {
                out.push(addr);
                if out.len() >= max_peers {
                    return out;
                }
            }
        }
    }
    out
}
