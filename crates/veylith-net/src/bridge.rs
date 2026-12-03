//! Dynamic signed `Snowflake`-class bridge rendezvous directory for censorship-resistant
//! `ObfsBridge`, HTTPS/WSS domain-fronted, and QUIC relay discovery (`veylith-net::bridge`).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use veylith_crypto::onion::verify_schnorr;
use veylith_crypto::{is_valid_non_identity_point, DomainHasher};

use crate::{BridgeKeypair, NetError};

/// Wire version for signed `BridgeTicket` announcements.
pub const BRIDGE_TICKET_VERSION: u8 = 1;
/// Maximum TTL a bridge announcement may request (24 hours).
pub const MAX_BRIDGE_TICKET_TTL_SECS: u64 = 86_400;
/// Maximum allowed clock skew for future-dated `issued_at_unix` timestamps.
pub const MAX_BRIDGE_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum UTF-8 length of a bridge endpoint string (`host:port` or domain URL).
pub const MAX_BRIDGE_ENDPOINT_LEN: usize = 128;
/// Maximum active bridge tickets retained concurrently by `BridgeDirectory`.
pub const MAX_BRIDGE_TICKETS: usize = 256;

/// Allowed bridge transport identifiers.
pub const ALLOWED_BRIDGE_TRANSPORTS: &[&str] = &["obfs-bridge", "wss", "https", "quic"];

/// Signed ephemeral bridge advertisement enabling censored clients to discover rotating relays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTicket {
    pub version: u8,
    pub bridge_pubkey: [u8; 32],
    pub onion_pubkey: [u8; 32],
    pub endpoint: String,
    pub transport: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
}

/// Returns the current UNIX timestamp in whole seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_disallowed_bridge_ip(ip: std::net::IpAddr) -> bool {
    if crate::discovery::is_private_or_internal_ip(&ip) || crate::discovery::is_loopback_ip(&ip) {
        return true;
    }
    let norm = crate::discovery::canonical_ip(ip);
    match norm {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0)
                || s[0] == 0x2002
        }
    }
}

fn is_valid_dns_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    let mut last_label = "";
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    // Reject non-dotted / hex / octal / shorthand IPv4 literals (RFC 3696 / WHATWG URL host rules).
    if last_label.bytes().all(|b| b.is_ascii_digit())
        || last_label.starts_with("0x")
        || last_label.starts_with("0X")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower != "localhost" && !lower.ends_with(".localhost") && !lower.ends_with(".local")
}

/// Validates and normalizes `(endpoint, transport)` to `(canonical_host, port)` for duplicate checks.
fn normalize_and_validate_bridge_endpoint(
    endpoint: &str,
    transport: &str,
) -> Option<(String, u16)> {
    if !is_valid_bridge_transport(transport)
        || endpoint.is_empty()
        || endpoint.len() > MAX_BRIDGE_ENDPOINT_LEN
        || endpoint.bytes().any(|b| !(0x21..=0x7e).contains(&b))
        || endpoint.contains('@')
        || endpoint.contains('?')
        || endpoint.contains('#')
        || endpoint.contains('\\')
    {
        return None;
    }

    let (has_scheme, rest) = match transport {
        "https" => {
            if let Some(s) = endpoint.strip_prefix("https://") {
                (true, s)
            } else if endpoint.contains("://") {
                return None;
            } else {
                (false, endpoint)
            }
        }
        "wss" => {
            if let Some(s) = endpoint.strip_prefix("wss://") {
                (true, s)
            } else if endpoint.contains("://") {
                return None;
            } else {
                (false, endpoint)
            }
        }
        "obfs-bridge" | "quic" => {
            if endpoint.contains("://") || endpoint.contains('/') {
                return None;
            }
            (false, endpoint)
        }
        _ => return None,
    };

    let (authority, _path) = match rest.split_once('/') {
        Some((auth, path)) => {
            if !has_scheme {
                return None;
            }
            (auth, Some(path))
        }
        None => (rest, None),
    };
    if authority.is_empty() {
        return None;
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (h, tail) = after_open.split_once(']')?;
        let ip = h.parse::<std::net::Ipv6Addr>().ok()?;
        if is_disallowed_bridge_ip(std::net::IpAddr::V6(ip)) {
            return None;
        }
        let port = if tail.is_empty() {
            if has_scheme {
                443
            } else {
                return None;
            }
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        } else {
            return None;
        };
        (ip.to_string(), port)
    } else {
        let (h, port) = match authority.rsplit_once(':') {
            Some((h, p_str)) => {
                if h.contains(':') {
                    return None;
                }
                let p = p_str.parse::<u16>().ok()?;
                if p == 0 {
                    return None;
                }
                (h, p)
            }
            None => {
                if !has_scheme {
                    return None;
                }
                (authority, 443)
            }
        };
        if let Ok(ip) = h.parse::<std::net::IpAddr>() {
            if is_disallowed_bridge_ip(ip) {
                return None;
            }
            (crate::discovery::canonical_ip(ip).to_string(), port)
        } else {
            if !is_valid_dns_hostname(h) {
                return None;
            }
            let canonical = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
            (canonical, port)
        }
    };

    Some((host, port))
}

fn is_valid_bridge_transport(transport: &str) -> bool {
    ALLOWED_BRIDGE_TRANSPORTS.contains(&transport)
}

fn bridge_ticket_signing_digest(
    version: u8,
    bridge_pubkey: &[u8; 32],
    onion_pubkey: &[u8; 32],
    endpoint: &str,
    transport: &str,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> [u8; 32] {
    let mut hasher = DomainHasher::new(b"veylith.bridge.ticket.body.v1", 7);
    let ver = [version];
    hasher.update_part(&ver);
    hasher.update_part(bridge_pubkey);
    hasher.update_part(onion_pubkey);
    hasher.update_part(endpoint.as_bytes());
    hasher.update_part(transport.as_bytes());
    hasher.update_part(&issued_at_unix.to_le_bytes());
    hasher.update_part(&expires_at_unix.to_le_bytes());
    hasher.finalize32()
}

impl BridgeTicket {
    /// Creates and Schnorr-signs a TTL-bounded `BridgeTicket` announcement.
    pub fn sign(
        rng: &mut impl CryptoRngCore,
        bridge_key: &BridgeKeypair,
        onion_pubkey: [u8; 32],
        endpoint: String,
        transport: String,
        issued_at_unix: u64,
        ttl_secs: u64,
    ) -> Result<Self, NetError> {
        if !is_valid_non_identity_point(&onion_pubkey) {
            return Err(NetError::Serialization(String::from(
                "bridge ticket onion_pubkey is invalid or identity",
            )));
        }
        if !is_valid_bridge_transport(&transport) {
            return Err(NetError::Serialization(String::from(
                "unsupported bridge transport identifier",
            )));
        }
        if normalize_and_validate_bridge_endpoint(&endpoint, &transport).is_none() {
            return Err(NetError::Serialization(String::from(
                "bridge ticket endpoint is malformed or targets a disallowed address",
            )));
        }
        if ttl_secs == 0 || ttl_secs > MAX_BRIDGE_TICKET_TTL_SECS {
            return Err(NetError::Serialization(format!(
                "bridge ticket TTL must be within 1..={MAX_BRIDGE_TICKET_TTL_SECS} seconds"
            )));
        }
        let expires_at_unix = issued_at_unix.checked_add(ttl_secs).ok_or_else(|| {
            NetError::Serialization(String::from("bridge ticket expiry overflow"))
        })?;
        let bridge_pubkey = bridge_key.public();
        let digest = bridge_ticket_signing_digest(
            BRIDGE_TICKET_VERSION,
            &bridge_pubkey,
            &onion_pubkey,
            &endpoint,
            &transport,
            issued_at_unix,
            expires_at_unix,
        );
        let (sig_r, sig_s) = bridge_key.sign_schnorr(rng, b"veylith.bridge.ticket.sig.v1", &digest);
        Ok(Self {
            version: BRIDGE_TICKET_VERSION,
            bridge_pubkey,
            onion_pubkey,
            endpoint,
            transport,
            issued_at_unix,
            expires_at_unix,
            sig_r,
            sig_s,
        })
    }

    /// Cryptographically verifies formatting, TTL bounds, expiry at `now_unix`, and Schnorr signature.
    pub fn verify(&self, now_unix: u64) -> bool {
        if self.version != BRIDGE_TICKET_VERSION
            || !is_valid_non_identity_point(&self.bridge_pubkey)
            || !is_valid_non_identity_point(&self.onion_pubkey)
            || normalize_and_validate_bridge_endpoint(&self.endpoint, &self.transport).is_none()
        {
            return false;
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return false;
        }
        let ttl = self.expires_at_unix - self.issued_at_unix;
        if ttl == 0 || ttl > MAX_BRIDGE_TICKET_TTL_SECS {
            return false;
        }
        if now_unix > self.expires_at_unix {
            return false;
        }
        if self.issued_at_unix > now_unix.saturating_add(MAX_BRIDGE_CLOCK_SKEW_SECS) {
            return false;
        }
        let digest = bridge_ticket_signing_digest(
            self.version,
            &self.bridge_pubkey,
            &self.onion_pubkey,
            &self.endpoint,
            &self.transport,
            self.issued_at_unix,
            self.expires_at_unix,
        );
        verify_schnorr(
            &self.bridge_pubkey,
            b"veylith.bridge.ticket.sig.v1",
            &digest,
            &self.sig_r,
            &self.sig_s,
        )
    }
}

/// Bounded in-memory bridge rendezvous table rejecting stale replays and expired advertisements.
#[derive(Clone, Debug, Default)]
pub struct BridgeDirectory {
    entries: HashMap<[u8; 32], BridgeTicket>,
}

impl BridgeDirectory {
    /// Removes expired tickets at `now_unix`.
    pub fn purge_expired(&mut self, now_unix: u64) {
        self.entries
            .retain(|_, ticket| now_unix <= ticket.expires_at_unix);
    }

    /// Verifies and registers a `BridgeTicket`, returning the active ticket count on success.
    pub fn announce(&mut self, ticket: BridgeTicket, now_unix: u64) -> Result<usize, NetError> {
        if !ticket.verify(now_unix) {
            return Err(NetError::InvalidTransaction(String::from(
                "invalid, forged, or expired bridge ticket",
            )));
        }
        self.purge_expired(now_unix);
        let Some(new_norm) =
            normalize_and_validate_bridge_endpoint(&ticket.endpoint, &ticket.transport)
        else {
            return Err(NetError::InvalidTransaction(String::from(
                "invalid bridge ticket endpoint",
            )));
        };
        if self.entries.iter().any(|(pk, existing)| {
            *pk != ticket.bridge_pubkey
                && normalize_and_validate_bridge_endpoint(&existing.endpoint, &existing.transport)
                    .as_ref()
                    == Some(&new_norm)
        }) {
            return Err(NetError::InvalidTransaction(String::from(
                "bridge endpoint already registered by another key",
            )));
        }
        if let Some(existing) = self.entries.get(&ticket.bridge_pubkey) {
            if ticket.issued_at_unix <= existing.issued_at_unix {
                return Err(NetError::InvalidTransaction(String::from(
                    "stale or replayed bridge ticket timestamp",
                )));
            }
        } else if self.entries.len() >= MAX_BRIDGE_TICKETS {
            // Reject new bridge keys when saturated rather than evicting unexpired honest bridges.
            return Err(NetError::InvalidTransaction(String::from(
                "bridge directory is at maximum active capacity",
            )));
        }
        self.entries.insert(ticket.bridge_pubkey, ticket);
        Ok(self.entries.len())
    }

    /// Returns deterministically ordered non-expired bridge tickets at `now_unix`.
    pub fn active_tickets(&mut self, now_unix: u64) -> Vec<BridgeTicket> {
        self.purge_expired(now_unix);
        let mut out: Vec<BridgeTicket> = self.entries.values().cloned().collect();
        out.sort_by_key(|a| a.bridge_pubkey);
        out
    }

    /// Returns a read-only snapshot of non-expired tickets without mutating state.
    pub fn active_tickets_snapshot(&self, now_unix: u64) -> Vec<BridgeTicket> {
        let mut out: Vec<BridgeTicket> = self
            .entries
            .values()
            .filter(|t| t.verify(now_unix))
            .cloned()
            .collect();
        out.sort_by_key(|a| a.bridge_pubkey);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylith_crypto::onion::OnionKeypair;
    use veylith_crypto::DeterministicRng;

    #[test]
    fn bridge_ticket_sign_verify_expiry_and_tamper_rejection() {
        let mut rng = DeterministicRng::from_seed(313);
        let bridge_kp = BridgeKeypair::generate(&mut rng);
        let onion_kp = OnionKeypair::generate(&mut rng);
        let now = 1_780_000_000u64;

        let ticket = BridgeTicket::sign(
            &mut rng,
            &bridge_kp,
            onion_kp.public(),
            String::from("relay.example.net:9443"),
            String::from("obfs-bridge"),
            now,
            3_600,
        )
        .expect("sign valid bridge ticket");

        assert!(ticket.verify(now));
        assert!(ticket.verify(now + 3_600));
        assert!(!ticket.verify(now + 3_601)); // Expired
        assert!(!ticket.verify(now - 301)); // Future skew > 300s

        let mut tampered_endpoint = ticket.clone();
        tampered_endpoint.endpoint = String::from("evil.example.net:9443");
        assert!(!tampered_endpoint.verify(now));

        let mut tampered_transport = ticket.clone();
        tampered_transport.transport = String::from("telnet");
        assert!(!tampered_transport.verify(now));

        let mut tampered_exp = ticket;
        tampered_exp.expires_at_unix += 10;
        assert!(!tampered_exp.verify(now));
    }

    #[test]
    fn bridge_directory_blocks_replay_downgrade_and_enforces_bound() {
        let mut rng = DeterministicRng::from_seed(414);
        let mut dir = BridgeDirectory::default();
        let now = 1_780_000_000u64;
        let bridge_kp = BridgeKeypair::generate(&mut rng);
        let onion_kp = OnionKeypair::generate(&mut rng);

        let t1 = BridgeTicket::sign(
            &mut rng,
            &bridge_kp,
            onion_kp.public(),
            String::from("b1.example:443"),
            String::from("wss"),
            now - 10,
            600,
        )
        .unwrap();
        assert_eq!(dir.announce(t1.clone(), now).unwrap(), 1);
        // Same timestamp replay must be rejected.
        assert!(dir.announce(t1.clone(), now).is_err());

        // Newer announcement replaces older entry.
        let t2 = BridgeTicket::sign(
            &mut rng,
            &bridge_kp,
            onion_kp.public(),
            String::from("b1-new.example:443"),
            String::from("https"),
            now,
            600,
        )
        .unwrap();
        assert_eq!(dir.announce(t2, now).unwrap(), 1);
        assert!(dir.announce(t1, now).is_err());
        assert_eq!(dir.active_tickets(now)[0].endpoint, "b1-new.example:443");

        // Another bridge key cannot hijack an already-registered active endpoint (case-insensitive).
        let rogue_kp = BridgeKeypair::generate(&mut rng);
        let hijack = BridgeTicket::sign(
            &mut rng,
            &rogue_kp,
            onion_kp.public(),
            String::from("B1-NEW.EXAMPLE:443"),
            String::from("wss"),
            now,
            600,
        )
        .unwrap();
        assert!(dir.announce(hijack, now).is_err());

        // Internal/loopback endpoints must be rejected.
        assert!(BridgeTicket::sign(
            &mut rng,
            &rogue_kp,
            onion_kp.public(),
            String::from("127.0.0.1:9443"),
            String::from("obfs-bridge"),
            now,
            600,
        )
        .is_err());
        assert!(BridgeTicket::sign(
            &mut rng,
            &rogue_kp,
            onion_kp.public(),
            String::from("10.0.0.5:443"),
            String::from("wss"),
            now,
            600,
        )
        .is_err());
        assert!(BridgeTicket::sign(
            &mut rng,
            &rogue_kp,
            onion_kp.public(),
            String::from("https://localhost:443/bridge"),
            String::from("https"),
            now,
            600,
        )
        .is_err());

        // Fill up to MAX_BRIDGE_TICKETS; subsequent new keys must be rejected without evicting honest entries.
        for i in 1..MAX_BRIDGE_TICKETS {
            let k = BridgeKeypair::generate(&mut rng);
            let o = OnionKeypair::generate(&mut rng);
            let t = BridgeTicket::sign(
                &mut rng,
                &k,
                o.public(),
                format!("node-{i}.example:9001"),
                String::from("obfs-bridge"),
                now,
                (i as u64) + 100,
            )
            .unwrap();
            let count = dir.announce(t, now).unwrap();
            assert!(count <= MAX_BRIDGE_TICKETS);
        }
        assert_eq!(dir.active_tickets(now).len(), MAX_BRIDGE_TICKETS);

        let sybil_k = BridgeKeypair::generate(&mut rng);
        let sybil_o = OnionKeypair::generate(&mut rng);
        let sybil_t = BridgeTicket::sign(
            &mut rng,
            &sybil_k,
            sybil_o.public(),
            String::from("sybil-overflow.example:9001"),
            String::from("obfs-bridge"),
            now,
            MAX_BRIDGE_TICKET_TTL_SECS,
        )
        .unwrap();
        assert!(dir.announce(sybil_t.clone(), now).is_err());
        assert!(dir
            .active_tickets(now)
            .iter()
            .any(|t| t.bridge_pubkey == bridge_kp.public()));

        // Once earlier entries expire, new registrations are accepted again.
        assert!(dir.announce(sybil_t, now + 200).is_ok());
    }

    #[test]
    fn bridge_endpoint_validation_rejects_schemes_private_ipv6_and_normalized_duplicates() {
        let mut rng = DeterministicRng::from_seed(7801);
        let k1 = BridgeKeypair::generate(&mut rng);
        let k2 = BridgeKeypair::generate(&mut rng);
        let onion = OnionKeypair::generate(&mut rng);
        let now = 1_750_000_000u64;

        for (ep, tr) in [
            ("HTTPS://127.0.0.1:443", "https"),
            ("http://relay.example:80", "https"),
            ("ws://relay.example:80", "wss"),
            ("javascript:alert(1)", "https"),
            ("https://localhost.:443/x", "https"),
            ("https://[::127.0.0.1]:443", "https"),
            ("https://198.18.0.1:443", "https"),
            ("https://relay.example/x", "obfs-bridge"),
            ("https://user@relay.example:443", "https"),
            ("https://2130706433:443/x", "https"),
            ("https://0x7f000001:443/x", "https"),
            ("https://127.1:443/x", "https"),
            ("https://0177.0.0.1:443/x", "https"),
            ("https://[64:ff9b::127.0.0.1]:443/x", "https"),
            ("https://[2002:7f00:1::1]:443/x", "https"),
        ] {
            assert!(
                BridgeTicket::sign(
                    &mut rng,
                    &k1,
                    onion.public(),
                    String::from(ep),
                    String::from(tr),
                    now,
                    600,
                )
                .is_err(),
                "must reject malformed bridge endpoint '{ep}' for '{tr}'"
            );
        }

        let mut dir = BridgeDirectory::default();
        let t1 = BridgeTicket::sign(
            &mut rng,
            &k1,
            onion.public(),
            String::from("https://Front.Example.Net/path"),
            String::from("https"),
            now,
            600,
        )
        .unwrap();
        dir.announce(t1, now).unwrap();

        // Equivalent normalized (host, port) under another key must be rejected.
        let t2 = BridgeTicket::sign(
            &mut rng,
            &k2,
            onion.public(),
            String::from("front.example.net.:443"),
            String::from("https"),
            now,
            600,
        )
        .unwrap();
        assert!(dir.announce(t2, now).is_err());
    }
}
