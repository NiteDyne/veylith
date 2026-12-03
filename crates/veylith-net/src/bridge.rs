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
    let norm = match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    };
    match norm {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn is_valid_bridge_endpoint(endpoint: &str) -> bool {
    if endpoint.is_empty()
        || endpoint.len() > MAX_BRIDGE_ENDPOINT_LEN
        || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    if let Ok(sa) = endpoint.parse::<std::net::SocketAddr>() {
        return sa.port() != 0 && !is_disallowed_bridge_ip(sa.ip());
    }
    let without_scheme = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("wss://"))
        .or_else(|| endpoint.strip_prefix("http://"))
        .or_else(|| endpoint.strip_prefix("ws://"))
        .unwrap_or(endpoint);
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, _)) => h,
            None => return false,
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.parse::<u16>().ok().is_some_and(|port| port == 0) {
            return false;
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !is_disallowed_bridge_ip(ip);
    }
    true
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
        if !is_valid_bridge_endpoint(&endpoint) {
            return Err(NetError::Serialization(String::from(
                "bridge ticket endpoint must be 1..=128 printable non-whitespace ASCII/UTF-8 bytes",
            )));
        }
        if !is_valid_bridge_transport(&transport) {
            return Err(NetError::Serialization(String::from(
                "unsupported bridge transport identifier",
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
            || !is_valid_bridge_endpoint(&self.endpoint)
            || !is_valid_bridge_transport(&self.transport)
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
        if self.entries.iter().any(|(pk, existing)| {
            *pk != ticket.bridge_pubkey && existing.endpoint.eq_ignore_ascii_case(&ticket.endpoint)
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
}
