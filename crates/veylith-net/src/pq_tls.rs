//! Pure-Rust hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, IANA `0x11EC`).
//!
//! Wraps `veylith_crypto::TlsX25519MlKem768Keypair` (`fips203::ml_kem_768` + `curve25519-dalek`)
//! as a `rustls::crypto::SupportedKxGroup` prepended ahead of classical ECDHE groups in
//! `rustls::crypto::ring::default_provider()`, giving QUIC P2P, HTTPS, and WSS active hybrid PQ
//! confidentiality with zero C dependencies.

use std::fmt;
use std::sync::{Arc, OnceLock};

use rand_core::OsRng;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use veylith_crypto::TlsX25519MlKem768Keypair;

#[derive(Debug)]
struct X25519MlKem768KxGroup;

static X25519_MLKEM768_KX: X25519MlKem768KxGroup = X25519MlKem768KxGroup;

struct ActiveX25519MlKem768 {
    keypair: TlsX25519MlKem768Keypair,
}

impl fmt::Debug for ActiveX25519MlKem768 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveX25519MlKem768")
            .field("group", &NamedGroup::X25519MLKEM768)
            .finish()
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ss = self
            .keypair
            .complete(peer_pub_key)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(ss.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.keypair.client_share()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl SupportedKxGroup for X25519MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let keypair = TlsX25519MlKem768Keypair::generate(&mut OsRng)
            .map_err(|_| Error::General(String::from("X25519MLKEM768 key generation failed")))?;
        Ok(Box::new(ActiveX25519MlKem768 { keypair }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (server_share, ss) =
            TlsX25519MlKem768Keypair::encapsulate_for_tls(&mut OsRng, peer_pub_key)
                .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share,
            secret: SharedSecret::from(ss.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

static PQ_TLS_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
static PQ_ONLY_TLS_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// Returns the shared `rustls` `CryptoProvider` prioritizing `X25519MLKEM768` (`0x11EC`) for
/// TLS 1.3 connections, with classical `ring` groups retained as fallback for external browsers.
pub fn pq_tls_crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PQ_TLS_PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::ring::default_provider();
        let mut groups: Vec<&'static dyn SupportedKxGroup> =
            Vec::with_capacity(provider.kx_groups.len() + 1);
        groups.push(&X25519_MLKEM768_KX);
        groups.extend(provider.kx_groups.iter().copied());
        provider.kx_groups = groups;
        Arc::new(provider)
    }))
}

/// Returns a strict PQ-only `rustls` `CryptoProvider` whose sole key-exchange group is
/// `X25519MLKEM768` (`0x11EC`). Used by inter-node QUIC P2P so active MITMs cannot silently
/// downgrade node-to-node links to classical ECDHE.
pub fn pq_only_tls_crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PQ_ONLY_TLS_PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = vec![&X25519_MLKEM768_KX];
        Arc::new(provider)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_x25519_mlkem768_kx_roundtrip_and_invalid_share_rejection() {
        let provider = pq_tls_crypto_provider();
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        let pq_only = pq_only_tls_crypto_provider();
        assert_eq!(pq_only.kx_groups.len(), 1);
        assert_eq!(pq_only.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(provider.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!provider.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_2));

        let client_kx = provider.kx_groups[0].start().expect("client kx start");
        let completed = provider.kx_groups[0]
            .start_and_complete(client_kx.pub_key())
            .expect("server encapsulate");
        let client_ss = client_kx
            .complete(&completed.pub_key)
            .expect("client decapsulate");
        assert_eq!(client_ss.secret_bytes().len(), 64);
        assert_eq!(client_ss.secret_bytes(), completed.secret.secret_bytes());

        // Malformed share lengths and non-canonical X25519 high bit must fail closed.
        assert!(provider.kx_groups[0]
            .start_and_complete(&[0u8; 32])
            .is_err());
        let mut bad_share = completed.pub_key.clone();
        bad_share[1119] |= 0x80;
        let client_kx2 = provider.kx_groups[0].start().expect("client kx2");
        assert!(client_kx2.complete(&bad_share).is_err());
    }
}
