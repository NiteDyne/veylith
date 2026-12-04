//! Native uppercase Crockford Base32 + 40-bit BLAKE3-checksummed Veylith addresses and QR POS URIs.

use serde::{Deserialize, Serialize};

use crate::{ct_eq_bytes, decode_hex32, hash32, is_valid_non_identity_point, StealthAddress};

/// Cryptographic address suite byte for v1 Ristretto255 keys (`VYLTP` / `VYLTZ`).
pub const ADDR_SUITE_V1_RISTRETTO: u8 = 0x01;
/// Cryptographic address suite byte for v2 post-quantum `ML-DSA-65` public account IDs (`VYLTP` / `VYTTP`).
pub const ADDR_SUITE_V2_MLDSA65: u8 = 0x02;
/// Cryptographic address suite byte for compact 66-char v2 PQ shielded address IDs (`VYLTZ` / `VYTZ`).
pub const ADDR_SUITE_V2_PQ_SHIELDED: u8 = 0x02;
/// Domain tag for deriving a 32-byte compact PQ shielded address ID from `(owner_pk_bytes, kem_pubkey_bytes)`.
pub const PQ_SHIELDED_ADDR_ID_DOMAIN: &[u8] = b"veylith.pq_shielded_addr_id.v1";
/// Native public / exchange address prefix on mainnet (`VYLTP...`, 66 chars total).
pub const PUBLIC_ADDR_PREFIX_MAINNET: &str = "VYLTP";
/// Native public / exchange address prefix on testnet (`VYTTP...`, 66 chars total).
pub const PUBLIC_ADDR_PREFIX_TESTNET: &str = "VYTTP";
/// Native shielded stealth address prefix on mainnet (`VYLTZ...`, 117 chars total).
pub const SHIELDED_ADDR_PREFIX_MAINNET: &str = "VYLTZ";
/// Native shielded stealth address prefix on testnet (`VYTZ...`, 116 chars total).
pub const SHIELDED_ADDR_PREFIX_TESTNET: &str = "VYTZ";
/// Transitional legacy alpha hex public address prefix accepted through Milestone 2 (`vylt_t...`).
pub const LEGACY_TRANSPARENT_ADDR_PREFIX: &str = "vylt_t";
/// QR-Alphanumeric POS payment URI scheme prefix.
pub const PAYMENT_URI_SCHEME: &str = "VYLT:";
/// Maximum accepted byte length for a `VYLT:` POS payment URI.
pub const MAX_PAYMENT_URI_LEN: usize = 256;
/// Base atomic units per whole VYLT (`1 VYLT = 10^9 motes`).
pub const MOTES_PER_VYLT_UNIT: u64 = 1_000_000_000;

const CHECKSUM_LEN: usize = 5;
const PUBLIC_BINARY_LEN: usize = 1 + 32 + CHECKSUM_LEN;
const SHIELDED_BINARY_LEN: usize = 1 + 32 + 32 + CHECKSUM_LEN;
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Address network human-readable prefix selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressNetwork {
    Mainnet,
    Testnet,
}

impl AddressNetwork {
    pub fn public_prefix(self) -> &'static str {
        match self {
            Self::Mainnet => PUBLIC_ADDR_PREFIX_MAINNET,
            Self::Testnet => PUBLIC_ADDR_PREFIX_TESTNET,
        }
    }

    pub fn shielded_prefix(self) -> &'static str {
        match self {
            Self::Mainnet => SHIELDED_ADDR_PREFIX_MAINNET,
            Self::Testnet => SHIELDED_ADDR_PREFIX_TESTNET,
        }
    }
}

/// Decoded native Veylith public or shielded address with its network tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedAddress {
    Public {
        network: AddressNetwork,
        pubkey: [u8; 32],
    },
    Shielded {
        network: AddressNetwork,
        address: StealthAddress,
    },
    PqShielded {
        network: AddressNetwork,
        address_id: [u8; 32],
    },
}

/// Compact ISO/IEC 18004 QR-Alphanumeric POS payment URI (`VYLT:<ADDR>[/<AMOUNT>][/M<TAG>]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentUri {
    pub target: ParsedAddress,
    pub amount_motes: Option<u64>,
    pub memo_tag: Option<u64>,
}

/// Encodes `bytes` into uppercase Crockford Base32 without hyphens.
pub fn encode_crockford_base32(bytes: &[u8]) -> String {
    let out_len = bytes.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
            acc &= (1u32 << bits) - 1;
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

fn decode_crockford_char(b: u8) -> Result<u8, &'static str> {
    if !b.is_ascii() {
        return Err("non-ASCII character in Crockford Base32 address");
    }
    match b.to_ascii_uppercase() {
        b'0' | b'O' => Ok(0),
        b'1' | b'I' | b'L' => Ok(1),
        c @ b'2'..=b'9' => Ok(c - b'0'),
        c @ b'A'..=b'H' => Ok(10 + (c - b'A')),
        c @ (b'J' | b'K') => Ok(18 + (c - b'J')),
        c @ (b'M' | b'N') => Ok(20 + (c - b'M')),
        c @ b'P'..=b'T' => Ok(22 + (c - b'P')),
        c @ b'V'..=b'Z' => Ok(27 + (c - b'V')),
        b'U' => Err("invalid Crockford Base32 character 'U'"),
        b'-' | b'_' => Err("hyphens and underscores are not allowed in native addresses"),
        _ => Err("invalid character in Crockford Base32 address"),
    }
}

/// Decodes a canonical uppercase/lowercase Crockford Base32 string expecting exact byte length.
///
/// Enforces zero trailing padding bits so each byte slice has a unique canonical string form.
pub fn decode_crockford_base32(
    encoded: &str,
    expected_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let expected_chars = expected_bytes
        .checked_mul(8)
        .ok_or("expected byte length overflow")?
        .div_ceil(5);
    if encoded.len() != expected_chars {
        return Err("invalid Crockford Base32 payload length");
    }
    let mut out = Vec::with_capacity(expected_bytes);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in encoded.bytes() {
        let val = decode_crockford_char(b)?;
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    if out.len() != expected_bytes {
        return Err("decoded Crockford Base32 byte length mismatch");
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("non-canonical trailing Crockford Base32 padding bits");
    }
    Ok(out)
}

fn address_checksum(prefix: &str, suite: u8, payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = hash32(
        b"veylith.address.checksum.v1",
        &[prefix.as_bytes(), &[suite], payload],
    );
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let p_bytes = prefix.as_bytes();
    if bytes.len() < p_bytes.len() {
        return None;
    }
    if bytes[..p_bytes.len()].eq_ignore_ascii_case(p_bytes) {
        s.get(p_bytes.len()..)
    } else {
        None
    }
}

fn encode_native_address(prefix: &str, suite: u8, payload: &[u8]) -> String {
    let checksum = address_checksum(prefix, suite, payload);
    let mut raw = Vec::with_capacity(1 + payload.len() + CHECKSUM_LEN);
    raw.push(suite);
    raw.extend_from_slice(payload);
    raw.extend_from_slice(&checksum);
    format!("{prefix}{}", encode_crockford_base32(&raw))
}

fn decode_native_address_with_suite(
    body: &str,
    canonical_prefix: &str,
    expected_payload_len: usize,
) -> Result<(u8, Vec<u8>), &'static str> {
    let expected_total = match expected_payload_len {
        32 => PUBLIC_BINARY_LEN,
        64 => SHIELDED_BINARY_LEN,
        _ => return Err("unsupported native address payload length"),
    };
    let decoded = decode_crockford_base32(body, expected_total)?;
    let suite = decoded[0];
    let allowed = match expected_payload_len {
        32 => suite == ADDR_SUITE_V1_RISTRETTO || suite == ADDR_SUITE_V2_MLDSA65,
        64 => suite == ADDR_SUITE_V1_RISTRETTO,
        _ => false,
    };
    if !allowed {
        return Err("unsupported address suite version");
    }
    let payload_end = 1 + expected_payload_len;
    let payload = &decoded[1..payload_end];
    let got_checksum = &decoded[payload_end..];
    let expected_checksum = address_checksum(canonical_prefix, suite, payload);
    if !ct_eq_bytes(got_checksum, &expected_checksum) {
        return Err("invalid address checksum");
    }
    Ok((suite, payload.to_vec()))
}

fn decode_native_address(
    body: &str,
    canonical_prefix: &str,
    expected_payload_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let (_, payload) =
        decode_native_address_with_suite(body, canonical_prefix, expected_payload_len)?;
    Ok(payload)
}

/// Formats a 32-byte public account key (classical Ristretto255 or PQ `ML-DSA-65` account ID)
/// as `VYLTP...` (Mainnet) or `VYTTP...` (Testnet).
pub fn format_transparent_address_for_network(
    pubkey: &[u8; 32],
    network: AddressNetwork,
) -> String {
    let suite = if crate::is_pq_id(pubkey) {
        ADDR_SUITE_V2_MLDSA65
    } else {
        ADDR_SUITE_V1_RISTRETTO
    };
    encode_native_address(network.public_prefix(), suite, pubkey)
}

/// Formats a 32-byte public account key into the canonical `VYLTP...` address.
pub fn format_transparent_address(pubkey: &[u8; 32]) -> String {
    format_transparent_address_for_network(pubkey, AddressNetwork::Mainnet)
}

/// Parses a native (`VYLTP...` / `VYTTP...`) or transitional legacy (`vylt_t...`) public address,
/// returning `(Some(network), pubkey)` for native addresses and `(None, pubkey)` for legacy hex.
pub fn parse_transparent_address_with_network(
    raw: &str,
) -> Result<(Option<AddressNetwork>, [u8; 32]), &'static str> {
    let trimmed = raw.trim();
    for network in [AddressNetwork::Mainnet, AddressNetwork::Testnet] {
        let prefix = network.public_prefix();
        if let Some(body) = strip_ascii_prefix_ignore_case(trimmed, prefix) {
            let (suite, payload) = decode_native_address_with_suite(body, prefix, 32)?;
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&payload);
            let valid = match suite {
                ADDR_SUITE_V1_RISTRETTO => is_valid_non_identity_point(&pk),
                ADDR_SUITE_V2_MLDSA65 => crate::is_pq_id(&pk),
                _ => false,
            };
            if !valid {
                return Err("transparent address encodes an invalid or identity account key");
            }
            return Ok((Some(network), pk));
        }
    }

    let hex_part = trimmed
        .strip_prefix(LEGACY_TRANSPARENT_ADDR_PREFIX)
        .ok_or("transparent address must start with 'VYLTP', 'VYTTP', or legacy 'vylt_t'")?;
    if hex_part.len() != 64 {
        return Err("legacy transparent address must contain 64 hex characters after 'vylt_t'");
    }
    let pk = decode_hex32(hex_part).ok_or("invalid hexadecimal encoding in transparent address")?;
    if !is_valid_non_identity_point(&pk) {
        return Err("transparent address encodes an invalid or identity curve point");
    }
    Ok((None, pk))
}

/// Parses and validates a native (`VYLTP...`/`VYTTP...`) or transitional `vylt_t...` transparent address.
pub fn parse_transparent_address(raw: &str) -> Result<[u8; 32], &'static str> {
    parse_transparent_address_with_network(raw).map(|(_, pk)| pk)
}

/// Parses a strictly checksummed native public address requiring `expected` network (`Mainnet` or `Testnet`).
pub fn parse_transparent_address_for_network(
    raw: &str,
    expected: AddressNetwork,
) -> Result<[u8; 32], &'static str> {
    let (net, pk) = parse_transparent_address_with_network(raw)?;
    match net {
        Some(actual) if actual == expected => Ok(pk),
        Some(_) => Err("transparent address belongs to a different network"),
        None => {
            Err("legacy unchecksummed vylt_t addresses are not allowed for strict network checks")
        }
    }
}

/// Computes the 32-byte content-addressed compact PQ shielded address ID committing to
/// `(owner_pk_bytes, kem_pubkey_bytes)` with bit 255 set (`is_pq_id == true`).
pub fn compute_pq_shielded_address_id(
    owner_pk_bytes: &[u8; 32],
    kem_pubkey_bytes: &[u8; crate::pq_kem::HYBRID_KEM_PUBLIC_KEY_LEN],
) -> [u8; 32] {
    let mut id = hash32(
        PQ_SHIELDED_ADDR_ID_DOMAIN,
        &[owner_pk_bytes, kem_pubkey_bytes],
    );
    id[31] |= 0x80;
    if !crate::is_pq_id(&id) {
        id[0] = 1;
    }
    id
}

/// Formats a 32-byte compact PQ shielded address ID as a 66-char `VYLTZ...` (Mainnet) or
/// 65-char `VYTZ...` (Testnet) Crockford Base32 + BLAKE3-40 address.
pub fn format_pq_shielded_address_for_network(
    address_id: &[u8; 32],
    network: AddressNetwork,
) -> String {
    encode_native_address(
        network.shielded_prefix(),
        ADDR_SUITE_V2_PQ_SHIELDED,
        address_id,
    )
}

/// Formats a 32-byte compact PQ shielded address ID into the canonical 66-char `VYLTZ...` address.
pub fn format_pq_shielded_address(address_id: &[u8; 32]) -> String {
    format_pq_shielded_address_for_network(address_id, AddressNetwork::Mainnet)
}

/// Parses and checksum-validates a compact 66-char `VYLTZ...` / 65-char `VYTZ...` suite-v2 PQ shielded address.
pub fn parse_pq_shielded_address_with_network(
    raw: &str,
) -> Result<(AddressNetwork, [u8; 32]), &'static str> {
    let trimmed = raw.trim();
    for network in [AddressNetwork::Mainnet, AddressNetwork::Testnet] {
        let prefix = network.shielded_prefix();
        if let Some(body) = strip_ascii_prefix_ignore_case(trimmed, prefix) {
            let (suite, payload) = decode_native_address_with_suite(body, prefix, 32)?;
            if suite != ADDR_SUITE_V2_PQ_SHIELDED {
                return Err("compact PQ shielded address requires suite v2");
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&payload);
            if !crate::is_pq_id(&id) {
                return Err("compact PQ shielded address encodes a non-PQ identifier");
            }
            return Ok((network, id));
        }
    }
    Err("compact PQ shielded address must start with 'VYLTZ' or 'VYTZ'")
}

/// Parses and checksum-validates a compact suite-v2 PQ shielded address (`VYLTZ...` / `VYTZ...`).
pub fn parse_pq_shielded_address(raw: &str) -> Result<[u8; 32], &'static str> {
    parse_pq_shielded_address_with_network(raw).map(|(_, id)| id)
}

/// Parses a compact suite-v2 PQ shielded address requiring `expected` network (`Mainnet` or `Testnet`).
pub fn parse_pq_shielded_address_for_network(
    raw: &str,
    expected: AddressNetwork,
) -> Result<[u8; 32], &'static str> {
    let (actual, id) = parse_pq_shielded_address_with_network(raw)?;
    if actual != expected {
        return Err("compact PQ shielded address belongs to a different network");
    }
    Ok(id)
}

/// Formats a `StealthAddress` as `VYLTZ...` (Mainnet) or `VYTZ...` (Testnet).
pub fn format_stealth_address_for_network(
    addr: &StealthAddress,
    network: AddressNetwork,
) -> String {
    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(&addr.view_pk);
    payload[32..].copy_from_slice(&addr.spend_pk);
    encode_native_address(network.shielded_prefix(), ADDR_SUITE_V1_RISTRETTO, &payload)
}

/// Formats a `StealthAddress` into the canonical `VYLTZ...` mainnet shielded address.
pub fn format_stealth_address(addr: &StealthAddress) -> String {
    format_stealth_address_for_network(addr, AddressNetwork::Mainnet)
}

/// Parses a native (`VYLTZ...` / `VYTZ...`) or transitional hex (`<64>:<64>` / `128hex`) stealth address.
pub fn parse_stealth_address_with_network(
    raw: &str,
) -> Result<(Option<AddressNetwork>, StealthAddress), &'static str> {
    let trimmed = raw.trim();
    for network in [AddressNetwork::Mainnet, AddressNetwork::Testnet] {
        let prefix = network.shielded_prefix();
        if let Some(body) = strip_ascii_prefix_ignore_case(trimmed, prefix) {
            let payload = decode_native_address(body, prefix, 64)?;
            let mut view_pk = [0u8; 32];
            let mut spend_pk = [0u8; 32];
            view_pk.copy_from_slice(&payload[..32]);
            spend_pk.copy_from_slice(&payload[32..]);
            if !is_valid_non_identity_point(&view_pk) || !is_valid_non_identity_point(&spend_pk) {
                return Err("stealth address contains invalid or identity point");
            }
            return Ok((Some(network), StealthAddress { view_pk, spend_pk }));
        }
    }

    let (view_pk, spend_pk) = if let Some((v_hex, s_hex)) = trimmed.split_once(':') {
        let v = decode_hex32(v_hex).ok_or("invalid view_pk hex")?;
        let s = decode_hex32(s_hex).ok_or("invalid spend_pk hex")?;
        (v, s)
    } else if trimmed.len() == 128 && trimmed.is_ascii() {
        let v = decode_hex32(&trimmed[..64]).ok_or("invalid view_pk hex")?;
        let s = decode_hex32(&trimmed[64..]).ok_or("invalid spend_pk hex")?;
        (v, s)
    } else {
        return Err("invalid stealth address format");
    };
    if !is_valid_non_identity_point(&view_pk) || !is_valid_non_identity_point(&spend_pk) {
        return Err("stealth address contains invalid or identity point");
    }
    Ok((None, StealthAddress { view_pk, spend_pk }))
}

/// Parses and validates a native (`VYLTZ...`/`VYTZ...`) or transitional hex stealth address.
pub fn parse_stealth_address(raw: &str) -> Result<StealthAddress, &'static str> {
    parse_stealth_address_with_network(raw).map(|(_, addr)| addr)
}

/// Parses a strictly checksummed native stealth address requiring `expected` network (`Mainnet` or `Testnet`).
pub fn parse_stealth_address_for_network(
    raw: &str,
    expected: AddressNetwork,
) -> Result<StealthAddress, &'static str> {
    let (net, addr) = parse_stealth_address_with_network(raw)?;
    match net {
        Some(actual) if actual == expected => Ok(addr),
        Some(_) => Err("stealth address belongs to a different network"),
        None => Err(
            "legacy unchecksummed hex stealth addresses are not allowed for strict network checks",
        ),
    }
}

/// Returns true iff every byte belongs to the ISO/IEC 18004 QR Alphanumeric character set.
pub fn is_qr_alphanumeric(s: &str) -> bool {
    s.bytes().all(|b| {
        matches!(
            b,
            b'0'..=b'9'
                | b'A'..=b'Z'
                | b' '
                | b'$'
                | b'%'
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'/'
                | b':'
        )
    })
}

fn format_motes_uri_decimal(motes: u64) -> String {
    let whole = motes / MOTES_PER_VYLT_UNIT;
    let frac = motes % MOTES_PER_VYLT_UNIT;
    if frac == 0 {
        whole.to_string()
    } else {
        let frac_str = format!("{frac:09}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{whole}.{trimmed}")
    }
}

fn parse_uri_vylt_motes(seg: &str) -> Result<u64, &'static str> {
    if seg.is_empty() {
        return Err("payment URI amount segment cannot be empty");
    }
    let (whole_str, frac_str) = match seg.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() || f.contains('.') {
                return Err("malformed decimal amount in payment URI");
            }
            (w, f)
        }
        None => (seg, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || (!frac_str.is_empty() && !frac_str.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("payment URI amount must contain only ASCII digits");
    }
    if frac_str.len() > 9 {
        return Err("payment URI amount supports at most 9 decimal places");
    }
    let whole = whole_str
        .parse::<u64>()
        .map_err(|_| "payment URI amount whole part overflows u64")?;
    let mut frac_motes = 0u64;
    if !frac_str.is_empty() {
        let padded = format!("{frac_str:0<9}");
        frac_motes = padded
            .parse::<u64>()
            .map_err(|_| "invalid fractional digits in payment URI amount")?;
    }
    let total = whole
        .checked_mul(MOTES_PER_VYLT_UNIT)
        .and_then(|v| v.checked_add(frac_motes))
        .ok_or("payment URI amount overflows u64 motes")?;
    if total == 0 {
        return Err("payment URI amount must be greater than zero");
    }
    Ok(total)
}

fn parse_strict_native_target(addr_str: &str) -> Result<ParsedAddress, &'static str> {
    for network in [AddressNetwork::Mainnet, AddressNetwork::Testnet] {
        let pub_prefix = network.public_prefix();
        if let Some(body) = strip_ascii_prefix_ignore_case(addr_str, pub_prefix) {
            let (suite, payload) = decode_native_address_with_suite(body, pub_prefix, 32)?;
            let mut pubkey = [0u8; 32];
            pubkey.copy_from_slice(&payload);
            let valid = match suite {
                ADDR_SUITE_V1_RISTRETTO => is_valid_non_identity_point(&pubkey),
                ADDR_SUITE_V2_MLDSA65 => crate::is_pq_id(&pubkey),
                _ => false,
            };
            if !valid {
                return Err("public address encodes an invalid or identity account key");
            }
            return Ok(ParsedAddress::Public { network, pubkey });
        }
        let sh_prefix = network.shielded_prefix();
        if let Some(body) = strip_ascii_prefix_ignore_case(addr_str, sh_prefix) {
            let pq_body_chars = (PUBLIC_BINARY_LEN * 8).div_ceil(5);
            if body.len() == pq_body_chars {
                let (suite, payload) = decode_native_address_with_suite(body, sh_prefix, 32)?;
                if suite != ADDR_SUITE_V2_PQ_SHIELDED {
                    return Err("compact shielded address requires suite v2");
                }
                let mut address_id = [0u8; 32];
                address_id.copy_from_slice(&payload);
                if !crate::is_pq_id(&address_id) {
                    return Err("compact PQ shielded address encodes a non-PQ identifier");
                }
                return Ok(ParsedAddress::PqShielded {
                    network,
                    address_id,
                });
            }
            let payload = decode_native_address(body, sh_prefix, 64)?;
            let mut view_pk = [0u8; 32];
            let mut spend_pk = [0u8; 32];
            view_pk.copy_from_slice(&payload[..32]);
            spend_pk.copy_from_slice(&payload[32..]);
            if !is_valid_non_identity_point(&view_pk) || !is_valid_non_identity_point(&spend_pk) {
                return Err("shielded address encodes an invalid or identity curve point");
            }
            return Ok(ParsedAddress::Shielded {
                network,
                address: StealthAddress { view_pk, spend_pk },
            });
        }
    }
    Err("payment URI requires a checksummed VYLTP, VYTTP, VYLTZ, or VYTZ address")
}

impl PaymentUri {
    /// Encodes `self` into an uppercase ISO/IEC 18004 QR-Alphanumeric URI (`VYLT:<ADDR>[/<AMOUNT>][/M<TAG>]`).
    pub fn encode(&self) -> String {
        let addr = match self.target {
            ParsedAddress::Public { network, pubkey } => {
                format_transparent_address_for_network(&pubkey, network)
            }
            ParsedAddress::Shielded { network, address } => {
                format_stealth_address_for_network(&address, network)
            }
            ParsedAddress::PqShielded {
                network,
                address_id,
            } => format_pq_shielded_address_for_network(&address_id, network),
        };
        let mut out = format!("{PAYMENT_URI_SCHEME}{addr}");
        if let Some(amount_motes) = self.amount_motes {
            out.push('/');
            out.push_str(&format_motes_uri_decimal(amount_motes));
        }
        if let Some(tag) = self.memo_tag {
            out.push_str("/M");
            out.push_str(&tag.to_string());
        }
        out
    }

    /// Parses and checksum-validates a `VYLT:<ADDR>[/<AMOUNT>][/M<TAG>]` POS payment URI.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_PAYMENT_URI_LEN {
            return Err("payment URI exceeds maximum length");
        }
        if !trimmed.is_ascii() {
            return Err("payment URI must be pure ASCII");
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'?' | b'=' | b'&'))
        {
            return Err("payment URI contains forbidden query or whitespace characters");
        }
        let rest = strip_ascii_prefix_ignore_case(trimmed, PAYMENT_URI_SCHEME)
            .ok_or("payment URI must start with 'VYLT:'")?;
        if rest.is_empty() {
            return Err("payment URI is missing target address");
        }

        let mut parts = rest.split('/');
        let addr_part = parts
            .next()
            .ok_or("payment URI is missing target address")?;
        let target = parse_strict_native_target(addr_part)?;

        let mut amount_motes: Option<u64> = None;
        let mut memo_tag: Option<u64> = None;

        for seg in parts {
            if seg.is_empty() {
                return Err("payment URI contains an empty path segment");
            }
            if seg.starts_with('M') || seg.starts_with('m') {
                if memo_tag.is_some() {
                    return Err("duplicate memo tag segment in payment URI");
                }
                let tag_digits = &seg[1..];
                if tag_digits.is_empty() || !tag_digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid memo tag digits in payment URI");
                }
                let tag = tag_digits
                    .parse::<u64>()
                    .map_err(|_| "payment URI memo tag overflows u64")?;
                memo_tag = Some(tag);
            } else {
                if amount_motes.is_some() {
                    return Err("duplicate amount segment in payment URI");
                }
                if memo_tag.is_some() {
                    return Err("amount segment must precede memo tag segment in payment URI");
                }
                amount_motes = Some(parse_uri_vylt_motes(seg)?);
            }
        }

        Ok(Self {
            target,
            amount_motes,
            memo_tag,
        })
    }
}

#[cfg(test)]
mod pq_address_tests {
    use super::*;
    use crate::{DeterministicRng, MlDsa65Keypair};

    #[test]
    fn mldsa65_public_address_roundtrips_and_rejects_cross_suite_forgery() {
        let mut rng = DeterministicRng::from_seed(9001);
        let pq_kp = MlDsa65Keypair::generate(&mut rng);
        let pq_id = pq_kp.account_id();
        assert!(crate::is_pq_id(&pq_id));
        assert!(!is_valid_non_identity_point(&pq_id));

        let mainnet = format_transparent_address(&pq_id);
        assert!(mainnet.starts_with(PUBLIC_ADDR_PREFIX_MAINNET));
        assert_eq!(mainnet.len(), 66);
        assert_eq!(
            parse_transparent_address_with_network(&mainnet).expect("parse pq mainnet"),
            (Some(AddressNetwork::Mainnet), pq_id)
        );

        let testnet = format_transparent_address_for_network(&pq_id, AddressNetwork::Testnet);
        assert!(testnet.starts_with(PUBLIC_ADDR_PREFIX_TESTNET));
        assert_eq!(
            parse_transparent_address_for_network(&testnet, AddressNetwork::Testnet)
                .expect("parse pq testnet"),
            pq_id
        );

        // Cross-suite encoding: encoding a PQ ID with v1 suite byte must fail parsing.
        let forged_v1 =
            encode_native_address(PUBLIC_ADDR_PREFIX_MAINNET, ADDR_SUITE_V1_RISTRETTO, &pq_id);
        assert!(parse_transparent_address(&forged_v1).is_err());

        // Cross-suite encoding: encoding a classical Ristretto key with v2 suite byte must fail parsing.
        let classical_pk = crate::TransparentKeypair::generate(&mut rng).public_key();
        let forged_v2 = encode_native_address(
            PUBLIC_ADDR_PREFIX_MAINNET,
            ADDR_SUITE_V2_MLDSA65,
            &classical_pk,
        );
        assert!(parse_transparent_address(&forged_v2).is_err());

        // PaymentUri must roundtrip PQ addresses and reject cross-suite v2-over-classical forgeries.
        let pq_uri = PaymentUri {
            target: ParsedAddress::Public {
                network: AddressNetwork::Mainnet,
                pubkey: pq_id,
            },
            amount_motes: Some(1_500_000_000),
            memo_tag: Some(42),
        };
        let encoded_uri = pq_uri.encode();
        assert_eq!(
            PaymentUri::parse(&encoded_uri).expect("parse pq uri"),
            pq_uri
        );
        assert!(PaymentUri::parse(&format!("VYLT:{forged_v2}/1.5")).is_err());
        assert!(PaymentUri::parse(&format!("VYLT:{forged_v1}/1.5")).is_err());
    }

    #[test]
    fn compact_66_char_pq_shielded_address_roundtrips_and_rejects_forgeries() {
        let mut rng = DeterministicRng::from_seed(9002);
        let kem = crate::pq_kem::HybridKemKeypair::generate(&mut rng).expect("kem");
        let owner_bytes = [0x42u8; 32];
        let kem_bytes = kem.public_key().to_byte_array();
        let addr_id = compute_pq_shielded_address_id(&owner_bytes, &kem_bytes);
        assert!(crate::is_pq_id(&addr_id));

        let mainnet = format_pq_shielded_address(&addr_id);
        assert!(mainnet.starts_with(SHIELDED_ADDR_PREFIX_MAINNET));
        assert_eq!(mainnet.len(), 66);
        assert!(is_qr_alphanumeric(&mainnet));
        assert_eq!(
            parse_pq_shielded_address_with_network(&mainnet).expect("parse pq shielded mainnet"),
            (AddressNetwork::Mainnet, addr_id)
        );
        // Must NOT parse as classical stealth address or public address.
        assert!(parse_stealth_address(&mainnet).is_err());
        assert!(parse_transparent_address(&mainnet).is_err());

        let testnet = format_pq_shielded_address_for_network(&addr_id, AddressNetwork::Testnet);
        assert!(testnet.starts_with(SHIELDED_ADDR_PREFIX_TESTNET));
        assert_eq!(testnet.len(), 65);
        assert_eq!(
            parse_pq_shielded_address_for_network(&testnet, AddressNetwork::Testnet)
                .expect("parse pq shielded testnet"),
            addr_id
        );

        // Non-PQ ID (bit 255 cleared) encoded under suite v2 must fail.
        let mut non_pq = addr_id;
        non_pq[31] &= 0x7F;
        let forged_non_pq = encode_native_address(
            SHIELDED_ADDR_PREFIX_MAINNET,
            ADDR_SUITE_V2_PQ_SHIELDED,
            &non_pq,
        );
        assert!(parse_pq_shielded_address(&forged_non_pq).is_err());

        // Suite v1 over 32-byte payload under VYLTZ must fail.
        let forged_v1 = encode_native_address(
            SHIELDED_ADDR_PREFIX_MAINNET,
            ADDR_SUITE_V1_RISTRETTO,
            &addr_id,
        );
        assert!(parse_pq_shielded_address(&forged_v1).is_err());

        // PaymentUri supports 66-char compact PQ shielded addresses.
        let uri = PaymentUri {
            target: ParsedAddress::PqShielded {
                network: AddressNetwork::Mainnet,
                address_id: addr_id,
            },
            amount_motes: Some(2_500_000_000),
            memo_tag: None,
        };
        let encoded = uri.encode();
        assert!(is_qr_alphanumeric(&encoded));
        assert_eq!(
            PaymentUri::parse(&encoded).expect("parse pq shielded uri"),
            uri
        );
        assert!(PaymentUri::parse(&format!("VYLT:{forged_non_pq}/2.5")).is_err());
    }
}
