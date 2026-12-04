//! Encrypted keystore management, crash-safe file writes, and HD/stealth key derivation.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use curve25519_dalek::scalar::Scalar;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use veylith_crypto::{
    compute_pq_shielded_address_id, decode_hex32, encode_hex, format_pq_shielded_address,
    format_pq_shielded_address_for_network, format_stealth_address_for_network,
    format_transparent_address, format_transparent_address_for_network, parse_pq_shielded_address,
    parse_transparent_address, AddressNetwork, MlDsa65Keypair, StealthAddress, StealthKeypair,
    TransparentKeypair,
};
use veylith_ledger::owner_pk_to_bytes;
use veylith_prover::{bytes32_to_fcmp_digest, derive_owner_pk, FcmpDigest};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::scanner::parse_stealth_address;
use crate::transport::RpcClient;

const MAX_KEYSTORE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const LEGACY_WALLET_VERSION: u32 = 1;
const ENCRYPTED_WALLET_VERSION: u32 = 2;
const MAX_LEGACY_KDF_ROUNDS: u32 = 10_000_000;
const BALLOON_MEMORY_BLOCKS: u32 = 262_144; // 262,144 * 32B = 8 MiB memory-hard cost
const BALLOON_TIME_ROUNDS: u32 = 3;
const BALLOON_DELTA: usize = 3;
const MIN_BALLOON_MEM_BLOCKS: u32 = 1_024;
const MAX_BALLOON_MEM_BLOCKS: u32 = 4_194_304;
const MAX_BALLOON_TIME_ROUNDS: u32 = 32;

/// Serializable wallet keypair record stored locally in JSON (secret fields zeroized on drop).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WalletEntry {
    #[zeroize(skip)]
    pub name: String,
    pub view_sk_hex: String,
    pub spend_sk_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_kem_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_mldsa_seed_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_note_sk_hex: Option<String>,
    #[zeroize(skip)]
    pub view_pk_hex: String,
    #[zeroize(skip)]
    pub spend_pk_hex: String,
}

impl std::fmt::Debug for WalletEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletEntry")
            .field("name", &self.name)
            .field("view_pk_hex", &self.view_pk_hex)
            .field("spend_pk_hex", &self.spend_pk_hex)
            .field("has_pq_kem", &self.pq_kem_seed_hex.is_some())
            .field("has_pq_mldsa", &self.pq_mldsa_seed_hex.is_some())
            .field("has_pq_note", &self.pq_note_sk_hex.is_some())
            .finish_non_exhaustive()
    }
}

impl WalletEntry {
    /// Reconstructs and authenticates the `StealthKeypair` from stored private scalar hex and
    /// optional independent post-quantum KEM seed.
    pub fn to_keypair(&self) -> Result<StealthKeypair, String> {
        let mut view_bytes =
            decode_hex32(&self.view_sk_hex).ok_or_else(|| String::from("invalid view_sk hex"))?;
        let mut spend_bytes =
            decode_hex32(&self.spend_sk_hex).ok_or_else(|| String::from("invalid spend_sk hex"))?;
        let view_sk_opt = Scalar::from_canonical_bytes(view_bytes).into_option();
        let spend_sk_opt = Scalar::from_canonical_bytes(spend_bytes).into_option();
        view_bytes.zeroize();
        spend_bytes.zeroize();
        let view_sk = view_sk_opt.ok_or_else(|| String::from("non-canonical view_sk scalar"))?;
        let spend_sk = spend_sk_opt.ok_or_else(|| String::from("non-canonical spend_sk scalar"))?;
        if view_sk == Scalar::ZERO || spend_sk == Scalar::ZERO {
            return Err(String::from("wallet keypair contains zero secret scalar"));
        }
        let kp = if let Some(ref seed_hex) = self.pq_kem_seed_hex {
            let mut kem_seed = decode_hex32(seed_hex)
                .ok_or_else(|| String::from("invalid pq_kem_seed hex in wallet entry"))?;
            let res = StealthKeypair::from_secrets_with_kem_seed(view_sk, spend_sk, kem_seed);
            kem_seed.zeroize();
            res.ok_or_else(|| String::from("wallet entry contains all-zero pq_kem_seed"))?
        } else {
            StealthKeypair::from_secrets(view_sk, spend_sk)
        };
        let addr = kp.address();
        let expected_view_pk = decode_hex32(&self.view_pk_hex)
            .ok_or_else(|| String::from("invalid view_pk hex in wallet entry"))?;
        let expected_spend_pk = decode_hex32(&self.spend_pk_hex)
            .ok_or_else(|| String::from("invalid spend_pk hex in wallet entry"))?;
        if addr.view_pk != expected_view_pk || addr.spend_pk != expected_spend_pk {
            return Err(format!(
                "corrupted wallet entry '{}': public keys do not match private scalars",
                self.name
            ));
        }
        Ok(kp)
    }

    /// Returns the public stealth address as native `VYLTZ...` (`Mainnet`) or `VYTZ...` (`Testnet`).
    pub fn formatted_address_for_network(&self, network: AddressNetwork) -> String {
        if let (Some(view_pk), Some(spend_pk)) = (
            decode_hex32(&self.view_pk_hex),
            decode_hex32(&self.spend_pk_hex),
        ) {
            return format_stealth_address_for_network(
                &StealthAddress { view_pk, spend_pk },
                network,
            );
        }
        format!("{}:{}", self.view_pk_hex, self.spend_pk_hex)
    }

    /// Returns the canonical `VYLTZ...` public stealth address.
    pub fn formatted_address(&self) -> String {
        self.formatted_address_for_network(AddressNetwork::Mainnet)
    }

    /// Derives this wallet's deterministic unshielded (`VYLTP...`) keypair from its spend scalar.
    pub fn transparent_keypair(&self) -> Result<TransparentKeypair, String> {
        let kp = self.to_keypair()?;
        Ok(TransparentKeypair::derive_from_spend_key(&kp.spend_sk))
    }

    /// Returns this wallet's `VYLTP...` public/exchange address.
    pub fn public_address(&self) -> Result<String, String> {
        Ok(self.transparent_keypair()?.address())
    }

    /// Returns this wallet's `VYLTP...` (`Mainnet`) or `VYTTP...` (`Testnet`) public address.
    pub fn public_address_for_network(&self, network: AddressNetwork) -> Result<String, String> {
        Ok(self.transparent_keypair()?.address_for_network(network))
    }

    /// Reconstructs this wallet's independent post-quantum FIPS 204 `ML-DSA-65` signing keypair.
    pub fn pq_signing_keypair(&self) -> Result<MlDsa65Keypair, String> {
        let seed_hex = self
            .pq_mldsa_seed_hex
            .as_deref()
            .ok_or_else(|| String::from("wallet entry has no PQ ML-DSA-65 seed"))?;
        let mut seed = decode_hex32(seed_hex)
            .ok_or_else(|| String::from("invalid pq_mldsa_seed hex in wallet entry"))?;
        let res =
            MlDsa65Keypair::from_seed(&seed).map_err(|e| format!("invalid PQ ML-DSA-65 seed: {e}"));
        seed.zeroize();
        res
    }

    /// Returns this wallet's post-quantum suite-v2 `VYLTP...` (`Mainnet`) or `VYTTP...` (`Testnet`) address.
    pub fn pq_public_address_for_network(&self, network: AddressNetwork) -> Result<String, String> {
        let id = self.pq_signing_keypair()?.account_id();
        Ok(format_transparent_address_for_network(&id, network))
    }

    /// Returns this wallet's post-quantum suite-v2 `VYLTP...` public address.
    pub fn pq_public_address(&self) -> Result<String, String> {
        let id = self.pq_signing_keypair()?.account_id();
        Ok(format_transparent_address(&id))
    }

    /// Reconstructs this wallet's independent `VeyNote v2` Goldilocks spend secret (`spend_sk`),
    /// wrapped in `Zeroizing` so error returns never leave secret limbs unzeroized on the stack.
    pub fn pq_note_spend_sk(&self) -> Result<Zeroizing<FcmpDigest>, String> {
        let sk_hex = self
            .pq_note_sk_hex
            .as_deref()
            .ok_or_else(|| String::from("wallet entry has no VeyNote v2 spend key"))?;
        let mut raw = decode_hex32(sk_hex)
            .ok_or_else(|| String::from("invalid pq_note_sk hex in wallet entry"))?;
        if raw == [0u8; 32] {
            return Err(String::from("wallet entry contains all-zero pq_note_sk"));
        }
        let digest = Zeroizing::new(bytes32_to_fcmp_digest(&raw));
        raw.zeroize();
        if *digest == [0u64; 4] {
            return Err(String::from(
                "wallet entry contains zero VeyNote v2 spend_sk",
            ));
        }
        Ok(digest)
    }

    /// Derives this wallet's `VeyNote v2` public owner key (`Poseidon2(spend_sk, DOMAIN_PK)`).
    pub fn pq_note_owner_pk(&self) -> Result<FcmpDigest, String> {
        let sk = self.pq_note_spend_sk()?;
        Ok(derive_owner_pk(*sk))
    }

    /// Computes this wallet's 32-byte content-addressed compact PQ shielded address ID
    /// (`BLAKE3(owner_pk || hybrid_kem_pk) | bit255`).
    pub fn pq_short_private_address_id(&self) -> Result<[u8; 32], String> {
        let owner_pk = self.pq_note_owner_pk()?;
        let kem_pk = self
            .to_keypair()?
            .hybrid_kem_public_key()
            .ok_or_else(|| String::from("wallet entry is missing hybrid KEM keypair"))?;
        Ok(compute_pq_shielded_address_id(
            &owner_pk_to_bytes(&owner_pk),
            &kem_pk.to_byte_array(),
        ))
    }

    /// Formats this wallet's compact 66-char suite-v2 `VYLTZ...` PQ shielded address
    /// (requires one-time on-chain registration via `VeyTx::RegisterPqAddress` before external senders can resolve it).
    pub fn pq_short_private_address(&self) -> Result<String, String> {
        Ok(format_pq_shielded_address(
            &self.pq_short_private_address_id()?,
        ))
    }

    /// Formats this wallet's compact suite-v2 `VYLTZ...`/`VYTZ...` PQ shielded address for `network`.
    pub fn pq_short_private_address_for_network(
        &self,
        network: AddressNetwork,
    ) -> Result<String, String> {
        Ok(format_pq_shielded_address_for_network(
            &self.pq_short_private_address_id()?,
            network,
        ))
    }

    /// Formats this wallet's self-contained `VeyNote v2` PQ private receive bundle
    /// (`VYLTPQ:<64-hex-owner-pk>:<2432-hex-hybrid-kem-pk>:<10-hex-blake3-checksum>`).
    pub fn pq_private_address(&self) -> Result<String, String> {
        let owner_pk = self.pq_note_owner_pk()?;
        let kem_pk = self
            .to_keypair()?
            .hybrid_kem_public_key()
            .ok_or_else(|| String::from("wallet entry is missing hybrid KEM keypair"))?;
        let mut owner_bytes = [0u8; 32];
        for (i, &limb) in owner_pk.iter().enumerate() {
            owner_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        let kem_bytes = kem_pk.to_byte_array();
        let chk = veylith_crypto::hash32(b"veylith.vyltpq.addr.v1", &[&owner_bytes, &kem_bytes]);
        Ok(format!(
            "VYLTPQ:{}:{}:{}",
            encode_hex(&owner_bytes),
            encode_hex(&kem_bytes),
            encode_hex(&chk[..5]),
        ))
    }
}

/// Parses a checksummed `VeyNote v2` PQ private receive bundle
/// (`VYLTPQ:<64-hex-owner-pk>:<2432-hex-kem-pk>:<10-hex-checksum>`).
pub fn parse_pq_private_address(
    raw: &str,
) -> Result<(FcmpDigest, veylith_crypto::pq_kem::HybridKemPublicKey), String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("VYLTPQ:")
        .or_else(|| trimmed.strip_prefix("vyltpq:"))
        .ok_or_else(|| String::from("PQ private address must start with VYLTPQ:"))?;
    let mut parts = rest.split(':');
    let owner_hex = parts
        .next()
        .ok_or_else(|| String::from("invalid VYLTPQ address format"))?;
    let kem_hex = parts
        .next()
        .ok_or_else(|| String::from("invalid VYLTPQ address format"))?;
    let chk_hex = parts
        .next()
        .ok_or_else(|| String::from("VYLTPQ address is missing checksum suffix"))?;
    if parts.next().is_some() {
        return Err(String::from("invalid VYLTPQ address format"));
    }
    if owner_hex.len() != 64 {
        return Err(String::from(
            "invalid 32-byte owner_pk hex length in VYLTPQ address",
        ));
    }
    let expected_kem_hex_len = veylith_crypto::pq_kem::HYBRID_KEM_PUBLIC_KEY_LEN * 2;
    if kem_hex.len() != expected_kem_hex_len {
        return Err(String::from(
            "invalid hybrid KEM hex length in VYLTPQ address",
        ));
    }
    if chk_hex.len() != 10 {
        return Err(String::from(
            "invalid 5-byte checksum hex length in VYLTPQ address",
        ));
    }
    let owner_bytes = decode_hex32(owner_hex)
        .ok_or_else(|| String::from("invalid 32-byte owner_pk hex in VYLTPQ address"))?;
    let kem_bytes = veylith_crypto::decode_hex(kem_hex)
        .ok_or_else(|| String::from("invalid hybrid KEM hex in VYLTPQ address"))?;
    let chk_bytes = veylith_crypto::decode_hex(chk_hex)
        .ok_or_else(|| String::from("invalid checksum hex in VYLTPQ address"))?;
    let expected_chk =
        veylith_crypto::hash32(b"veylith.vyltpq.addr.v1", &[&owner_bytes, &kem_bytes]);
    let chk_diff = chk_bytes
        .iter()
        .zip(expected_chk[..5].iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if chk_bytes.len() != 5 || std::hint::black_box(chk_diff) != 0 {
        return Err(String::from("VYLTPQ address checksum mismatch"));
    }
    let mut owner_pk = [0u64; 4];
    for i in 0..4 {
        let limb = u64::from_le_bytes([
            owner_bytes[i * 8],
            owner_bytes[i * 8 + 1],
            owner_bytes[i * 8 + 2],
            owner_bytes[i * 8 + 3],
            owner_bytes[i * 8 + 4],
            owner_bytes[i * 8 + 5],
            owner_bytes[i * 8 + 6],
            owner_bytes[i * 8 + 7],
        ]);
        if limb >= veylith_crypto::poseidon2::GOLDILOCKS_MODULUS {
            return Err(String::from(
                "non-canonical Goldilocks limb in VYLTPQ owner_pk",
            ));
        }
        owner_pk[i] = limb;
    }
    if owner_pk == [0u64; 4] {
        return Err(String::from("zero owner_pk disallowed in VYLTPQ address"));
    }
    let kem_pk = veylith_crypto::pq_kem::HybridKemPublicKey::from_bytes(&kem_bytes)
        .map_err(|e| format!("invalid hybrid KEM pubkey in VYLTPQ address: {e}"))?;
    Ok((owner_pk, kem_pk))
}

/// On-disk JSON collection of named stealth wallets (zeroized on drop).
#[derive(Clone, Debug, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct WalletStore {
    pub wallets: Vec<WalletEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedWalletEnvelope {
    encrypted: bool,
    version: u32,
    kdf_rounds: u32,
    #[serde(default)]
    kdf_mem_blocks: u32,
    salt_hex: String,
    ciphertext_hex: String,
    mac_hex: String,
}

fn backup_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.bak", path.display()))
}

fn read_bounded_string(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("failed inspecting {label} metadata: {e}"))?;
    if meta.len() > MAX_KEYSTORE_FILE_BYTES {
        return Err(format!(
            "{label} exceeds maximum size of {MAX_KEYSTORE_FILE_BYTES} bytes"
        ));
    }
    fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("failed reading {label}: {e}"))
}

fn read_string_with_backup(path: &Path) -> Result<Option<(Zeroizing<String>, bool)>, String> {
    let bak = backup_path(path);
    if path.exists() {
        let raw = read_bounded_string(path, "wallet file")?;
        return Ok(Some((raw, false)));
    }
    if bak.exists() {
        let raw = read_bounded_string(&bak, "wallet backup")?;
        return Ok(Some((raw, true)));
    }
    Ok(None)
}

fn write_atomic_with_backup(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating wallet directory: {e}"))?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = PathBuf::from(format!(
        "{}.{}.{seq}.tmp",
        path.display(),
        std::process::id()
    ));
    let bak_path = backup_path(path);

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating temp wallet store: {e}"))?;
        if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed writing temp wallet store: {e}"));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed setting temp wallet store permissions: {e}"));
        }
    }

    if path.exists() {
        if bak_path.exists() {
            let _ = fs::remove_file(&bak_path);
        }
        fs::rename(path, &bak_path).map_err(|e| format!("failed rotating wallet backup: {e}"))?;
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        if bak_path.exists() {
            let _ = fs::rename(&bak_path, path);
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed committing wallet store: {err}"));
    }
    if bak_path.exists() {
        let _ = fs::remove_file(&bak_path);
    }
    Ok(())
}

fn split_master_keys(master: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut enc_h = blake3::Hasher::new_keyed(master);
    enc_h.update(b"veylith.wallet.enc_key.v1");
    let enc_key = *enc_h.finalize().as_bytes();

    let mut mac_h = blake3::Hasher::new_keyed(master);
    mac_h.update(b"veylith.wallet.mac_key.v1");
    let mac_key = *mac_h.finalize().as_bytes();
    (enc_key, mac_key)
}

pub(crate) fn derive_keystore_keys_legacy_v1(
    passphrase: &str,
    salt: &[u8; 32],
    rounds: u32,
) -> ([u8; 32], [u8; 32]) {
    let mut init = blake3::Hasher::new();
    init.update(b"veylith.wallet.kdf.init.v1");
    init.update(salt);
    init.update(&(passphrase.len() as u64).to_le_bytes());
    init.update(passphrase.as_bytes());
    let mut acc = *init.finalize().as_bytes();

    let mut step = blake3::Hasher::new();
    for r in 0..rounds {
        step.reset();
        step.update(b"veylith.wallet.kdf.step.v1");
        step.update(&acc);
        step.update(salt);
        step.update(&r.to_le_bytes());
        acc = *step.finalize().as_bytes();
    }

    let keys = split_master_keys(&acc);
    acc.zeroize();
    keys
}

/// Memory-hard Balloon-BLAKE3 key derivation (v2) resisting GPU/ASIC offline brute-force while keeping cache-timing-independent indexing.
fn derive_keystore_keys_balloon_v2(
    passphrase: &str,
    salt: &[u8; 32],
    mem_blocks: u32,
    rounds: u32,
) -> Result<([u8; 32], [u8; 32]), String> {
    let blocks =
        usize::try_from(mem_blocks).map_err(|_| String::from("invalid kdf memory size"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(blocks)
        .map_err(|_| String::from("insufficient memory for keystore KDF"))?;
    buf.resize(blocks, [0u8; 32]);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veylith.wallet.balloon.init.v2");
    hasher.update(salt);
    hasher.update(&mem_blocks.to_le_bytes());
    hasher.update(&rounds.to_le_bytes());
    hasher.update(&(passphrase.len() as u64).to_le_bytes());
    hasher.update(passphrase.as_bytes());
    buf[0] = *hasher.finalize().as_bytes();

    let mut cnt: u64 = 1;
    for i in 1..blocks {
        hasher.reset();
        hasher.update(b"veylith.wallet.balloon.expand.v2");
        hasher.update(&cnt.to_le_bytes());
        hasher.update(&buf[i - 1]);
        buf[i] = *hasher.finalize().as_bytes();
        cnt = cnt.wrapping_add(1);
    }

    // Cache-timing-safe public index derivation independent of passphrase bytes.
    hasher.reset();
    hasher.update(b"veylith.wallet.balloon.idxseed.v2");
    hasher.update(salt);
    hasher.update(&mem_blocks.to_le_bytes());
    hasher.update(&rounds.to_le_bytes());
    let idx_seed = *hasher.finalize().as_bytes();

    let mut idx_hasher = blake3::Hasher::new_keyed(&idx_seed);
    let mod_u64 = blocks as u64;
    for r in 0..rounds {
        for i in 0..blocks {
            let prev_idx = if i == 0 { blocks - 1 } else { i - 1 };
            let prev = buf[prev_idx];
            let cur = buf[i];

            let mut others = [[0u8; 32]; BALLOON_DELTA];
            idx_hasher.reset();
            idx_hasher.update(&r.to_le_bytes());
            idx_hasher.update(&(i as u64).to_le_bytes());
            let idx_digest = idx_hasher.finalize();
            let idx_bytes = idx_digest.as_bytes();
            for j in 0..BALLOON_DELTA {
                let mut lane = [0u8; 8];
                lane.copy_from_slice(&idx_bytes[j * 8..(j + 1) * 8]);
                let pick = (u64::from_le_bytes(lane) % mod_u64) as usize;
                others[j] = buf[pick];
            }

            hasher.reset();
            hasher.update(b"veylith.wallet.balloon.mix.v2");
            hasher.update(&cnt.to_le_bytes());
            hasher.update(&prev);
            hasher.update(&cur);
            for slot in &others {
                hasher.update(slot);
            }
            buf[i] = *hasher.finalize().as_bytes();
            cnt = cnt.wrapping_add(1);
        }
    }

    hasher.reset();
    hasher.update(b"veylith.wallet.balloon.extract.v2");
    hasher.update(salt);
    hasher.update(&buf[0]);
    hasher.update(&buf[blocks - 1]);
    let mut master = *hasher.finalize().as_bytes();

    for slot in &mut buf {
        slot.zeroize();
    }
    let keys = split_master_keys(&master);
    master.zeroize();
    Ok(keys)
}

pub(crate) fn keystore_mac(
    mac_key: &[u8; 32],
    version: u32,
    kdf_rounds: u32,
    kdf_mem_blocks: u32,
    salt: &[u8; 32],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    if version == LEGACY_WALLET_VERSION {
        mac.update(b"veylith.wallet.mac.v1");
        mac.update(&version.to_le_bytes());
        mac.update(&kdf_rounds.to_le_bytes());
    } else {
        mac.update(b"veylith.wallet.mac.v2");
        mac.update(&version.to_le_bytes());
        mac.update(&kdf_rounds.to_le_bytes());
        mac.update(&kdf_mem_blocks.to_le_bytes());
    }
    mac.update(salt);
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);
    *mac.finalize().as_bytes()
}

pub(crate) fn apply_keystore_stream(enc_key: &[u8; 32], salt: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut stream = Zeroizing::new(vec![0u8; data.len()]);
    let mut hasher = blake3::Hasher::new_keyed(enc_key);
    hasher.update(b"veylith.wallet.stream.v1");
    hasher.update(salt);
    hasher.finalize_xof().fill(&mut stream);
    data.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect()
}

impl WalletStore {
    /// Returns true if `path` (or its backup) contains an encrypted keystore envelope.
    pub fn is_encrypted_file(path: &Path) -> bool {
        let Ok(Some((raw, _))) = read_string_with_backup(path) else {
            return false;
        };
        serde_json::from_str::<EncryptedWalletEnvelope>(&raw)
            .map(|env| env.encrypted)
            .unwrap_or(false)
    }

    /// Loads `WalletStore` from plaintext JSON `path` (recovering `.bak` if needed).
    pub fn load(path: &Path) -> Result<Self, String> {
        let Some((raw, from_bak)) = read_string_with_backup(path)? else {
            return Ok(Self::default());
        };
        if serde_json::from_str::<EncryptedWalletEnvelope>(&raw)
            .map(|env| env.encrypted)
            .unwrap_or(false)
        {
            return Err(String::from(
                "wallet file is encrypted; passphrase required to unlock",
            ));
        }
        let store: Self =
            serde_json::from_str(&raw).map_err(|e| format!("invalid wallet store JSON: {e}"))?;
        if from_bak {
            fs::rename(backup_path(path), path)
                .map_err(|e| format!("failed restoring wallet backup: {e}"))?;
        }
        Ok(store)
    }

    /// Writes `WalletStore` crash-safely via `.tmp` + `sync_all()` + atomic replace.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = Zeroizing::new(
            serde_json::to_string_pretty(self)
                .map_err(|e| format!("failed serializing wallet store: {e}"))?,
        );
        write_atomic_with_backup(path, json.as_bytes())
    }

    /// Encrypts `WalletStore` using memory-hard Balloon-BLAKE3 KDF + Encrypt-then-MAC and writes atomically.
    pub fn save_encrypted(
        &self,
        rng: &mut impl CryptoRngCore,
        path: &Path,
        passphrase: &str,
    ) -> Result<(), String> {
        if passphrase.is_empty() {
            return Err(String::from("passphrase cannot be empty"));
        }
        let plain = Zeroizing::new(
            serde_json::to_vec(self).map_err(|e| format!("failed serializing wallet: {e}"))?,
        );
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let (mut enc_key, mut mac_key) = derive_keystore_keys_balloon_v2(
            passphrase,
            &salt,
            BALLOON_MEMORY_BLOCKS,
            BALLOON_TIME_ROUNDS,
        )?;
        let ciphertext = apply_keystore_stream(&enc_key, &salt, &plain);
        let mac = keystore_mac(
            &mac_key,
            ENCRYPTED_WALLET_VERSION,
            BALLOON_TIME_ROUNDS,
            BALLOON_MEMORY_BLOCKS,
            &salt,
            &ciphertext,
        );
        enc_key.zeroize();
        mac_key.zeroize();

        let env = EncryptedWalletEnvelope {
            encrypted: true,
            version: ENCRYPTED_WALLET_VERSION,
            kdf_rounds: BALLOON_TIME_ROUNDS,
            kdf_mem_blocks: BALLOON_MEMORY_BLOCKS,
            salt_hex: encode_hex(&salt),
            ciphertext_hex: encode_hex(&ciphertext),
            mac_hex: encode_hex(&mac),
        };
        let json = serde_json::to_string_pretty(&env)
            .map_err(|e| format!("failed serializing encrypted wallet: {e}"))?;
        write_atomic_with_backup(path, json.as_bytes())
    }

    /// Decrypts and authenticates an encrypted keystore file (supporting memory-hard v2 and legacy v1).
    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self, String> {
        if passphrase.is_empty() {
            return Err(String::from("passphrase cannot be empty"));
        }
        let Some((raw, from_bak)) = read_string_with_backup(path)? else {
            return Err(format!(
                "encrypted wallet file '{}' does not exist",
                path.display()
            ));
        };
        let env: EncryptedWalletEnvelope = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid encrypted wallet envelope: {e}"))?;
        if !env.encrypted {
            return Err(String::from("unsupported encrypted wallet format"));
        }
        let salt = decode_hex32(&env.salt_hex)
            .ok_or_else(|| String::from("invalid encrypted wallet salt"))?;
        let mac_bytes = decode_hex32(&env.mac_hex)
            .ok_or_else(|| String::from("invalid encrypted wallet MAC"))?;
        let ciphertext = veylith_crypto::decode_hex(&env.ciphertext_hex)
            .ok_or_else(|| String::from("invalid encrypted wallet ciphertext"))?;

        let (mut enc_key, mut mac_key) = match env.version {
            LEGACY_WALLET_VERSION => {
                if env.kdf_rounds == 0 || env.kdf_rounds > MAX_LEGACY_KDF_ROUNDS {
                    return Err(String::from(
                        "encrypted wallet KDF rounds out of allowed bounds",
                    ));
                }
                derive_keystore_keys_legacy_v1(passphrase, &salt, env.kdf_rounds)
            }
            ENCRYPTED_WALLET_VERSION => {
                if env.kdf_rounds == 0
                    || env.kdf_rounds > MAX_BALLOON_TIME_ROUNDS
                    || env.kdf_mem_blocks < MIN_BALLOON_MEM_BLOCKS
                    || env.kdf_mem_blocks > MAX_BALLOON_MEM_BLOCKS
                {
                    return Err(String::from(
                        "encrypted wallet Balloon KDF parameters out of allowed bounds",
                    ));
                }
                derive_keystore_keys_balloon_v2(
                    passphrase,
                    &salt,
                    env.kdf_mem_blocks,
                    env.kdf_rounds,
                )?
            }
            _ => return Err(String::from("unsupported encrypted wallet version")),
        };

        let expected_mac = keystore_mac(
            &mac_key,
            env.version,
            env.kdf_rounds,
            env.kdf_mem_blocks,
            &salt,
            &ciphertext,
        );
        mac_key.zeroize();
        if blake3::Hash::from(expected_mac) != blake3::Hash::from(mac_bytes) {
            enc_key.zeroize();
            return Err(String::from(
                "wrong wallet passphrase or tampered keystore MAC",
            ));
        }
        let plain = Zeroizing::new(apply_keystore_stream(&enc_key, &salt, &ciphertext));
        enc_key.zeroize();
        let store: Self = serde_json::from_slice(&plain)
            .map_err(|e| format!("corrupt decrypted wallet payload: {e}"))?;
        if from_bak {
            fs::rename(backup_path(path), path)
                .map_err(|e| format!("failed restoring encrypted wallet backup: {e}"))?;
        }
        Ok(store)
    }

    /// Generates and registers a new named wallet using `rng`.
    pub fn create_wallet(
        &mut self,
        rng: &mut impl CryptoRngCore,
        name: &str,
    ) -> Result<&WalletEntry, String> {
        if name.trim().is_empty() {
            return Err(String::from("wallet name cannot be empty"));
        }
        if self.wallets.iter().any(|w| w.name == name) {
            return Err(format!("wallet '{name}' already exists"));
        }
        let kp = StealthKeypair::generate(rng);
        let addr = kp.address();
        let mut pq_mldsa_seed = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut *pq_mldsa_seed);
            if MlDsa65Keypair::from_seed(&pq_mldsa_seed).is_ok() {
                break;
            }
        }
        let mut pq_note_sk = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut *pq_note_sk);
            if bytes32_to_fcmp_digest(&pq_note_sk) != [0u64; 4] {
                break;
            }
        }
        self.wallets.push(WalletEntry {
            name: name.to_owned(),
            view_sk_hex: encode_hex(&kp.view_sk.to_bytes()),
            spend_sk_hex: encode_hex(&kp.spend_sk.to_bytes()),
            pq_kem_seed_hex: kp.kem_seed().map(|s| encode_hex(&*s)),
            pq_mldsa_seed_hex: Some(encode_hex(&*pq_mldsa_seed)),
            pq_note_sk_hex: Some(encode_hex(&*pq_note_sk)),
            view_pk_hex: encode_hex(&addr.view_pk),
            spend_pk_hex: encode_hex(&addr.spend_pk),
        });
        self.wallets
            .last()
            .ok_or_else(|| String::from("wallet insertion failed"))
    }

    /// Looks up a wallet entry by name.
    pub fn get_entry(&self, name: &str) -> Result<&WalletEntry, String> {
        self.wallets
            .iter()
            .find(|w| w.name == name)
            .ok_or_else(|| format!("wallet '{name}' not found in store"))
    }

    /// Reconstructs the `StealthKeypair` for `name`.
    pub fn get_keypair(&self, name: &str) -> Result<StealthKeypair, String> {
        self.get_entry(name)?.to_keypair()
    }

    /// Resolves either a local wallet label or native `VYLTZ...`/`VYTZ...` (or transitional hex) stealth address.
    pub fn resolve_address(&self, target: &str) -> Result<StealthAddress, String> {
        if let Ok(entry) = self.get_entry(target) {
            return Ok(entry.to_keypair()?.address());
        }
        parse_stealth_address(target)
    }

    /// Resolves either a stored wallet label (using its derived `VYLTP...` key) or a raw public address.
    pub fn resolve_transparent_pubkey(&self, target: &str) -> Result<[u8; 32], String> {
        if let Ok(entry) = self.get_entry(target) {
            return Ok(entry.transparent_keypair()?.public_key());
        }
        parse_transparent_address(target).map_err(str::to_owned)
    }

    /// Resolves either a stored wallet label (using its suite-v2 `ML-DSA-65` `VYLTP...` ID)
    /// or a raw suite-v2 PQ `VYLTP...` address.
    pub fn resolve_pq_transparent_pubkey(&self, target: &str) -> Result<[u8; 32], String> {
        if let Ok(entry) = self.get_entry(target) {
            return Ok(entry.pq_signing_keypair()?.account_id());
        }
        let pk = parse_transparent_address(target).map_err(str::to_owned)?;
        if !veylith_crypto::is_pq_id(&pk) {
            return Err(String::from(
                "address is a legacy v1 public key; PQ-only mode requires a suite-v2 PQ VYLTP address",
            ));
        }
        Ok(pk)
    }

    /// Resolves either a stored wallet label or a `VYLTPQ:...` private receive bundle.
    pub fn resolve_pq_private_target(
        &self,
        target: &str,
    ) -> Result<(FcmpDigest, veylith_crypto::pq_kem::HybridKemPublicKey), String> {
        if let Ok(entry) = self.get_entry(target) {
            let owner_pk = entry.pq_note_owner_pk()?;
            let kem_pk = entry
                .to_keypair()?
                .hybrid_kem_public_key()
                .ok_or_else(|| String::from("wallet entry is missing hybrid KEM keypair"))?;
            return Ok((owner_pk, kem_pk));
        }
        parse_pq_private_address(target)
    }

    /// Resolves a local wallet label, an offline `VYLTPQ:...` receive bundle, or an on-chain
    /// registered 66-char suite-v2 `VYLTZ...` / `VYTZ...` PQ shielded address via privacy-preserving
    /// bulk `/api/pq_keys` sync with local BLAKE3-255 hash-commitment verification.
    pub fn resolve_pq_private_target_with_client(
        &self,
        client: &RpcClient,
        target: &str,
    ) -> Result<(FcmpDigest, veylith_crypto::pq_kem::HybridKemPublicKey), String> {
        let trimmed = target.trim();
        if let Ok(entry) = self.get_entry(trimmed) {
            let owner_pk = entry.pq_note_owner_pk()?;
            let kem_pk = entry
                .to_keypair()?
                .hybrid_kem_public_key()
                .ok_or_else(|| String::from("wallet entry is missing hybrid KEM keypair"))?;
            return Ok((owner_pk, kem_pk));
        }
        if trimmed.starts_with("VYLTPQ:") || trimmed.starts_with("vyltpq:") {
            return parse_pq_private_address(trimmed);
        }
        if let Ok(addr_id) = parse_pq_shielded_address(trimmed) {
            return client.resolve_pq_address_bundle(&addr_id);
        }
        Err(String::from(
            "PQ private destination must be a local wallet name, registered 66-char VYLTZ... address, or full VYLTPQ:... receive bundle",
        ))
    }
}
