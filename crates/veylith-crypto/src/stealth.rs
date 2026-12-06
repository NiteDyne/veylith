//! DKSAP-v2 stealth addresses, one-time outputs, and encrypted note memos.

use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    commitment::AssetId,
    ct_eq_bytes, decompress_non_identity, hash32, hash_to_scalar,
    pq_kem::{HybridKemKeypair, HybridKemPublicKey},
    random_nonzero_scalar,
};

/// Maximum UTF-8 byte length of an encrypted note memo string.
pub const MAX_MEMO_TEXT_LEN: usize = 64;
/// Fixed padded memo plaintext size (`asset_id[32] || value_motes[8] || blinding[32] || len[1] || text[64]`).
pub const MEMO_PLAINTEXT_LEN: usize = 32 + 8 + 32 + 1 + MAX_MEMO_TEXT_LEN;

/// DKSAP-v2 stealth private/public key material with an optional independent post-quantum
/// `X25519 + ML-KEM-768` keypair (never derived from `view_sk`, all secret material zeroized on drop).
#[derive(Clone)]
pub struct StealthKeypair {
    pub view_sk: Scalar,
    pub view_pk: RistrettoPoint,
    pub spend_sk: Scalar,
    pub spend_pk: RistrettoPoint,
    kem_seed: Option<[u8; 32]>,
    kem: Option<HybridKemKeypair>,
}

impl std::fmt::Debug for StealthKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StealthKeypair")
            .field("view_pk", &self.view_pk.compress().to_bytes())
            .field("spend_pk", &self.spend_pk.compress().to_bytes())
            .field("view_sk", &"<redacted>")
            .field("spend_sk", &"<redacted>")
            .field("has_pq_kem", &self.kem.is_some())
            .finish()
    }
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        self.view_sk.zeroize();
        self.spend_sk.zeroize();
        if let Some(ref mut seed) = self.kem_seed {
            seed.zeroize();
        }
        self.kem_seed = None;
    }
}

/// Public stealth address shareable with senders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthAddress {
    pub view_pk: [u8; 32],
    pub spend_pk: [u8; 32],
}

/// One-time DKSAP-v2 output published on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeOutput {
    pub tx_pubkey: [u8; 32],
    pub output_pubkey: [u8; 32],
    pub output_index: u32,
}

impl StealthKeypair {
    /// Generates a fresh dual-key stealth identity with non-zero classical scalars and an
    /// independent CSPRNG 32-byte seed for its cached `X25519 + ML-KEM-768` keypair.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let view_sk = random_nonzero_scalar(rng);
        let spend_sk = random_nonzero_scalar(rng);
        let mut kem_seed = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut *kem_seed);
            if *kem_seed != [0u8; 32] {
                break;
            }
        }
        let kem = HybridKemKeypair::from_seed_infallible(&kem_seed);
        Self {
            view_sk,
            view_pk: RistrettoPoint::mul_base(&view_sk),
            spend_sk,
            spend_pk: RistrettoPoint::mul_base(&spend_sk),
            kem_seed: Some(*kem_seed),
            kem: Some(kem),
        }
    }

    /// Reconstructs a classical-only stealth identity from existing private scalars without
    /// deriving a post-quantum KEM key from `view_sk`.
    pub fn from_secrets(view_sk: Scalar, spend_sk: Scalar) -> Self {
        Self {
            view_sk,
            view_pk: RistrettoPoint::mul_base(&view_sk),
            spend_sk,
            spend_pk: RistrettoPoint::mul_base(&spend_sk),
            kem_seed: None,
            kem: None,
        }
    }

    /// Reconstructs a dual-key stealth identity paired with an independent non-zero 32-byte
    /// post-quantum `X25519 + ML-KEM-768` seed.
    pub fn from_secrets_with_kem_seed(
        view_sk: Scalar,
        spend_sk: Scalar,
        kem_seed: [u8; 32],
    ) -> Option<Self> {
        if view_sk == Scalar::ZERO || spend_sk == Scalar::ZERO || kem_seed == [0u8; 32] {
            return None;
        }
        let kem = HybridKemKeypair::from_seed_infallible(&kem_seed);
        Some(Self {
            view_sk,
            view_pk: RistrettoPoint::mul_base(&view_sk),
            spend_sk,
            spend_pk: RistrettoPoint::mul_base(&spend_sk),
            kem_seed: Some(kem_seed),
            kem: Some(kem),
        })
    }

    /// Returns the compact compressed stealth address.
    pub fn address(&self) -> StealthAddress {
        StealthAddress {
            view_pk: self.view_pk.compress().to_bytes(),
            spend_pk: self.spend_pk.compress().to_bytes(),
        }
    }

    /// Exports this account's independent 32-byte post-quantum KEM seed if present.
    #[must_use]
    pub fn kem_seed(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.kem_seed.map(Zeroizing::new)
    }

    /// Returns a cached reference to this account's independent `X25519 + ML-KEM-768` keypair.
    #[must_use]
    pub fn hybrid_kem_keypair(&self) -> Option<&HybridKemKeypair> {
        self.kem.as_ref()
    }

    /// Returns this account's independent `HybridKemPublicKey` (`1,216` bytes) if configured.
    #[must_use]
    pub fn hybrid_kem_public_key(&self) -> Option<HybridKemPublicKey> {
        self.kem.as_ref().map(HybridKemKeypair::public_key)
    }

    /// Scans an on-chain output; returns `(one_time_spend_sk, shared_secret)` if owned.
    pub fn recover_output(&self, out: &OneTimeOutput) -> Option<(Scalar, Scalar)> {
        if self.view_sk == Scalar::ZERO || self.spend_sk == Scalar::ZERO {
            return None;
        }
        let r_pt = decompress_non_identity(&out.tx_pubkey)?;
        let _out_pt = decompress_non_identity(&out.output_pubkey)?;
        let shared_bytes = Zeroizing::new((self.view_sk * r_pt).compress().to_bytes());
        let idx_bytes = out.output_index.to_le_bytes();
        let c = Zeroizing::new(hash_to_scalar(
            b"veylith.dksap.shared.v1",
            &[shared_bytes.as_slice(), &idx_bytes],
        ));
        if *c == Scalar::ZERO {
            return None;
        }
        let t = Zeroizing::new(*c + self.spend_sk);
        if *t == Scalar::ZERO {
            return None;
        }
        let expected_pk = RistrettoPoint::mul_base(&t).compress().to_bytes();
        if ct_eq_bytes(&expected_pk, &out.output_pubkey) {
            Some((*t, *c))
        } else {
            None
        }
    }
}

/// Derives a fresh unlinkable one-time output and shared secret for a stealth receiver.
pub fn derive_stealth_output(
    addr: &StealthAddress,
    tx_secret: Scalar,
    output_index: u32,
) -> Option<(OneTimeOutput, Scalar)> {
    if tx_secret == Scalar::ZERO {
        return None;
    }
    let view_pt = decompress_non_identity(&addr.view_pk)?;
    let spend_pt = decompress_non_identity(&addr.spend_pk)?;
    let tx_pubkey = RistrettoPoint::mul_base(&tx_secret).compress().to_bytes();
    let shared_pt = tx_secret * view_pt;
    let idx_bytes = output_index.to_le_bytes();
    let c = hash_to_scalar(
        b"veylith.dksap.shared.v1",
        &[shared_pt.compress().as_bytes(), &idx_bytes],
    );
    if c == Scalar::ZERO {
        return None;
    }
    let one_time_pt = RistrettoPoint::mul_base(&c) + spend_pt;
    if one_time_pt == RistrettoPoint::default() {
        return None;
    }
    let one_time_pk = one_time_pt.compress().to_bytes();
    Some((
        OneTimeOutput {
            tx_pubkey,
            output_pubkey: one_time_pk,
            output_index,
        },
        c,
    ))
}

/// Decrypted note memo plaintext recovered by the recipient's view key (zeroized on drop).
#[derive(Clone, PartialEq, Eq)]
pub struct NoteMemoPlaintext {
    pub asset_id: AssetId,
    pub value_motes: u64,
    pub blinding: Scalar,
    pub note_text: String,
}

impl std::fmt::Debug for NoteMemoPlaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoteMemoPlaintext")
            .field("asset_id", &self.asset_id)
            .field("value_motes", &self.value_motes)
            .field("blinding", &"<redacted>")
            .field("note_text", &"<redacted>")
            .finish()
    }
}

impl Drop for NoteMemoPlaintext {
    fn drop(&mut self) {
        self.blinding.zeroize();
        self.note_text.zeroize();
    }
}

fn deserialize_bounded_memo_ciphertext<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedMemoVisitor;
    impl<'de> serde::de::Visitor<'de> for BoundedMemoVisitor {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MEMO_PLAINTEXT_LEN} encrypted memo bytes")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() > MEMO_PLAINTEXT_LEN {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v.to_vec())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MEMO_PLAINTEXT_LEN);
            let mut out = Vec::with_capacity(cap);
            while let Some(b) = seq.next_element::<u8>()? {
                if out.len() >= MEMO_PLAINTEXT_LEN {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(b);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(BoundedMemoVisitor)
}

/// Fixed-length authenticated encrypted memo payload stored inside a `ShieldedOutput`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMemo {
    #[serde(deserialize_with = "deserialize_bounded_memo_ciphertext")]
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 32],
}

impl EncryptedMemo {
    /// Returns the canonical digest binding this encrypted memo into the note commitment.
    pub fn digest(&self) -> [u8; 32] {
        hash32(b"veylith.memo.digest.v1", &[&self.ciphertext, &self.tag])
    }
}

fn memo_keys(shared_secret: Scalar, stealth: &OneTimeOutput) -> ([u8; 32], [u8; 32]) {
    let sk_bytes = Zeroizing::new(shared_secret.to_bytes());
    let idx_bytes = stealth.output_index.to_le_bytes();
    let enc_key = hash32(
        b"veylith.memo.enc.v1",
        &[sk_bytes.as_slice(), &stealth.output_pubkey, &idx_bytes],
    );
    let mac_key = hash32(
        b"veylith.memo.mac.v1",
        &[sk_bytes.as_slice(), &stealth.output_pubkey, &idx_bytes],
    );
    (enc_key, mac_key)
}

fn memo_mac_tag(mac_key: &[u8; 32], stealth: &OneTimeOutput, ciphertext: &[u8]) -> [u8; 32] {
    let mut mac = blake3::Hasher::new_keyed(mac_key);
    mac.update(b"veylith.memo.mac_aad.v1");
    mac.update(&stealth.tx_pubkey);
    mac.update(&stealth.output_pubkey);
    mac.update(&stealth.output_index.to_le_bytes());
    mac.update(ciphertext);
    *mac.finalize().as_bytes()
}

/// Encrypts `(asset_id, value_motes, blinding, note_text)` under `shared_secret`.
pub fn encrypt_asset_note_memo(
    shared_secret: Scalar,
    stealth: &OneTimeOutput,
    asset_id: AssetId,
    value_motes: u64,
    blinding: Scalar,
    note_text: &str,
) -> EncryptedMemo {
    let (mut enc_key, mut mac_key) = memo_keys(shared_secret, stealth);

    let mut end = note_text.len().min(MAX_MEMO_TEXT_LEN);
    while !note_text.is_char_boundary(end) {
        end -= 1;
    }
    let text_bytes = &note_text.as_bytes()[..end];

    let mut plain = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    plain[..32].copy_from_slice(&asset_id.0);
    plain[32..40].copy_from_slice(&value_motes.to_le_bytes());
    plain[40..72].copy_from_slice(&blinding.to_bytes());
    plain[72] = text_bytes.len() as u8;
    plain[73..73 + text_bytes.len()].copy_from_slice(text_bytes);

    let mut stream = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    let mut enc = blake3::Hasher::new_keyed(&enc_key);
    enc.update(b"veylith.memo.stream.v1");
    enc.finalize_xof().fill(&mut *stream);

    let mut ciphertext = Vec::with_capacity(MEMO_PLAINTEXT_LEN);
    for (p, k) in plain.iter().zip(stream.iter()) {
        ciphertext.push(p ^ k);
    }

    let tag = memo_mac_tag(&mac_key, stealth, &ciphertext);
    enc_key.zeroize();
    mac_key.zeroize();
    EncryptedMemo { ciphertext, tag }
}

/// Encrypts a native VYLT note memo using BLAKE3 Encrypt-then-MAC under `shared_secret`.
pub fn encrypt_note_memo(
    shared_secret: Scalar,
    stealth: &OneTimeOutput,
    value_motes: u64,
    blinding: Scalar,
    note_text: &str,
) -> EncryptedMemo {
    encrypt_asset_note_memo(
        shared_secret,
        stealth,
        AssetId::NATIVE_VYLT,
        value_motes,
        blinding,
        note_text,
    )
}

/// Decrypts and authenticates an `EncryptedMemo` under `shared_secret`.
pub fn decrypt_note_memo(
    shared_secret: Scalar,
    stealth: &OneTimeOutput,
    memo: &EncryptedMemo,
) -> Option<NoteMemoPlaintext> {
    if memo.ciphertext.len() != MEMO_PLAINTEXT_LEN {
        return None;
    }
    let (mut enc_key, mut mac_key) = memo_keys(shared_secret, stealth);
    let expected_tag = memo_mac_tag(&mac_key, stealth, &memo.ciphertext);
    mac_key.zeroize();
    if blake3::Hash::from(expected_tag) != blake3::Hash::from(memo.tag) {
        enc_key.zeroize();
        return None;
    }

    let mut stream = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    let mut enc = blake3::Hasher::new_keyed(&enc_key);
    enc.update(b"veylith.memo.stream.v1");
    enc.finalize_xof().fill(&mut *stream);
    enc_key.zeroize();

    let mut plain = Zeroizing::new([0u8; MEMO_PLAINTEXT_LEN]);
    for (dst, (c, k)) in plain
        .iter_mut()
        .zip(memo.ciphertext.iter().zip(stream.iter()))
    {
        *dst = c ^ k;
    }

    let mut asset_bytes = [0u8; 32];
    asset_bytes.copy_from_slice(&plain[..32]);
    let asset_id = AssetId(asset_bytes);

    let mut val_bytes = [0u8; 8];
    val_bytes.copy_from_slice(&plain[32..40]);
    let value_motes = u64::from_le_bytes(val_bytes);

    let mut blind_bytes = Zeroizing::new([0u8; 32]);
    blind_bytes.copy_from_slice(&plain[40..72]);
    let blinding = Scalar::from_canonical_bytes(*blind_bytes).into_option()?;

    let text_len = plain[72] as usize;
    if text_len > MAX_MEMO_TEXT_LEN {
        return None;
    }
    if plain[73 + text_len..].iter().any(|&b| b != 0) {
        return None;
    }
    let note_text = std::str::from_utf8(&plain[73..73 + text_len])
        .ok()?
        .to_owned();

    Some(NoteMemoPlaintext {
        asset_id,
        value_motes,
        blinding,
        note_text,
    })
}
