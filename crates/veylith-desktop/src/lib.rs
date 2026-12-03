//! Native desktop wallet controller for Veylith.
//!
//! Manages encrypted local keystores (`WalletStore`), verifies incremental Merkle accumulators
//! (`NoteSyncState`), constructs shielded transactions and scoped payment disclosures
//! locally, and communicates with remote nodes exclusively via JSON-RPC (`RpcClient`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand_core::OsRng;
use veylith_crypto::{encode_hex, AssetId, PaymentDisclosureProof};
use veylith_ledger::MOTES_PER_VYLT;
use veylith_node::{SubmitTxResponse, TransparentTxRecord, VerifyDisclosureResponse};
use veylith_wallet::{
    build_preferred_private_send_tx, build_shield_from_public_tx, build_transparent_send_tx,
    build_unshield_tx, create_disclosure, parse_vylt_motes, scan_outputs,
    verify_disclosure_via_node, NoteSyncState, RpcClient, ScannedNote, WalletStore,
};
use zeroize::{Zeroize, Zeroizing};

/// Single decrypted payment row displayed in the native desktop wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncNoteItem {
    pub leaf_index: usize,
    pub value_motes: u64,
    pub memo_text: String,
    pub spent: bool,
}

/// Verified balance & note snapshot returned after syncing an account locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSnapshot {
    pub account: String,
    pub balance_motes: u64,
    pub public_address: String,
    pub public_balance_motes: u64,
    pub public_nonce: u64,
    pub public_txs: Vec<TransparentTxRecord>,
    pub epoch: u64,
    pub next_round: u64,
    pub notes: Vec<SyncNoteItem>,
}

type AccountScannedCache = HashMap<String, (u64, usize, Vec<ScannedNote>)>;

/// Local controller backing the native `eframe` desktop UI and CLI tests.
pub struct WalletController {
    node_addr: String,
    client: RpcClient,
    tls_ca_path: Option<PathBuf>,
    wallet_path: PathBuf,
    passphrase: Option<Zeroizing<String>>,
    store: Option<WalletStore>,
    sync_state: Mutex<NoteSyncState>,
    scanned_cache: Mutex<AccountScannedCache>,
}

impl Drop for WalletController {
    fn drop(&mut self) {
        self.lock();
    }
}

impl WalletController {
    /// Creates a locked controller pointing at `node_addr` and `wallet_path`.
    pub fn new(node_addr: String, wallet_path: PathBuf) -> Self {
        Self::new_with_proxy(node_addr, wallet_path, None)
    }

    /// Creates a locked controller pointing at `node_addr` with an optional RFC 1928 SOCKS5/Tor proxy.
    pub fn new_with_proxy(
        node_addr: String,
        wallet_path: PathBuf,
        socks5_proxy: Option<String>,
    ) -> Self {
        Self {
            client: RpcClient::with_socks5_proxy(&node_addr, socks5_proxy),
            node_addr,
            tls_ca_path: None,
            wallet_path,
            passphrase: None,
            store: None,
            sync_state: Mutex::new(NoteSyncState::new()),
            scanned_cache: Mutex::new(HashMap::new()),
        }
    }

    fn clear_sync_cache(&self) {
        if let Ok(mut sync) = self.sync_state.lock() {
            sync.reset();
        }
        if let Ok(mut cache) = self.scanned_cache.lock() {
            cache.clear();
        }
    }

    /// Returns the number of contiguous outputs currently cached in the incremental sync state.
    pub fn synced_note_count(&self) -> usize {
        self.sync_state
            .lock()
            .map(|g| g.synced_leaves())
            .unwrap_or(0)
    }

    /// Returns the incremental sync reset generation counter.
    pub fn sync_generation(&self) -> u64 {
        self.sync_state.lock().map(|g| g.generation()).unwrap_or(0)
    }

    /// Returns true when the configured RPC target resolves to loopback.
    pub fn is_loopback_node(&self) -> bool {
        self.client.is_loopback()
    }

    /// Returns true when RPC transport is protected in transit (`https://`, `wss://`, or SOCKS5/Tor).
    pub fn is_transport_encrypted(&self) -> bool {
        self.client.is_transport_encrypted()
    }

    /// Returns the configured RFC 1928 SOCKS5/Tor proxy address if set.
    pub fn socks5_proxy(&self) -> Option<&str> {
        self.client.socks5_proxy()
    }

    /// Updates the optional SOCKS5/Tor proxy (`None` or empty clears).
    pub fn set_socks5_proxy(&mut self, proxy: Option<String>) {
        self.client.set_socks5_proxy(proxy);
    }

    /// Returns the configured CDN / domain-fronting target if set.
    pub fn front_domain(&self) -> Option<&str> {
        self.client.front_domain()
    }

    /// Updates the optional CDN / domain-fronting target (`None` or empty clears).
    pub fn set_front_domain(&mut self, front: Option<String>) {
        self.client.set_front_domain(front);
    }

    /// Returns the configured custom CA PEM file path if set.
    pub fn tls_ca_path(&self) -> Option<&Path> {
        self.tls_ca_path.as_deref()
    }

    /// Loads custom PEM CA trust anchors from `path` (`None` resets to WebPKI default roots).
    pub fn set_tls_ca_file(&mut self, path: Option<&Path>) -> Result<(), String> {
        self.client.set_custom_ca_file(path)?;
        self.tls_ca_path = path.map(Path::to_path_buf);
        Ok(())
    }

    /// Returns the configured upstream node RPC address.
    pub fn node_addr(&self) -> &str {
        &self.node_addr
    }

    /// Updates the target node RPC address, preserving proxy, fronting, and TLS CA settings.
    pub fn set_node_addr(&mut self, addr: String) {
        if self.node_addr != addr {
            self.clear_sync_cache();
        }
        self.client.set_addr(&addr);
        self.node_addr = addr;
    }

    /// Returns the encrypted keystore file path.
    pub fn wallet_path(&self) -> &Path {
        &self.wallet_path
    }

    /// Updates the active keystore file path (only allowed while locked).
    pub fn set_wallet_path(&mut self, path: PathBuf) -> Result<(), String> {
        if self.is_unlocked() {
            return Err(String::from(
                "lock current wallet before switching keystore file",
            ));
        }
        self.wallet_path = path;
        Ok(())
    }

    /// Returns true if `path` or its crash backup exists on disk.
    pub fn path_has_keystore(path: &Path) -> bool {
        path.exists() || PathBuf::from(format!("{}.bak", path.display())).exists()
    }

    /// Returns true if the active keystore or its crash backup already exists on disk.
    pub fn has_keystore_file(&self) -> bool {
        Self::path_has_keystore(&self.wallet_path)
    }

    /// Returns true when private keys are unlocked in memory.
    pub fn is_unlocked(&self) -> bool {
        self.store.is_some()
    }

    /// Locks the keystore, dropping decrypted key material and cached notes from memory.
    pub fn lock(&mut self) {
        if let Some(mut store) = self.store.take() {
            store.zeroize();
        }
        self.passphrase = None;
        self.clear_sync_cache();
    }

    /// Creates a brand-new encrypted keystore at `wallet_path` (refusing to clobber an existing file).
    pub fn create_new_keystore(
        &mut self,
        wallet_path: PathBuf,
        passphrase: &str,
        account_name: &str,
    ) -> Result<(), String> {
        if passphrase.is_empty() {
            return Err(String::from("passphrase cannot be empty"));
        }
        let acct = account_name.trim();
        if acct.is_empty() {
            return Err(String::from("account name cannot be empty"));
        }
        if Self::path_has_keystore(&wallet_path) {
            return Err(format!(
                "keystore '{}' already exists: choose a new filename or use Unlock Existing",
                wallet_path.display()
            ));
        }
        let mut fresh = WalletStore::default();
        fresh.create_wallet(&mut OsRng, acct)?;
        fresh.save_encrypted(&mut OsRng, &wallet_path, passphrase)?;
        self.wallet_path = wallet_path;
        self.passphrase = Some(Zeroizing::new(passphrase.to_owned()));
        self.store = Some(fresh);
        self.clear_sync_cache();
        Ok(())
    }

    /// Unlocks an existing encrypted keystore or creates a fresh encrypted one on first launch.
    pub fn unlock_or_create(
        &mut self,
        passphrase: &str,
        initial_account: Option<&str>,
    ) -> Result<(), String> {
        if passphrase.is_empty() {
            return Err(String::from("passphrase cannot be empty"));
        }
        let store = if self.has_keystore_file() {
            WalletStore::load_encrypted(&self.wallet_path, passphrase)?
        } else {
            let mut fresh = WalletStore::default();
            if let Some(name) = initial_account {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    fresh.create_wallet(&mut OsRng, trimmed)?;
                }
            }
            fresh.save_encrypted(&mut OsRng, &self.wallet_path, passphrase)?;
            fresh
        };
        self.passphrase = Some(Zeroizing::new(passphrase.to_owned()));
        self.store = Some(store);
        self.clear_sync_cache();
        Ok(())
    }

    /// Returns `(account_name, formatted_stealth_address)` pairs for all loaded accounts.
    pub fn accounts(&self) -> Vec<(String, String)> {
        self.store
            .as_ref()
            .map(|s| {
                s.wallets
                    .iter()
                    .map(|w| (w.name.clone(), w.formatted_address()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Creates a new stealth account in the unlocked keystore and saves atomically encrypted.
    pub fn create_account(&mut self, name: &str) -> Result<String, String> {
        let pass = self
            .passphrase
            .as_ref()
            .map(|p| p.as_str())
            .ok_or_else(|| String::from("wallet is locked"))?;
        let mut staged = self
            .store
            .as_ref()
            .cloned()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let addr = staged
            .create_wallet(&mut OsRng, name.trim())?
            .formatted_address();
        staged.save_encrypted(&mut OsRng, &self.wallet_path, pass)?;
        self.store = Some(staged);
        Ok(addr)
    }

    /// Incrementally fetches new note pages from the remote node, updates the local Merkle accumulator, and scans `account`.
    pub fn sync_account(&self, account: &str) -> Result<SyncSnapshot, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let entry = store.get_entry(account)?;
        let kp = entry.to_keypair()?;
        let public_address = entry.public_address()?;
        let scanned = {
            let mut sync = self
                .sync_state
                .lock()
                .map_err(|_| String::from("sync state lock poisoned"))?;
            sync.sync_from_client(&self.client)?;
            let generation = sync.generation();
            let total_leaves = sync.synced_leaves();
            let spent_set: HashSet<&str> =
                sync.spent_nullifiers().iter().map(String::as_str).collect();

            let mut cache = self
                .scanned_cache
                .lock()
                .map_err(|_| String::from("scanned note cache lock poisoned"))?;
            let (prev_len, mut notes) = match cache.get(account) {
                Some((g, len, cached)) if *g == generation && *len <= total_leaves => {
                    (*len, cached.clone())
                }
                _ => (0usize, Vec::new()),
            };
            if prev_len < total_leaves {
                let delta = scan_outputs(&kp, &sync.outputs()[prev_len..], sync.spent_nullifiers());
                notes.extend(delta);
            }
            for note in &mut notes {
                let nf_hex = encode_hex(&note.nullifier);
                note.spent = spent_set.contains(nf_hex.as_str());
            }
            cache.insert(
                account.to_owned(),
                (generation, total_leaves, notes.clone()),
            );
            notes
        };
        let balance_motes: u64 = scanned
            .iter()
            .filter(|n| !n.spent && n.asset_id == AssetId::NATIVE_VYLT)
            .fold(0u64, |acc, n| acc.saturating_add(n.value_motes));
        let pub_acct = self.client.fetch_transparent_account(&public_address)?;
        let health = self.client.fetch_health().ok();
        let items = scanned
            .into_iter()
            .filter(|n| n.asset_id == AssetId::NATIVE_VYLT)
            .map(|mut n| SyncNoteItem {
                leaf_index: n.leaf_index,
                value_motes: n.value_motes,
                memo_text: std::mem::take(&mut n.memo_text),
                spent: n.spent,
            })
            .collect();
        Ok(SyncSnapshot {
            account: account.to_owned(),
            balance_motes,
            public_address,
            public_balance_motes: pub_acct.balance_motes,
            public_nonce: pub_acct.nonce,
            public_txs: pub_acct.recent_txs,
            epoch: health.as_ref().map(|h| h.epoch).unwrap_or(1),
            next_round: health.as_ref().map(|h| h.next_round).unwrap_or(0),
            notes: items,
        })
    }

    /// Requests test VYLT from the node's rate-limited faucet for `account`.
    pub fn request_faucet(
        &self,
        account: &str,
        amount_vylt: u64,
    ) -> Result<SubmitTxResponse, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let addr = store.get_entry(account)?.formatted_address();
        self.client.request_faucet(&addr, amount_vylt)
    }

    /// Builds, proves, and signs a private `VeyTx::Shielded` spend for exact `amount_motes`, then submits it.
    pub fn send_private_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let sender = store.get_keypair(from)?;
        let recipient = store.resolve_address(to.trim())?;
        let fee_motes = self.client.recommended_fee_motes()?;
        let tx = build_preferred_private_send_tx(
            &mut OsRng,
            &self.client,
            &sender,
            &recipient,
            amount_motes,
            fee_motes,
            memo,
        )?;
        self.client.submit_tx(&tx)
    }

    /// Parses decimal VYLT text (`amount_raw`) and submits a private transfer (preferring `VeyTx::RingShielded`).
    pub fn send_private_decimal(
        &self,
        from: &str,
        to: &str,
        amount_raw: &str,
        memo: &str,
    ) -> Result<(u64, SubmitTxResponse), String> {
        let motes = parse_vylt_motes(amount_raw)?;
        let resp = self.send_private_motes(from, to, motes, memo)?;
        Ok((motes, resp))
    }

    /// Builds, proves, and signs a private transfer (preferring `VeyTx::RingShielded`) for whole `amount_vylt`.
    pub fn send_private(
        &self,
        from: &str,
        to: &str,
        amount_vylt: u64,
        memo: &str,
    ) -> Result<SubmitTxResponse, String> {
        let motes = amount_vylt
            .checked_mul(MOTES_PER_VYLT)
            .ok_or_else(|| String::from("amount overflow"))?;
        self.send_private_motes(from, to, motes, memo)
    }

    /// Returns the derived `VYLTP...` public/exchange address for `account`.
    pub fn public_address(&self, account: &str) -> Result<String, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        store.get_entry(account)?.public_address()
    }

    /// Unshields private notes owned by `from` into a `VYLTP...` destination (or local account alias).
    pub fn unshield_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo_tag: Option<u64>,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let sender = store.get_keypair(from)?;
        let to_pk = store.resolve_transparent_pubkey(to.trim())?;
        let fee_motes = self.client.recommended_fee_motes()?;
        let tx = build_unshield_tx(
            &mut OsRng,
            &self.client,
            &sender,
            to_pk,
            amount_motes,
            memo_tag,
            fee_motes,
        )?;
        self.client.submit_tx(&tx)
    }

    /// Parses decimal VYLT text and unshields into a public `VYLTP...` destination.
    pub fn unshield_decimal(
        &self,
        from: &str,
        to: &str,
        amount_raw: &str,
        memo_tag: Option<u64>,
    ) -> Result<(u64, SubmitTxResponse), String> {
        let motes = parse_vylt_motes(amount_raw)?;
        let resp = self.unshield_motes(from, to, motes, memo_tag)?;
        Ok((motes, resp))
    }

    /// Sends public-lane VYLT from `from`'s `VYLTP...` account to another `VYLTP...` address or alias.
    pub fn send_public_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo_tag: Option<u64>,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let sender = store.get_entry(from)?.transparent_keypair()?;
        let to_pk = store.resolve_transparent_pubkey(to.trim())?;
        let fee_motes = self.client.recommended_fee_motes()?;
        let tx = build_transparent_send_tx(
            &mut OsRng,
            &self.client,
            &sender,
            to_pk,
            amount_motes,
            memo_tag,
            fee_motes,
        )?;
        self.client.submit_tx(&tx)
    }

    /// Parses decimal VYLT text and submits a public-lane transfer.
    pub fn send_public_decimal(
        &self,
        from: &str,
        to: &str,
        amount_raw: &str,
        memo_tag: Option<u64>,
    ) -> Result<(u64, SubmitTxResponse), String> {
        let motes = parse_vylt_motes(amount_raw)?;
        let resp = self.send_public_motes(from, to, motes, memo_tag)?;
        Ok((motes, resp))
    }

    /// Shields VYLT from `from`'s public account into `to`'s private stealth address (or self).
    pub fn shield_public_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let sender = store.get_entry(from)?.transparent_keypair()?;
        let target = if to.trim().is_empty() {
            from
        } else {
            to.trim()
        };
        let recipient = store.resolve_address(target)?;
        let fee_motes = self.client.recommended_fee_motes()?;
        let tx = build_shield_from_public_tx(
            &mut OsRng,
            &self.client,
            &sender,
            &recipient,
            amount_motes,
            fee_motes,
            memo,
        )?;
        self.client.submit_tx(&tx)
    }

    /// Parses decimal VYLT text and shields from `from`'s public balance into the shielded pool.
    pub fn shield_public_decimal(
        &self,
        from: &str,
        to: &str,
        amount_raw: &str,
        memo: &str,
    ) -> Result<(u64, SubmitTxResponse), String> {
        let motes = parse_vylt_motes(amount_raw)?;
        let resp = self.shield_public_motes(from, to, motes, memo)?;
        Ok((motes, resp))
    }

    /// Generates a scoped payment disclosure proof locally for `account`'s note at `leaf_index`.
    pub fn create_disclosure(
        &self,
        account: &str,
        leaf_index: usize,
        auditor: &str,
    ) -> Result<PaymentDisclosureProof, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let kp = store.get_keypair(account)?;
        create_disclosure(&mut OsRng, &self.client, &kp, leaf_index, auditor)
    }

    /// Verifies a scoped payment disclosure proof against public chain state on the node.
    pub fn verify_disclosure(
        &self,
        leaf_index: usize,
        auditor: &str,
        proof: &PaymentDisclosureProof,
    ) -> Result<VerifyDisclosureResponse, String> {
        verify_disclosure_via_node(&self.client, leaf_index, auditor, proof)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::{Arc, RwLock};

    use super::*;
    use veylith_node::{spawn_http_server, NodeConfig, NodeEngine, NodeMode, DEFAULT_FEE_MOTES};

    #[test]
    fn wallet_controller_e2e_encrypted_faucet_decimal_send_new_keystore_and_disclosure() {
        let node_engine = Arc::new(RwLock::new(
            NodeEngine::new_with_config(
                NodeConfig {
                    seed: 20261125,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    max_faucet_vylt: 100,
                    validator_slots: None,
                    ..NodeConfig::default()
                },
                None,
            )
            .expect("boot testnet node"),
        ));
        let (node_addr, _nh) = spawn_http_server("127.0.0.1:0", node_engine).expect("bind node");

        let dir = std::env::temp_dir().join(format!("veylith_native_ctrl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wallet_path = dir.join("wallet.enc.json");

        let mut ctrl = WalletController::new(node_addr.to_string(), wallet_path.clone());
        assert!(!ctrl.has_keystore_file());
        assert!(!ctrl.is_unlocked());

        // Create encrypted keystore via explicit registration API; refuse overwriting same path.
        ctrl.create_new_keystore(wallet_path.clone(), "native-passphrase-1", "alice")
            .expect("register keystore");
        assert!(ctrl.is_unlocked());
        assert!(WalletStore::is_encrypted_file(&wallet_path));
        assert!(
            ctrl.create_new_keystore(wallet_path.clone(), "other-pass", "bob")
                .is_err(),
            "must refuse clobbering existing keystore"
        );

        // Register a second separate keystore file safely.
        let second_path = dir.join("wallet-2.enc.json");
        ctrl.lock();
        ctrl.create_new_keystore(second_path.clone(), "second-pass", "charlie")
            .expect("register second keystore");
        assert_eq!(ctrl.accounts().len(), 1);
        assert_eq!(ctrl.accounts()[0].0, "charlie");

        // Switch back to first keystore, test wrong password rejection & re-unlock.
        ctrl.lock();
        ctrl.set_wallet_path(wallet_path.clone()).unwrap();
        assert!(ctrl.unlock_or_create("wrong-passphrase", None).is_err());
        ctrl.unlock_or_create("native-passphrase-1", None)
            .expect("unlock with valid passphrase");

        // Add "bob" account inside first keystore, claim faucet to "alice", and send decimal 12.345 VYLT!
        ctrl.create_account("bob").expect("create bob");
        assert_eq!(ctrl.accounts().len(), 2);

        ctrl.request_faucet("alice", 100).expect("faucet claim");
        let gen_before = ctrl.sync_generation();
        let (sent_motes, _) = ctrl
            .send_private_decimal("alice", "bob", "12.345", "decimal-send-test")
            .expect("decimal private send");
        assert_eq!(sent_motes, 12_345_000_000);

        let alice_sync = ctrl.sync_account("alice").expect("sync alice");
        let synced_mid = ctrl.synced_note_count();
        assert!(synced_mid >= 3);
        let bob_sync = ctrl.sync_account("bob").expect("sync bob");
        assert_eq!(ctrl.sync_generation(), gen_before);
        assert_eq!(
            alice_sync.balance_motes,
            100 * MOTES_PER_VYLT - sent_motes - DEFAULT_FEE_MOTES
        );
        assert_eq!(bob_sync.balance_motes, 12_345_000_000);

        // Generate scoped payment disclosure for Bob and verify via testnet node.
        let bob_leaf = bob_sync.notes[0].leaf_index;
        let proof = ctrl
            .create_disclosure("bob", bob_leaf, "native-audit")
            .expect("create disclosure");
        let ver = ctrl
            .verify_disclosure(bob_leaf, "native-audit", &proof)
            .expect("verify disclosure");
        assert!(ver.verified);
        assert_eq!(ver.amount_motes, 12_345_000_000);
        let bob_stealth = ctrl
            .accounts()
            .into_iter()
            .find(|(n, _)| n == "bob")
            .map(|(_, a)| a)
            .expect("bob account present");
        assert_eq!(ver.recipient_address, bob_stealth);
        assert_eq!(ver.recipient_view_pk.len(), 64);
        assert_eq!(ver.recipient_spend_pk.len(), 64);

        // Dual-lane exchange workflow: alice unshields 30 VYLT -> bob public -> bob shields 10 VYLT -> bob private.
        let alice_stealth = ctrl
            .accounts()
            .into_iter()
            .find(|(n, _)| n == "alice")
            .map(|(_, a)| a)
            .expect("alice account present");
        assert!(alice_stealth.starts_with("VYLTZ"));
        assert_eq!(alice_stealth.len(), 117);
        let bob_pub = ctrl.public_address("bob").expect("bob public address");
        assert!(bob_pub.starts_with("VYLTP"));
        assert_eq!(bob_pub.len(), 66);
        ctrl.unshield_decimal("alice", &bob_pub, "30", Some(5150))
            .expect("alice unshield to bob");
        ctrl.send_public_decimal("bob", "alice", "12.5", Some(77))
            .expect("bob public send to alice");
        ctrl.shield_public_decimal("bob", "bob", "10", "back-to-stealth")
            .expect("bob shield public back to private");

        let bob_after = ctrl.sync_account("bob").expect("sync bob dual-lane");
        assert_eq!(ctrl.sync_generation(), gen_before);
        assert!(ctrl.synced_note_count() > synced_mid);
        assert_eq!(
            bob_after.balance_motes,
            12_345_000_000 + 10 * MOTES_PER_VYLT
        );
        assert_eq!(
            bob_after.public_balance_motes,
            30 * MOTES_PER_VYLT - 12_500_000_000 - 10 * MOTES_PER_VYLT - 2 * DEFAULT_FEE_MOTES
        );
        assert_eq!(bob_after.public_nonce, 2);

        ctrl.lock();
        assert_eq!(ctrl.synced_note_count(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
