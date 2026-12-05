//! Native desktop wallet controller for Veylith.
//!
//! Manages encrypted local keystores (`WalletStore`), verifies incremental Merkle accumulators
//! (`NoteSyncState`), constructs shielded transactions and scoped payment disclosures
//! locally, and communicates with remote nodes exclusively via JSON-RPC (`RpcClient`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand_core::OsRng;
use veylith_crypto::{
    encode_hex, format_pq_shielded_address, format_stealth_address, format_transparent_address,
    hash32, AssetId, PaymentDisclosureProof,
};
use veylith_ledger::MOTES_PER_VYLT;
use veylith_node::{
    SubmitTxResponse, TransparentTxRecord, VerifyDisclosureResponse, DEFAULT_FEE_MOTES,
};
use veylith_wallet::{
    build_pq_shield_tx, build_pq_shielded_tx, build_pq_transparent_tx, build_pq_unshield_tx,
    build_preferred_private_send_tx, build_register_pq_address_tx, build_shield_from_public_tx,
    build_transparent_send_tx, build_unshield_tx, create_disclosure, format_vylt, parse_vylt_motes,
    scan_outputs, scan_pq_notes, verify_disclosure_via_node, NoteSyncState, RpcClient, ScannedNote,
    WalletStore,
};
use zeroize::{Zeroize, Zeroizing};

/// Maximum consecutive failed spend-authorization attempts before the wallet auto-locks.
pub const MAX_SPEND_AUTH_FAILURES: u8 = 5;

/// Spend authorization factor checked before signing and broadcasting transfers.
/// Extensible to hardware/2FA factors (TOTP, FIDO2/WebAuthn) without altering UI flow.
pub enum SpendAuth {
    Passphrase(Zeroizing<String>),
}

/// Transfer lane route pinned at user confirmation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferRoute {
    PrivateToPrivate,
    PrivateToPublic,
    PublicToPublic,
    PublicToPrivate,
}

/// Immutable transfer summary approved by the user in the confirmation modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedTransferRequest {
    pub from_account: String,
    pub route: TransferRoute,
    pub resolved_address: String,
    pub amount_motes: u64,
    pub confirmed_fee_motes: u64,
    pub pq_only_mode: bool,
    pub memo: String,
    pub memo_tag: Option<u64>,
}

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
    pub pq_only_mode: bool,
    pub base_fee_motes: u64,
    pub private_address: String,
    pub full_private_address: String,
    pub pq_short_private_address: String,
    pub pq_short_address_registered: bool,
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
    failed_spend_auth_attempts: u8,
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
            failed_spend_auth_attempts: 0,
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
        self.failed_spend_auth_attempts = 0;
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
        self.failed_spend_auth_attempts = 0;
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
        self.failed_spend_auth_attempts = 0;
        self.store = Some(store);
        self.clear_sync_cache();
        Ok(())
    }

    /// Returns `(account_name, formatted_stealth_address)` pairs for all loaded accounts.
    pub fn accounts(&self) -> Vec<(String, String)> {
        self.accounts_for_mode(false)
    }

    /// Returns `(account_name, private_receive_address)` pairs matching `pq_only` (`VYLTPQ:` vs legacy `VYLTZ`).
    pub fn accounts_for_mode(&self, pq_only: bool) -> Vec<(String, String)> {
        self.store
            .as_ref()
            .map(|s| {
                s.wallets
                    .iter()
                    .map(|w| {
                        let addr = if pq_only {
                            w.pq_private_address().unwrap_or_default()
                        } else {
                            w.formatted_address()
                        };
                        (w.name.clone(), addr)
                    })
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

    /// Verifies the caller-supplied spend authorization factor in constant time before signing.
    /// Automatically locks the wallet after `MAX_SPEND_AUTH_FAILURES` consecutive mismatches.
    pub fn verify_spend_auth(&mut self, auth: &SpendAuth) -> Result<(), String> {
        let Some(expected) = self.passphrase.as_ref() else {
            return Err(String::from("wallet is locked"));
        };
        match auth {
            SpendAuth::Passphrase(candidate) => {
                if candidate.is_empty() {
                    return Err(String::from("enter your wallet passphrase to confirm"));
                }
                let h_exp = hash32(b"veylith.desktop.spend_auth.v1", &[expected.as_bytes()]);
                let h_got = hash32(b"veylith.desktop.spend_auth.v1", &[candidate.as_bytes()]);
                let diff = h_exp
                    .iter()
                    .zip(h_got.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b));
                if std::hint::black_box(diff) != 0 {
                    self.failed_spend_auth_attempts =
                        self.failed_spend_auth_attempts.saturating_add(1);
                    if self.failed_spend_auth_attempts >= MAX_SPEND_AUTH_FAILURES {
                        self.lock();
                        return Err(String::from(
                            "too many failed passphrase attempts; wallet locked",
                        ));
                    }
                    return Err(String::from("invalid wallet passphrase"));
                }
                self.failed_spend_auth_attempts = 0;
                Ok(())
            }
        }
    }

    /// Resolves and validates a transfer destination for display in the confirmation dialog before signing.
    pub fn resolve_preview_target(
        &self,
        from: &str,
        to_raw: &str,
        dest_is_public: bool,
        pq_only: bool,
    ) -> Result<String, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let trimmed = to_raw.trim();
        let target = if trimmed.is_empty() && !dest_is_public {
            from
        } else if trimmed.is_empty() {
            return Err(String::from("enter a destination address or account name"));
        } else {
            trimmed
        };
        if dest_is_public {
            let pk = if pq_only {
                store.resolve_pq_transparent_pubkey(target)?
            } else {
                store.resolve_transparent_pubkey(target)?
            };
            Ok(format_transparent_address(&pk))
        } else if pq_only {
            if let Ok(entry) = store.get_entry(target) {
                if let Ok(short_id) = entry.pq_short_private_address_id() {
                    if self
                        .client
                        .is_pq_address_registered(&short_id)
                        .unwrap_or(false)
                    {
                        return Ok(format_pq_shielded_address(&short_id));
                    }
                }
                entry.pq_private_address()
            } else {
                let _ = store.resolve_pq_private_target_with_client(&self.client, target)?;
                Ok(target.to_owned())
            }
        } else {
            let addr = store.resolve_address(target)?;
            Ok(format_stealth_address(&addr))
        }
    }

    fn fetch_tx_mode_and_fee(&self) -> Result<(bool, u64), String> {
        let state = self.client.fetch_state()?;
        Ok((
            state.pq_only_mode,
            state.base_fee_motes.max(DEFAULT_FEE_MOTES),
        ))
    }

    /// Incrementally fetches new note pages from the remote node, updates the local accumulator, and scans `account`.
    pub fn sync_account(&self, account: &str) -> Result<SyncSnapshot, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let entry = store.get_entry(account)?;
        let node_state = self.client.fetch_state()?;
        let pq_only_mode = node_state.pq_only_mode;
        let base_fee_motes = node_state.base_fee_motes.max(DEFAULT_FEE_MOTES);
        let public_address = if pq_only_mode {
            entry.pq_public_address()?
        } else {
            entry.public_address()?
        };
        let (
            private_address,
            full_private_address,
            pq_short_private_address,
            pq_short_address_registered,
        ) = if pq_only_mode {
            let short_id = entry.pq_short_private_address_id()?;
            let short_addr = format_pq_shielded_address(&short_id);
            let full_priv = entry.pq_private_address()?;
            let registered = self.client.is_pq_address_registered(&short_id)?;
            let display_priv = if registered {
                short_addr.clone()
            } else {
                full_priv.clone()
            };
            (display_priv, full_priv, short_addr, registered)
        } else {
            let addr = entry.formatted_address();
            (addr.clone(), addr, String::new(), false)
        };
        let (balance_motes, items) = if pq_only_mode {
            let pq_notes = self.client.fetch_pq_notes()?;
            let scanned = scan_pq_notes(entry, &pq_notes)?;
            let bal = scanned
                .iter()
                .filter(|n| !n.spent)
                .fold(0u64, |acc, n| acc.saturating_add(n.value_motes));
            let rows = scanned
                .into_iter()
                .map(|n| SyncNoteItem {
                    leaf_index: n.leaf_index,
                    value_motes: n.value_motes,
                    memo_text: n.memo_text,
                    spent: n.spent,
                })
                .collect();
            (bal, rows)
        } else {
            let kp = entry.to_keypair()?;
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
                    let delta =
                        scan_outputs(&kp, &sync.outputs()[prev_len..], sync.spent_nullifiers());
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
            let bal: u64 = scanned
                .iter()
                .filter(|n| !n.spent && n.asset_id == AssetId::NATIVE_VYLT)
                .fold(0u64, |acc, n| acc.saturating_add(n.value_motes));
            let rows = scanned
                .into_iter()
                .filter(|n| n.asset_id == AssetId::NATIVE_VYLT)
                .map(|mut n| SyncNoteItem {
                    leaf_index: n.leaf_index,
                    value_motes: n.value_motes,
                    memo_text: std::mem::take(&mut n.memo_text),
                    spent: n.spent,
                })
                .collect();
            (bal, rows)
        };
        let pub_acct = self.client.fetch_transparent_account(&public_address)?;
        Ok(SyncSnapshot {
            account: account.to_owned(),
            pq_only_mode,
            base_fee_motes,
            private_address,
            full_private_address,
            pq_short_private_address,
            pq_short_address_registered,
            balance_motes,
            public_address,
            public_balance_motes: pub_acct.balance_motes,
            public_nonce: pub_acct.nonce,
            public_txs: pub_acct.recent_txs,
            epoch: node_state.epoch,
            next_round: node_state.next_round,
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
        let entry = store.get_entry(account)?;
        let (pq_only, _) = self.fetch_tx_mode_and_fee()?;
        let addr = if pq_only {
            entry.pq_public_address()?
        } else {
            entry.formatted_address()
        };
        self.client.request_faucet(&addr, amount_vylt)
    }

    /// Registers `account`'s 1,248-byte PQ receive bundle on-chain after verifying `auth` and
    /// ensuring the live registration fee does not exceed `confirmed_fee_motes`.
    pub fn register_short_pq_address(
        &mut self,
        auth: &SpendAuth,
        account: &str,
        confirmed_fee_motes: u64,
    ) -> Result<(String, SubmitTxResponse), String> {
        self.verify_spend_auth(auth)?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let entry = store.get_entry(account)?;
        let (pq_only, live_base_fee) = self.fetch_tx_mode_and_fee()?;
        if !pq_only {
            return Err(String::from(
                "66-char PQ private address registration is only used on PQ-only nodes",
            ));
        }
        let live_reg_fee = live_base_fee.max(veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES);
        if live_reg_fee > confirmed_fee_motes {
            return Err(format!(
                "node registration fee increased from {} to {} since confirmation; refresh and re-confirm",
                format_vylt(confirmed_fee_motes),
                format_vylt(live_reg_fee)
            ));
        }
        let tx = build_register_pq_address_tx(&mut OsRng, &self.client, entry, live_reg_fee)?;
        let resp = self.client.submit_tx(&tx)?;
        let short_addr = entry.pq_short_private_address()?;
        Ok((short_addr, resp))
    }

    /// Polls `/api/pq_keys` until `account`'s 66-char PQ address is finalized on-chain or `timeout` elapses.
    pub fn wait_for_pq_address_registered(
        &self,
        account: &str,
        timeout: std::time::Duration,
    ) -> Result<bool, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let entry = store.get_entry(account)?;
        let short_id = entry.pq_short_private_address_id()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.client.is_pq_address_registered(&short_id)? {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    /// Polls the account balance until a multi-operator faucet transaction finalizes or `timeout` elapses.
    pub fn wait_for_faucet_credit(
        &self,
        account: &str,
        before_pub: u64,
        timeout: std::time::Duration,
    ) {
        let Ok(store) = self.store.as_ref().ok_or(()) else {
            return;
        };
        let Ok(entry) = store.get_entry(account) else {
            return;
        };
        let Ok(node_state) = self.client.fetch_state() else {
            return;
        };
        if !node_state.pq_only_mode {
            return;
        }
        let Ok(pub_addr) = entry.pq_public_address() else {
            return;
        };
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if let Ok(acct) = self.client.fetch_transparent_account(&pub_addr) {
                if acct.balance_motes > before_pub {
                    return;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
    }

    /// Executes an already-confirmed transfer after verifying `auth` and ensuring neither node
    /// PQ mode nor base fee exceeded what the user approved in the confirmation modal.
    pub fn execute_confirmed_transfer(
        &mut self,
        auth: &SpendAuth,
        req: &ConfirmedTransferRequest,
    ) -> Result<SubmitTxResponse, String> {
        self.verify_spend_auth(auth)?;
        let (live_pq_only, live_fee) = self.fetch_tx_mode_and_fee()?;
        if live_pq_only != req.pq_only_mode {
            return Err(String::from(
                "node PQ mode changed since confirmation; refresh and re-confirm",
            ));
        }
        if live_fee > req.confirmed_fee_motes {
            return Err(format!(
                "node fee increased from {} to {} since confirmation; refresh and re-confirm",
                format_vylt(req.confirmed_fee_motes),
                format_vylt(live_fee)
            ));
        }
        match req.route {
            TransferRoute::PrivateToPrivate => self.send_private_with_fee(
                &req.from_account,
                &req.resolved_address,
                req.amount_motes,
                &req.memo,
                live_fee,
                live_pq_only,
            ),
            TransferRoute::PrivateToPublic => self.unshield_with_fee(
                &req.from_account,
                &req.resolved_address,
                req.amount_motes,
                req.memo_tag,
                live_fee,
                live_pq_only,
            ),
            TransferRoute::PublicToPublic => self.send_public_with_fee(
                &req.from_account,
                &req.resolved_address,
                req.amount_motes,
                req.memo_tag,
                live_fee,
                live_pq_only,
            ),
            TransferRoute::PublicToPrivate => self.shield_public_with_fee(
                &req.from_account,
                &req.resolved_address,
                req.amount_motes,
                &req.memo,
                live_fee,
                live_pq_only,
            ),
        }
    }

    /// Builds, proves, and signs a private spend for exact `amount_motes`, then submits it.
    pub fn send_private_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
    ) -> Result<SubmitTxResponse, String> {
        let (pq_only, fee_motes) = self.fetch_tx_mode_and_fee()?;
        self.send_private_with_fee(from, to, amount_motes, memo, fee_motes, pq_only)
    }

    fn send_private_with_fee(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
        fee_motes: u64,
        pq_only: bool,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let tx = if pq_only {
            let sender_entry = store.get_entry(from)?;
            let (owner_pk, kem_pk) =
                store.resolve_pq_private_target_with_client(&self.client, to.trim())?;
            build_pq_shielded_tx(
                &mut OsRng,
                &self.client,
                sender_entry,
                owner_pk,
                &kem_pk,
                amount_motes,
                fee_motes,
                memo,
            )?
        } else {
            let sender = store.get_keypair(from)?;
            let recipient = store.resolve_address(to.trim())?;
            build_preferred_private_send_tx(
                &mut OsRng,
                &self.client,
                &sender,
                &recipient,
                amount_motes,
                fee_motes,
                memo,
            )?
        };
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

    /// Returns the derived `VYLTP...` public address for `account` (PQ suite v2 on PQ-only nodes).
    pub fn public_address(&self, account: &str) -> Result<String, String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let entry = store.get_entry(account)?;
        let (pq_only, _) = self.fetch_tx_mode_and_fee()?;
        if pq_only {
            entry.pq_public_address()
        } else {
            entry.public_address()
        }
    }

    /// Unshields private notes owned by `from` into a `VYLTP...` destination (or local account alias).
    pub fn unshield_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo_tag: Option<u64>,
    ) -> Result<SubmitTxResponse, String> {
        let (pq_only, fee_motes) = self.fetch_tx_mode_and_fee()?;
        self.unshield_with_fee(from, to, amount_motes, memo_tag, fee_motes, pq_only)
    }

    fn unshield_with_fee(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo_tag: Option<u64>,
        fee_motes: u64,
        pq_only: bool,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let tx = if pq_only {
            let sender_entry = store.get_entry(from)?;
            let to_pk = store.resolve_pq_transparent_pubkey(to.trim())?;
            build_pq_unshield_tx(
                &mut OsRng,
                &self.client,
                sender_entry,
                to_pk,
                amount_motes,
                fee_motes,
                memo_tag,
            )?
        } else {
            let sender = store.get_keypair(from)?;
            let to_pk = store.resolve_transparent_pubkey(to.trim())?;
            build_unshield_tx(
                &mut OsRng,
                &self.client,
                &sender,
                to_pk,
                amount_motes,
                memo_tag,
                fee_motes,
            )?
        };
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
        let (pq_only, fee_motes) = self.fetch_tx_mode_and_fee()?;
        self.send_public_with_fee(from, to, amount_motes, memo_tag, fee_motes, pq_only)
    }

    fn send_public_with_fee(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo_tag: Option<u64>,
        fee_motes: u64,
        pq_only: bool,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let tx = if pq_only {
            let sender = store.get_entry(from)?.pq_signing_keypair()?;
            let to_pk = store.resolve_pq_transparent_pubkey(to.trim())?;
            build_pq_transparent_tx(
                &mut OsRng,
                &self.client,
                &sender,
                to_pk,
                amount_motes,
                fee_motes,
                memo_tag,
            )?
        } else {
            let sender = store.get_entry(from)?.transparent_keypair()?;
            let to_pk = store.resolve_transparent_pubkey(to.trim())?;
            build_transparent_send_tx(
                &mut OsRng,
                &self.client,
                &sender,
                to_pk,
                amount_motes,
                memo_tag,
                fee_motes,
            )?
        };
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

    /// Shields VYLT from `from`'s public account into `to`'s private address (or self).
    pub fn shield_public_motes(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
    ) -> Result<SubmitTxResponse, String> {
        let (pq_only, fee_motes) = self.fetch_tx_mode_and_fee()?;
        self.shield_public_with_fee(from, to, amount_motes, memo, fee_motes, pq_only)
    }

    fn shield_public_with_fee(
        &self,
        from: &str,
        to: &str,
        amount_motes: u64,
        memo: &str,
        fee_motes: u64,
        pq_only: bool,
    ) -> Result<SubmitTxResponse, String> {
        if amount_motes == 0 {
            return Err(String::from("amount must be greater than zero"));
        }
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| String::from("wallet is locked"))?;
        let target = if to.trim().is_empty() {
            from
        } else {
            to.trim()
        };
        let tx = if pq_only {
            let sender = store.get_entry(from)?.pq_signing_keypair()?;
            let (owner_pk, kem_pk) =
                store.resolve_pq_private_target_with_client(&self.client, target)?;
            build_pq_shield_tx(
                &mut OsRng,
                &self.client,
                &sender,
                owner_pk,
                &kem_pk,
                amount_motes,
                fee_motes,
                memo,
            )?
        } else {
            let sender = store.get_entry(from)?.transparent_keypair()?;
            let recipient = store.resolve_address(target)?;
            build_shield_from_public_tx(
                &mut OsRng,
                &self.client,
                &sender,
                &recipient,
                amount_motes,
                fee_motes,
                memo,
            )?
        };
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
        let (pq_only, _) = self.fetch_tx_mode_and_fee()?;
        if pq_only {
            return Err(String::from(
                "classical DLEQ payment disclosures do not apply to VeyNote v2 PQ notes",
            ));
        }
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

    #[test]
    fn wallet_controller_pq_only_e2e_faucet_shield_send_unshield_and_spend_auth() {
        use veylith_crypto::{DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey};

        let mut rng = DeterministicRng::from_seed(91_001);
        let classical: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let pq_vals: Vec<MlDsa65Keypair> =
            (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
        let pq_faucet = MlDsa65Keypair::generate(&mut rng);
        let pq_faucet_pk = pq_faucet.account_id();

        let node_engine = Arc::new(RwLock::new(
            NodeEngine::new_with_store_and_faucet_pq_full(
                NodeConfig {
                    seed: 91_001,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    max_faucet_vylt: 100,
                    validator_slots: None,
                    epoch_rounds: Some(64),
                },
                None,
                classical,
                pq_vals,
                None,
                Some(pq_faucet),
                Some(pq_faucet_pk),
                true,
            )
            .expect("boot PQ-only node"),
        ));
        let (node_addr, _nh) = spawn_http_server("127.0.0.1:0", node_engine).expect("bind node");

        let dir =
            std::env::temp_dir().join(format!("veylith_native_pq_ctrl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let wallet_path = dir.join("wallet-pq.enc.json");

        let mut ctrl = WalletController::new(node_addr.to_string(), wallet_path.clone());
        ctrl.create_new_keystore(wallet_path, "pq-spend-pass-42", "alice")
            .expect("create keystore");
        ctrl.create_account("bob").expect("create bob");

        // Spend authorization rejects empty and wrong passphrases, accepts exact passphrase.
        assert!(ctrl
            .verify_spend_auth(&SpendAuth::Passphrase(Zeroizing::new(String::new())))
            .is_err());
        assert!(ctrl
            .verify_spend_auth(&SpendAuth::Passphrase(Zeroizing::new(String::from(
                "wrong-pass"
            ))))
            .is_err());
        ctrl.verify_spend_auth(&SpendAuth::Passphrase(Zeroizing::new(String::from(
            "pq-spend-pass-42",
        ))))
        .expect("exact passphrase authorizes spend");

        // Faucet funds Alice's PQ public balance, sync reflects pq_only_mode and live base fee.
        ctrl.request_faucet("alice", 50).expect("PQ faucet claim");
        let a0 = ctrl.sync_account("alice").expect("sync alice");
        assert!(a0.pq_only_mode);
        assert!(a0.base_fee_motes >= DEFAULT_FEE_MOTES);
        assert!(a0.private_address.starts_with("VYLTPQ:"));
        assert!(a0.public_address.starts_with("VYLTP"));
        assert_eq!(a0.public_balance_motes, 50 * MOTES_PER_VYLT);

        // Preview resolver returns exact destination address before signing.
        let bob_pub_preview = ctrl
            .resolve_preview_target("alice", "bob", true, true)
            .expect("resolve bob pq public");
        assert!(bob_pub_preview.starts_with("VYLTP"));
        let bob_priv_preview = ctrl
            .resolve_preview_target("alice", "bob", false, true)
            .expect("resolve bob pq private");
        assert!(bob_priv_preview.starts_with("VYLTPQ:"));

        // Shield 20 VYLT from Alice PQ public -> Alice VeyNote v2 STARK private balance.
        ctrl.shield_public_decimal("alice", "alice", "20", "pq-shield")
            .expect("PQ shield");
        let a1 = ctrl.sync_account("alice").expect("sync alice after shield");
        assert_eq!(a1.balance_motes, 20 * MOTES_PER_VYLT);

        // Send 7.5 VYLT privately (VeyNote v2 STARK) Alice -> Bob.
        ctrl.send_private_decimal("alice", "bob", "7.5", "pq-priv-send")
            .expect("PQ private send");
        let b1 = ctrl.sync_account("bob").expect("sync bob");
        assert_eq!(b1.balance_motes, 7_500_000_000);

        // Unshield 2 VYLT from Bob private -> Alice PQ public, then send 1 VYLT PQ public Alice -> Bob.
        ctrl.unshield_decimal("bob", &a0.public_address, "2", Some(909))
            .expect("PQ unshield");
        ctrl.send_public_decimal("alice", "bob", "1", Some(101))
            .expect("PQ public send");
        let b2 = ctrl.sync_account("bob").expect("sync bob final");
        assert_eq!(b2.public_balance_motes, MOTES_PER_VYLT);

        ctrl.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass10_confirmed_transfer_fee_bound_pq_disclosure_block_and_auth_lockout() {
        use veylith_crypto::{DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey};

        let mut rng = DeterministicRng::from_seed(10_301);
        let validators: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let pq_validators: Vec<MlDsa65Keypair> =
            (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
        let pq_faucet = MlDsa65Keypair::generate(&mut rng);
        let node_engine = Arc::new(RwLock::new(
            NodeEngine::new_with_store_and_faucet_pq_full(
                NodeConfig {
                    seed: 10_302,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    epoch_rounds: Some(16),
                    ..NodeConfig::default()
                },
                None,
                validators,
                pq_validators,
                None,
                Some(pq_faucet.clone()),
                Some(pq_faucet.account_id()),
                true,
            )
            .expect("boot pq node"),
        ));
        let (addr, _handle) =
            spawn_http_server("127.0.0.1:0", Arc::clone(&node_engine)).expect("bind http");

        let dir =
            std::env::temp_dir().join(format!("veylith-desktop-pass10-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("pass10.enc.json");

        let mut ctrl = WalletController::new(addr.to_string(), wallet_path);
        ctrl.create_new_keystore(dir.join("pass10.enc.json"), "correct-horse-99", "alice")
            .expect("create keystore");
        ctrl.create_account("bob").expect("create bob");
        ctrl.request_faucet("alice", 50).expect("faucet alice");
        let snap = ctrl.sync_account("alice").expect("sync alice");
        let bob_pub = ctrl
            .resolve_preview_target("alice", "bob", true, true)
            .expect("resolve bob pub");

        // 1. Offline/mode-aware account listing never leaks classical VYLTZ in PQ-only mode.
        let pq_accounts = ctrl.accounts_for_mode(true);
        assert!(pq_accounts.iter().all(|(_, a)| a.starts_with("VYLTPQ:")));

        // 2. Classical DLEQ create_disclosure is blocked under pq_only_mode.
        let err_disc = ctrl
            .create_disclosure("alice", 0, "auditor")
            .expect_err("classical disclosure must be blocked in pq_only_mode");
        assert!(err_disc.contains("VeyNote v2"), "got: {err_disc}");

        // 3. Confirmed transfer aborts if node PQ mode flips or live fee exceeds confirmed fee.
        let good_auth = SpendAuth::Passphrase(Zeroizing::new(String::from("correct-horse-99")));
        let wrong_mode_req = ConfirmedTransferRequest {
            from_account: String::from("alice"),
            route: TransferRoute::PublicToPublic,
            resolved_address: bob_pub.clone(),
            amount_motes: MOTES_PER_VYLT,
            confirmed_fee_motes: snap.base_fee_motes,
            pq_only_mode: false,
            memo: String::new(),
            memo_tag: None,
        };
        let err_mode = ctrl
            .execute_confirmed_transfer(&good_auth, &wrong_mode_req)
            .expect_err("PQ mode mismatch must abort before signing");
        assert!(err_mode.contains("PQ mode changed"), "got: {err_mode}");

        // Inflate node base fee after confirmation -> execute_confirmed_transfer must abort!
        node_engine
            .write()
            .unwrap()
            .ledger
            .fee_market
            .base_fee_motes = snap.base_fee_motes + 100_000;
        let fee_spike_req = ConfirmedTransferRequest {
            from_account: String::from("alice"),
            route: TransferRoute::PublicToPublic,
            resolved_address: bob_pub.clone(),
            amount_motes: MOTES_PER_VYLT,
            confirmed_fee_motes: snap.base_fee_motes,
            pq_only_mode: true,
            memo: String::new(),
            memo_tag: Some(77),
        };
        let err_fee = ctrl
            .execute_confirmed_transfer(&good_auth, &fee_spike_req)
            .expect_err("fee spike above confirmed fee must abort before signing");
        assert!(err_fee.contains("node fee increased"), "got: {err_fee}");

        // Restore fee and confirm transfer succeeds with pinned fee & resolved address.
        node_engine
            .write()
            .unwrap()
            .ledger
            .fee_market
            .base_fee_motes = snap.base_fee_motes;
        ctrl.execute_confirmed_transfer(&good_auth, &fee_spike_req)
            .expect("confirmed transfer succeeds when fee and mode match");

        // 4. Five consecutive failed spend-auth attempts auto-lock the wallet.
        let bad_auth = SpendAuth::Passphrase(Zeroizing::new(String::from("wrong-pass")));
        for i in 1..MAX_SPEND_AUTH_FAILURES {
            assert!(ctrl.verify_spend_auth(&bad_auth).is_err());
            assert!(
                ctrl.is_unlocked(),
                "wallet should stay unlocked after {i} failures"
            );
        }
        let err_lock = ctrl
            .verify_spend_auth(&bad_auth)
            .expect_err("5th failure must lock wallet");
        assert!(err_lock.contains("wallet locked"), "got: {err_lock}");
        assert!(!ctrl.is_unlocked(), "wallet must be auto-locked");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_controller_registers_66_char_pq_private_address_and_sends_to_it() {
        use veylith_crypto::{DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey};

        let mut rng = DeterministicRng::from_seed(11_005);
        let validators: Vec<TrapdoorValidatorKey> = (0..4)
            .map(|_| TrapdoorValidatorKey::generate(&mut rng))
            .collect();
        let pq_validators: Vec<MlDsa65Keypair> =
            (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
        let pq_faucet = MlDsa65Keypair::generate(&mut rng);
        let node_engine = Arc::new(RwLock::new(
            NodeEngine::new_with_store_and_faucet_pq_full(
                NodeConfig {
                    seed: 11_006,
                    mode: NodeMode::Testnet,
                    enable_faucet: true,
                    faucet_cooldown_secs: 0,
                    epoch_rounds: Some(16),
                    ..NodeConfig::default()
                },
                None,
                validators,
                pq_validators,
                None,
                Some(pq_faucet.clone()),
                Some(pq_faucet.account_id()),
                true,
            )
            .expect("boot pq node"),
        ));
        let (addr, _handle) =
            spawn_http_server("127.0.0.1:0", Arc::clone(&node_engine)).expect("bind http");

        let dir =
            std::env::temp_dir().join(format!("veylith-desktop-short-pq-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("short-pq.enc.json");

        let mut ctrl = WalletController::new(addr.to_string(), wallet_path.clone());
        ctrl.create_new_keystore(wallet_path, "short-addr-pass-7", "alice")
            .expect("create keystore");
        ctrl.create_account("bob").expect("create bob");
        ctrl.request_faucet("alice", 50).expect("faucet alice");
        ctrl.request_faucet("bob", 10).expect("faucet bob");

        // Before registration: Bob's sync shows offline VYLTPQ: bundle and registered=false.
        let b0 = ctrl.sync_account("bob").expect("sync bob 0");
        assert!(!b0.pq_short_address_registered);
        assert!(b0.private_address.starts_with("VYLTPQ:"));
        assert_eq!(b0.pq_short_private_address.len(), 66);

        // Registration requires SpendAuth and rejects uncapped fee spikes above confirmed fee.
        let bad_auth = SpendAuth::Passphrase(Zeroizing::new(String::from("wrong-pass")));
        let reg_fee = b0
            .base_fee_motes
            .max(veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES);
        assert!(ctrl
            .register_short_pq_address(&bad_auth, "bob", reg_fee)
            .is_err());

        let auth = SpendAuth::Passphrase(Zeroizing::new(String::from("short-addr-pass-7")));
        node_engine
            .write()
            .unwrap()
            .ledger
            .fee_market
            .base_fee_motes = reg_fee + 50_000_000;
        let spike_err = ctrl
            .register_short_pq_address(&auth, "bob", reg_fee)
            .expect_err("fee spike above confirmed registration fee must abort");
        assert!(
            spike_err.contains("registration fee increased"),
            "got: {spike_err}"
        );
        node_engine
            .write()
            .unwrap()
            .ledger
            .fee_market
            .base_fee_motes = b0.base_fee_motes;

        // Register Bob's 66-char VYLTZ address on-chain with valid SpendAuth and confirmed fee.
        let (bob_short, _) = ctrl
            .register_short_pq_address(&auth, "bob", reg_fee)
            .expect("register bob short pq address");
        assert_eq!(bob_short.len(), 66);
        assert!(bob_short.starts_with("VYLTZ"));

        // After registration: Bob's sync surfaces his 66-char VYLTZ private address while preserving full_private_address.
        assert!(ctrl
            .wait_for_pq_address_registered("bob", std::time::Duration::from_secs(2))
            .expect("wait registered"));
        let b1 = ctrl.sync_account("bob").expect("sync bob 1");
        assert!(b1.pq_short_address_registered);
        assert_eq!(b1.private_address, bob_short);
        assert!(b1.full_private_address.starts_with("VYLTPQ:"));

        // Alice previews and sends privately directly to Bob's 66-char VYLTZ address via ConfirmedTransferRequest.
        let preview = ctrl
            .resolve_preview_target("alice", &bob_short, false, true)
            .expect("preview 66-char VYLTZ");
        assert_eq!(preview, bob_short);
        let a0 = ctrl.sync_account("alice").expect("sync alice");
        let req = ConfirmedTransferRequest {
            from_account: String::from("alice"),
            route: TransferRoute::PublicToPrivate,
            resolved_address: preview,
            amount_motes: 12 * MOTES_PER_VYLT,
            confirmed_fee_motes: a0.base_fee_motes,
            pq_only_mode: true,
            memo: String::from("short-vyltz-desktop"),
            memo_tag: None,
        };
        ctrl.execute_confirmed_transfer(&auth, &req)
            .expect("confirmed shield to 66-char VYLTZ");

        let b2 = ctrl.sync_account("bob").expect("sync bob 2");
        assert_eq!(b2.balance_motes, 12 * MOTES_PER_VYLT);

        ctrl.lock();
        let _ = fs::remove_dir_all(&dir);
    }
}
