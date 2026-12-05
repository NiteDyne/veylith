//! Native desktop wallet application for Veylith.

mod theme;
mod views;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use eframe::egui::{self, RichText};
use veylith_crypto::PaymentDisclosureProof;
use veylith_desktop::{SyncNoteItem, SyncSnapshot, WalletController};
use veylith_node::{TransparentTxRecord, DEFAULT_FEE_MOTES};
use veylith_wallet::format_vylt;
use zeroize::Zeroize;

use crate::theme::{apply_theme, friendly_error, install_clean_fonts, Palette, ThemeMode};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveTab {
    Home,
    Send,
    Receipts,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BalanceLane {
    Private,
    Public,
}

#[derive(Clone)]
pub(crate) struct PendingTransferConfirm {
    pub(crate) from_account: String,
    pub(crate) from_lane: BalanceLane,
    pub(crate) to_lane: BalanceLane,
    pub(crate) resolved_address: String,
    pub(crate) amount_motes: u64,
    pub(crate) fee_motes: u64,
    pub(crate) pq_only_mode: bool,
    pub(crate) memo: String,
    pub(crate) memo_tag: Option<u64>,
    pub(crate) warnings: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct PendingShortAddrConfirm {
    pub(crate) account: String,
    pub(crate) short_address: String,
    pub(crate) fee_motes: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WelcomeMode {
    UnlockExisting,
    CreateNew,
}

pub(crate) enum WorkerEvent {
    Unlocked(Result<Option<SyncSnapshot>, String>),
    CreatedAccount(Result<(String, Option<SyncSnapshot>), String>),
    Synced(Result<SyncSnapshot, String>),
    FaucetDone(Result<(u64, SyncSnapshot), String>),
    PreviewReady(Result<PendingTransferConfirm, String>),
    ShortAddrRegistered(Result<(String, SyncSnapshot), String>),
    SendDone(Result<(u64, String, SyncSnapshot), String>),
    ProofCreated(Result<(usize, String, PaymentDisclosureProof), String>),
    ProofVerified(Result<(bool, usize, u64, String), String>),
}

struct DesktopCliConfig {
    node: String,
    wallet: PathBuf,
    socks5: Option<String>,
    front_domain: Option<String>,
    tls_ca: Option<PathBuf>,
    show_help: bool,
}

fn print_usage() {
    println!(
        "Veylith Desktop Wallet\n\
         \n\
         USAGE:\n\
         \tcargo run -p veylith-desktop -- [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--node <url|host:port> Server address (default: 127.0.0.1:8787)\n\
         \t--wallet <path>        Wallet file path (default: veylith-wallet.enc.json)\n\
         \t--socks5 <host:port>   Optional Tor/proxy address\n\
         \t--front-domain <host>  Optional relay domain\n\
         \t--tls-ca <path>        Optional custom security certificate file\n\
         \t-h, --help             Print this help message"
    );
}

fn parse_args() -> Result<DesktopCliConfig, String> {
    let mut cfg = DesktopCliConfig {
        node: String::from("127.0.0.1:8787"),
        wallet: PathBuf::from("veylith-wallet.enc.json"),
        socks5: std::env::var("VEYLITH_SOCKS5_PROXY")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        front_domain: std::env::var("VEYLITH_FRONT_DOMAIN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        tls_ca: std::env::var("VEYLITH_TLS_CA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from),
        show_help: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.show_help = true;
                return Ok(cfg);
            }
            "--node" => {
                cfg.node = args
                    .next()
                    .ok_or_else(|| String::from("--node requires a value"))?;
            }
            "--wallet" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--wallet requires a path"))?;
                cfg.wallet = PathBuf::from(raw);
            }
            "--socks5" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--socks5 requires a value"))?;
                cfg.socks5 = Some(raw);
            }
            "--front-domain" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--front-domain requires a value"))?;
                cfg.front_domain = Some(raw);
            }
            "--tls-ca" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("--tls-ca requires a path"))?;
                cfg.tls_ca = Some(PathBuf::from(raw));
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    Ok(cfg)
}

fn suggest_next_wallet_path(base: &Path) -> String {
    if !WalletController::path_has_keystore(base) {
        return base.display().to_string();
    }
    let parent = base.parent();
    let stem = base
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wallet.enc.json");
    let prefix = stem.strip_suffix(".enc.json").unwrap_or(stem);
    for idx in 2..100u32 {
        let candidate_name = format!("{prefix}-{idx}.enc.json");
        let candidate = match parent {
            Some(p) if !p.as_os_str().is_empty() => p.join(candidate_name),
            _ => PathBuf::from(candidate_name),
        };
        if !WalletController::path_has_keystore(&candidate) {
            return candidate.display().to_string();
        }
    }
    base.display().to_string()
}

pub(crate) struct VeylithApp {
    pub(crate) ctrl: Arc<Mutex<WalletController>>,
    pub(crate) theme: ThemeMode,
    pub(crate) tab: ActiveTab,
    pub(crate) welcome_mode: WelcomeMode,
    pub(crate) show_network_options: bool,
    pub(crate) busy: bool,
    pub(crate) pending_rx: Option<Receiver<WorkerEvent>>,
    pub(crate) status_msg: String,
    pub(crate) status_is_err: bool,

    pub(crate) node_input: String,
    pub(crate) socks5_input: String,
    pub(crate) front_domain_input: String,
    pub(crate) tls_ca_input: String,
    pub(crate) unlock_wallet_path_input: String,
    pub(crate) new_wallet_path_input: String,
    pub(crate) password_input: String,
    pub(crate) confirm_password_input: String,
    pub(crate) initial_account_input: String,
    pub(crate) unlocked: bool,
    pub(crate) accounts: Vec<(String, String)>,
    pub(crate) active_account: Option<String>,
    pub(crate) show_register_account: bool,
    pub(crate) new_account_input: String,

    pub(crate) pq_only_mode: bool,
    pub(crate) pq_short_private_address: String,
    pub(crate) pq_short_address_registered: bool,
    pub(crate) base_fee_motes: u64,
    pub(crate) private_address: String,
    pub(crate) full_private_address: String,
    pub(crate) show_full_private_address: bool,
    pub(crate) balance_motes: u64,
    pub(crate) public_address: String,
    pub(crate) public_balance_motes: u64,
    pub(crate) public_nonce: u64,
    pub(crate) public_txs: Vec<TransparentTxRecord>,
    pub(crate) next_round: u64,
    pub(crate) notes: Vec<SyncNoteItem>,

    pub(crate) send_from_lane: BalanceLane,
    pub(crate) send_to_lane: BalanceLane,
    pub(crate) send_to_input: String,
    pub(crate) send_amount_input: String,
    pub(crate) send_memo_input: String,
    pub(crate) send_memo_tag_input: String,
    pub(crate) pending_confirm: Option<PendingTransferConfirm>,
    pub(crate) pending_short_confirm: Option<PendingShortAddrConfirm>,
    pub(crate) confirm_spend_pass: String,

    pub(crate) selected_receipt_leaf: Option<usize>,
    pub(crate) shared_with_input: String,
    pub(crate) receipt_text: String,
    pub(crate) last_receipt: Option<(usize, String, PaymentDisclosureProof)>,
}

impl VeylithApp {
    fn new(cc: &eframe::CreationContext<'_>, ctrl: WalletController) -> Self {
        install_clean_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, ThemeMode::Dark);
        let node_input = ctrl.node_addr().to_owned();
        let socks5_input = ctrl.socks5_proxy().unwrap_or("").to_owned();
        let front_domain_input = ctrl.front_domain().unwrap_or("").to_owned();
        let tls_ca_input = ctrl
            .tls_ca_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let has_wallet = ctrl.has_keystore_file();
        let unlock_wallet_path_input = ctrl.wallet_path().display().to_string();
        let new_wallet_path_input = suggest_next_wallet_path(ctrl.wallet_path());
        let welcome_mode = if has_wallet {
            WelcomeMode::UnlockExisting
        } else {
            WelcomeMode::CreateNew
        };
        Self {
            ctrl: Arc::new(Mutex::new(ctrl)),
            theme: ThemeMode::Dark,
            tab: ActiveTab::Home,
            welcome_mode,
            show_network_options: false,
            busy: false,
            pending_rx: None,
            status_msg: String::new(),
            status_is_err: false,
            node_input,
            socks5_input,
            front_domain_input,
            tls_ca_input,
            unlock_wallet_path_input,
            new_wallet_path_input,
            password_input: String::new(),
            confirm_password_input: String::new(),
            initial_account_input: String::from("Main"),
            unlocked: false,
            accounts: Vec::new(),
            active_account: None,
            show_register_account: false,
            new_account_input: String::new(),
            pq_only_mode: true,
            pq_short_private_address: String::new(),
            pq_short_address_registered: false,
            base_fee_motes: DEFAULT_FEE_MOTES,
            private_address: String::new(),
            full_private_address: String::new(),
            show_full_private_address: false,
            balance_motes: 0,
            public_address: String::new(),
            public_balance_motes: 0,
            public_nonce: 0,
            public_txs: Vec::new(),
            next_round: 0,
            notes: Vec::new(),
            send_from_lane: BalanceLane::Private,
            send_to_lane: BalanceLane::Private,
            send_to_input: String::new(),
            send_amount_input: String::from("10"),
            send_memo_input: String::new(),
            send_memo_tag_input: String::new(),
            pending_confirm: None,
            pending_short_confirm: None,
            confirm_spend_pass: String::new(),
            selected_receipt_leaf: None,
            shared_with_input: String::from("Support Desk"),
            receipt_text: String::new(),
            last_receipt: None,
        }
    }

    pub(crate) fn set_status(&mut self, msg: impl Into<String>, is_err: bool) {
        self.status_msg = msg.into();
        self.status_is_err = is_err;
    }

    pub(crate) fn clear_pending_confirm(&mut self) {
        self.pending_confirm = None;
        self.pending_short_confirm = None;
        self.confirm_spend_pass.zeroize();
    }

    fn clear_synced_account_view(&mut self) {
        self.notes.clear();
        self.private_address.clear();
        self.full_private_address.clear();
        self.show_full_private_address = false;
        self.pq_short_private_address.clear();
        self.pq_short_address_registered = false;
        self.balance_motes = 0;
        self.public_address.clear();
        self.public_balance_motes = 0;
        self.public_nonce = 0;
        self.public_txs.clear();
        self.clear_pending_confirm();
    }

    fn refresh_controller_metadata(&mut self) {
        if let Ok(guard) = self.ctrl.lock() {
            self.unlocked = guard.is_unlocked();
            self.accounts = guard.accounts_for_mode(self.pq_only_mode);
            self.unlock_wallet_path_input = guard.wallet_path().display().to_string();
            if self.active_account.is_none()
                || !self
                    .accounts
                    .iter()
                    .any(|(n, _)| Some(n) == self.active_account.as_ref())
            {
                self.active_account = self.accounts.first().map(|(n, _)| n.clone());
            }
        }
    }

    fn apply_snapshot(&mut self, snap: SyncSnapshot) {
        self.clear_pending_confirm();
        let account_changed = self.active_account.as_deref() != Some(snap.account.as_str());
        self.active_account = Some(snap.account);
        if account_changed {
            self.show_full_private_address = false;
        }
        self.pq_only_mode = snap.pq_only_mode;
        self.pq_short_private_address = snap.pq_short_private_address;
        self.pq_short_address_registered = snap.pq_short_address_registered;
        self.base_fee_motes = snap.base_fee_motes;
        self.private_address = snap.private_address;
        self.full_private_address = snap.full_private_address;
        self.balance_motes = snap.balance_motes;
        self.public_address = snap.public_address;
        self.public_balance_motes = snap.public_balance_motes;
        self.public_nonce = snap.public_nonce;
        self.public_txs = snap.public_txs;
        self.next_round = snap.next_round;
        self.notes = snap.notes;
        if self.selected_receipt_leaf.is_none() {
            self.selected_receipt_leaf = self.notes.first().map(|n| n.leaf_index);
        }
        self.refresh_controller_metadata();
    }

    pub(crate) fn spawn_task<F>(&mut self, ctx: &egui::Context, status: &str, work: F)
    where
        F: FnOnce(Arc<Mutex<WalletController>>) -> WorkerEvent + Send + 'static,
    {
        if self.busy {
            return;
        }
        self.busy = true;
        self.set_status(status, false);
        let (tx, rx) = mpsc::channel();
        self.pending_rx = Some(rx);
        let ctrl = Arc::clone(&self.ctrl);
        let repaint_ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("veylith-desktop-worker"))
            .spawn(move || {
                let ev = work(ctrl);
                let _ = tx.send(ev);
                repaint_ctx.request_repaint();
            });
        if let Err(err) = spawned {
            self.busy = false;
            self.pending_rx = None;
            self.set_status(format!("Failed starting background task: {err}"), true);
        }
    }

    fn poll_worker(&mut self) {
        let Some(rx) = self.pending_rx.take() else {
            return;
        };
        match rx.try_recv() {
            Ok(ev) => {
                self.busy = false;
                self.refresh_controller_metadata();
                match ev {
                    WorkerEvent::Unlocked(Ok(snap_opt)) => {
                        self.password_input.zeroize();
                        self.confirm_password_input.zeroize();
                        if let Some(snap) = snap_opt {
                            self.apply_snapshot(snap);
                            self.set_status("", false);
                        } else if self.accounts.is_empty() {
                            self.show_register_account = true;
                            self.set_status("Wallet opened. Add your first account below.", false);
                        } else {
                            self.clear_synced_account_view();
                            self.set_status(
                                "Wallet opened offline. Click Refresh once connected.",
                                false,
                            );
                        }
                    }
                    WorkerEvent::Unlocked(Err(e)) => {
                        self.password_input.zeroize();
                        self.confirm_password_input.zeroize();
                        self.set_status(friendly_error(e), true);
                    }
                    WorkerEvent::CreatedAccount(Ok((name, snap_opt))) => {
                        self.new_account_input.clear();
                        self.show_register_account = false;
                        self.active_account = Some(name.clone());
                        if let Some(snap) = snap_opt {
                            self.apply_snapshot(snap);
                            self.set_status(format!("Created account '{name}'."), false);
                        } else {
                            self.clear_synced_account_view();
                            self.set_status(format!("Saved account '{name}' locally."), false);
                        }
                    }
                    WorkerEvent::CreatedAccount(Err(e)) => self.set_status(friendly_error(e), true),
                    WorkerEvent::Synced(Ok(snap)) => {
                        self.apply_snapshot(snap);
                        self.set_status("Balance updated.", false);
                    }
                    WorkerEvent::Synced(Err(e)) => self.set_status(friendly_error(e), true),
                    WorkerEvent::FaucetDone(Ok((amt, snap))) => {
                        self.apply_snapshot(snap);
                        self.set_status(
                            format!("Added {amt} free test VYLT to your balance."),
                            false,
                        );
                    }
                    WorkerEvent::FaucetDone(Err(e)) => self.set_status(friendly_error(e), true),
                    WorkerEvent::PreviewReady(Ok(confirm)) => {
                        self.confirm_spend_pass.zeroize();
                        self.pending_confirm = Some(confirm);
                        self.set_status("", false);
                    }
                    WorkerEvent::PreviewReady(Err(e)) => self.set_status(friendly_error(e), true),
                    WorkerEvent::ShortAddrRegistered(Ok((short_addr, snap))) => {
                        let confirmed = snap.pq_short_address_registered;
                        self.clear_pending_confirm();
                        self.show_full_private_address = false;
                        self.apply_snapshot(snap);
                        if confirmed {
                            self.set_status(
                                format!("Registered 66-char private address {short_addr}."),
                                false,
                            );
                        } else {
                            self.set_status(
                                format!(
                                    "Submitted 66-char registration {short_addr}; click Refresh once finalized."
                                ),
                                false,
                            );
                        }
                    }
                    WorkerEvent::ShortAddrRegistered(Err(e)) => {
                        self.confirm_spend_pass.zeroize();
                        if !self.unlocked {
                            self.clear_synced_account_view();
                        }
                        self.set_status(friendly_error(e), true);
                    }
                    WorkerEvent::SendDone(Ok((sent_motes, _txid, snap))) => {
                        self.send_memo_input.clear();
                        self.send_memo_tag_input.clear();
                        self.pending_confirm = None;
                        self.confirm_spend_pass.zeroize();
                        self.apply_snapshot(snap);
                        self.tab = ActiveTab::Home;
                        self.set_status(
                            format!("Sent {} successfully.", format_vylt(sent_motes)),
                            false,
                        );
                    }
                    WorkerEvent::SendDone(Err(e)) => {
                        self.confirm_spend_pass.zeroize();
                        if !self.unlocked {
                            self.clear_synced_account_view();
                        }
                        self.set_status(friendly_error(e), true);
                    }
                    WorkerEvent::ProofCreated(Ok((leaf, auditor, proof))) => {
                        self.receipt_text =
                            serde_json::to_string_pretty(&proof).unwrap_or_default();
                        self.last_receipt = Some((leaf, auditor, proof));
                        self.set_status("Receipt created and ready to share.", false);
                    }
                    WorkerEvent::ProofCreated(Err(e)) => self.set_status(friendly_error(e), true),
                    WorkerEvent::ProofVerified(Ok((valid, _leaf, motes, recipient_address))) => {
                        if valid {
                            self.set_status(
                                format!(
                                    "Verified receipt for {} ({recipient_address}).",
                                    format_vylt(motes)
                                ),
                                false,
                            );
                        } else {
                            self.set_status("This receipt is not valid.", true);
                        }
                    }
                    WorkerEvent::ProofVerified(Err(e)) => self.set_status(friendly_error(e), true),
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.pending_rx = Some(rx);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.busy = false;
                self.password_input.zeroize();
                self.confirm_password_input.zeroize();
                self.clear_pending_confirm();
                self.set_status("Action interrupted. Please try again.", true);
            }
        }
    }

    pub(crate) fn trigger_sync(&mut self, ctx: &egui::Context, acct: String) {
        self.spawn_task(ctx, "Updating balance...", move |ctrl| {
            let res = ctrl
                .lock()
                .map_err(|_| String::from("Wallet is busy, please try again."))
                .and_then(|c| c.sync_account(&acct));
            WorkerEvent::Synced(res)
        });
    }

    pub(crate) fn trigger_create_account(&mut self, ctx: &egui::Context) {
        let new_name = self.new_account_input.trim().to_owned();
        if new_name.is_empty() {
            self.set_status("Enter a name for the new account.", true);
            return;
        }
        self.spawn_task(ctx, "Adding account...", move |ctrl| {
            let res = ctrl
                .lock()
                .map_err(|_| String::from("Wallet is busy, please try again."))
                .and_then(|mut c| {
                    c.create_account(&new_name)?;
                    let snap_opt = c.sync_account(&new_name).ok();
                    Ok((new_name, snap_opt))
                });
            WorkerEvent::CreatedAccount(res)
        });
    }
}

impl Drop for VeylithApp {
    fn drop(&mut self) {
        self.password_input.zeroize();
        self.confirm_password_input.zeroize();
        self.confirm_spend_pass.zeroize();
    }
}

impl eframe::App for VeylithApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        let pal = Palette::for_theme(self.theme);

        egui::TopBottomPanel::top("header_bar")
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(egui::Margin::symmetric(20, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Veylith").size(19.0).strong());
                    if self.unlocked {
                        ui.add_space(12.0);
                        let prev_tab = self.tab;
                        ui.selectable_value(&mut self.tab, ActiveTab::Home, "Home");
                        ui.selectable_value(&mut self.tab, ActiveTab::Send, "Send");
                        ui.selectable_value(&mut self.tab, ActiveTab::Receipts, "Receipts");
                        if prev_tab != self.tab {
                            self.clear_pending_confirm();
                        }
                        ui.add_space(12.0);
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("Lock").small())
                            .clicked()
                        {
                            if let Ok(mut guard) = self.ctrl.lock() {
                                guard.lock();
                                self.new_wallet_path_input =
                                    suggest_next_wallet_path(guard.wallet_path());
                            }
                            self.password_input.zeroize();
                            self.confirm_password_input.zeroize();
                            self.clear_synced_account_view();
                            self.receipt_text.clear();
                            self.last_receipt = None;
                            self.welcome_mode = WelcomeMode::UnlockExisting;
                            self.show_network_options = false;
                            self.refresh_controller_metadata();
                            self.set_status("Wallet locked.", false);
                        }
                    }
                    let theme_lbl = if self.theme == ThemeMode::Dark {
                        "Light Theme"
                    } else {
                        "Dark Theme"
                    };
                    if ui.small_button(theme_lbl).clicked() {
                        self.theme = if self.theme == ThemeMode::Dark {
                            ThemeMode::Light
                        } else {
                            ThemeMode::Dark
                        };
                        apply_theme(ctx, self.theme);
                    }
                });

                if !self.status_msg.is_empty() {
                    ui.add_space(6.0);
                    let status_color = if self.status_is_err {
                        pal.danger
                    } else {
                        pal.muted
                    };
                    ui.label(
                        RichText::new(&self.status_msg)
                            .size(12.5)
                            .color(status_color),
                    );
                }
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(pal.bg)
                    .inner_margin(egui::Margin::symmetric(20, 12)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if !self.unlocked {
                            self.render_unlock(ui, ctx, &pal);
                        } else {
                            match self.tab {
                                ActiveTab::Home => self.render_wallet_tab(ui, ctx, &pal),
                                ActiveTab::Send => self.render_send_tab(ui, ctx, &pal),
                                ActiveTab::Receipts => self.render_receipts_tab(ui, ctx, &pal),
                            }
                        }
                    });
            });
    }
}

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n");
            print_usage();
            return ExitCode::from(2);
        }
    };
    if cfg.show_help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut ctrl = WalletController::new_with_proxy(cfg.node, cfg.wallet, cfg.socks5);
    ctrl.set_front_domain(cfg.front_domain);
    if let Some(ca_path) = cfg.tls_ca.as_deref() {
        if let Err(err) = ctrl.set_tls_ca_file(Some(ca_path)) {
            eprintln!("error loading --tls-ca '{}': {err}", ca_path.display());
            return ExitCode::from(2);
        }
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([880.0, 680.0])
            .with_min_inner_size([520.0, 460.0]),
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "Veylith",
        options,
        Box::new(move |cc| Ok(Box::new(VeylithApp::new(cc, ctrl)))),
    ) {
        eprintln!("failed starting desktop wallet window: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
