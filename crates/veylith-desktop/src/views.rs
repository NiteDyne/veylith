//! Screen rendering and user interaction handlers for the Veylith desktop wallet GUI.

use std::path::PathBuf;

use eframe::egui::{self, FontFamily, RichText};
use veylith_crypto::{parse_stealth_address, parse_transparent_address};
use veylith_desktop::{ConfirmedTransferRequest, SpendAuth, TransferRoute, WalletController};
use veylith_wallet::{
    format_vylt, parse_vylt_motes, turnstile_privacy_warnings, RpcClient, TurnstileFlow,
};
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{card_frame, nested_frame, primary_button, Palette};
use crate::{
    ActiveTab, BalanceLane, PendingShortAddrConfirm, PendingTransferConfirm, VeylithApp,
    WelcomeMode, WorkerEvent,
};

fn detect_address_lane(raw: &str) -> Option<BalanceLane> {
    let up = raw.trim().to_ascii_uppercase();
    if up.starts_with("VYLTPQ:") || up.starts_with("VYLTZ") || up.starts_with("VYTZ") {
        Some(BalanceLane::Private)
    } else if up.starts_with("VYLTP") || up.starts_with("VYTTP") || up.starts_with("VYLT_T") {
        Some(BalanceLane::Public)
    } else {
        None
    }
}

fn format_address_display(addr: &str) -> String {
    if addr.len() <= 128 || !addr.is_ascii() {
        return addr.to_owned();
    }
    let head = &addr[..28];
    let tail = &addr[addr.len() - 16..];
    format!("{head}...{tail} (offline PQ key, {} chars)", addr.len())
}

fn route_label(from: BalanceLane, to: BalanceLane) -> &'static str {
    match (from, to) {
        (BalanceLane::Private, BalanceLane::Private) => "Private -> Private",
        (BalanceLane::Private, BalanceLane::Public) => "Private -> Public (Unshield)",
        (BalanceLane::Public, BalanceLane::Public) => "Public -> Public",
        (BalanceLane::Public, BalanceLane::Private) => "Public -> Private (Shield)",
    }
}

struct AddressBoxSpec<'a> {
    heading: &'a str,
    button_label: &'a str,
    address: &'a str,
    copied_status: &'a str,
}

impl VeylithApp {
    fn configure_controller_transport(
        ctrl: &mut WalletController,
        node: String,
        socks5: String,
        front: String,
        ca_path: String,
    ) -> Result<(), String> {
        ctrl.set_node_addr(node);
        ctrl.set_socks5_proxy((!socks5.is_empty()).then_some(socks5));
        ctrl.set_front_domain((!front.is_empty()).then_some(front));
        ctrl.set_tls_ca_file(
            (!ca_path.is_empty())
                .then(|| PathBuf::from(&ca_path))
                .as_deref(),
        )
    }

    pub(crate) fn render_centered_column(
        &mut self,
        ui: &mut egui::Ui,
        max_w: f32,
        content: impl FnOnce(&mut Self, &mut egui::Ui),
    ) {
        let avail = ui.available_width();
        let width = (avail - 8.0).clamp(260.0, max_w);
        let pad = ((avail - width) * 0.5).max(0.0);
        ui.horizontal(|ui| {
            ui.add_space(pad);
            ui.vertical(|ui| {
                ui.set_width(width);
                content(self, ui);
            });
        });
    }

    pub(crate) fn render_unlock(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        ui.add_space(16.0);
        self.render_centered_column(ui, 430.0, |this, ui| {
            card_frame(pal).show(ui, |ui| {
                let prev_welcome_mode = this.welcome_mode;
                ui.horizontal(|ui| {
                    let is_unlock = this.welcome_mode == WelcomeMode::UnlockExisting;
                    if ui
                        .selectable_label(is_unlock, RichText::new("Unlock").size(13.5).strong())
                        .clicked()
                    {
                        this.welcome_mode = WelcomeMode::UnlockExisting;
                    }
                    ui.add_space(6.0);
                    if ui
                        .selectable_label(
                            !is_unlock,
                            RichText::new("Create Wallet").size(13.5).strong(),
                        )
                        .clicked()
                    {
                        this.welcome_mode = WelcomeMode::CreateNew;
                    }
                });
                if this.welcome_mode != prev_welcome_mode {
                    this.password_input.zeroize();
                    this.confirm_password_input.zeroize();
                    this.set_status("", false);
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);

                let heading = match this.welcome_mode {
                    WelcomeMode::UnlockExisting => "Welcome back",
                    WelcomeMode::CreateNew => "Create a wallet",
                };
                ui.label(RichText::new(heading).size(20.0).strong().color(pal.text));
                ui.add_space(10.0);

                match this.welcome_mode {
                    WelcomeMode::UnlockExisting => this.render_unlock_existing_form(ui, ctx, pal),
                    WelcomeMode::CreateNew => this.render_create_wallet_form(ui, ctx, pal),
                }

                ui.add_space(12.0);
                let toggle_label = if this.show_network_options {
                    "Hide network & file options"
                } else {
                    "Network & file options"
                };
                if ui
                    .button(RichText::new(toggle_label).size(12.5).color(pal.muted))
                    .clicked()
                {
                    this.show_network_options = !this.show_network_options;
                }
                if this.show_network_options {
                    this.render_network_and_file_options(ui, pal);
                }
            });
        });
        ui.add_space(16.0);
    }

    fn render_unlock_existing_form(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        ui.label(RichText::new("Password").size(12.5).color(pal.muted));
        let enter_pressed = ui
            .add(
                egui::TextEdit::singleline(&mut self.password_input)
                    .password(true)
                    .hint_text("Enter your wallet password")
                    .desired_width(f32::INFINITY),
            )
            .lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(10.0);
        let clicked = primary_button(ui, pal, !self.busy, "Unlock Wallet", true);

        if (clicked || enter_pressed) && !self.busy {
            if self.password_input.is_empty() {
                self.set_status("Enter your wallet password.", true);
                return;
            }
            let path_str = self.unlock_wallet_path_input.trim().to_owned();
            if path_str.is_empty() {
                self.set_status("Choose a wallet file in options below.", true);
                return;
            }
            let path = PathBuf::from(path_str);
            if !WalletController::path_has_keystore(&path) {
                self.set_status(
                    "No wallet file found there. Switch to Create Wallet to make one.",
                    true,
                );
                return;
            }
            let pass = Zeroizing::new(std::mem::take(&mut self.password_input));
            self.confirm_password_input.zeroize();
            let node = self.node_input.trim().to_owned();
            let socks5 = self.socks5_input.trim().to_owned();
            let front = self.front_domain_input.trim().to_owned();
            let ca_path = self.tls_ca_input.trim().to_owned();
            self.spawn_task(ctx, "Opening wallet...", move |ctrl| {
                let res = ctrl
                    .lock()
                    .map_err(|_| String::from("Wallet is busy, please try again."))
                    .and_then(|mut c| {
                        Self::configure_controller_transport(&mut c, node, socks5, front, ca_path)?;
                        c.set_wallet_path(path)?;
                        c.unlock_or_create(&pass, None)?;
                        if let Some((first_name, _)) = c.accounts().first().cloned() {
                            Ok(c.sync_account(&first_name).ok())
                        } else {
                            Ok(None)
                        }
                    });
                WorkerEvent::Unlocked(res)
            });
        }
    }

    fn render_create_wallet_form(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Palette) {
        ui.label(RichText::new("Account Name").size(12.5).color(pal.muted));
        ui.add(
            egui::TextEdit::singleline(&mut self.initial_account_input)
                .hint_text("e.g. Main or Savings")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(4.0);
        ui.label(RichText::new("Password").size(12.5).color(pal.muted));
        ui.add(
            egui::TextEdit::singleline(&mut self.password_input)
                .password(true)
                .hint_text("Choose a strong password")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(4.0);
        ui.label(
            RichText::new("Confirm Password")
                .size(12.5)
                .color(pal.muted),
        );
        let enter_pressed = ui
            .add(
                egui::TextEdit::singleline(&mut self.confirm_password_input)
                    .password(true)
                    .hint_text("Re-enter password")
                    .desired_width(f32::INFINITY),
            )
            .lost_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(10.0);
        let clicked = primary_button(ui, pal, !self.busy, "Create Wallet", true);

        if (clicked || enter_pressed) && !self.busy {
            if self.initial_account_input.trim().is_empty() {
                self.set_status("Enter an account name.", true);
                return;
            }
            if self.password_input.is_empty() {
                self.set_status("Choose a wallet password.", true);
                return;
            }
            if self.password_input != self.confirm_password_input {
                self.set_status("Passwords do not match.", true);
                return;
            }
            let path_str = self.new_wallet_path_input.trim().to_owned();
            if path_str.is_empty() {
                self.set_status("Choose a wallet save location in options below.", true);
                return;
            }
            let pass = Zeroizing::new(std::mem::take(&mut self.password_input));
            self.confirm_password_input.zeroize();
            let acct = self.initial_account_input.trim().to_owned();
            let node = self.node_input.trim().to_owned();
            let socks5 = self.socks5_input.trim().to_owned();
            let front = self.front_domain_input.trim().to_owned();
            let ca_path = self.tls_ca_input.trim().to_owned();
            let path = PathBuf::from(path_str);
            self.spawn_task(ctx, "Creating your new wallet...", move |ctrl| {
                let res = ctrl
                    .lock()
                    .map_err(|_| String::from("Wallet is busy, please try again."))
                    .and_then(|mut c| {
                        Self::configure_controller_transport(&mut c, node, socks5, front, ca_path)?;
                        c.create_new_keystore(path, &pass, &acct)?;
                        if let Some((first_name, _)) = c.accounts().first().cloned() {
                            Ok(c.sync_account(&first_name).ok())
                        } else {
                            Ok(None)
                        }
                    });
                WorkerEvent::Unlocked(res)
            });
        }
    }

    fn render_network_and_file_options(&mut self, ui: &mut egui::Ui, pal: &Palette) {
        ui.add_space(6.0);
        nested_frame(pal).show(ui, |ui| {
            match self.welcome_mode {
                WelcomeMode::UnlockExisting => {
                    ui.label(RichText::new("Wallet File").size(12.0).color(pal.muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.unlock_wallet_path_input)
                            .desired_width(f32::INFINITY),
                    );
                }
                WelcomeMode::CreateNew => {
                    ui.label(
                        RichText::new("Save Wallet File To")
                            .size(12.0)
                            .color(pal.muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_wallet_path_input)
                            .desired_width(f32::INFINITY),
                    );
                }
            }

            ui.label(RichText::new("Server Address").size(12.0).color(pal.muted));
            ui.add(
                egui::TextEdit::singleline(&mut self.node_input)
                    .hint_text("127.0.0.1:8787")
                    .desired_width(f32::INFINITY),
            );

            ui.label(
                RichText::new("Privacy Proxy / Tor (optional)")
                    .size(12.0)
                    .color(pal.muted),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.socks5_input)
                    .hint_text("Leave blank for normal connection")
                    .desired_width(f32::INFINITY),
            );

            ui.label(
                RichText::new("Backup Relay Domain (optional)")
                    .size(12.0)
                    .color(pal.muted),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.front_domain_input)
                    .hint_text("Leave blank for normal connection")
                    .desired_width(f32::INFINITY),
            );

            ui.label(
                RichText::new("Custom Security Certificate (optional)")
                    .size(12.0)
                    .color(pal.muted),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.tls_ca_input)
                    .hint_text("Leave blank for standard browser security")
                    .desired_width(f32::INFINITY),
            );

            let mut preview_client = RpcClient::with_socks5_proxy(
                &self.node_input,
                (!self.socks5_input.trim().is_empty()).then(|| self.socks5_input.trim().to_owned()),
            );
            preview_client.set_front_domain(
                (!self.front_domain_input.trim().is_empty())
                    .then(|| self.front_domain_input.trim().to_owned()),
            );
            if !self.node_input.trim().is_empty()
                && !preview_client.is_loopback()
                && !preview_client.is_transport_encrypted()
            {
                ui.label(
                    RichText::new("Note: Remote server does not use HTTPS or Tor encryption.")
                        .size(11.5)
                        .color(pal.danger),
                );
            }
        });
    }

    pub(crate) fn render_wallet_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        self.render_centered_column(ui, 780.0, |this, ui| {
            this.render_account_overview_card(ui, ctx, pal);
            ui.add_space(14.0);
            this.render_recent_activity_card(ui, pal);
            if !this.public_txs.is_empty() {
                ui.add_space(14.0);
                this.render_public_activity_card(ui, pal);
            }
        });
    }

    fn render_account_overview_card(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        card_frame(pal).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(cur) = self.active_account.clone() {
                    let mut chosen = cur.clone();
                    egui::ComboBox::from_id_salt("acct_combo")
                        .selected_text(chosen.clone())
                        .show_ui(ui, |ui| {
                            for (name, _) in &self.accounts {
                                ui.selectable_value(&mut chosen, name.clone(), name);
                            }
                        });
                    if chosen != cur && !self.busy {
                        self.clear_pending_confirm();
                        self.active_account = Some(chosen.clone());
                        self.trigger_sync(ctx, chosen);
                    }
                }

                let toggle_lbl = if self.show_register_account {
                    "Cancel"
                } else {
                    "+ Add Account"
                };
                if ui
                    .add_enabled(!self.busy, egui::Button::new(toggle_lbl))
                    .clicked()
                {
                    self.show_register_account = !self.show_register_account;
                }

                if let Some(acct) = self.active_account.clone() {
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Refresh"))
                        .clicked()
                    {
                        self.trigger_sync(ctx, acct);
                    }
                }
            });

            if self.show_register_account || self.accounts.is_empty() {
                ui.add_space(10.0);
                nested_frame(pal).show(ui, |ui| {
                    ui.label(RichText::new("New Account").size(13.0).strong());
                    ui.horizontal_wrapped(|ui| {
                        let enter_pressed = ui
                            .add(
                                egui::TextEdit::singleline(&mut self.new_account_input)
                                    .hint_text("Account name (e.g. Savings)")
                                    .desired_width(240.0),
                            )
                            .lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let add_clicked = primary_button(ui, pal, !self.busy, "Add", false);
                        if (add_clicked || enter_pressed) && !self.busy {
                            self.trigger_create_account(ctx);
                        }
                    });
                });
            }

            ui.add_space(14.0);
            ui.columns(2, |cols| {
                cols[0].label(
                    RichText::new(format!("Private Balance | Block #{}", self.next_round))
                        .size(12.5)
                        .color(pal.muted),
                );
                cols[0].add_space(2.0);
                cols[0].label(
                    RichText::new(format_vylt(self.balance_motes))
                        .family(FontFamily::Monospace)
                        .size(26.0)
                        .strong(),
                );
                cols[1].label(
                    RichText::new(format!("Public | Nonce {}", self.public_nonce))
                        .size(12.5)
                        .color(pal.muted),
                );
                cols[1].add_space(2.0);
                cols[1].label(
                    RichText::new(format_vylt(self.public_balance_motes))
                        .family(FontFamily::Monospace)
                        .size(22.0)
                        .strong(),
                );
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button(
                    ui,
                    pal,
                    !self.busy && self.active_account.is_some(),
                    "Send",
                    false,
                ) {
                    self.tab = ActiveTab::Send;
                }
                if let Some(acct) = self.active_account.clone() {
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Get Free Test Coins"))
                        .clicked()
                    {
                        let before_pub = self.public_balance_motes;
                        self.spawn_task(ctx, "Requesting 100 test VYLT...", move |ctrl| {
                            let res = ctrl
                                .lock()
                                .map_err(|_| String::from("Wallet is busy, please try again."))
                                .and_then(|c| {
                                    c.request_faucet(&acct, 100)?;
                                    c.wait_for_faucet_credit(
                                        &acct,
                                        before_pub,
                                        std::time::Duration::from_secs(6),
                                    );
                                    let snap = c.sync_account(&acct)?;
                                    Ok((100, snap))
                                });
                            WorkerEvent::FaucetDone(res)
                        });
                    }
                }
            });

            let active_addr = if !self.private_address.is_empty() {
                Some(self.private_address.clone())
            } else {
                self.active_account.as_ref().and_then(|cur| {
                    self.accounts
                        .iter()
                        .find(|(n, _)| n == cur)
                        .map(|(_, a)| a.clone())
                })
            };
            if !self.public_address.is_empty() {
                ui.add_space(14.0);
                let pub_addr = self.public_address.clone();
                self.render_copyable_address_box(
                    ui,
                    ctx,
                    pal,
                    AddressBoxSpec {
                        heading: "Public Address",
                        button_label: "Copy",
                        address: &pub_addr,
                        copied_status: "Public address copied.",
                    },
                );
            }
            if let Some(addr) = active_addr {
                ui.add_space(8.0);
                let reg_fee = self
                    .base_fee_motes
                    .max(veylith_ledger::PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES);
                let show_register_short =
                    self.pq_only_mode && !self.pq_short_address_registered && addr.len() > 128;
                let can_register_short = !self.busy
                    && self.pending_short_confirm.is_none()
                    && self.active_account.is_some()
                    && !self.pq_short_private_address.is_empty()
                    && self.public_balance_motes >= reg_fee;
                let full_addr = if !self.full_private_address.is_empty() {
                    self.full_private_address.clone()
                } else {
                    addr.clone()
                };
                let can_toggle_full = self.pq_short_address_registered || full_addr.len() > 128;
                let active_copy_addr = if self.show_full_private_address {
                    full_addr.clone()
                } else {
                    addr.clone()
                };
                let mut register_clicked = false;
                nested_frame(pal).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let label_text = if self.show_full_private_address {
                            "Full Private Address"
                        } else {
                            "Private Address"
                        };
                        ui.label(RichText::new(label_text).size(12.5).color(pal.muted));
                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(active_copy_addr.clone());
                            let msg = if self.show_full_private_address {
                                "Full private address copied."
                            } else {
                                "Private address copied."
                            };
                            self.set_status(msg, false);
                        }
                        if can_toggle_full {
                            let toggle_label = if self.show_full_private_address {
                                if self.pq_short_address_registered {
                                    "Short Address"
                                } else {
                                    "Hide Full"
                                }
                            } else {
                                "View Full"
                            };
                            if ui.small_button(toggle_label).clicked() {
                                self.show_full_private_address = !self.show_full_private_address;
                            }
                        }
                        if show_register_short
                            && ui
                                .add_enabled(
                                    can_register_short,
                                    egui::Button::new("Shorten (66-Char)").small(),
                                )
                                .clicked()
                        {
                            register_clicked = true;
                        }
                    });
                    ui.add_space(4.0);
                    if self.show_full_private_address {
                        egui::ScrollArea::vertical()
                            .id_salt("full_private_addr_scroll")
                            .max_height(110.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&full_addr)
                                            .family(FontFamily::Monospace)
                                            .size(11.0)
                                            .color(pal.muted),
                                    )
                                    .wrap(),
                                );
                            });
                    } else {
                        let display_addr = format_address_display(&addr);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&display_addr)
                                    .family(FontFamily::Monospace)
                                    .size(11.5)
                                    .color(pal.muted),
                            )
                            .wrap(),
                        );
                    }
                });
                if register_clicked {
                    if let Some(acct) = self.active_account.clone() {
                        self.confirm_spend_pass.zeroize();
                        self.pending_short_confirm = Some(PendingShortAddrConfirm {
                            account: acct,
                            short_address: self.pq_short_private_address.clone(),
                            fee_motes: reg_fee,
                        });
                        self.set_status("", false);
                    }
                }
            }
        });

        self.render_short_addr_confirm_modal(ctx, pal);
    }

    fn render_short_addr_confirm_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(confirm) = self.pending_short_confirm.clone() else {
            return;
        };
        let mut cancel_clicked = false;
        let mut submit_clicked = false;

        egui::Window::new("Confirm Short Address")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(480.0)
            .max_width(480.0)
            .show(ctx, |ui| {
                nested_frame(pal).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Account: {}", confirm.account))
                            .size(13.0)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("66-Char Private Address:")
                            .size(12.0)
                            .color(pal.muted),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(&confirm.short_address)
                                .family(FontFamily::Monospace)
                                .size(11.0),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Registration Fee: {}",
                            format_vylt(confirm.fee_motes)
                        ))
                        .family(FontFamily::Monospace)
                        .size(13.0)
                        .strong(),
                    );
                });

                ui.add_space(10.0);
                ui.label(
                    RichText::new("Enter wallet passphrase to authorize registration:")
                        .size(12.5)
                        .color(pal.muted),
                );
                let enter_pressed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.confirm_spend_pass)
                            .password(true)
                            .hint_text("Wallet passphrase")
                            .desired_width(f32::INFINITY),
                    )
                    .lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, pal, !self.busy, "Confirm & Register", false)
                        || (enter_pressed && !self.busy)
                    {
                        submit_clicked = true;
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Cancel"))
                        .clicked()
                    {
                        cancel_clicked = true;
                    }
                });
            });

        if cancel_clicked {
            self.clear_pending_confirm();
            return;
        }
        if submit_clicked {
            let auth =
                SpendAuth::Passphrase(Zeroizing::new(std::mem::take(&mut self.confirm_spend_pass)));
            self.spawn_task(ctx, "Registering 66-char private address...", move |ctrl| {
                let res = ctrl
                    .lock()
                    .map_err(|_| String::from("Wallet is busy, please try again."))
                    .and_then(|mut c| {
                        let (short_addr, _) = c.register_short_pq_address(
                            &auth,
                            &confirm.account,
                            confirm.fee_motes,
                        )?;
                        let _ = c.wait_for_pq_address_registered(
                            &confirm.account,
                            std::time::Duration::from_secs(8),
                        );
                        let snap = c.sync_account(&confirm.account)?;
                        Ok((short_addr, snap))
                    });
                WorkerEvent::ShortAddrRegistered(res)
            });
        }
    }

    fn render_copyable_address_box(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
        spec: AddressBoxSpec<'_>,
    ) {
        nested_frame(pal).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(spec.heading).size(12.5).color(pal.muted));
                if ui.small_button(spec.button_label).clicked() {
                    ctx.copy_text(spec.address.to_owned());
                    self.set_status(spec.copied_status, false);
                }
            });
            ui.add_space(4.0);
            let display_addr = format_address_display(spec.address);
            ui.add(
                egui::Label::new(
                    RichText::new(&display_addr)
                        .family(FontFamily::Monospace)
                        .size(11.5)
                        .color(pal.muted),
                )
                .wrap(),
            );
        });
    }

    fn render_recent_activity_card(&self, ui: &mut egui::Ui, pal: &Palette) {
        card_frame(pal).show(ui, |ui| {
            ui.label(RichText::new("Recent Activity").size(16.0).strong());
            ui.add_space(8.0);
            if self.notes.is_empty() {
                ui.label(
                    RichText::new(
                        "No payments yet. Click Get Free Test Coins above to try it out.",
                    )
                    .color(pal.muted),
                );
            } else {
                egui::Grid::new("payments_grid")
                    .num_columns(4)
                    .striped(false)
                    .min_col_width(56.0)
                    .spacing([16.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("ID").size(12.0).color(pal.muted));
                        ui.label(RichText::new("Note").size(12.0).color(pal.muted));
                        ui.label(RichText::new("Amount").size(12.0).color(pal.muted));
                        ui.label(RichText::new("Status").size(12.0).color(pal.muted));
                        ui.end_row();

                        for note in self.notes.iter().rev() {
                            ui.label(
                                RichText::new(format!("#{}", note.leaf_index))
                                    .family(FontFamily::Monospace),
                            );
                            let memo = match note.memo_text.as_str() {
                                "" | "ops-float-shield" | "testnet-faucet" => "Test Coins",
                                "change" => "Change",
                                other => other,
                            };
                            ui.label(memo);
                            ui.label(
                                RichText::new(format_vylt(note.value_motes))
                                    .family(FontFamily::Monospace),
                            );
                            let status_color = if note.spent { pal.muted } else { pal.success };
                            ui.label(
                                RichText::new(if note.spent { "Used" } else { "Available" })
                                    .color(status_color),
                            );
                            ui.end_row();
                        }
                    });
            }
        });
    }

    fn render_public_activity_card(&self, ui: &mut egui::Ui, pal: &Palette) {
        card_frame(pal).show(ui, |ui| {
            ui.label(RichText::new("Public Activity").size(16.0).strong());
            ui.add_space(8.0);
            egui::Grid::new("public_tx_grid")
                .num_columns(4)
                .striped(false)
                .min_col_width(56.0)
                .spacing([16.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Block").size(12.0).color(pal.muted));
                    ui.label(RichText::new("Type").size(12.0).color(pal.muted));
                    ui.label(RichText::new("Amount").size(12.0).color(pal.muted));
                    ui.label(RichText::new("Memo Tag").size(12.0).color(pal.muted));
                    ui.end_row();

                    for ptx in self.public_txs.iter().rev() {
                        ui.label(
                            RichText::new(format!("#{}", ptx.committed_round))
                                .family(FontFamily::Monospace),
                        );
                        ui.label(&ptx.kind);
                        ui.label(
                            RichText::new(format_vylt(ptx.amount_motes))
                                .family(FontFamily::Monospace),
                        );
                        let tag = ptx
                            .memo_tag
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| String::from("-"));
                        ui.label(RichText::new(tag).family(FontFamily::Monospace));
                        ui.end_row();
                    }
                });
        });
    }

    pub(crate) fn render_send_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        self.render_centered_column(ui, 620.0, |this, ui| {
            card_frame(pal).show(ui, |ui| {
                ui.label(RichText::new("Send").size(18.0).strong());
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("From:").size(12.5).color(pal.muted));
                    ui.selectable_value(
                        &mut this.send_from_lane,
                        BalanceLane::Private,
                        format!("Private ({})", format_vylt(this.balance_motes)),
                    );
                    ui.selectable_value(
                        &mut this.send_from_lane,
                        BalanceLane::Public,
                        format!("Public ({})", format_vylt(this.public_balance_motes)),
                    );
                });
                ui.add_space(8.0);

                ui.label(
                    RichText::new("Recipient (Address or Account)")
                        .size(12.5)
                        .color(pal.muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut this.send_to_input)
                        .hint_text(
                            "VYLTP... / VYLTPQ:... / account name (empty = self when shielding)",
                        )
                        .desired_width(f32::INFINITY),
                );

                let detected_lane = detect_address_lane(&this.send_to_input);
                if let Some(lane) = detected_lane {
                    this.send_to_lane = lane;
                } else {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("To Lane:").size(12.5).color(pal.muted));
                        ui.selectable_value(
                            &mut this.send_to_lane,
                            BalanceLane::Private,
                            "Private",
                        );
                        ui.selectable_value(&mut this.send_to_lane, BalanceLane::Public, "Public");
                    });
                }

                let account_choices: Vec<String> = this
                    .accounts
                    .iter()
                    .filter(|(n, _)| {
                        this.send_from_lane != this.send_to_lane
                            || Some(n) != this.active_account.as_ref()
                    })
                    .map(|(n, _)| n.clone())
                    .collect();
                if !account_choices.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Accounts:").size(12.0).color(pal.muted));
                        for name in account_choices {
                            if ui.small_button(&name).clicked() {
                                this.send_to_input = name;
                            }
                        }
                    });
                }

                ui.add_space(6.0);
                let is_public_dest = this.send_to_lane == BalanceLane::Public;
                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("Amount (VYLT)").size(12.5).color(pal.muted));
                    cols[0].add(
                        egui::TextEdit::singleline(&mut this.send_amount_input)
                            .hint_text("e.g. 10 or 0.5")
                            .desired_width(f32::INFINITY),
                    );
                    if is_public_dest {
                        cols[1].label(
                            RichText::new("Memo Tag (optional number)")
                                .size(12.5)
                                .color(pal.muted),
                        );
                        cols[1].add(
                            egui::TextEdit::singleline(&mut this.send_memo_tag_input)
                                .hint_text("e.g. 123456")
                                .desired_width(f32::INFINITY),
                        );
                    } else {
                        cols[1].label(RichText::new("Memo (optional)").size(12.5).color(pal.muted));
                        cols[1].add(
                            egui::TextEdit::singleline(&mut this.send_memo_input)
                                .hint_text("Encrypted note")
                                .desired_width(f32::INFINITY),
                        );
                    }
                });

                let parsed_amount = parse_vylt_motes(&this.send_amount_input);
                let turnstile_warnings = this.compute_send_turnstile_warnings(
                    this.send_from_lane,
                    this.send_to_lane,
                    parsed_amount.as_ref().copied().unwrap_or(0),
                );
                if !turnstile_warnings.is_empty() {
                    ui.add_space(10.0);
                    nested_frame(pal).show(ui, |ui| {
                        for msg in &turnstile_warnings {
                            ui.label(RichText::new(msg).size(11.5).color(pal.muted));
                        }
                    });
                }

                ui.add_space(10.0);
                let fee_motes = this.base_fee_motes;
                let summary_line = match parsed_amount {
                    Ok(amt) => match amt.checked_add(fee_motes) {
                        Some(total) => format!(
                            "Route: {}  |  Fee: {}  |  Total: {}",
                            route_label(this.send_from_lane, this.send_to_lane),
                            format_vylt(fee_motes),
                            format_vylt(total)
                        ),
                        None => format!(
                            "Route: {}  |  Fee: {}",
                            route_label(this.send_from_lane, this.send_to_lane),
                            format_vylt(fee_motes)
                        ),
                    },
                    Err(_) => format!(
                        "Route: {}  |  Fee: {}",
                        route_label(this.send_from_lane, this.send_to_lane),
                        format_vylt(fee_motes)
                    ),
                };
                ui.label(RichText::new(summary_line).size(12.5).color(pal.muted));
                ui.add_space(8.0);

                if let Some(from) = this.active_account.clone() {
                    if primary_button(
                        ui,
                        pal,
                        !this.busy && this.pending_confirm.is_none(),
                        "Review Transfer",
                        true,
                    ) {
                        let parsed_tag = if is_public_dest {
                            let raw_tag = this.send_memo_tag_input.trim();
                            if raw_tag.is_empty() {
                                Ok(None)
                            } else {
                                raw_tag.parse::<u64>().map(Some).map_err(|_| {
                                    String::from("Memo tag must be a whole number (e.g. 123456).")
                                })
                            }
                        } else {
                            Ok(None)
                        };
                        match (parsed_amount, parsed_tag) {
                            (Ok(amount_motes), Ok(memo_tag)) => {
                                let raw_target = this.send_to_input.trim().to_owned();
                                let from_lane = this.send_from_lane;
                                let to_lane = this.send_to_lane;
                                let pq_only_mode = this.pq_only_mode;
                                let memo = this.send_memo_input.trim().to_owned();
                                this.spawn_task(ctx, "Resolving destination...", move |ctrl| {
                                    let res = ctrl
                                        .lock()
                                        .map_err(|_| {
                                            String::from("Wallet is busy, please try again.")
                                        })
                                        .and_then(|c| {
                                            let resolved_address = c.resolve_preview_target(
                                                &from,
                                                &raw_target,
                                                is_public_dest,
                                                pq_only_mode,
                                            )?;
                                            Ok(PendingTransferConfirm {
                                                from_account: from,
                                                from_lane,
                                                to_lane,
                                                resolved_address,
                                                amount_motes,
                                                fee_motes,
                                                pq_only_mode,
                                                memo,
                                                memo_tag,
                                                warnings: turnstile_warnings,
                                            })
                                        });
                                    WorkerEvent::PreviewReady(res)
                                });
                            }
                            (Err(err), _) | (_, Err(err)) => this.set_status(err, true),
                        }
                    }
                }
            });
        });

        self.render_transfer_confirm_modal(ctx, pal);
    }

    fn compute_send_turnstile_warnings(
        &self,
        from_lane: BalanceLane,
        to_lane: BalanceLane,
        amount_motes: u64,
    ) -> Vec<String> {
        let flow = match (from_lane, to_lane) {
            (BalanceLane::Private, BalanceLane::Public) => TurnstileFlow::Unshield,
            (BalanceLane::Public, BalanceLane::Private) => TurnstileFlow::ShieldFromPublic,
            _ => return Vec::new(),
        };
        let trimmed_to = self.send_to_input.trim();
        let active_alias_match =
            !trimmed_to.is_empty() && self.active_account.as_deref() == Some(trimmed_to);
        let is_self_target = match flow {
            TurnstileFlow::Unshield => {
                active_alias_match
                    || (!trimmed_to.is_empty()
                        && !self.public_address.is_empty()
                        && parse_transparent_address(trimmed_to).ok()
                            == parse_transparent_address(&self.public_address).ok())
            }
            TurnstileFlow::ShieldFromPublic => {
                let active_priv = if !self.private_address.is_empty() {
                    Some(self.private_address.as_str())
                } else {
                    self.active_account.as_deref().and_then(|cur| {
                        self.accounts
                            .iter()
                            .find(|(n, _)| n == cur)
                            .map(|(_, a)| a.as_str())
                    })
                };
                trimmed_to.is_empty()
                    || active_alias_match
                    || active_priv == Some(trimmed_to)
                    || (!self.pq_short_private_address.is_empty()
                        && trimmed_to.eq_ignore_ascii_case(&self.pq_short_private_address))
                    || active_priv
                        .and_then(|a| {
                            Some(
                                parse_stealth_address(trimmed_to).ok()?
                                    == parse_stealth_address(a).ok()?,
                            )
                        })
                        .unwrap_or(false)
            }
        };
        turnstile_privacy_warnings(flow, amount_motes, is_self_target)
    }

    fn render_transfer_confirm_modal(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(confirm) = self.pending_confirm.clone() else {
            return;
        };
        let mut cancel_clicked = false;
        let mut submit_clicked = false;

        egui::Window::new("Confirm Transfer")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(480.0)
            .max_width(480.0)
            .show(ctx, |ui| {
                nested_frame(pal).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Route: {}",
                            route_label(confirm.from_lane, confirm.to_lane)
                        ))
                        .size(13.0)
                        .strong(),
                    );
                    ui.add_space(4.0);
                    let from_lane_str = match confirm.from_lane {
                        BalanceLane::Private => "Private",
                        BalanceLane::Public => "Public",
                    };
                    ui.label(
                        RichText::new(format!("From: {} ({from_lane_str})", confirm.from_account))
                            .size(12.5)
                            .color(pal.muted),
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("Destination:").size(12.0).color(pal.muted));
                    let display_dest = format_address_display(&confirm.resolved_address);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&display_dest)
                                .family(FontFamily::Monospace)
                                .size(11.0),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    let total_str = confirm
                        .amount_motes
                        .checked_add(confirm.fee_motes)
                        .map(format_vylt)
                        .unwrap_or_else(|| String::from("overflow"));
                    ui.label(
                        RichText::new(format!("Amount: {}", format_vylt(confirm.amount_motes)))
                            .family(FontFamily::Monospace)
                            .size(13.0),
                    );
                    ui.label(
                        RichText::new(format!("Fee:    {}", format_vylt(confirm.fee_motes)))
                            .family(FontFamily::Monospace)
                            .size(12.5)
                            .color(pal.muted),
                    );
                    ui.label(
                        RichText::new(format!("Total:  {total_str}"))
                            .family(FontFamily::Monospace)
                            .size(13.5)
                            .strong(),
                    );
                    if let Some(tag) = confirm.memo_tag {
                        ui.label(
                            RichText::new(format!("Memo Tag: {tag}"))
                                .size(12.0)
                                .color(pal.muted),
                        );
                    } else if !confirm.memo.is_empty() {
                        ui.label(
                            RichText::new(format!("Memo: {}", confirm.memo))
                                .size(12.0)
                                .color(pal.muted),
                        );
                    }
                    if !confirm.warnings.is_empty() {
                        ui.add_space(6.0);
                        for w in &confirm.warnings {
                            ui.label(RichText::new(w).size(11.5).color(pal.danger));
                        }
                    }
                });

                ui.add_space(10.0);
                ui.label(
                    RichText::new("Enter wallet passphrase to authorize signing:")
                        .size(12.5)
                        .color(pal.muted),
                );
                let enter_pressed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.confirm_spend_pass)
                            .password(true)
                            .hint_text("Wallet passphrase")
                            .desired_width(f32::INFINITY),
                    )
                    .lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, pal, !self.busy, "Confirm & Sign", false)
                        || (enter_pressed && !self.busy)
                    {
                        submit_clicked = true;
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Cancel"))
                        .clicked()
                    {
                        cancel_clicked = true;
                    }
                });
            });

        if cancel_clicked {
            self.confirm_spend_pass.zeroize();
            self.pending_confirm = None;
            return;
        }
        if submit_clicked {
            let auth =
                SpendAuth::Passphrase(Zeroizing::new(std::mem::take(&mut self.confirm_spend_pass)));
            let route = match (confirm.from_lane, confirm.to_lane) {
                (BalanceLane::Private, BalanceLane::Private) => TransferRoute::PrivateToPrivate,
                (BalanceLane::Private, BalanceLane::Public) => TransferRoute::PrivateToPublic,
                (BalanceLane::Public, BalanceLane::Public) => TransferRoute::PublicToPublic,
                (BalanceLane::Public, BalanceLane::Private) => TransferRoute::PublicToPrivate,
            };
            let req = ConfirmedTransferRequest {
                from_account: confirm.from_account.clone(),
                route,
                resolved_address: confirm.resolved_address.clone(),
                amount_motes: confirm.amount_motes,
                confirmed_fee_motes: confirm.fee_motes,
                pq_only_mode: confirm.pq_only_mode,
                memo: confirm.memo.clone(),
                memo_tag: confirm.memo_tag,
            };
            self.spawn_task(ctx, "Authorizing and signing transaction...", move |ctrl| {
                let res = ctrl
                    .lock()
                    .map_err(|_| String::from("Wallet is busy, please try again."))
                    .and_then(|mut c| {
                        let sub = c.execute_confirmed_transfer(&auth, &req)?;
                        let snap = c.sync_account(&req.from_account)?;
                        Ok((req.amount_motes, sub.tx_digest, snap))
                    });
                WorkerEvent::SendDone(res)
            });
        }
    }

    pub(crate) fn render_receipts_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        self.render_centered_column(ui, 680.0, |this, ui| {
            card_frame(pal).show(ui, |ui| {
                ui.label(RichText::new("Payment Receipts").size(18.0).strong());
                ui.label(
                    RichText::new(
                        "Share a verified receipt for one payment with support or an accountant without exposing your balance or other history.",
                    )
                    .size(13.0)
                    .color(pal.muted),
                );
                ui.add_space(10.0);

                if this.pq_only_mode {
                    ui.label(
                        RichText::new(
                            "Classical DLEQ payment receipts are not available for PQ-only VeyNote v2 notes.",
                        )
                        .color(pal.muted),
                    );
                    return;
                }

                if this.notes.is_empty() {
                    ui.label(
                        RichText::new("Receive a payment first to generate a receipt.")
                            .color(pal.muted),
                    );
                    return;
                }

                let cur_leaf = this
                    .selected_receipt_leaf
                    .unwrap_or_else(|| this.notes[0].leaf_index);
                let mut chosen_leaf = cur_leaf;
                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("Select Payment").size(12.5).color(pal.muted));
                    egui::ComboBox::from_id_salt("proof_leaf_combo")
                        .selected_text(format!("Payment #{}", chosen_leaf))
                        .show_ui(&mut cols[0], |ui| {
                            for n in &this.notes {
                                let label =
                                    format!("#{} ({})", n.leaf_index, format_vylt(n.value_motes));
                                ui.selectable_value(&mut chosen_leaf, n.leaf_index, label);
                            }
                        });
                    cols[1].label(
                        RichText::new("Recipient / Shared With")
                            .size(12.5)
                            .color(pal.muted),
                    );
                    cols[1].add(
                        egui::TextEdit::singleline(&mut this.shared_with_input)
                            .desired_width(f32::INFINITY),
                    );
                });
                this.selected_receipt_leaf = Some(chosen_leaf);

                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some(acct) = this.active_account.clone() {
                        if primary_button(ui, pal, !this.busy, "Create Receipt", false) {
                            let auditor = this.shared_with_input.trim().to_owned();
                            this.spawn_task(ctx, "Creating receipt...", move |ctrl| {
                                let res = ctrl
                                    .lock()
                                    .map_err(|_| String::from("Wallet is busy, please try again."))
                                    .and_then(|c| {
                                        let p = c.create_disclosure(&acct, chosen_leaf, &auditor)?;
                                        Ok((chosen_leaf, auditor, p))
                                    });
                                WorkerEvent::ProofCreated(res)
                            });
                        }
                    }
                    if !this.receipt_text.is_empty() && ui.button("Copy Receipt").clicked() {
                        ctx.copy_text(this.receipt_text.clone());
                        this.set_status("Receipt copied.", false);
                    }
                    if let Some((leaf, auditor, proof)) = this.last_receipt.clone() {
                        if ui
                            .add_enabled(!this.busy, egui::Button::new("Verify Receipt"))
                            .clicked()
                        {
                            this.spawn_task(ctx, "Checking receipt...", move |ctrl| {
                                let res = ctrl
                                    .lock()
                                    .map_err(|_| String::from("Wallet is busy, please try again."))
                                    .and_then(|c| {
                                        let v = c.verify_disclosure(leaf, &auditor, &proof)?;
                                        Ok((
                                            v.verified,
                                            v.leaf_index,
                                            v.amount_motes,
                                            v.recipient_address,
                                        ))
                                    });
                                WorkerEvent::ProofVerified(res)
                            });
                        }
                    }
                });

                if !this.receipt_text.is_empty() {
                    ui.add_space(10.0);
                    egui::ScrollArea::vertical().max_height(190.0).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut this.receipt_text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .interactive(false),
                        );
                    });
                }
            });
        });
    }
}
