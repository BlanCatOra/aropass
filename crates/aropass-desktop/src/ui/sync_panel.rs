//! Sync Center: WebDAV, Bitwarden / Vaultwarden, and opt-in Aropass Cloud tabs.

use aropass_core::CloudIdentityState;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable, Sizable, h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, SyncStatus};
use crate::logic::{SyncTab, truncate_digest};

use super::palette::Palette;
use super::widgets::{self, Tone};

/// One labelled form field that never lets its input escape the card.
fn field(label: &'static str, p: Palette, input: impl IntoElement) -> AnyElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label(label, p))
        .child(div().w_full().min_w_0().child(input))
        .into_any_element()
}

/// Long explanatory paragraph that wraps inside the padded viewport.
fn note(text: impl Into<gpui_kit::SharedString>, p: Palette) -> AnyElement {
    widgets::caption(text, p).w_full().min_w_0().into_any_element()
}

/// Highlighted KDF / result line.
fn emphasis(value: impl Into<gpui_kit::SharedString>, color: gpui_kit::Hsla) -> AnyElement {
    widgets::txt(value)
        .w_full()
        .min_w_0()
        .text_size(px(12.5))
        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
        .text_color(color)
        .into_any_element()
}

fn status_banner(status: &SyncStatus, p: Palette) -> Option<AnyElement> {
    match status {
        SyncStatus::Idle => None,
        SyncStatus::Testing => {
            Some(widgets::banner("Contacting the server…", Tone::Info, p).into_any_element())
        }
        SyncStatus::Syncing => {
            Some(widgets::banner("Working on a background runtime…", Tone::Info, p).into_any_element())
        }
        SyncStatus::Success(message) => {
            Some(widgets::banner(message.clone(), Tone::Success, p).into_any_element())
        }
        SyncStatus::Failure(message) => {
            Some(widgets::banner(message.clone(), Tone::Danger, p).into_any_element())
        }
    }
}

fn tab_button(tab: SyncTab, active: bool, cx: &mut Context<AropassApp>) -> AnyElement {
    let mut button = Button::new(tab.id()).xsmall().label(tab.label());
    if active {
        button = button.primary();
    }
    button
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.set_sync_tab(tab, cx);
        }))
        .into_any_element()
}

fn tab_bar(app: &AropassApp, cx: &mut Context<AropassApp>) -> AnyElement {
    let mut bar = h_flex().w_full().min_w_0().gap_1().flex_wrap();
    for tab in SyncTab::ALL {
        bar = bar.child(tab_button(tab, app.sync.tab == tab, cx));
    }
    bar.into_any_element()
}

// ------------------------------------------------------------------- WebDAV

fn webdav_body(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let panel = &app.sync.webdav;
    let busy = app.sync_busy();
    let mut form = widgets::card(p).w_full().min_w_0().gap_3();

    form = form
        .child(field("SERVER URL", p, Input::new(&panel.url).id("sync-url")))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field("USERNAME", p, Input::new(&panel.username).id("sync-user")))
                .child(field("APP PASSWORD", p, Input::new(&panel.password).id("sync-pass")),)
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field("APP FOLDER", p, Input::new(&panel.app_dir).id("sync-dir")))
                .child(field("VAULT FILE", p, Input::new(&panel.filename).id("sync-file")),)
        )
        .child(
            Switch::new("sync-insecure")
                .checked(panel.allow_insecure)
                .label("Allow plain HTTP (only for a LAN server you control)")
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_allow_insecure(*value, cx);
                })),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("sync-test")
                        .xsmall()
                        .label("Test Connection")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.test_connection(cx);
                        })),
                )
                .child(
                    Button::new("sync-now")
                        .primary()
                        .xsmall()
                        .disabled(busy)
                        .label("Sync Now")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.sync_now(cx);
                        })),
                ),
        )
        .child(note(
            "Runs on a dedicated Tokio runtime; the UI thread never blocks on I/O or Argon2id.",
            p,
        ));

    if panel.allow_insecure {
        form = form.child(
            widgets::banner(
                "Plain HTTP is enabled: the WebDAV password travels unencrypted on the wire.",
                Tone::Warning,
                p,
            )
            .into_any_element(),
        );
    }
    if let Some(banner) = status_banner(&panel.status, p) {
        form = form.child(banner);
    }
    if let Some(last) = panel.last_result.clone() {
        form = form.child(emphasis(
            format!("Last WebDAV result: {last}"),
            p.muted_fg,
        ));
    }

    let privacy = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label("PRIVACY", p))
        .child(emphasis("Cloud identity stays Disabled", p.success))
        .child(note(
            "No account UUID, no device fingerprint, and no hardware digest is generated for WebDAV sync. The envelope is sealed with XChaCha20-Poly1305 before it leaves this machine, so the server only ever stores ciphertext.",
            p,
        ));

    v_flex()
        .w_full()
        .min_w_0()
        .gap_3()
        .child(form)
        .child(privacy)
        .into_any_element()
}

// ------------------------------------------------------- Bitwarden / Vaultwarden

fn bitwarden_body(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let panel = &app.sync.bitwarden;
    let busy = panel.status.is_busy();
    let mut form = widgets::card(p).w_full().min_w_0().gap_3();

    form = form
        .child(field(
            "SERVER URL",
            p,
            Input::new(&panel.server_url).id("bw-url"),
        ))
        .child(note(
            "Official cloud: https://vault.bitwarden.com or https://vault.bitwarden.eu. \
             Self-hosted: https://bw.example.org with /identity and /api underneath.",
            p,
        ))
        .child(field("EMAIL", p, Input::new(&panel.email).id("bw-email")))
        .child(field(
            "MASTER PASSWORD",
            p,
            Input::new(&panel.master_password).id("bw-password"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    "2FA PROVIDER",
                    p,
                    Input::new(&panel.two_factor_provider).id("bw-2fa-provider"),
                ))
                .child(field(
                    "2FA TOKEN",
                    p,
                    Input::new(&panel.two_factor_token).id("bw-2fa-token"),
                )),
        )
        .child(
            Switch::new("bw-loopback")
                .checked(panel.allow_http_loopback)
                .label("Allow plain HTTP on 127.0.0.1 / localhost (local Vaultwarden tests only)")
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_bw_allow_loopback(*value, cx);
                })),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("bw-kdf")
                        .xsmall()
                        .label("Check KDF")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.bitwarden_check_kdf(cx);
                        })),
                )
                .child(
                    Button::new("bw-sync")
                        .primary()
                        .xsmall()
                        .label("Sync Bitwarden")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.bitwarden_sync(cx);
                        })),
                ),
        )
        .child(note(
            "Prelogin validates the server KDF floor, then login, key unwrap, and GET /api/sync all run off the UI thread. Nothing is written back to Bitwarden.",
            p,
        ));

    if let Some(kdf) = panel.kdf_summary.clone() {
        form = form.child(emphasis(kdf, p.success));
    }
    if let Some(prompt) = panel.two_factor_prompt.clone() {
        form = form.child(widgets::banner(prompt, Tone::Warning, p).into_any_element());
    }
    if let Some(banner) = status_banner(&panel.status, p) {
        form = form.child(banner);
    }
    if let Some(last) = panel.last_result.clone() {
        form = form.child(emphasis(
            format!("Last Bitwarden sync: {last}"),
            p.muted_fg,
        ));
    }

    let safety = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label("WHAT THIS DOES", p))
        .child(emphasis("Client-side decryption only", p.success))
        .child(note(
            "The master password and the unwrapped vault key never leave this process; only the derived master password hash is sent to /identity/connect/token.",
            p,
        ));

    v_flex()
        .w_full()
        .min_w_0()
        .gap_3()
        .child(form)
        .child(safety)
        .into_any_element()
}

// ------------------------------------------------------------- opt-in cloud

fn identity_summary(app: &AropassApp, p: Palette) -> AnyElement {
    match &app.sync.cloud.identity {
        CloudIdentityState::Disabled => v_flex()
            .w_full()
            .min_w_0()
            .gap_1()
            .child(emphasis("Disabled — no UUID, no digest", p.muted_fg))
            .child(note(
                "Until you flip the switch above, every cloud button refuses locally and no request is issued.",
                p,
            ))
            .into_any_element(),
        CloudIdentityState::Enabled {
            account_uuid,
            opt_in_device_digest_hex,
        } => v_flex()
            .w_full()
            .min_w_0()
            .gap_1()
            .child(emphasis(format!("Account UUID {account_uuid}"), p.success))
            .child(note(
                format!("Opt-in device digest {}", truncate_digest(opt_in_device_digest_hex)),
                p,
            ))
            .into_any_element(),
    }
}

fn cloud_body(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let panel = &app.sync.cloud;
    let enabled = panel.identity.is_enabled();
    let busy = panel.status.is_busy();

    let opt_in = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("OPT-IN", p))
                .child(widgets::chip(
                    if enabled { "ENABLED" } else { "DISABLED" },
                    if enabled { p.success } else { p.muted_fg },
                    p.muted,
                )),
        )
        .child(
            Switch::new("cloud-optin")
                .checked(enabled)
                .label("Enable Aropass Cloud Sync (Opt-In)")
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_cloud_enabled(*value, cx);
                })),
        )
        .child(identity_summary(app, p))
        .child(note(
            "Opting in derives a deterministic account UUID plus a one-way BLAKE3 device digest. Switching it off drops both immediately.",
            p,
        ));

    let pricing = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(widgets::field_label("PRICING", p))
        .child(field(
            "CLOUD BASE URL",
            p,
            Input::new(&panel.base_url).id("cloud-url"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("cloud-pricing")
                        .xsmall()
                        .label("Check Geo Pricing")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_check_pricing(cx);
                        })),
                )
                .child(note(
                    "Public quote: zero PII, works before opting in ($1.99/mo or ¥5.99/mo equivalents).",
                    p,
                )),
        );
    let mut pricing = pricing;
    if let Some(quote) = panel.plan_quote.clone() {
        pricing = pricing.child(emphasis(quote, p.info));
    }

    let entitlement = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(widgets::field_label("ENTITLEMENT", p))
        .child(field(
            "INVITATION / REFERRAL CODE",
            p,
            Input::new(&panel.invite_code).id("cloud-invite"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("cloud-activate")
                        .xsmall()
                        .label("Activate Trial")
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_activate(cx);
                        })),
                )
                .child(
                    Button::new("cloud-status")
                        .xsmall()
                        .label("Check Status")
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_status(cx);
                        })),
                ),
        )
        .child(note(
            "Activation needs the opt-in switch; the invitation code is attached only when you press Activate Trial.",
            p,
        ));
    let mut entitlement = entitlement;
    if let Some(text) = panel.entitlement.clone() {
        entitlement = entitlement.child(emphasis(text, p.success));
    }

    let redeem = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(widgets::field_label("REDEEM", p))
        .child(field(
            "REDEMPTION / PROMO CODE",
            p,
            Input::new(&panel.redeem_code).id("cloud-redeem"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("cloud-redeem-run")
                        .xsmall()
                        .label("Redeem Code")
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_redeem(cx);
                        })),
                )
                .child(note(
                    "Crockford-base32 codes from Afdian and X promo codes both land here.",
                    p,
                )),
        );

    let transfer = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(widgets::field_label("VAULT TRANSFER", p))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("cloud-pull")
                        .xsmall()
                        .label("Pull Cloud")
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_pull(cx);
                        })),
                )
                .child(
                    Button::new("cloud-push")
                        .primary()
                        .xsmall()
                        .label("Push Sync Now")
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_push(cx);
                        })),
                ),
        )
        .child(note(
            "Pull decrypts the AROP envelope locally and LWW-merges it; Push seals locally, retries 412 with a remote merge, and keeps the local vault authoritative on conflicts.",
            p,
        ));
    let mut transfer = transfer;
    if let Some(etag) = panel.etag.clone() {
        transfer = transfer.child(emphasis(format!("Last known remote etag {etag}"), p.muted_fg));
    }

    let mut body = v_flex()
        .w_full()
        .min_w_0()
        .gap_3()
        .child(opt_in)
        .child(pricing)
        .child(entitlement)
        .child(redeem)
        .child(transfer);

    if let Some(notice) = panel.expiry_notice.clone() {
        body = body.child(widgets::banner(notice, Tone::Warning, p).into_any_element());
    }
    if let Some(banner) = status_banner(&panel.status, p) {
        body = body.child(banner);
    }
    body.into_any_element()
}

/// Render the multi-backend Sync Center.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let body = match app.sync.tab {
        SyncTab::WebDav => webdav_body(app, p, cx),
        SyncTab::Bitwarden => bitwarden_body(app, p, cx),
        SyncTab::Cloud => cloud_body(app, p, cx),
    };
    let cloud_enabled = app.sync.cloud.identity.is_enabled();

    v_flex()
        .flex_1()
        .min_w_0()
        .h_full()
        .gap_3()
        .p_4()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .gap_3()
                .child(super::workspace::page_header(app, p))
                .child(widgets::chip(
                    if cloud_enabled { "CLOUD OPT-IN" } else { "E2EE · LOCAL" },
                    p.primary_fg,
                    p.primary,
                )),
        )
        .child(widgets::divider(p))
        .child(tab_bar(app, cx))
        .child(note(app.sync.tab.blurb(), p))
        .child(
            div()
                .id("sync-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(v_flex().w_full().min_w_0().child(body)),
        )
        .child(super::workspace::status_strip(app, p, cx))
        .into_any_element()
}
