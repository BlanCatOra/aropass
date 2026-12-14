//! Sync Center: WebDAV, Bitwarden / Vaultwarden, and opt-in Aropass Cloud tabs.

use aropass_core::CloudIdentityState;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, SyncStatus};
use crate::i18n::Locale;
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
    widgets::caption(text, p)
        .w_full()
        .min_w_0()
        .into_any_element()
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

fn status_banner(status: &SyncStatus, locale: Locale, p: Palette) -> Option<AnyElement> {
    let s = locale.s();
    match status {
        SyncStatus::Idle => None,
        SyncStatus::Testing => {
            Some(widgets::banner(s.sync_testing, Tone::Info, p).into_any_element())
        }
        SyncStatus::Syncing => {
            Some(widgets::banner(s.sync_working, Tone::Info, p).into_any_element())
        }
        SyncStatus::Success(message) => {
            Some(widgets::banner(message.clone(), Tone::Success, p).into_any_element())
        }
        SyncStatus::Failure(message) => {
            Some(widgets::banner(message.clone(), Tone::Danger, p).into_any_element())
        }
    }
}

fn tab_button(
    tab: SyncTab,
    active: bool,
    locale: Locale,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let mut button = Button::new(tab.id())
        .xsmall()
        .rounded_full()
        .label(locale.sync_tab_label(tab));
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
        bar = bar.child(tab_button(tab, app.sync.tab == tab, app.locale, cx));
    }
    bar.into_any_element()
}

// ------------------------------------------------------------------- WebDAV

fn webdav_body(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let panel = &app.sync.webdav;
    let busy = app.sync_busy();
    let mut form = widgets::card(p).w_full().min_w_0().gap_3();

    form = form
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(
                    locale.sync_tab_label(SyncTab::WebDav),
                    p,
                ))
                .child(widgets::help_icon_button(
                    "webdav-help",
                    "webdav",
                    app.active_help_topic == Some("webdav"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("webdav"), |this| {
            this.child(widgets::help_popover_box(
                &[
                    locale.sync_tab_blurb(SyncTab::WebDav).into(),
                    s.help_webdav_body.into(),
                    s.webdav_runtime_note.into(),
                    s.cloud_identity_disabled_note.into(),
                ],
                p,
            ))
        })
        .child(widgets::divider(p))
        .child(field(
            s.label_server_url,
            p,
            Input::new(&panel.url).id("sync-url"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    s.label_username,
                    p,
                    Input::new(&panel.username).id("sync-user"),
                ))
                .child(field(
                    s.label_app_password,
                    p,
                    Input::new(&panel.password).id("sync-pass"),
                )),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    s.label_app_folder,
                    p,
                    Input::new(&panel.app_dir).id("sync-dir"),
                ))
                .child(field(
                    s.label_vault_file,
                    p,
                    Input::new(&panel.filename).id("sync-file"),
                )),
        )
        .child(
            Switch::new("sync-insecure")
                .checked(panel.allow_insecure)
                .label(s.switch_allow_http)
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
                        .label(s.btn_test_connection)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.test_connection(cx);
                        })),
                )
                .child(
                    Button::new("sync-now")
                        .primary()
                        .xsmall()
                        .disabled(busy)
                        .label(s.btn_sync_now)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.sync_now(cx);
                        })),
                ),
        );

    if panel.allow_insecure {
        form = form.child(
            widgets::banner(s.webdav_plain_http_warning, Tone::Warning, p).into_any_element(),
        );
    }
    if let Some(banner) = status_banner(&panel.status, locale, p) {
        form = form.child(banner);
    }
    if let Some(last) = panel.last_result.clone() {
        form = form.child(emphasis(
            format!("{}{last}", s.last_webdav_prefix),
            p.muted_fg,
        ));
    }

    let privacy = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label(s.privacy_heading, p))
        .child(emphasis(s.cloud_identity_disabled_title, p.success));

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
    let locale = app.locale;
    let s = locale.s();
    let panel = &app.sync.bitwarden;
    let busy = panel.status.is_busy();
    let mut form = widgets::card(p).w_full().min_w_0().gap_3();

    form = form
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(
                    locale.sync_tab_label(SyncTab::Bitwarden),
                    p,
                ))
                .child(widgets::help_icon_button(
                    "bitwarden-help",
                    "bitwarden",
                    app.active_help_topic == Some("bitwarden"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("bitwarden"), |this| {
            this.child(widgets::help_popover_box(
                &[
                    locale.sync_tab_blurb(SyncTab::Bitwarden).into(),
                    s.help_bitwarden_body.into(),
                    s.bw_url_note.into(),
                    s.bw_sync_note.into(),
                    s.bw_safety_note.into(),
                ],
                p,
            ))
        })
        .child(widgets::divider(p))
        .child(field(
            s.label_server_url,
            p,
            Input::new(&panel.server_url).id("bw-url"),
        ))
        .child(field(
            s.label_email,
            p,
            Input::new(&panel.email).id("bw-email"),
        ))
        .child(field(
            s.label_master_password,
            p,
            Input::new(&panel.master_password).id("bw-password"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    s.label_2fa_provider,
                    p,
                    Input::new(&panel.two_factor_provider).id("bw-2fa-provider"),
                ))
                .child(field(
                    s.label_2fa_token,
                    p,
                    Input::new(&panel.two_factor_token).id("bw-2fa-token"),
                )),
        )
        .child(
            Switch::new("bw-loopback")
                .checked(panel.allow_http_loopback)
                .label(s.switch_bw_loopback)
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
                        .label(s.btn_check_kdf)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.bitwarden_check_kdf(cx);
                        })),
                )
                .child(
                    Button::new("bw-sync")
                        .primary()
                        .xsmall()
                        .label(s.btn_sync_bitwarden)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.bitwarden_sync(cx);
                        })),
                ),
        );

    if let Some(kdf) = panel.kdf_summary.clone() {
        form = form.child(emphasis(kdf, p.success));
    }
    if let Some(prompt) = panel.two_factor_prompt.clone() {
        form = form.child(widgets::banner(prompt, Tone::Warning, p).into_any_element());
    }
    if let Some(banner) = status_banner(&panel.status, locale, p) {
        form = form.child(banner);
    }
    if let Some(last) = panel.last_result.clone() {
        form = form.child(emphasis(format!("{}{last}", s.last_bw_prefix), p.muted_fg));
    }

    let safety = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label(s.bw_safety_heading, p))
        .child(emphasis(s.bw_safety_title, p.success));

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
    let s = app.locale.s();
    match &app.sync.cloud.identity {
        CloudIdentityState::Disabled => v_flex()
            .w_full()
            .min_w_0()
            .gap_1()
            .child(emphasis(s.cloud_identity_disabled_short, p.muted_fg))
            .child(note(s.cloud_identity_disabled_desc, p))
            .into_any_element(),
        CloudIdentityState::Enabled {
            account_uuid,
            opt_in_device_digest_hex,
        } => v_flex()
            .w_full()
            .min_w_0()
            .gap_1()
            .child(emphasis(
                format!("{}{account_uuid}", s.cloud_uuid_prefix),
                p.success,
            ))
            .child(note(
                format!(
                    "{}{}",
                    s.cloud_digest_prefix,
                    truncate_digest(opt_in_device_digest_hex)
                ),
                p,
            ))
            .into_any_element(),
    }
}

fn cloud_body(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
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
                .child(widgets::field_label(s.cloud_optin_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::chip(
                            if enabled {
                                s.chip_enabled
                            } else {
                                s.chip_disabled
                            },
                            if enabled { p.success } else { p.muted_fg },
                            p.muted,
                        ))
                        .child(widgets::help_icon_button(
                            "cloud-optin-help",
                            "cloud-optin",
                            app.active_help_topic == Some("cloud-optin"),
                            p,
                            cx,
                        )),
                ),
        )
        .when(app.active_help_topic == Some("cloud-optin"), |this| {
            this.child(widgets::help_popover_box(
                &[
                    locale.sync_tab_blurb(SyncTab::Cloud).into(),
                    s.help_cloud_body.into(),
                    s.cloud_optin_note.into(),
                ],
                p,
            ))
        })
        .child(
            Switch::new("cloud-optin")
                .checked(enabled)
                .label(s.switch_cloud_optin)
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_cloud_enabled(*value, cx);
                })),
        )
        .child(identity_summary(app, p));

    let pricing = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(s.cloud_pricing_heading, p))
                .child(widgets::help_icon_button(
                    "cloud-pricing-help",
                    "cloud-pricing",
                    app.active_help_topic == Some("cloud-pricing"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("cloud-pricing"), |this| {
            this.child(widgets::help_popover_box(&[s.cloud_pricing_note.into()], p))
        })
        .child(field(
            s.label_cloud_base_url,
            p,
            Input::new(&panel.base_url).id("cloud-url"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("cloud-pricing")
                    .xsmall()
                    .label(s.btn_check_geo_pricing)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.cloud_check_pricing(cx);
                    })),
            ),
        );
    let mut pricing = pricing;
    if let Some(quote) = panel.plan_quote.clone() {
        pricing = pricing.child(emphasis(quote, p.info));
    }

    let entitlement = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(s.cloud_entitlement_heading, p))
                .child(widgets::help_icon_button(
                    "cloud-entitlement-help",
                    "cloud-entitlement",
                    app.active_help_topic == Some("cloud-entitlement"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("cloud-entitlement"), |this| {
            this.child(widgets::help_popover_box(
                &[s.cloud_entitlement_note.into()],
                p,
            ))
        })
        .child(field(
            s.label_invite_code,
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
                        .label(s.btn_activate_trial)
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_activate(cx);
                        })),
                )
                .child(
                    Button::new("cloud-status")
                        .xsmall()
                        .label(s.btn_check_status)
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_status(cx);
                        })),
                ),
        );
    let mut entitlement = entitlement;
    if let Some(text) = panel.entitlement.clone() {
        entitlement = entitlement.child(emphasis(text, p.success));
    }

    let redeem = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(s.cloud_redeem_heading, p))
                .child(widgets::help_icon_button(
                    "cloud-redeem-help",
                    "cloud-redeem",
                    app.active_help_topic == Some("cloud-redeem"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("cloud-redeem"), |this| {
            this.child(widgets::help_popover_box(&[s.cloud_redeem_note.into()], p))
        })
        .child(field(
            s.label_redeem_code,
            p,
            Input::new(&panel.redeem_code).id("cloud-redeem"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("cloud-redeem-run")
                    .xsmall()
                    .label(s.btn_redeem_code)
                    .disabled(busy || !enabled)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.cloud_redeem(cx);
                    })),
            ),
        );

    let transfer = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(widgets::field_label(s.cloud_transfer_heading, p))
                .child(widgets::help_icon_button(
                    "cloud-transfer-help",
                    "cloud-transfer",
                    app.active_help_topic == Some("cloud-transfer"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("cloud-transfer"), |this| {
            this.child(widgets::help_popover_box(
                &[s.cloud_transfer_note.into()],
                p,
            ))
        })
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("cloud-pull")
                        .xsmall()
                        .label(s.btn_pull_cloud)
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_pull(cx);
                        })),
                )
                .child(
                    Button::new("cloud-push")
                        .primary()
                        .xsmall()
                        .label(s.btn_push_sync_now)
                        .disabled(busy || !enabled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cloud_push(cx);
                        })),
                ),
        );
    let mut transfer = transfer;
    if let Some(etag) = panel.etag.clone() {
        transfer = transfer.child(emphasis(
            format!("{}{etag}", s.last_etag_prefix),
            p.muted_fg,
        ));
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
    if let Some(banner) = status_banner(&panel.status, locale, p) {
        body = body.child(banner);
    }
    body.into_any_element()
}

/// Render the multi-backend Sync Center.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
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
                    if cloud_enabled {
                        s.sync_chip_cloud_optin
                    } else {
                        s.sync_chip_e2ee_local
                    },
                    p.primary_fg,
                    p.primary,
                )),
        )
        .child(widgets::divider(p))
        .child(tab_bar(app, cx))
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
