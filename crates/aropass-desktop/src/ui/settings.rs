//! Vault & Tools: import / export, master password rotation, and session hardening.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable, Sizable, h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, ImportStatus};
use crate::logic::{AutoLockTimeout, BrowserHostTarget, ThemeSeed, native_host_manifest_preview};

use super::palette::Palette;
use super::widgets::{self, Tone};

fn field(label: &'static str, p: Palette, input: impl IntoElement) -> AnyElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(widgets::field_label(label, p))
        .child(div().w_full().min_w_0().child(input))
        .into_any_element()
}

fn note(text: impl Into<gpui_kit::SharedString>, p: Palette) -> AnyElement {
    widgets::caption(text, p).w_full().min_w_0().into_any_element()
}

fn status_banner(status: &ImportStatus, p: Palette) -> Option<AnyElement> {
    match status {
        ImportStatus::Idle => None,
        ImportStatus::Working(message) => {
            Some(widgets::banner(message.clone(), Tone::Info, p).into_any_element())
        }
        ImportStatus::Success(message) => {
            Some(widgets::banner(message.clone(), Tone::Success, p).into_any_element())
        }
        ImportStatus::Failure(message) => {
            Some(widgets::banner(message.clone(), Tone::Danger, p).into_any_element())
        }
    }
}

fn seed_row(
    app: &AropassApp,
    seed: ThemeSeed,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let active = app.theme_seed == seed;
    let swatch = Palette::tonal(app.dark, seed).primary;
    let (chip_fg, chip_bg) = if active {
        (p.on_secondary_container, p.secondary_container)
    } else {
        (p.muted_fg, p.muted)
    };

    widgets::section_row(p)
        .id(seed.id())
        .cursor_pointer()
        .hover(move |style| style.bg(p.hover))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.set_theme_seed(seed, cx);
        }))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(div().w(px(10.0)).h(px(10.0)).rounded_full().bg(swatch))
                        .child(
                            widgets::txt(seed.label())
                                .text_size(px(12.5))
                                .text_color(p.fg),
                        ),
                )
                .child(widgets::chip(
                    if active { "ACTIVE" } else { "SELECT" },
                    chip_fg,
                    chip_bg,
                )),
        )
        .into_any_element()
}

fn appearance_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let mut seeds = widgets::segmented_card(p);
    for seed in ThemeSeed::ALL {
        seeds = seeds.child(seed_row(app, seed, p, cx));
    }

    widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("APPEARANCE", p))
                .child(widgets::chip(
                    "MATERIAL 3",
                    p.on_primary_container,
                    p.primary_container,
                )),
        )
        .child(widgets::caption(
            "One curated ramp drives every surface, container, and accent. Pick a seed, then flip the mode.",
            p,
        ))
        .child(seeds)
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::caption("Light / dark mode", p))
                .child(
                    Switch::new("appearance-dark")
                        .checked(app.dark)
                        .label("Dark")
                        .on_change(cx.listener(|this, value: &bool, _window, cx| {
                            this.set_dark(*value, cx);
                        })),
                ),
        )
        .into_any_element()
}

fn import_export_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let tools = &app.tools;
    let busy = matches!(tools.import_status, ImportStatus::Working(_))
        || matches!(tools.export_status, ImportStatus::Working(_));

    let mut card = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("IMPORT / EXPORT", p))
                .child(widgets::chip("JSON · CSV", p.primary_fg, p.primary)),
        )
        .child(widgets::divider(p))
        .child(field(
            "BITWARDEN JSON — FILE PATH",
            p,
            Input::new(&tools.import_json_path).id("tools-json-path"),
        ))
        .child(field(
            "BITWARDEN JSON — INLINE",
            p,
            Input::new(&tools.import_json_text).id("tools-json-text"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-import-json")
                        .primary()
                        .xsmall()
                        .label("Import Bitwarden JSON")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.import_bitwarden(cx);
                        })),
                )
                .child(note(
                    "LWW-merges into the open vault, then re-seals the file on disk.",
                    p,
                )),
        )
        .child(widgets::divider(p))
        .child(field(
            "BROWSER CSV — FILE PATH",
            p,
            Input::new(&tools.import_csv_path).id("tools-csv-path"),
        ))
        .child(field(
            "BROWSER CSV — INLINE",
            p,
            Input::new(&tools.import_csv_text).id("tools-csv-text"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-import-csv")
                        .xsmall()
                        .label("Import Browser CSV")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.import_browser_csv(cx);
                        })),
                )
                .child(note("Chrome, Edge, Brave, and Firefox password exports.", p)),
        )
        .child(widgets::divider(p))
        .child(field(
            "EXPORT DESTINATION",
            p,
            Input::new(&tools.export_path).id("tools-export-path"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-export")
                        .xsmall()
                        .label("Export Bitwarden JSON")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.export_bitwarden(cx);
                        })),
                )
                .child(note(
                    "Writes every active entry atomically — portable, unencrypted, zero lock-in.",
                    p,
                )),
        );

    if let Some(banner) = status_banner(&tools.import_status, p) {
        card = card.child(banner);
    }
    if let Some(banner) = status_banner(&tools.export_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

fn rotate_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let tools = &app.tools;
    let busy = matches!(tools.rotate_status, ImportStatus::Working(_));
    let persistent = app.session.as_ref().is_some_and(|session| session.is_persistent());

    let mut card = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("ROTATE MASTER PASSWORD", p))
                .child(widgets::chip(
                    if persistent { "FILE-BACKED" } else { "DEMO · MEMORY" },
                    p.muted_fg,
                    p.muted,
                )),
        )
        .child(widgets::divider(p))
        .child(field(
            "CURRENT MASTER PASSWORD",
            p,
            Input::new(&tools.current_password).id("tools-current-password"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    "NEW MASTER PASSWORD",
                    p,
                    Input::new(&tools.new_password).id("tools-new-password"),
                ))
                .child(field(
                    "CONFIRM NEW PASSWORD",
                    p,
                    Input::new(&tools.confirm_password).id("tools-confirm-password"),
                )),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-rotate")
                        .primary()
                        .xsmall()
                        .label("Rotate Master Password")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.rotate_master_password(window, cx);
                        })),
                )
                .child(note(
                    "Re-keys with a fresh 32-byte salt and keeps an encrypted pre-rekey backup.",
                    p,
                )),
        )
        .child(note(
            "The old password is verified against the envelope before anything is rewritten, so a typo never destroys a vault.",
            p,
        ));

    if let Some(banner) = status_banner(&tools.rotate_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

fn security_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let mut lock_row = h_flex().w_full().min_w_0().gap_1().flex_wrap();
    for timeout in AutoLockTimeout::ALL {
        let mut button = Button::new(timeout.id()).xsmall().label(timeout.label());
        if app.auto_lock == timeout {
            button = button.primary();
        }
        lock_row = lock_row.child(button.on_click(cx.listener(
            move |this, _: &ClickEvent, _window, cx| {
                this.set_auto_lock(timeout, cx);
            },
        )));
    }

    let countdown = app.clipboard.remaining_secs(app.now_millis());

    let mut card = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("SESSION SECURITY", p))
                .child(widgets::chip(
                    if app.clipboard.enabled { "CLIPBOARD ARMED" } else { "CLIPBOARD OFF" },
                    if app.clipboard.enabled { p.success } else { p.muted_fg },
                    p.muted,
                )),
        )
        .child(widgets::divider(p))
        .child(widgets::field_label("AUTO-LOCK WHEN IDLE", p))
        .child(lock_row)
        .child(note(app.auto_lock.caption(), p))
        .child(widgets::divider(p))
        .child(
            Switch::new("tools-clipboard")
                .checked(app.clipboard.enabled)
                .label("Clear the clipboard after copying a secret")
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_clipboard_clear(*value, cx);
                })),
        )
        .child(note(
            match countdown {
                Some(left) => format!(
                    "Copied secrets are wiped after {}s — this copy clears in {left}s.",
                    app.clipboard.clear_after_secs
                ),
                None => format!(
                    "Copied passwords and TOTP codes are overwritten with an empty string after {}s.",
                    app.clipboard.clear_after_secs
                ),
            },
            p,
        ))
        .child(note(
            "Both timers run inside the existing one-second ticker; locking wipes the decrypted snapshot and the master password.",
            p,
        ));

    if let Some(label) = app.clipboard.countdown_label(app.now_millis()) {
        card = card.child(widgets::banner(label, Tone::Warning, p).into_any_element());
    }
    card.into_any_element()
}

fn browser_extension_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let tools = &app.tools;
    let target = tools.manifest_target;
    let extension_id = tools.extension_id.read(cx).value().to_string();
    let host_path = tools.native_host_path.read(cx).value().to_string();
    let preview = native_host_manifest_preview(target, &host_path, &extension_id)
        .unwrap_or_else(|err| format!("// {err}"));

    let mut tabs = h_flex().gap_1().flex_wrap();
    for candidate in BrowserHostTarget::ALL {
        let mut button = Button::new(candidate.id()).xsmall().label(candidate.label());
        if candidate == target {
            button = button.primary();
        }
        tabs = tabs.child(button.on_click(cx.listener(
            move |this, _: &ClickEvent, _window, cx| {
                this.set_manifest_target(candidate, cx);
            },
        )));
    }

    let mut card = widgets::card(p)
        .w_full()
        .min_w_0()
        .gap_3()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::field_label("BROWSER EXTENSION COMPANION", p))
                .child(widgets::chip("NATIVE MESSAGING", p.info, p.muted)),
        )
        .child(widgets::divider(p))
        .child(field(
            "EXTENSION / ADD-ON ID",
            p,
            Input::new(&tools.extension_id).id("tools-extension-id"),
        ))
        .child(field(
            "NATIVE HOST BINARY",
            p,
            Input::new(&tools.native_host_path).id("tools-native-host-path"),
        ))
        .child(tabs)
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_1()
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(widgets::caption(
                            format!("LIVE PREVIEW · {}", target.label()),
                            p,
                        ))
                        .child(widgets::caption("read-only · generated locally", p)),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .p_2()
                        .rounded(px(10.0))
                        .bg(p.surface_container_high)
                        .child(
                            widgets::txt(preview)
                                .text_size(px(10.5))
                                .text_color(if extension_id.trim().is_empty() {
                                    p.warning
                                } else {
                                    p.fg
                                }),
                        ),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("copy-chrome-manifest")
                        .primary()
                        .xsmall()
                        .label("Copy Chrome / Edge Manifest")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.copy_native_host_manifest(BrowserHostTarget::Chromium, cx);
                        })),
                )
                .child(
                    Button::new("copy-firefox-manifest")
                        .xsmall()
                        .label("Copy Firefox Manifest")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.copy_native_host_manifest(BrowserHostTarget::Firefox, cx);
                        })),
                ),
        )
        .child(note(
            format!(
                "Host name {} · only https:// origins and loopback http:// localhost / 127.0.0.1 \
                 are matched · no cloud UUID, device digest, or vault secret ever leaves this machine.",
                aropass_native_host::NATIVE_HOST_NAME
            ),
            p,
        ))
        .child(note(
            "Drop the copied JSON into the browser's NativeMessagingHosts folder; \
             the host binary lives next to aropass-desktop.exe.",
            p,
        ));

    if let Some(banner) = status_banner(&tools.manifest_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

/// Render the Vault & Tools screen.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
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
                    format!(
                        "{} items",
                        app.session
                            .as_ref()
                            .map_or(0, |session| session.active_entry_count())
                    ),
                    p.primary_fg,
                    p.primary,
                )),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("tools-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(
                    v_flex()
                        .w_full()
                        .min_w_0()
                        .gap_3()
                        .child(appearance_card(app, p, cx))
                        .child(import_export_card(app, p, cx))
                        .child(rotate_card(app, p, cx))
                        .child(security_card(app, p, cx))
                        .child(browser_extension_card(app, p, cx)),
                ),
        )
        .child(super::workspace::status_strip(app, p, cx))
        .into_any_element()
}
