//! Vault & Tools: import / export, master password rotation, and session hardening.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Disableable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, ImportStatus};
use crate::i18n::{SharkMode, SharkStyle, Strings};
use crate::logic::{AutoLockTimeout, BrowserHostTarget, ThemeSeed, native_host_manifest_preview};
use crate::windows_hello::HelloAvailability;

use super::palette::Palette;
use super::widgets::{self, Tone};

fn hello_availability_label(availability: HelloAvailability, s: &Strings) -> &'static str {
    match availability {
        HelloAvailability::Available => s.hello_available,
        HelloAvailability::NotConfigured => s.hello_not_configured,
        HelloAvailability::Unavailable => s.hello_unavailable,
    }
}

/// `Off | Solo | Ocean` pills; `Solo` and `Ocean` stay English in every locale.
fn shark_mode_switcher(app: &AropassApp, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut row = h_flex().gap_1().flex_wrap();
    for mode in SharkMode::ALL {
        let (id, label) = match mode {
            SharkMode::Off => ("shark-mode-off", s.shark_mode_off),
            SharkMode::Solo => ("shark-mode-solo", s.shark_mode_solo),
            SharkMode::Ocean => ("shark-mode-ocean", s.shark_mode_ocean),
        };
        let mut button = Button::new(id).xsmall().rounded_full().label(label);
        button = if app.shark_mode == mode {
            button.primary()
        } else {
            button.secondary()
        };
        row = row.child(
            button.on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.set_shark_mode(mode, cx);
            })),
        );
    }
    row.into_any_element()
}

/// `Mono | Prism` pills, freely combinable with `Solo` or `Ocean`.
fn shark_style_switcher(app: &AropassApp, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut row = h_flex().gap_1().flex_wrap();
    for style in SharkStyle::ALL {
        let (id, label) = match style {
            SharkStyle::Mono => ("shark-style-mono", s.shark_style_mono),
            SharkStyle::Prism => ("shark-style-prism", s.shark_style_prism),
        };
        let mut button = Button::new(id).xsmall().rounded_full().label(label);
        button = if app.shark_style == style {
            button.primary()
        } else {
            button.secondary()
        };
        row = row.child(
            button.on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.set_shark_style(style, cx);
            })),
        );
    }
    row.into_any_element()
}

/// Placement row plus the style row that only applies while a shark is visible.
fn shark_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut block = v_flex()
        .w_full()
        .min_w_0()
        .gap_2()
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(widgets::caption(s.shark_bg_label, p))
                .child(widgets::help_icon_button(
                    "shark-help",
                    "shark",
                    app.active_help_topic == Some("shark"),
                    p,
                    cx,
                )),
        )
        .child(shark_mode_switcher(app, cx));
    if app.shark_mode.is_active() {
        block = block.child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .child(widgets::caption(s.shark_style_label, p))
                .child(shark_style_switcher(app, cx)),
        );
    }
    block.into_any_element()
}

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
    widgets::caption(text, p)
        .w_full()
        .min_w_0()
        .into_any_element()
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
    let locale = app.locale;
    let s = locale.s();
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
                            widgets::txt(locale.theme_seed_label(seed))
                                .text_size(px(12.5))
                                .text_color(p.fg),
                        ),
                )
                .child(widgets::chip(
                    if active { s.chip_active } else { s.chip_select },
                    chip_fg,
                    chip_bg,
                )),
        )
        .into_any_element()
}

fn appearance_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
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
                .child(widgets::field_label(s.appearance_heading, p))
                .child(widgets::chip(
                    "MATERIAL 3",
                    p.on_primary_container,
                    p.primary_container,
                )),
        )
        .child(seeds)
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::caption(s.light_dark_mode, p))
                .child(
                    Switch::new("appearance-dark")
                        .checked(app.dark)
                        .label(s.switch_dark)
                        .on_change(cx.listener(|this, value: &bool, _window, cx| {
                            this.set_dark(*value, cx);
                        })),
                ),
        )
        .child(widgets::divider(p))
        .child(shark_card(app, p, cx))
        .when(app.active_help_topic == Some("shark"), |this| {
            this.child(widgets::help_popover_box(
                &[s.help_shark_title.into(), s.help_shark_body.into()],
                p,
            ))
        })
        .child(widgets::divider(p))
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .child(widgets::caption(s.lang_label, p))
                .child(super::workspace::language_switcher("settings", app, cx)),
        )
        .into_any_element()
}

fn import_export_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let tools = &app.tools;
    let busy = matches!(tools.import_status, ImportStatus::Working(_))
        || matches!(tools.export_status, ImportStatus::Working(_))
        || matches!(tools.keepass_status, ImportStatus::Working(_))
        || matches!(tools.onepassword_status, ImportStatus::Working(_));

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
                .child(widgets::field_label(s.import_export_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::chip(
                            "JSON · CSV · XML · KDBX · 1PUX",
                            p.primary_fg,
                            p.primary,
                        ))
                        .child(widgets::help_icon_button(
                            "import-export-help",
                            "import-export",
                            app.active_help_topic == Some("import-export"),
                            p,
                            cx,
                        )),
                ),
        )
        .when(app.active_help_topic == Some("import-export"), |this| {
            this.child(widgets::help_popover_box(
                &[
                    s.import_bw_note.into(),
                    s.import_csv_note.into(),
                    s.export_note.into(),
                ],
                p,
            ))
        })
        .child(widgets::divider(p))
        .child(field(
            s.label_bw_json_file,
            p,
            Input::new(&tools.import_json_path).id("tools-json-path"),
        ))
        .child(field(
            s.label_bw_json_inline,
            p,
            Input::new(&tools.import_json_text).id("tools-json-text"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-import-json")
                    .primary()
                    .xsmall()
                    .label(s.btn_import_bw_json)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.import_bitwarden(cx);
                    })),
            ),
        )
        .child(widgets::divider(p))
        .child(field(
            s.label_browser_csv_file,
            p,
            Input::new(&tools.import_csv_path).id("tools-csv-path"),
        ))
        .child(field(
            s.label_browser_csv_inline,
            p,
            Input::new(&tools.import_csv_text).id("tools-csv-text"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-import-csv")
                    .xsmall()
                    .label(s.btn_import_browser_csv)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.import_browser_csv(cx);
                    })),
            ),
        )
        .child(widgets::divider(p))
        // KeePass XML (file or inline document) + KeePass XML export.
        .child(note(s.import_keepass_note, p))
        .child(field(
            s.label_keepass_xml_file,
            p,
            Input::new(&tools.import_keepass_xml_path).id("tools-keepass-xml-path"),
        ))
        .child(field(
            s.label_keepass_xml_inline,
            p,
            Input::new(&tools.import_keepass_xml_text).id("tools-keepass-xml-text"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-import-keepass-xml")
                        .primary()
                        .xsmall()
                        .label(s.btn_import_keepass_xml)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.import_keepass_xml(cx);
                        })),
                )
                .child(
                    Button::new("tools-export-keepass-xml")
                        .xsmall()
                        .label(s.btn_export_keepass_xml)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.export_keepass_xml(cx);
                        })),
                ),
        )
        .child(widgets::divider(p))
        // KeePass KDBX (encrypted database).
        .child(note(s.import_kdbx_note, p))
        .child(field(
            s.label_kdbx_file,
            p,
            Input::new(&tools.import_kdbx_path).id("tools-kdbx-path"),
        ))
        .child(field(
            s.label_kdbx_password,
            p,
            Input::new(&tools.import_kdbx_password).id("tools-kdbx-password"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-import-kdbx")
                    .primary()
                    .xsmall()
                    .label(s.btn_import_kdbx)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.import_keepass_kdbx(cx);
                    })),
            ),
        )
        .child(widgets::divider(p))
        // 1Password 1PUX archive and CSV export.
        .child(note(s.import_1password_note, p))
        .child(field(
            s.label_1pux_file,
            p,
            Input::new(&tools.import_1pux_path).id("tools-1pux-path"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-import-1pux")
                    .primary()
                    .xsmall()
                    .label(s.btn_import_1pux)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.import_1password_1pux(cx);
                    })),
            ),
        )
        .child(field(
            s.label_1p_csv_file,
            p,
            Input::new(&tools.import_1p_csv_path).id("tools-1p-csv-path"),
        ))
        .child(field(
            s.label_1p_csv_inline,
            p,
            Input::new(&tools.import_1p_csv_text).id("tools-1p-csv-text"),
        ))
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-import-1p-csv")
                    .xsmall()
                    .label(s.btn_import_1p_csv)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.import_1password_csv(cx);
                    })),
            ),
        )
        .child(widgets::divider(p))
        .child(field(
            s.label_export_dest,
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
                        .primary()
                        .xsmall()
                        .label(s.btn_export_bw_json)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.export_bitwarden(cx);
                        })),
                )
                .child(
                    Button::new("tools-export-xml")
                        .xsmall()
                        .label(s.btn_export_keepass_xml)
                        .disabled(busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.export_keepass_xml(cx);
                        })),
                ),
        );

    for status in [
        &tools.import_status,
        &tools.export_status,
        &tools.keepass_status,
        &tools.onepassword_status,
    ] {
        if let Some(banner) = status_banner(status, p) {
            card = card.child(banner);
        }
    }
    card.into_any_element()
}

fn rotate_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let tools = &app.tools;
    let busy = matches!(tools.rotate_status, ImportStatus::Working(_));
    let persistent = app
        .session
        .as_ref()
        .is_some_and(|session| session.is_persistent());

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
                .child(widgets::field_label(s.rotate_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::chip(
                            if persistent {
                                s.chip_file_backed
                            } else {
                                s.chip_demo_memory
                            },
                            p.muted_fg,
                            p.muted,
                        ))
                        .child(widgets::help_icon_button(
                            "rotate-help",
                            "rotate",
                            app.active_help_topic == Some("rotate"),
                            p,
                            cx,
                        )),
                ),
        )
        .when(app.active_help_topic == Some("rotate"), |this| {
            this.child(widgets::help_popover_box(&[s.help_rotate_body.into()], p))
        })
        .child(widgets::divider(p))
        .child(field(
            s.label_current_master_pw,
            p,
            Input::new(&tools.current_password).id("tools-current-password"),
        ))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(field(
                    s.label_new_master_pw,
                    p,
                    Input::new(&tools.new_password).id("tools-new-password"),
                ))
                .child(field(
                    s.label_confirm_new_pw,
                    p,
                    Input::new(&tools.confirm_password).id("tools-confirm-password"),
                )),
        )
        .child(
            h_flex().w_full().min_w_0().gap_2().flex_wrap().child(
                Button::new("tools-rotate")
                    .primary()
                    .xsmall()
                    .label(s.btn_rotate_pw)
                    .disabled(busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.rotate_master_password(window, cx);
                    })),
            ),
        );

    if let Some(banner) = status_banner(&tools.rotate_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

fn security_card(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let mut lock_row = h_flex().w_full().min_w_0().gap_1().flex_wrap();
    for timeout in AutoLockTimeout::ALL {
        let mut button = Button::new(timeout.id())
            .xsmall()
            .label(locale.auto_lock_label(timeout));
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
                .child(widgets::field_label(s.session_sec_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::chip(
                            if app.clipboard.enabled {
                                s.chip_clipboard_armed
                            } else {
                                s.chip_clipboard_off
                            },
                            if app.clipboard.enabled {
                                p.success
                            } else {
                                p.muted_fg
                            },
                            p.muted,
                        ))
                        .child(widgets::help_icon_button(
                            "session-help",
                            "session",
                            app.active_help_topic == Some("session"),
                            p,
                            cx,
                        )),
                ),
        )
        .when(app.active_help_topic == Some("session"), |this| {
            this.child(widgets::help_popover_box(&[s.help_session_body.into()], p))
        })
        .child(widgets::divider(p))
        .child(widgets::field_label(s.autolock_heading, p))
        .child(lock_row)
        .child(note(locale.auto_lock_caption(app.auto_lock), p))
        .child(widgets::divider(p))
        .child(
            Switch::new("tools-clipboard")
                .checked(app.clipboard.enabled)
                .label(s.switch_clipboard_clear)
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_clipboard_clear(*value, cx);
                })),
        );

    if let Some(left) = countdown {
        card = card.child(
            widgets::banner(locale.clipboard_clears_in(left), Tone::Warning, p).into_any_element(),
        );
    }

    // System tray resident mode.
    card = card
        .child(widgets::divider(p))
        .child(widgets::field_label(s.tray_heading, p))
        .child(
            Switch::new("tools-tray-enabled")
                .checked(app.desktop_prefs.tray_enabled)
                .label(s.switch_tray_enabled)
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_tray_enabled(*value, cx);
                })),
        )
        .child(
            Switch::new("tools-minimize-tray")
                .checked(app.desktop_prefs.minimize_to_tray)
                .label(s.switch_minimize_to_tray)
                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                    this.set_minimize_to_tray(*value, cx);
                })),
        )
        .child(
            h_flex().w_full().min_w_0().gap_2().child(
                Button::new("tools-quick-lock")
                    .xsmall()
                    .label(s.btn_quick_lock)
                    .disabled(!app.is_unlocked())
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.quick_lock(window, cx);
                    })),
            ),
        );

    // Windows Hello biometric unlock.
    let availability_label = if app.hello_checking {
        s.hello_checking
    } else {
        hello_availability_label(app.hello_availability, s)
    };
    card = card
        .child(widgets::divider(p))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .gap_2()
                .child(widgets::field_label(s.hello_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .flex_wrap()
                        .child(widgets::chip(
                            availability_label,
                            if app.hello_availability == HelloAvailability::Available {
                                p.success
                            } else {
                                p.muted_fg
                            },
                            p.muted,
                        ))
                        .child(widgets::chip(
                            if app.hello_enrolled {
                                s.hello_status_enrolled
                            } else {
                                s.hello_status_not_enrolled
                            },
                            if app.hello_enrolled {
                                p.success
                            } else {
                                p.muted_fg
                            },
                            p.muted,
                        )),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .flex_wrap()
                .child(
                    Button::new("tools-hello-enroll")
                        .primary()
                        .xsmall()
                        .label(s.btn_enroll_hello)
                        .disabled(!app.is_unlocked())
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.enroll_windows_hello(cx);
                        })),
                )
                .child(
                    Button::new("tools-hello-disable")
                        .xsmall()
                        .label(s.btn_disable_hello)
                        .disabled(!app.hello_enrolled)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.disable_windows_hello(cx);
                        })),
                ),
        );
    if let Some(banner) = status_banner(&app.hello_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

fn browser_extension_card(
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let tools = &app.tools;
    let target = tools.manifest_target;
    let extension_id = tools.extension_id.read(cx).value().to_string();
    let host_path = tools.native_host_path.read(cx).value().to_string();
    let preview = if extension_id.trim().is_empty() {
        format!("// {}", locale.enter_extension_id())
    } else {
        native_host_manifest_preview(target, &host_path, &extension_id)
            .unwrap_or_else(|err| format!("// {err}"))
    };

    let mut tabs = h_flex().gap_1().flex_wrap();
    for candidate in BrowserHostTarget::ALL {
        let mut button = Button::new(candidate.id())
            .xsmall()
            .label(locale.host_target_label(candidate));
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
                .child(widgets::field_label(s.browser_companion_heading, p))
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(widgets::chip(s.chip_native_messaging, p.info, p.muted))
                        .child(widgets::help_icon_button(
                            "native-host-help",
                            "native-host",
                            app.active_help_topic == Some("native-host"),
                            p,
                            cx,
                        )),
                ),
        )
        .when(app.active_help_topic == Some("native-host"), |this| {
            this.child(widgets::help_popover_box(
                &[
                    s.help_native_host_body.into(),
                    locale
                        .host_privacy_note(aropass_native_host::NATIVE_HOST_NAME)
                        .into(),
                ],
                p,
            ))
        })
        .child(widgets::divider(p))
        .child(field(
            s.label_ext_id,
            p,
            Input::new(&tools.extension_id).id("tools-extension-id"),
        ))
        .child(field(
            s.label_native_host_bin,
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
                            format!(
                                "{}{}",
                                s.live_preview_prefix,
                                locale.host_target_label(target)
                            ),
                            p,
                        ))
                        .child(widgets::caption(s.preview_readonly_local, p)),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .p_3()
                        .rounded(px(12.0))
                        .bg(p.surface_container_high)
                        .child(widgets::txt(preview).text_size(px(10.5)).text_color(
                            if extension_id.trim().is_empty() {
                                p.warning
                            } else {
                                p.fg
                            },
                        )),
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
                        .label(s.btn_copy_chrome_manifest)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.copy_native_host_manifest(BrowserHostTarget::Chromium, cx);
                        })),
                )
                .child(
                    Button::new("copy-firefox-manifest")
                        .xsmall()
                        .label(s.btn_copy_firefox_manifest)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.copy_native_host_manifest(BrowserHostTarget::Firefox, cx);
                        })),
                ),
        );

    if let Some(banner) = status_banner(&tools.manifest_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

/// Render the Vault & Tools screen.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let count = app
        .session
        .as_ref()
        .map_or(0, |session| session.active_entry_count());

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
                    app.locale.items_count(count),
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
