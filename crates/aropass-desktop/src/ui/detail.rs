//! Right-hand detail pane: entry viewer, entry editor, and the secret
//! generator panel.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px, relative,
};

use aropass_core::VaultEntry;
use aropass_otp::{OtpAccount, OtpKind};
use aropass_view_logic::{passphrase_entropy_bits, password_entropy_bits};

use crate::app::{AropassApp, GenFlag, GenMode, ImportStatus};
use crate::i18n::Locale;
use crate::logic::{
    PasswordRating, PasswordStrength, format_file_size, rate_password, strength_from_entropy,
};

use super::palette::Palette;
use super::widgets::{self, Tone};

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

fn folder_quick_row(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    h_flex()
        .w_full()
        .min_w_0()
        .gap_2()
        .items_center()
        .child(widgets::field_label(s.label_folder, p))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(Input::new(&app.folder_edit).id("detail-folder-input")),
        )
        .child(
            Button::new("detail-set-folder")
                .xsmall()
                .label(s.btn_set_folder)
                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.apply_folder_to_selected(window, cx);
                })),
        )
        .into_any_element()
}

fn attachments_card(
    entry: &VaultEntry,
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let s = app.locale.s();
    let entry_id = entry.id.clone();
    let mut card = widgets::card(p).w_full().min_w_0().gap_2().child(
        h_flex()
            .w_full()
            .min_w_0()
            .justify_between()
            .items_center()
            .child(widgets::field_label(s.attachments_heading, p))
            .child(widgets::chip(
                entry.attachments.len().to_string(),
                p.on_primary_container,
                p.primary_container,
            )),
    );
    if entry.attachments.is_empty() {
        card = card.child(widgets::caption(s.attachments_empty, p));
    } else {
        let mut list = widgets::segmented_card(p);
        for attachment in &entry.attachments {
            let attachment_id = attachment.id.clone();
            let export_entry = entry_id.clone();
            let export_attachment = attachment.id.clone();
            let delete_entry = entry_id.clone();
            let delete_attachment = attachment.id.clone();
            let mut meta = format_file_size(attachment.size_bytes);
            if !attachment.mime_type.is_empty() {
                meta = format!("{meta} · {}", attachment.mime_type);
            }
            list = list.child(
                widgets::section_row(p).child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    widgets::txt(attachment.filename.clone())
                                        .text_size(px(12.0))
                                        .text_color(p.fg)
                                        .truncate(),
                                )
                                .child(widgets::caption(meta, p)),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(
                                    Button::new(gpui_kit::SharedString::from(format!(
                                        "attachment-export-{attachment_id}"
                                    )))
                                    .xsmall()
                                    .label(s.btn_export)
                                    .on_click(cx.listener(
                                        move |this, _: &ClickEvent, _window, cx| {
                                            this.export_attachment(
                                                &export_entry,
                                                &export_attachment,
                                                cx,
                                            );
                                        },
                                    )),
                                )
                                .child(
                                    Button::new(gpui_kit::SharedString::from(format!(
                                        "attachment-delete-{attachment_id}"
                                    )))
                                    .xsmall()
                                    .danger()
                                    .label(s.btn_delete)
                                    .on_click(cx.listener(
                                        move |this, _: &ClickEvent, _window, cx| {
                                            this.delete_attachment(
                                                &delete_entry,
                                                &delete_attachment,
                                                cx,
                                            );
                                        },
                                    )),
                                ),
                        ),
                ),
            );
        }
        card = card.child(list);
    }
    card = card
        .child(widgets::divider(p))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.attachment_path).id("attachment-path-input")),
                )
                .child(
                    Button::new("attachment-attach")
                        .xsmall()
                        .label(s.btn_attach)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.attach_file_to_selected(cx);
                        })),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_1()
                .child(widgets::field_label(s.label_export_dest, p))
                .child(Input::new(&app.attachment_export_path).id("attachment-export-path")),
        );
    if let Some(banner) = status_banner(&app.attachment_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

fn passkeys_card(
    entry: &VaultEntry,
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let s = app.locale.s();
    let entry_id = entry.id.clone();
    let mut card = widgets::card(p).w_full().min_w_0().gap_2().child(
        h_flex()
            .w_full()
            .min_w_0()
            .justify_between()
            .items_center()
            .child(widgets::field_label(s.passkeys_heading, p))
            .child(widgets::chip(
                entry.passkeys.len().to_string(),
                p.on_primary_container,
                p.primary_container,
            )),
    );
    if entry.passkeys.is_empty() {
        card = card.child(widgets::caption(s.passkeys_empty, p));
    } else {
        let mut list = widgets::segmented_card(p);
        for passkey in &entry.passkeys {
            let delete_entry = entry_id.clone();
            let delete_id = passkey.id.clone();
            let mut detail = passkey.user_name.clone();
            if detail.is_empty() {
                detail = passkey.rp_name.clone();
            } else if !passkey.rp_name.is_empty() && passkey.rp_name != passkey.rp_id {
                detail = format!("{} · {}", passkey.rp_name, detail);
            }
            detail = format!("{detail} · {}: {}", s.label_sign_count, passkey.sign_count);
            list = list.child(
                widgets::section_row(p).child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    widgets::txt(passkey.rp_id.clone())
                                        .text_size(px(12.0))
                                        .text_color(p.fg)
                                        .truncate(),
                                )
                                .child(widgets::caption(detail, p)),
                        )
                        .child(
                            Button::new(gpui_kit::SharedString::from(format!(
                                "passkey-delete-{delete_id}"
                            )))
                            .xsmall()
                            .danger()
                            .label(s.btn_delete)
                            .on_click(cx.listener(
                                move |this, _: &ClickEvent, _window, cx| {
                                    this.delete_passkey(&delete_entry, &delete_id, cx);
                                },
                            )),
                        ),
                ),
            );
        }
        card = card.child(list);
    }
    card = card
        .child(widgets::divider(p))
        .child(widgets::field_label(s.label_relying_party, p))
        .child(Input::new(&app.passkey_rp_id).id("passkey-rp-id"))
        .child(Input::new(&app.passkey_user_name).id("passkey-user-name"))
        .child(Input::new(&app.passkey_cred_id).id("passkey-cred-id"))
        .child(
            h_flex().gap_2().child(
                Button::new("passkey-add")
                    .xsmall()
                    .label(s.btn_add_passkey)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.add_passkey_to_selected(window, cx);
                    })),
            ),
        );
    if let Some(banner) = status_banner(&app.passkey_status, p) {
        card = card.child(banner);
    }
    card.into_any_element()
}

/// Compact strength / entropy badge shared by the editor and generator.
fn strength_chip(rating: PasswordRating, locale: Locale, p: Palette) -> AnyElement {
    let (fg, bg) = match rating.strength {
        PasswordStrength::Weak => (p.danger, p.danger.opacity(0.14)),
        PasswordStrength::Fair => (p.warning, p.warning.opacity(0.14)),
        PasswordStrength::Strong => (p.success, p.success.opacity(0.14)),
        PasswordStrength::VeryStrong => (p.info, p.info.opacity(0.14)),
    };
    widgets::chip(
        locale.strength_badge(rating.strength, rating.entropy_bits),
        fg,
        bg,
    )
    .into_any_element()
}

fn period_of(otp: &OtpAccount) -> u64 {
    match otp.kind {
        OtpKind::Totp { period } | OtpKind::Steam { period } if period > 0 => period,
        _ => 30,
    }
}

fn action_button(
    id: &'static str,
    label: &'static str,
    _p: Palette,
    cx: &mut Context<AropassApp>,
    handler: impl Fn(&mut AropassApp, &mut gpui_kit::Window, &mut Context<AropassApp>) + 'static,
) -> AnyElement {
    Button::new(id)
        .xsmall()
        .label(label)
        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| handler(this, window, cx)))
        .into_any_element()
}

fn value_block(
    label: &'static str,
    value: impl IntoElement,
    p: Palette,
    actions: Vec<AnyElement>,
) -> AnyElement {
    widgets::section_row(p)
        .child(widgets::field_label(label, p))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .items_center()
                .justify_between()
                .child(div().flex_1().min_w_0().child(value))
                .children(actions),
        )
        .into_any_element()
}

fn empty_state(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut root = div().relative().size_full().overflow_hidden();
    if super::shark::canvas_visibility(app.shark_mode).detail {
        root = root.child(super::shark::render_shark_backdrop(
            app,
            p,
            cx,
            Rc::clone(&app.solo_detail_shark),
        ));
    }
    // An opaque paper label keeps the one-line prompt crisp even when the
    // dense ASCII ocean sits directly behind it. A translucent wash let the
    // shark glyphs race through the text, which was hard to read on paper.
    root.child(
        div()
            .relative()
            .flex()
            .size_full()
            .items_center()
            .justify_center()
            .child(
                v_flex()
                    .items_center()
                    .gap_2()
                    .bg(p.surface_container_low)
                    .border_1()
                    .border_color(p.border.opacity(0.7))
                    .px_6()
                    .py_4()
                    .rounded(p.card_radius())
                    .child(
                        widgets::txt(s.select_entry_title)
                            .text_size(px(15.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.fg),
                    ),
            ),
    )
    .into_any_element()
}

fn entry_detail(
    entry: &VaultEntry,
    app: &AropassApp,
    p: Palette,
    layout: super::workspace::Layout,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let entry_id = entry.id.clone();
    let reveal = app.reveal_password;
    let password_value = entry.password.clone();
    let username_value = entry.username.clone();
    let title = entry.title.clone();
    let folder_label = entry
        .folder
        .as_deref()
        .map(str::trim)
        .filter(|folder| !folder.is_empty())
        .map_or_else(
            || String::from(s.unfiled),
            |folder| crate::app::display_folder_name(folder, locale),
        );
    let has_folder = entry
        .folder
        .as_deref()
        .is_some_and(|folder| !folder.trim().is_empty());

    let mut folder_row = h_flex().gap_1().items_center().child(widgets::chip(
        folder_label,
        p.on_primary_container,
        p.primary_container,
    ));
    if has_folder {
        folder_row = folder_row.child(
            Button::new("detail-clear-folder")
                .xsmall()
                .label(s.btn_clear_folder)
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.clear_selected_entry_folder(cx);
                })),
        );
    }

    let header = h_flex()
        .w_full()
        .gap_3()
        .items_center()
        .justify_between()
        .when(layout.compact(), |this| {
            this.child(
                Button::new("detail-back")
                    .xsmall()
                    .label("←")
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.clear_selection(cx);
                    })),
            )
        })
        .child(
            v_flex()
                .gap_1()
                .min_w_0()
                .child(
                    widgets::txt(title)
                        .text_size(px(19.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(p.fg),
                )
                .child(folder_row),
        )
        .child(
            h_flex()
                .gap_1()
                .child(
                    Button::new("edit-entry")
                        .xsmall()
                        .primary()
                        .label(s.btn_edit)
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.start_edit_selected(window, cx);
                        })),
                )
                .child(
                    Button::new("delete-entry")
                        .xsmall()
                        .danger()
                        .outline()
                        .label(s.btn_delete)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.delete_selected(cx);
                        })),
                ),
        );

    let mut identity = widgets::segmented_card(p);
    let user_field_label = s.field_name_username;
    identity = identity.child(value_block(
        s.label_username,
        widgets::txt(username_value.clone())
            .text_size(px(13.0))
            .text_color(p.fg),
        p,
        vec![action_button(
            "copy-username",
            s.btn_copy,
            p,
            cx,
            move |this, _window, cx| this.copy_text(&username_value, user_field_label, cx),
        )],
    ));

    let reveal_label = if reveal { s.btn_hide } else { s.btn_show };
    let pw_field_label = s.field_name_password;
    identity = identity.child(value_block(
        s.label_password,
        widgets::secret(password_value.clone(), reveal)
            .text_size(px(13.0))
            .text_color(p.fg),
        p,
        vec![
            action_button("toggle-reveal", reveal_label, p, cx, |this, _window, cx| {
                this.toggle_reveal_password(cx);
            }),
            action_button(
                "copy-password",
                s.btn_copy,
                p,
                cx,
                move |this, _window, cx| this.copy_text(&password_value, pw_field_label, cx),
            ),
        ],
    ));

    if let Some(url) = entry.url.clone() {
        let web_field_label = s.field_name_website;
        identity = identity.child(value_block(
            s.label_website,
            widgets::txt(url.clone())
                .text_size(px(12.5))
                .text_color(p.info),
            p,
            vec![action_button(
                "copy-url",
                s.btn_copy,
                p,
                cx,
                move |this, _window, cx| this.copy_text(&url, web_field_label, cx),
            )],
        ));
    }

    if !entry.notes.is_empty() {
        identity = identity.child(value_block(
            s.label_notes,
            widgets::txt(entry.notes.clone())
                .text_size(px(12.5))
                .text_color(p.muted_fg),
            p,
            Vec::new(),
        ));
    }

    let otp_card: AnyElement = match entry.otp.as_ref() {
        Some(otp) => {
            let code = otp
                .generate_at(app.now)
                .ok()
                .unwrap_or_else(|| String::from("------"));
            let next = otp.next_code_at(app.now).ok().flatten();
            let previous = otp.previous_code_at(app.now).ok().flatten();
            let remaining = otp.remaining_seconds(app.now);
            let period = period_of(otp);
            let ratio = match remaining {
                Some(left) => (left as f32 / period as f32).clamp(0.0, 1.0),
                None => 0.0,
            };
            let label = match otp.kind {
                OtpKind::Steam { .. } => s.otp_steam,
                OtpKind::Hotp { .. } => s.otp_hotp,
                OtpKind::Totp { .. } => s.otp_totp,
            };
            let issuer = if otp.issuer.is_empty() {
                entry.title.clone()
            } else {
                otp.issuer.clone()
            };
            let otp_field_label = s.field_name_otp;
            let mut card = widgets::card(p).gap_2();
            card = card
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(widgets::field_label(label, p))
                        .child(widgets::caption(issuer, p)),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .py_3()
                        .rounded(px(12.0))
                        .bg(p.surface_container_highest)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(widgets::code(code.clone(), 28.0, p.primary)),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(4.0))
                        .rounded_full()
                        .bg(p.outline_variant)
                        .child(
                            div()
                                .h_full()
                                .w(relative(ratio))
                                .rounded_full()
                                .bg(if ratio < 0.25 { p.warning } else { p.primary }),
                        ),
                )
                .child(
                    h_flex()
                        .gap_3()
                        .items_center()
                        .child(widgets::caption(
                            match remaining {
                                Some(left) => locale.seconds_remaining(left),
                                None => String::from(s.counter_based),
                            },
                            p,
                        ))
                        .child(widgets::caption(
                            locale.previous_code(previous.as_deref()),
                            p,
                        ))
                        .child(widgets::caption(locale.next_code(next.as_deref()), p))
                        .child(div().flex_1())
                        .child(action_button(
                            "copy-otp",
                            s.btn_copy_code,
                            p,
                            cx,
                            move |this, _w, cx| this.copy_text(&code, otp_field_label, cx),
                        )),
                );
            card.into_any_element()
        }
        None => widgets::card(p)
            .gap_1()
            .child(widgets::field_label(s.label_two_factor, p))
            .child(
                widgets::txt(s.no_authenticator_title)
                    .text_size(px(13.0))
                    .text_color(p.warning),
            )
            .into_any_element(),
    };

    let generator = generator_panel(app, p, cx);

    let folder_row = folder_quick_row(app, p, cx);
    let attachments = attachments_card(entry, app, p, cx);
    let passkeys = passkeys_card(entry, app, p, cx);
    let body = if layout.wide() {
        h_flex()
            .w_full()
            .min_w_0()
            .justify_center()
            .items_start()
            .child(
                h_flex()
                    .w_full()
                    .max_w(px(1400.0))
                    .min_w_0()
                    .items_start()
                    .gap_4()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_3()
                            .child(folder_row)
                            .child(identity)
                            .child(attachments),
                    )
                    .child(
                        v_flex()
                            .w(px(420.0))
                            .flex_shrink_0()
                            .gap_3()
                            .child(otp_card)
                            .child(passkeys)
                            .child(generator),
                    ),
            )
            .into_any_element()
    } else {
        v_flex()
            .w_full()
            .min_w_0()
            .gap_3()
            .child(folder_row)
            .child(identity)
            .child(otp_card)
            .child(attachments)
            .child(passkeys)
            .child(generator)
            .into_any_element()
    };

    v_flex()
        .size_full()
        .min_w_0()
        .gap_3()
        .p_4()
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_center()
                .child(div().w_full().max_w(px(1400.0)).min_w_0().child(header)),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("detail-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
        .child(
            h_flex()
                .w_full()
                .justify_center()
                .child(div().w_full().max_w(px(1400.0)).child(widgets::caption(
                    locale.entry_footer(&entry_id, entry.updated_at_ms / 1000),
                    p,
                ))),
        )
        .into_any_element()
}

fn generator_panel(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let panel = &app.generator;
    let mut card = widgets::card(p).gap_3();

    let bits = if panel.mode == GenMode::Password {
        password_entropy_bits(&panel.password_options())
    } else {
        passphrase_entropy_bits(&panel.passphrase_options())
    };
    let rating = PasswordRating {
        strength: strength_from_entropy(bits),
        entropy_bits: bits,
    };

    let mut tabs = h_flex().gap_1();
    for (mode, label, id) in [
        (GenMode::Password, s.gen_tab_password, "gen-tab-password"),
        (
            GenMode::Passphrase,
            s.gen_tab_passphrase,
            "gen-tab-passphrase",
        ),
    ] {
        let mut button = Button::new(id).xsmall().label(label);
        button = if panel.mode == mode {
            button.primary()
        } else {
            button
        };
        tabs = tabs.child(
            button.on_click(cx.listener(move |this, _: &ClickEvent, _w, cx| {
                this.set_gen_mode(mode, cx);
            })),
        );
    }

    card = card.child(
        h_flex()
            .justify_between()
            .items_center()
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(widgets::field_label(s.gen_heading, p))
                    .child(strength_chip(rating, locale, p)),
            )
            .child(tabs),
    );

    if panel.mode == GenMode::Password {
        card = card
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(widgets::caption(s.gen_length, p))
                    .child(
                        Button::new("gen-len-minus")
                            .xsmall()
                            .label("−")
                            .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| {
                                this.adjust_length(-1, cx);
                            })),
                    )
                    .child(widgets::code(panel.length.to_string(), 13.0, p.fg))
                    .child(
                        Button::new("gen-len-plus")
                            .xsmall()
                            .label("+")
                            .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| {
                                this.adjust_length(1, cx);
                            })),
                    ),
            )
            .child(flag_switch(
                "gen-upper",
                "A-Z",
                panel.uppercase,
                GenFlag::Uppercase,
                cx,
            ))
            .child(flag_switch(
                "gen-lower",
                "a-z",
                panel.lowercase,
                GenFlag::Lowercase,
                cx,
            ))
            .child(flag_switch(
                "gen-digits",
                "0-9",
                panel.digits,
                GenFlag::Digits,
                cx,
            ))
            .child(flag_switch(
                "gen-symbols",
                s.gen_symbols,
                panel.symbols,
                GenFlag::Symbols,
                cx,
            ))
            .child(flag_switch(
                "gen-ambiguous",
                s.gen_exclude_ambiguous,
                panel.exclude_ambiguous,
                GenFlag::ExcludeAmbiguous,
                cx,
            ));
    } else {
        card = card
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(widgets::caption(s.gen_words, p))
                    .child(Button::new("gen-words-minus").xsmall().label("−").on_click(
                        cx.listener(|this, _: &ClickEvent, _w, cx| {
                            this.adjust_words(-1, cx);
                        }),
                    ))
                    .child(widgets::code(panel.word_count.to_string(), 13.0, p.fg))
                    .child(Button::new("gen-words-plus").xsmall().label("+").on_click(
                        cx.listener(|this, _: &ClickEvent, _w, cx| {
                            this.adjust_words(1, cx);
                        }),
                    )),
            )
            .child(flag_switch(
                "gen-cap",
                s.gen_capitalize,
                panel.capitalize,
                GenFlag::Capitalize,
                cx,
            ))
            .child(flag_switch(
                "gen-number",
                s.gen_include_number,
                panel.include_number,
                GenFlag::IncludeNumber,
                cx,
            ));
    }

    card = card.child(
        h_flex()
            .gap_2()
            .child(
                Button::new("gen-run")
                    .xsmall()
                    .label(s.btn_generate)
                    .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| this.generate(cx))),
            )
            .child(
                Button::new("gen-adopt")
                    .xsmall()
                    .label(s.btn_use)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.adopt_generated(window, cx);
                    })),
            ),
    );

    if let Some(output) = panel.output.clone() {
        card = card.child(
            div()
                .w_full()
                .p_3()
                .rounded(px(12.0))
                .bg(p.surface_container_high)
                .child(widgets::code(output, 13.0, p.fg)),
        );
    }
    if let Some(error) = panel.error.clone() {
        card = card.child(widgets::banner(error, Tone::Danger, p));
    }

    card.into_any_element()
}

fn flag_switch(
    id: &'static str,
    label: &'static str,
    checked: bool,
    flag: GenFlag,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    Switch::new(id)
        .checked(checked)
        .label(label)
        .on_change(cx.listener(move |this, value: &bool, _window, cx| {
            this.set_gen_flag(flag, *value, cx);
        }))
        .into_any_element()
}

fn editor_form(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let locale = app.locale;
    let s = locale.s();
    let Some(editor) = app.editor.as_ref() else {
        return empty_state(app, p, cx);
    };
    let reveal = editor.reveal;
    let favorite = editor.favorite;
    let masking_hint = if reveal {
        s.hide_password
    } else {
        s.show_password
    };
    let is_new = editor.entry_id.is_none();
    let password_value = editor.password.read(cx).value().to_string();

    v_flex()
        .size_full()
        .min_w_0()
        .gap_3()
        .p_4()
        .key_context("EntryEditor")
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .justify_between()
                .items_center()
                .child(widgets::heading(
                    if is_new {
                        s.editor_new_title
                    } else {
                        s.editor_edit_title
                    },
                    p,
                ))
                .when(
                    app.session
                        .as_ref()
                        .is_some_and(|sess| !sess.is_persistent()),
                    |this| this.child(widgets::caption(s.demo_vault_memory_only, p)),
                ),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("editor-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(
                    widgets::card(p)
                        .w_full()
                        .min_w_0()
                        .gap_3()
                        .when(is_new, |this| {
                            let hint = match locale {
                                crate::i18n::Locale::ZhCn => "快速模板",
                                crate::i18n::Locale::Ja => "クイックテンプレート",
                                crate::i18n::Locale::Ko => "빠른 템플릿",
                                crate::i18n::Locale::Es => "Plantilla rápida",
                                crate::i18n::Locale::Fr => "Modèle rapide",
                                _ => "Start from a template",
                            };
                            let mut row = h_flex().w_full().gap_2().flex_wrap().items_center();
                            for template in crate::app::EntryTemplate::ALL {
                                row = row.child(
                                    Button::new(template.id())
                                        .xsmall()
                                        .label(template.label(locale))
                                        .on_click(cx.listener(
                                            move |this, _: &ClickEvent, window, cx| {
                                                this.apply_entry_template(template, window, cx);
                                            },
                                        )),
                                );
                            }
                            this.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .child(widgets::caption(hint, p))
                                    .child(row),
                            )
                        })
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label(s.label_title, p))
                                .child(Input::new(&editor.title).id("editor-title")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label(s.label_username, p))
                                .child(Input::new(&editor.username).id("editor-username")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(widgets::field_label(s.label_password, p))
                                        .child(strength_chip(
                                            rate_password(&password_value),
                                            locale,
                                            p,
                                        )),
                                )
                                .child(Input::new(&editor.password).id("editor-password"))
                                .child(
                                    Switch::new("editor-reveal")
                                        .checked(reveal)
                                        .label(masking_hint)
                                        .on_change(cx.listener(
                                            |this, _value: &bool, window, cx| {
                                                this.toggle_editor_reveal(window, cx);
                                            },
                                        )),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label(s.label_website, p))
                                .child(Input::new(&editor.url).id("editor-url")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label(s.label_folder, p))
                                .child(Input::new(&editor.folder).id("editor-folder")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label(s.label_notes, p))
                                .child(Input::new(&editor.notes).id("editor-notes")),
                        )
                        .child(widgets::divider(p))
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .child(widgets::field_label(s.label_authenticator, p))
                                        .child(widgets::help_icon_button(
                                            "editor-otp-help",
                                            "editor-otp",
                                            app.active_help_topic == Some("editor-otp"),
                                            p,
                                            cx,
                                        )),
                                )
                                .when(app.active_help_topic == Some("editor-otp"), |this| {
                                    this.child(widgets::help_popover_box(
                                        &[s.editor_otp_hint.into()],
                                        p,
                                    ))
                                })
                                .child(Input::new(&editor.otp_secret).id("editor-otp-secret"))
                                .child(Input::new(&editor.otp_issuer).id("editor-otp-issuer")),
                        )
                        .child(
                            Switch::new("editor-favorite")
                                .checked(favorite)
                                .label(s.favourite)
                                .on_change(cx.listener(|this, value: &bool, _window, cx| {
                                    this.set_editor_favorite(*value, cx);
                                })),
                        ),
                ),
        )
        .child(
            h_flex()
                .gap_2()
                .child(
                    Button::new("editor-save")
                        .primary()
                        .label(s.btn_save_entry)
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.save_editor(window, cx);
                        })),
                )
                .child(
                    Button::new("editor-cancel")
                        .label(s.btn_cancel)
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cancel_edit(cx);
                        })),
                ),
        )
        .into_any_element()
}

/// Render the detail pane for the current selection or editor.
pub fn render(
    app: &AropassApp,
    p: Palette,
    layout: super::workspace::Layout,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    if app.editor.is_some() {
        return editor_form(app, p, cx);
    }
    match app
        .selected
        .as_ref()
        .and_then(|id| app.snapshot().and_then(|snapshot| snapshot.entries.get(id)))
        .filter(|entry| !entry.is_deleted())
    {
        Some(entry) => entry_detail(entry, app, p, layout, cx),
        None => empty_state(app, p, cx),
    }
}
