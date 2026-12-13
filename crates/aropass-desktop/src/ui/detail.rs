//! Right-hand detail pane: entry viewer, entry editor, and the secret
//! generator panel.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px, relative,
};

use aropass_core::VaultEntry;
use aropass_otp::{OtpAccount, OtpKind};
use aropass_view_logic::{passphrase_entropy_bits, password_entropy_bits};

use crate::app::{AropassApp, GenFlag, GenMode};
use crate::logic::{PasswordRating, PasswordStrength, rate_password, strength_from_entropy};

use super::palette::Palette;
use super::widgets::{self, Tone};

/// Compact strength / entropy badge shared by the editor and generator.
fn strength_chip(rating: PasswordRating, p: Palette) -> AnyElement {
    let (fg, bg) = match rating.strength {
        PasswordStrength::Weak => (p.danger, p.danger.opacity(0.14)),
        PasswordStrength::Fair => (p.warning, p.warning.opacity(0.14)),
        PasswordStrength::Strong => (p.success, p.success.opacity(0.14)),
        PasswordStrength::VeryStrong => (p.info, p.info.opacity(0.14)),
    };
    widgets::chip(
        format!(
            "{} · ~{:.0} bits",
            rating.strength.label(),
            rating.entropy_bits
        ),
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

fn empty_state(p: Palette) -> AnyElement {
    v_flex()
        .size_full()
        .justify_center()
        .items_center()
        .gap_2()
        .child(
            widgets::txt("Select an entry")
                .text_size(px(15.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.fg),
        )
        .child(widgets::caption(
            "Pick a login from the list, or press “+ New Entry” to add one.",
            p,
        ))
        .into_any_element()
}

fn entry_detail(entry: &VaultEntry, app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let entry_id = entry.id.clone();
    let reveal = app.reveal_password;
    let password_value = entry.password.clone();
    let username_value = entry.username.clone();
    let title = entry.title.clone();

    let header = h_flex()
        .w_full()
        .gap_3()
        .items_center()
        .justify_between()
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
                .child(widgets::caption(
                    entry
                        .folder
                        .clone()
                        .unwrap_or_else(|| String::from("Unfiled")),
                    p,
                )),
        )
        .child(
            h_flex()
                .gap_1()
                .child(
                    Button::new("edit-entry")
                        .xsmall()
                        .label("Edit")
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.start_edit_selected(window, cx);
                        })),
                )
                .child(
                    Button::new("delete-entry")
                        .xsmall()
                        .danger()
                        .label("Delete")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.delete_selected(cx);
                        })),
                ),
        );

    let mut identity = widgets::segmented_card(p);
    identity = identity.child(value_block(
        "USERNAME",
        widgets::txt(username_value.clone())
            .text_size(px(13.0))
            .text_color(p.fg),
        p,
        vec![action_button(
            "copy-username",
            "Copy",
            p,
            cx,
            move |this, _window, cx| this.copy_text(&username_value, "Username", cx),
        )],
    ));

    let reveal_label = if reveal { "Hide" } else { "Show" };
    identity = identity.child(value_block(
        "PASSWORD",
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
                "Copy",
                p,
                cx,
                move |this, _window, cx| this.copy_text(&password_value, "Password", cx),
            ),
        ],
    ));

    if let Some(url) = entry.url.clone() {
        identity = identity.child(value_block(
            "WEBSITE",
            widgets::txt(url.clone())
                .text_size(px(12.5))
                .text_color(p.info),
            p,
            vec![action_button("copy-url", "Copy", p, cx, move |this, _window, cx| {
                this.copy_text(&url, "Website", cx)
            })],
        ));
    }

    if !entry.notes.is_empty() {
        identity = identity.child(value_block(
            "NOTES",
            widgets::txt(entry.notes.clone())
                .text_size(px(12.5))
                .text_color(p.muted_fg),
            p,
            Vec::new(),
        ));
    }

    let otp_card: AnyElement = match entry.otp.as_ref() {
        Some(otp) => {
            let code = otp.generate_at(app.now).ok().unwrap_or_else(|| String::from("------"));
            let next = otp.next_code_at(app.now).ok().flatten();
            let remaining = otp.remaining_seconds(app.now);
            let period = period_of(otp);
            let ratio = match remaining {
                Some(left) => (left as f32 / period as f32).clamp(0.0, 1.0),
                None => 0.0,
            };
            let label = match otp.kind {
                OtpKind::Steam { .. } => "STEAM GUARD",
                OtpKind::Hotp { .. } => "HOTP COUNTER",
                OtpKind::Totp { .. } => "ONE-TIME PASSWORD",
            };
            let issuer = if otp.issuer.is_empty() {
                entry.title.clone()
            } else {
                otp.issuer.clone()
            };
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
                                Some(left) => format!("{left}s remaining"),
                                None => String::from("counter based"),
                            },
                            p,
                        ))
                        .child(widgets::caption(
                            match next.clone() {
                                Some(next_code) => format!("next {next_code}"),
                                None => String::from("next —"),
                            },
                            p,
                        ))
                        .child(div().flex_1())
                        .child(action_button("copy-otp", "Copy code", p, cx, move |this, _w, cx| {
                            this.copy_text(&code, "One-time code", cx)
                        })),
                );
            card.into_any_element()
        }
        None => widgets::card(p)
            .gap_1()
            .child(widgets::field_label("TWO-FACTOR", p))
            .child(widgets::txt("No authenticator attached")
                .text_size(px(13.0))
                .text_color(p.warning))
            .child(widgets::caption(
                "Add an otpauth:// URI or Base32 secret in the editor to enable live codes.",
                p,
            ))
            .into_any_element(),
    };

    let generator = generator_panel(app, p, cx);

    v_flex()
        .size_full()
        .min_w_0()
        .gap_3()
        .p_4()
        .child(header)
        .child(widgets::divider(p))
        .child(
            div()
                .id("detail-scroll")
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
                        .child(identity)
                        .child(otp_card)
                        .child(generator),
                ),
        )
        .child(
            widgets::caption(
                format!(
                    "Entry id {entry_id} · updated {}",
                    entry.updated_at_ms / 1000
                ),
                p,
            ),
        )
        .into_any_element()
}

fn generator_panel(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let panel = &app.generator;
    let mut card = widgets::card(p).gap_3();

    let (bits, estimate_note) = if panel.mode == GenMode::Password {
        (
            password_entropy_bits(&panel.password_options()),
            "estimated from the current length and character sets",
        )
    } else {
        (
            passphrase_entropy_bits(&panel.passphrase_options()),
            "estimated from the current word count and options",
        )
    };
    let rating = PasswordRating {
        strength: strength_from_entropy(bits),
        entropy_bits: bits,
    };

    let mut tabs = h_flex().gap_1();
    for (mode, label, id) in [
        (GenMode::Password, "Password", "gen-tab-password"),
        (GenMode::Passphrase, "Passphrase", "gen-tab-passphrase"),
    ] {
        let mut button = Button::new(id).xsmall().label(label);
        button = if panel.mode == mode {
            button.primary()
        } else {
            button
        };
        tabs = tabs.child(button.on_click(cx.listener(move |this, _: &ClickEvent, _w, cx| {
            this.set_gen_mode(mode, cx);
        })));
    }

    card = card
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(widgets::field_label("GENERATOR", p))
                        .child(strength_chip(rating, p)),
                )
                .child(tabs),
        )
        .child(widgets::caption(estimate_note, p));

    if panel.mode == GenMode::Password {
        card = card
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(widgets::caption("Length", p))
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
            .child(flag_switch("gen-upper", "A-Z", panel.uppercase, GenFlag::Uppercase, cx))
            .child(flag_switch("gen-lower", "a-z", panel.lowercase, GenFlag::Lowercase, cx))
            .child(flag_switch("gen-digits", "0-9", panel.digits, GenFlag::Digits, cx))
            .child(flag_switch("gen-symbols", "Symbols", panel.symbols, GenFlag::Symbols, cx))
            .child(flag_switch(
                "gen-ambiguous",
                "Exclude look-alikes (O/0, I/l/1)",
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
                    .child(widgets::caption("Words", p))
                    .child(
                        Button::new("gen-words-minus")
                            .xsmall()
                            .label("−")
                            .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| {
                                this.adjust_words(-1, cx);
                            })),
                    )
                    .child(widgets::code(panel.word_count.to_string(), 13.0, p.fg))
                    .child(
                        Button::new("gen-words-plus")
                            .xsmall()
                            .label("+")
                            .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| {
                                this.adjust_words(1, cx);
                            })),
                    ),
            )
            .child(flag_switch("gen-cap", "Capitalize words", panel.capitalize, GenFlag::Capitalize, cx))
            .child(flag_switch(
                "gen-number",
                "Append a two-digit number",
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
                    .primary()
                    .xsmall()
                    .label("Generate")
                    .on_click(cx.listener(|this, _: &ClickEvent, _w, cx| this.generate(cx))),
            )
            .child(
                Button::new("gen-adopt")
                    .xsmall()
                    .label("Use")
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.adopt_generated(window, cx);
                    })),
            ),
    );

    if let Some(output) = panel.output.clone() {
        card = card.child(
            div()
                .w_full()
                .p_2()
                .rounded(px(10.0))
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
    let Some(editor) = app.editor.as_ref() else {
        return empty_state(p);
    };
    let reveal = editor.reveal;
    let favorite = editor.favorite;
    let masking_hint = if reveal { "Hide password" } else { "Show password" };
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
                .child(
                    widgets::heading(if is_new { "New entry" } else { "Edit entry" }, p),
                )
                .child(widgets::caption(
                    if app.session.as_ref().is_some_and(|s| s.is_persistent()) {
                        "Saved into the encrypted vault"
                    } else {
                        "Demo vault · memory only"
                    },
                    p,
                )),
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
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label("TITLE", p))
                                .child(Input::new(&editor.title).id("editor-title")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label("USERNAME", p))
                                .child(Input::new(&editor.username).id("editor-username")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(widgets::field_label("PASSWORD", p))
                                        .child(strength_chip(rate_password(&password_value), p)),
                                )
                                .child(Input::new(&editor.password).id("editor-password"))
                                .child(
                                    Switch::new("editor-reveal")
                                        .checked(reveal)
                                        .label(masking_hint)
                                        .on_change(cx.listener(|this, _value: &bool, window, cx| {
                                            this.toggle_editor_reveal(window, cx);
                                        })),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label("WEBSITE", p))
                                .child(Input::new(&editor.url).id("editor-url")),
                        )
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label("NOTES", p))
                                .child(Input::new(&editor.notes).id("editor-notes")),
                        )
                        .child(widgets::divider(p))
                        .child(
                            v_flex()
                                .gap_1()
                                .child(widgets::field_label("AUTHENTICATOR", p))
                                .child(Input::new(&editor.otp_secret).id("editor-otp-secret"))
                                .child(
                                    widgets::caption(
                                        "Paste an otpauth:// URI or a Base32 secret (spaces allowed).",
                                        p,
                                    ),
                                )
                                .child(Input::new(&editor.otp_issuer).id("editor-otp-issuer")),
                        )
                        .child(
                            Switch::new("editor-favorite")
                                .checked(favorite)
                                .label("Favourite")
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
                        .label("Save entry")
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.save_editor(window, cx);
                        })),
                )
                .child(
                    Button::new("editor-cancel")
                        .label("Cancel")
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.cancel_edit(cx);
                        })),
                ),
        )
        .into_any_element()
}

/// Render the detail pane for the current selection or editor.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    if app.editor.is_some() {
        return editor_form(app, p, cx);
    }
    match app
        .selected
        .as_ref()
        .and_then(|id| app.snapshot().and_then(|snapshot| snapshot.entries.get(id)))
        .filter(|entry| !entry.is_deleted())
    {
        Some(entry) => entry_detail(entry, app, p, cx),
        None => empty_state(p),
    }
}
