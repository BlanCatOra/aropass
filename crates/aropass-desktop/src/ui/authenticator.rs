//! Standalone Authenticator view: live codes plus the OTP import panel.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px, relative,
};

use aropass_view_logic::{AuthenticatorCard, build_authenticator_cards};

use crate::app::{AropassApp, ImportStatus};

use super::palette::Palette;
use super::widgets::{self, Tone};

fn card_row(index: usize, card: &AuthenticatorCard, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let entry_id = card.entry_id.clone();
    let code = card.current_code.clone();
    let remaining = card
        .remaining_seconds
        .map_or_else(|| String::from("counter"), |left| format!("{left}s"));
    let ratio = card
        .remaining_seconds
        .map_or(0.0, |left| (left as f32 / 30.0).clamp(0.0, 1.0));
    let next = card
        .next_code
        .clone()
        .unwrap_or_else(|| String::from("—"));

    div()
        .id(("otp-card", index))
        .w_full()
        .p_3()
        .rounded(p.card_radius())
        .bg(p.surface_container_low)
        .cursor_pointer()
        .hover(move |style| style.bg(p.surface_container_high))
        .on_click(
            cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.focus_entry(&entry_id, cx);
            }),
        )
        .child(
            h_flex()
                .w_full()
                .gap_4()
                .items_center()
                .justify_between()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            widgets::txt(card.issuer.clone())
                                .text_size(px(13.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(p.fg)
                                .truncate(),
                        )
                        .child(
                            widgets::txt(card.account_name.clone())
                                .text_size(px(11.0))
                                .text_color(p.muted_fg)
                                .truncate(),
                        ),
                )
                .child(
                    div()
                        .px_3()
                        .py_1()
                        .rounded(px(10.0))
                        .bg(p.surface_container_highest)
                        .child(widgets::code(code.clone(), 22.0, p.primary)),
                )
                .child(
                    v_flex()
                        .w(px(96.0))
                        .gap_1()
                        .items_end()
                        .child(
                            widgets::txt(remaining)
                                .text_size(px(11.0))
                                .text_color(p.muted_fg),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px(3.0))
                                .rounded_full()
                                .bg(p.outline_variant)
                                .child(
                                    div()
                                        .h_full()
                                        .w(relative(ratio))
                                        .rounded_full()
                                        .bg(if ratio < 0.25 { p.warning } else { p.success }),
                                ),
                        )
                        .child(
                            widgets::caption(format!("next {next}"), p)
                                .text_size(px(10.0)),
                        ),
                ),
        )
        .into_any_element()
}

/// Render the authenticator screen.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let cards = app
        .snapshot()
        .map(|snapshot| build_authenticator_cards(snapshot, app.now, ""))
        .unwrap_or_default();

    let mut rows: Vec<AnyElement> = Vec::new();
    for (index, card) in cards.iter().enumerate() {
        rows.push(card_row(index, card, p, cx));
    }
    if rows.is_empty() {
        rows.push(
            widgets::card(p)
                .gap_1()
                .child(
                    widgets::txt("No authenticators yet")
                        .text_size(px(14.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.fg),
                )
                .child(widgets::caption(
                    "Import a Google Authenticator migration, an otpauth:// URI, or a Microsoft Authenticator CSV below.",
                    p,
                ))
                .into_any_element(),
        );
    }

    let import_body = match &app.import_status {
        ImportStatus::Idle => None,
        ImportStatus::Working(message) => Some(widgets::banner(message.clone(), Tone::Info, p)),
        ImportStatus::Success(message) => Some(widgets::banner(message.clone(), Tone::Success, p)),
        ImportStatus::Failure(message) => Some(widgets::banner(message.clone(), Tone::Danger, p)),
    };

    let mut import_card = widgets::card(p).gap_2().child(
        h_flex()
            .justify_between()
            .items_center()
            .child(widgets::field_label("IMPORT AUTHENTICATORS", p))
            .child(widgets::caption("otpauth · migration · CSV", p)),
    );
    import_card = import_card
        .child(Input::new(&app.import_text).id("otp-import"))
        .child(
            h_flex()
                .gap_2()
                .child(
                    Button::new("otp-import-run")
                        .primary()
                        .xsmall()
                        .label("Import")
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.import_otp(window, cx);
                        })),
                )
                .child(widgets::caption(
                    "Supports otpauth://totp/…, otpauth-migration://offline?data=…, and Microsoft Authenticator CSV exports.",
                    p,
                )),
        );
    if let Some(body) = import_body {
        import_card = import_card.child(body);
    }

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
                .child(super::workspace::page_header(app, p))
                .child(widgets::chip(
                    format!("{} codes", cards.len()),
                    p.primary_fg,
                    p.primary,
                )),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("otp-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(v_flex().w_full().min_w_0().gap_2().children(rows).child(import_card)),
        )
        .child(super::workspace::status_strip(app, p, cx))
        .into_any_element()
}
