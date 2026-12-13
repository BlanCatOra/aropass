//! Unlock / create vault screen.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, IntoElement, ParentElement, Styled, div, px,
};

use crate::app::AropassApp;
use crate::logic::{UNLOCK_CARD_PAD, UNLOCK_CARD_W, UNLOCK_PRIMARY_MIN_W, unlock_content_w};

use super::palette::Palette;
use super::widgets::{Tone, banner, caption, chip, field_label, heading};

/// Render the first-run / locked screen.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    // The body tracks the card's padded interior instead of a hardcoded width,
    // so nothing can spill past the right border.
    let interior_w = unlock_content_w(UNLOCK_CARD_W, UNLOCK_CARD_PAD);
    let mut card_body = v_flex().w_full().min_w_0().max_w(px(interior_w)).gap_3();

    card_body = card_body
        .child(
            h_flex()
                .gap_2()
                .child(chip("AROPASS", p.primary_fg, p.primary))
                .child(chip("LOCAL ONLY", p.muted_fg, p.muted)),
        )
        .child(div().h(px(2.0)))
        .child(heading("Unlock your vault", p))
        .child(caption(
            "Argon2id derives the key on this machine. Nothing leaves the device unless you explicitly enable Sync.",
            p,
        ))
        .child(div().h(px(4.0)))
        .child(field_label("VAULT FILE", p))
        .child(Input::new(&app.unlock_path).id("unlock-path"))
        .child(field_label("MASTER PASSWORD", p))
        .child(Input::new(&app.unlock_password).id("unlock-password"));

    if let Some(error) = app.unlock_error.clone() {
        card_body = card_body.child(banner(error, Tone::Danger, p));
    }
    if let Some(busy) = app.busy.clone() {
        card_body = card_body.child(banner(busy, Tone::Info, p));
    }

    card_body = card_body
        .child(div().h(px(4.0)))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .child(
                    Button::new("unlock-submit")
                        .primary()
                        .label("Unlock or create vault")
                        // Flexes to fill the leftover row width; the demo
                        // button keeps its intrinsic size inside the card.
                        .flex_1()
                        .min_w(px(UNLOCK_PRIMARY_MIN_W))
                        .on_click(
                            cx.listener(|this, _: &ClickEvent, _window, cx| {
                                this.unlock_clicked(cx);
                            }),
                        ),
                )
                .child(
                    Button::new("unlock-demo")
                        .label("Open Demo Vault")
                        .outline()
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.open_demo(window, cx);
                        })),
                ),
        )
        .child(caption(
            "A new path creates a fresh encrypted vault. An existing path is opened with the same password.",
            p,
        ))
        .child(caption(
            "Envelope: AROP v1 · Argon2id → HKDF-SHA256 → XChaCha20-Poly1305 · AEAD header binding",
            p,
        ));

    v_flex()
        .size_full()
        .justify_center()
        .items_center()
        .bg(p.bg)
        .p_8()
        .child(
            v_flex()
                .w(px(UNLOCK_CARD_W))
                .max_w(px(UNLOCK_CARD_W))
                .p(px(UNLOCK_CARD_PAD))
                .gap_3()
                .bg(p.surface)
                .border_1()
                .border_color(p.border)
                .rounded(p.card_radius())
                .child(card_body),
        )
        .into_any_element()
}
