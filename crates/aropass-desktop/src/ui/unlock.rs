//! Unlock / create vault screen.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{AnyElement, ClickEvent, Context, IntoElement, ParentElement, Styled, div, px};

use crate::app::AropassApp;
use crate::logic::{UNLOCK_CARD_PAD, UNLOCK_CARD_W, UNLOCK_PRIMARY_MIN_W, unlock_content_w};

use super::palette::Palette;
use super::widgets::{
    Tone, banner, chip, field_label, heading, help_icon_button, help_popover_box,
};

/// Render the first-run / locked screen.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let interior_w = unlock_content_w(UNLOCK_CARD_W, UNLOCK_CARD_PAD);
    let mut card_body = v_flex().w_full().min_w_0().max_w(px(interior_w)).gap_3();

    card_body = card_body
        .child(
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            gpui_kit::svg()
                                .path("brand/aropass-shield-mono.svg")
                                .size(px(18.0))
                                .text_color(p.primary),
                        )
                        .child(chip("AROPASS", p.primary_fg, p.primary))
                        .child(chip(s.chip_local_only, p.muted_fg, p.muted)),
                )
                .child(super::workspace::language_switcher("unlock", app, cx)),
        )
        .child(div().h(px(2.0)))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(heading(s.unlock_heading, p))
                .child(help_icon_button(
                    "unlock-help",
                    "unlock",
                    app.active_help_topic == Some("unlock"),
                    p,
                    cx,
                )),
        )
        .when(app.active_help_topic == Some("unlock"), |this| {
            this.child(help_popover_box(
                &[
                    s.unlock_desc.into(),
                    s.unlock_path_caption.into(),
                    s.unlock_envelope_caption.into(),
                ],
                p,
            ))
        })
        .child(div().h(px(4.0)))
        .child(field_label(s.label_vault_file, p))
        .child(Input::new(&app.unlock_path).id("unlock-path"))
        .child(field_label(s.label_master_password, p))
        .child(Input::new(&app.unlock_password).id("unlock-password"));

    if let Some(error) = app.unlock_error.clone() {
        card_body = card_body.child(banner(error, Tone::Danger, p));
    }
    if let Some(busy) = app.busy.clone() {
        card_body = card_body.child(banner(busy, Tone::Info, p));
    }

    card_body = card_body.child(div().h(px(4.0))).child(
        h_flex()
            .w_full()
            .min_w_0()
            .gap_2()
            .child(
                Button::new("unlock-submit")
                    .primary()
                    .label(s.btn_unlock_or_create)
                    .flex_1()
                    .min_w(px(UNLOCK_PRIMARY_MIN_W))
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.unlock_clicked(cx);
                    })),
            )
            .child(
                Button::new("unlock-demo")
                    .label(s.btn_open_demo)
                    .outline()
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.open_demo(window, cx);
                    })),
            ),
    );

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
                .bg(p.surface_container_lowest)
                .border_1()
                .border_color(p.outline_variant)
                .rounded(p.card_radius())
                .child(card_body),
        )
        .into_any_element()
}
