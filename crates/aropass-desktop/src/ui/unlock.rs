//! Unlock / create vault screen.

use std::path::Path;
use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement, Pixels,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::AropassApp;
use crate::i18n::{LanguagePreference, SharkMode};
use crate::windows_hello::has_hello_enrollment;

use super::palette::{Palette, rgb_hex};
use super::widgets::{
    Tone, banner, caption, field_label, heading, help_icon_button, help_popover_box,
};

fn lang_id(pref: LanguagePreference) -> &'static str {
    match pref {
        LanguagePreference::System => "unlock-lang-system",
        LanguagePreference::ZhCn => "unlock-lang-zh",
        LanguagePreference::En => "unlock-lang-en",
        LanguagePreference::Ja => "unlock-lang-ja",
        LanguagePreference::Ko => "unlock-lang-ko",
        LanguagePreference::Es => "unlock-lang-es",
        LanguagePreference::Fr => "unlock-lang-fr",
    }
}

/// Small vector-drawn flag used in the language menu. Flags are decorative;
/// the native language name is always the primary label.
fn flag_badge(pref: LanguagePreference) -> AnyElement {
    let base = || {
        div()
            .w(px(18.0))
            .h(px(12.0))
            .rounded(px(2.0))
            .overflow_hidden()
    };
    match pref {
        LanguagePreference::System => div()
            .w(px(18.0))
            .h(px(12.0))
            .flex()
            .items_center()
            .justify_center()
            .child("◎")
            .into_any_element(),
        LanguagePreference::ZhCn => base()
            .bg(rgb_hex(0xDE2910))
            .p(px(2.0))
            .child(
                div()
                    .w(px(3.0))
                    .h(px(3.0))
                    .rounded_full()
                    .bg(rgb_hex(0xFFDE00)),
            )
            .into_any_element(),
        LanguagePreference::En => base()
            .relative()
            .bg(rgb_hex(0x012169))
            .child(
                div()
                    .absolute()
                    .top(px(4.5))
                    .left(px(0.0))
                    .w_full()
                    .h(px(3.0))
                    .bg(rgb_hex(0xFFFFFF)),
            )
            .child(
                div()
                    .absolute()
                    .top(px(0.0))
                    .left(px(7.5))
                    .w(px(3.0))
                    .h_full()
                    .bg(rgb_hex(0xFFFFFF)),
            )
            .child(
                div()
                    .absolute()
                    .top(px(5.25))
                    .left(px(0.0))
                    .w_full()
                    .h(px(1.5))
                    .bg(rgb_hex(0xC8102E)),
            )
            .child(
                div()
                    .absolute()
                    .top(px(0.0))
                    .left(px(8.25))
                    .w(px(1.5))
                    .h_full()
                    .bg(rgb_hex(0xC8102E)),
            )
            .into_any_element(),
        LanguagePreference::Ja => base()
            .bg(rgb_hex(0xFFFFFF))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w(px(6.0))
                    .h(px(6.0))
                    .rounded_full()
                    .bg(rgb_hex(0xBC002D)),
            )
            .into_any_element(),
        LanguagePreference::Ko => base()
            .bg(rgb_hex(0xFFFFFF))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w(px(6.0))
                    .h(px(6.0))
                    .rounded_full()
                    .bg(rgb_hex(0xCD2E3A)),
            )
            .into_any_element(),
        LanguagePreference::Es => base()
            .flex()
            .flex_col()
            .child(div().w_full().h(px(3.0)).bg(rgb_hex(0xAA151B)))
            .child(div().w_full().h(px(6.0)).bg(rgb_hex(0xF1BF00)))
            .child(div().w_full().h(px(3.0)).bg(rgb_hex(0xAA151B)))
            .into_any_element(),
        LanguagePreference::Fr => base()
            .flex()
            .child(div().w(px(6.0)).h_full().bg(rgb_hex(0x0055A4)))
            .child(div().w(px(6.0)).h_full().bg(rgb_hex(0xFFFFFF)))
            .child(div().w(px(6.0)).h_full().bg(rgb_hex(0xEF4135)))
            .into_any_element(),
    }
}

fn language_menu(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut list = v_flex().w_full().gap_1();
    for pref in LanguagePreference::ALL {
        let active = app.lang_pref == pref;
        let fg = if active { p.on_primary_container } else { p.fg };
        list = list.child(
            div()
                .id(lang_id(pref))
                .w_full()
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .py_2()
                .rounded(px(8.0))
                .when(active, |this| this.bg(p.primary_container))
                .when(!active, |this| this.hover(|style| style.bg(p.hover)))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.unlock_lang_open = false;
                    this.set_language(pref, window, cx);
                }))
                .child(flag_badge(pref))
                .child(
                    super::widgets::txt(pref.label(app.locale))
                        .flex_1()
                        .min_w_0()
                        .text_size(px(13.0))
                        .font_weight(if active {
                            gpui_kit::FontWeight::SEMIBOLD
                        } else {
                            gpui_kit::FontWeight::MEDIUM
                        })
                        .text_color(fg),
                )
                .when(active, |this| {
                    this.child(
                        super::widgets::txt("✓")
                            .text_size(px(12.0))
                            .text_color(p.primary),
                    )
                }),
        );
    }
    v_flex()
        .w(px(252.0))
        .p_2()
        .gap_1()
        .bg(p.surface_container_high)
        .border_1()
        .border_color(p.border)
        .rounded(px(12.0))
        .child(caption(s.lang_label, p).px_3().pt_1())
        .child(list)
        .into_any_element()
}

/// Render the first-run / locked screen.
pub fn render(
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
    width: Pixels,
) -> AnyElement {
    let s = app.locale.s();
    let compact = width < px(960.0);

    let mut form_body = v_flex().w_full().min_w_0().gap_3();
    form_body = form_body
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            gpui_kit::svg()
                                .path("brand/aropass-shield-mono.svg")
                                .size(px(22.0))
                                .text_color(p.primary),
                        )
                        .child(
                            super::widgets::txt("AROPASS")
                                .text_size(px(13.0))
                                .font_weight(gpui_kit::FontWeight::BOLD)
                                .text_color(p.fg),
                        ),
                )
                .child(help_icon_button(
                    "unlock-help",
                    "unlock",
                    app.active_help_topic == Some("unlock"),
                    p,
                    cx,
                )),
        )
        .child(heading(
            if app.unlock_create_mode {
                s.btn_create_vault
            } else {
                s.unlock_heading
            },
            p,
        ))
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
        .child(super::widgets::divider(p))
        .child(field_label(s.label_vault_file, p))
        .child(Input::new(&app.unlock_path).id("unlock-path"))
        .child(field_label(s.label_master_password, p))
        .child(Input::new(&app.unlock_password).id("unlock-password"));

    if let Some(error) = app.unlock_error.clone() {
        form_body = form_body.child(banner(error, Tone::Danger, p));
    }
    if let Some(busy) = app.busy.clone() {
        form_body = form_body.child(banner(busy, Tone::Info, p));
    }

    let vault_path = app.unlock_path.read(cx).value().trim().to_owned();
    let hello_enrolled = !vault_path.is_empty() && has_hello_enrollment(Path::new(&vault_path));

    form_body = form_body.child(super::widgets::divider(p)).child(
        v_flex()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(
                Button::new("unlock-submit")
                    .primary()
                    .label(if app.unlock_create_mode {
                        s.btn_create_vault
                    } else {
                        s.btn_unlock_or_create
                    })
                    .w_full()
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.unlock_clicked(cx);
                    })),
            )
            .child(
                Button::new("unlock-mode-toggle")
                    .label(if app.unlock_create_mode {
                        s.btn_unlock_or_create
                    } else {
                        s.btn_create_vault
                    })
                    .outline()
                    .w_full()
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.unlock_create_mode = !this.unlock_create_mode;
                        this.unlock_error = None;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("unlock-demo")
                    .label(s.btn_open_demo)
                    .outline()
                    .w_full()
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.open_demo(window, cx);
                    })),
            )
            .when(hello_enrolled, |this| {
                this.child(
                    Button::new("unlock-hello")
                        .label(s.btn_unlock_hello)
                        .outline()
                        .w_full()
                        .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                            this.unlock_with_hello(cx);
                        })),
                )
            }),
    );

    let form_card = v_flex()
        .relative()
        .w_full()
        .max_w(px(420.0))
        .p(px(28.0))
        .gap_3()
        .bg(p.surface_container_lowest.opacity(0.96))
        .border_1()
        .border_color(p.outline_variant)
        .rounded(p.card_radius())
        .child(form_body);

    let mut screen = v_flex().relative().size_full().overflow_hidden().bg(p.bg);

    let ocean = if super::shark::canvas_visibility(app.shark_mode).unlock {
        let canvas = match app.shark_mode {
            SharkMode::Solo => &app.solo_unlock_shark,
            _ => &app.full_shark,
        };
        Some(Rc::clone(canvas))
    } else {
        None
    };
    if let Some(ocean) = ocean {
        screen = screen.child(super::shark::render_shark_backdrop(app, p, cx, ocean));
    }

    let mut layout_row = h_flex().relative().size_full().min_w_0();
    if !compact {
        layout_row = layout_row.child(
            v_flex()
                .relative()
                .flex_1()
                .min_w_0()
                .h_full()
                .justify_center()
                .p(px(56.0))
                .pb(px(84.0))
                .bg(p.bg.opacity(0.78))
                .child(
                    div()
                        .absolute()
                        .left(px(44.0))
                        .bottom(px(28.0))
                        .opacity(0.08)
                        .child(
                            gpui_kit::svg()
                                .path("brand/aropass-shield-mono.svg")
                                .size(px(220.0))
                                .text_color(p.primary),
                        ),
                )
                .child(
                    v_flex().gap_4().child(
                        h_flex()
                            .gap_3()
                            .items_center()
                            .child(
                                super::widgets::txt("Aropass")
                                    .text_size(px(40.0))
                                    .font_weight(gpui_kit::FontWeight::BOLD)
                                    .text_color(p.fg),
                            ),
                    ),
                ),
        );
    }

    layout_row = layout_row.child(
        v_flex()
            .h_full()
            .justify_center()
            .items_center()
            .p_8()
            .when(compact, |this| this.w_full())
            .when(!compact, |this| this.w(px(520.0)).flex_shrink_0())
            .child(form_card),
    );
    screen = screen.child(layout_row);

    let menu_open = app.unlock_lang_open;
    if menu_open {
        screen = screen.child(
            div()
                .id("unlock-lang-overlay")
                .absolute()
                .inset_0()
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.unlock_lang_open = false;
                    cx.notify();
                })),
        );
    }

    screen = screen.child(
        h_flex()
            .absolute()
            .left(px(20.0))
            .bottom(px(20.0))
            .gap_2()
            .child(
                Button::new("unlock-language-button")
                    .xsmall()
                    .outline()
                    .label(format!("🌐  {}", app.lang_pref.label(app.locale)))
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.unlock_lang_open = !this.unlock_lang_open;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("unlock-github-button")
                    .xsmall()
                    .outline()
                    .label("★  GitHub")
                    .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                        this.star_toast_until = Some(this.now + 4);
                        cx.open_url("https://github.com/BlanCatOra/aropass");
                        cx.notify();
                    })),
            ),
    );

    if app.star_toast_until.is_some_and(|until| app.now < until) {
        screen = screen.child(
            div()
                .absolute()
                .bottom(px(22.0))
                .w_full()
                .flex()
                .justify_center()
                .child(
                    div()
                        .px_4()
                        .py_2()
                        .rounded(px(10.0))
                        .bg(p.surface_container_high)
                        .border_1()
                        .border_color(p.outline_variant)
                        .child(
                            super::widgets::txt(s.star_toast)
                                .text_size(px(12.0))
                                .text_color(p.fg),
                        ),
                ),
        );
    }

    if menu_open {
        screen = screen.child(
            div()
                .absolute()
                .left(px(20.0))
                .bottom(px(56.0))
                .child(language_menu(app, p, cx)),
        );
    }

    screen.into_any_element()
}
