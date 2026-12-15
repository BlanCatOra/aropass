//! Sidebar navigation plus the three-pane workspace shell.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, View};
use crate::i18n::{LanguagePreference, SharkMode};

use super::palette::Palette;
use super::{authenticator, detail, list, settings, sync_panel, watchtower, widgets};

const NAV_VIEWS: [View; 5] = [
    View::Passwords,
    View::Authenticator,
    View::Watchtower,
    View::Sync,
    View::Settings,
];

/// Compact segmented language switcher reused on Unlock and Vault & Tools screens.
pub fn language_switcher(
    prefix: &'static str,
    app: &AropassApp,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let mut row = h_flex().w_full().min_w_0().gap_1().flex_wrap();
    for pref in LanguagePreference::ALL {
        let active = app.lang_pref == pref;
        let id: &'static str = match (prefix, pref) {
            ("unlock", LanguagePreference::System) => "unlock-lang-system",
            ("unlock", LanguagePreference::ZhCn) => "unlock-lang-zh",
            ("unlock", LanguagePreference::En) => "unlock-lang-en",
            ("unlock", LanguagePreference::Ja) => "unlock-lang-ja",
            ("unlock", LanguagePreference::Ko) => "unlock-lang-ko",
            ("unlock", LanguagePreference::Es) => "unlock-lang-es",
            ("unlock", LanguagePreference::Fr) => "unlock-lang-fr",
            (_, LanguagePreference::System) => "settings-lang-system",
            (_, LanguagePreference::ZhCn) => "settings-lang-zh",
            (_, LanguagePreference::En) => "settings-lang-en",
            (_, LanguagePreference::Ja) => "settings-lang-ja",
            (_, LanguagePreference::Ko) => "settings-lang-ko",
            (_, LanguagePreference::Es) => "settings-lang-es",
            (_, LanguagePreference::Fr) => "settings-lang-fr",
        };
        let mut button = Button::new(id)
            .xsmall()
            .rounded_full()
            .label(pref.label(app.locale));
        if active {
            button = button.primary();
        }
        row = row.child(
            button.on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                this.set_language(pref, window, cx);
            })),
        );
    }
    row.into_any_element()
}

fn nav_row(
    index: usize,
    view: View,
    active: bool,
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let fg = if active {
        p.sidebar_active_fg
    } else {
        p.sidebar_fg
    };
    let glyph = match view {
        View::Passwords => "◈",
        View::Authenticator => "◷",
        View::Watchtower => "◎",
        View::Sync => "⇅",
        View::Settings => "⚙",
    };
    div()
        .id(("nav", view as usize))
        .w_full()
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .py_2()
        .rounded_full()
        .when(active, |this| this.bg(p.sidebar_active))
        .when(!active, |this| this.hover(move |style| style.bg(p.hover)))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| this.navigate(view, cx)))
        .child(widgets::txt(glyph).text_size(px(13.0)).text_color(fg))
        .child(
            widgets::txt(app.locale.view_label(view))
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
        .child(
            widgets::txt(format!("{}", index + 1))
                .text_size(px(10.0))
                .text_color(fg)
                .opacity(0.55),
        )
        .into_any_element()
}

fn sidebar(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut nav = v_flex().w_full().gap_1();
    for (index, view) in NAV_VIEWS.iter().enumerate() {
        nav = nav.child(nav_row(index, *view, app.view == *view, app, p, cx));
    }

    let vault_line = match app.session.as_ref() {
        Some(session) => match session.path.as_ref() {
            Some(path) => path.display().to_string(),
            None => String::from(s.demo_vault_memory_only),
        },
        None => String::from(s.locked),
    };

    let entry_count = app
        .session
        .as_ref()
        .map_or(0, |session| session.active_entry_count());

    v_flex()
        .h_full()
        .w(px(232.0))
        .flex_shrink_0()
        .bg(if app.shark_mode == SharkMode::Ocean && app.view == View::Passwords {
            p.sidebar.opacity(0.84)
        } else {
            p.sidebar
        })
        .px_3()
        .py_4()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .px_2()
                .child(
                    div()
                        .w(px(28.0))
                        .h(px(28.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(10.0))
                        .bg(p.primary)
                        .child(
                            gpui_kit::svg()
                                .path("brand/aropass-shield-mono.svg")
                                .size(px(16.0))
                                .text_color(p.primary_fg),
                        ),
                )
                .child(
                    widgets::txt(s.app_name)
                        .text_size(px(15.0))
                        .font_weight(gpui_kit::FontWeight::BOLD)
                        .text_color(p.sidebar_fg),
                )
                .child(widgets::chip(
                    app.locale.items_count(entry_count),
                    p.on_primary_container,
                    p.primary_container,
                )),
        )
        .child(widgets::caption(vault_line, p).px_2().text_size(px(10.5)))
        .child(widgets::divider(p))
        .child(nav)
        .child(div().flex_1())
        .child(
            v_flex()
                .gap_1()
                .child(
                    h_flex()
                        .w_full()
                        .justify_end()
                        .child(widgets::help_icon_button(
                            "shortcuts-help",
                            "shortcuts",
                            app.active_help_topic == Some("shortcuts"),
                            p,
                            cx,
                        )),
                )
                .when(app.active_help_topic == Some("shortcuts"), |this| {
                    this.child(widgets::help_popover_box(
                        &[s.help_shortcuts_title.into(), s.help_shortcuts_body.into()],
                        p,
                    ))
                }),
        )
        .child(widgets::divider(p))
        .child(
            v_flex()
                .gap_2()
                .child(
                    Switch::new("theme-toggle")
                        .checked(app.dark)
                        .label(s.dark_mode)
                        .on_change(cx.listener(|this, checked: &bool, _window, cx| {
                            this.set_dark(*checked, cx);
                        })),
                )
                .child(
                    Button::new("lock-vault")
                        .danger()
                        .label(s.lock_vault)
                        .w_full()
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.lock(window, cx);
                        })),
                )
                .child(widgets::caption(s.lock_vault_caption, p)),
        )
        .into_any_element()
}

fn content(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    match app.view {
        View::Passwords => v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .child(list::render(app, p, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .child(detail::render(app, p, cx)),
                    ),
            )
            .child(status_strip(app, p, cx))
            .into_any_element(),
        View::Authenticator => authenticator::render(app, p, cx),
        View::Watchtower => watchtower::render(app, p, cx),
        View::Sync => sync_panel::render(app, p, cx),
        View::Settings => settings::render(app, p, cx),
    }
}

/// Render the unlocked workspace with the full-screen ocean behind it.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let mut root = div().relative().size_full().overflow_hidden().bg(p.bg);

    if super::shark::canvas_visibility(app.shark_mode).workspace && app.is_shark_active() {
        root = root.child(super::shark::render_shark_backdrop(
            app,
            p,
            cx,
            Rc::clone(&app.full_shark),
        ));
    }

    root.child(
        h_flex()
            .relative()
            .size_full()
            .child(sidebar(app, p, cx))
            .child(content(app, p, cx)),
    )
    .into_any_element()
}

/// Shared page header used by the non-list screens.
pub fn page_header(app: &AropassApp, p: Palette) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .child(widgets::heading(app.locale.view_label(app.view), p))
}

/// Status strip shown at the bottom of every screen, with an inline
/// "Clear now" control while the clipboard auto-clear countdown runs.
pub fn status_strip(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let message = app.status.clone();
    let countdown = app.clipboard.remaining_secs(app.now_millis());
    if message.is_none() && countdown.is_none() {
        return div().into_any_element();
    }

    let mut strip = h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .gap_2()
        .px_4()
        .py_2()
        .bg(p.surface);

    strip = match message {
        Some(text) => strip.child(
            div().flex_1().min_w_0().child(
                widgets::txt(text)
                    .min_w_0()
                    .text_size(px(11.5))
                    .text_color(p.muted_fg),
            ),
        ),
        None => strip.child(div().flex_1()),
    };

    if countdown.is_some() {
        strip = strip.child(
            Button::new("clipboard-clear-now")
                .xsmall()
                .label(s.clear_now)
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.clear_clipboard_now(cx);
                })),
        );
    }

    strip.into_any_element()
}
