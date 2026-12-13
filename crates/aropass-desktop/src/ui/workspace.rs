//! Sidebar navigation plus the three-pane workspace shell.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{AropassApp, View};

use super::palette::Palette;
use super::{authenticator, detail, list, settings, sync_panel, watchtower, widgets};

const NAV_VIEWS: [View; 5] = [
    View::Passwords,
    View::Authenticator,
    View::Watchtower,
    View::Sync,
    View::Settings,
];

fn nav_row(
    index: usize,
    view: View,
    active: bool,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let fg = if active { p.sidebar_active_fg } else { p.sidebar_fg };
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
        .on_click(
            cx.listener(move |this, _: &ClickEvent, _window, cx| this.navigate(view, cx)),
        )
        .child(widgets::txt(glyph).text_size(px(13.0)).text_color(fg))
        .child(
            widgets::txt(view.label())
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
    let mut nav = v_flex().w_full().gap_1();
    for (index, view) in NAV_VIEWS.iter().enumerate() {
        nav = nav.child(nav_row(index, *view, app.view == *view, p, cx));
    }

    let vault_line = match app.session.as_ref() {
        Some(session) => match session.path.as_ref() {
            Some(path) => path.display().to_string(),
            None => String::from("Demo vault · memory only"),
        },
        None => String::from("Locked"),
    };

    let entry_badge = app
        .session
        .as_ref()
        .map(|session| session.active_entry_count().to_string())
        .unwrap_or_else(|| String::from("0"));

    v_flex()
        .h_full()
        .w(px(232.0))
        .flex_shrink_0()
        .bg(p.sidebar)
        .px_3()
        .py_4()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .px_2()
                .child(div().w(px(9.0)).h(px(9.0)).rounded_full().bg(p.primary))
                .child(
                    widgets::txt("Aropass")
                        .text_size(px(15.0))
                        .font_weight(gpui_kit::FontWeight::BOLD)
                        .text_color(p.sidebar_fg),
                )
                .child(widgets::chip(
                    format!("{entry_badge} items"),
                    p.on_primary_container,
                    p.primary_container,
                )),
        )
        .child(
            widgets::caption(vault_line, p)
                .px_2()
                .text_size(px(10.5)),
        )
        .child(widgets::divider(p))
        .child(nav)
        .child(div().flex_1())
        .child(
            v_flex()
                .gap_1()
                .child(widgets::field_label("KEYBOARD", p))
                .child(widgets::caption("Ctrl+L lock · Ctrl+F search", p).text_size(px(10.0)))
                .child(widgets::caption("Ctrl+N new · Ctrl+1–5 views", p).text_size(px(10.0)))
                .child(widgets::caption("Esc cancels an open editor", p).text_size(px(10.0))),
        )
        .child(widgets::divider(p))
        .child(
            v_flex()
                .gap_2()
                .child(
                    Switch::new("theme-toggle")
                        .checked(app.dark)
                        .label("Dark mode")
                        .on_change(cx.listener(|this, checked: &bool, _window, cx| {
                            this.set_dark(*checked, cx);
                        })),
                )
                .child(
                    Button::new("lock-vault")
                        .danger()
                        .label("Lock vault")
                        .w_full()
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.lock(window, cx);
                        })),
                )
                .child(widgets::caption(
                    "Locking wipes the decrypted snapshot and drops the master password.",
                    p,
                )),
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

/// Render the unlocked workspace: sidebar, list, and detail/content pane.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    h_flex()
        .size_full()
        .bg(p.bg)
        .child(sidebar(app, p, cx))
        .child(content(app, p, cx))
        .into_any_element()
}

/// Shared page header used by the non-list screens.
pub fn page_header(app: &AropassApp, p: Palette) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .gap_1()
        .child(widgets::heading(app.view.label(), p))
        .child(widgets::caption(app.view.subtitle(), p).min_w_0())
}

/// Status strip shown at the bottom of every screen, with an inline
/// "Clear now" control while the clipboard auto-clear countdown runs.
pub fn status_strip(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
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
                .label("Clear now")
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.clear_clipboard_now(cx);
                })),
        );
    }

    strip.into_any_element()
}
