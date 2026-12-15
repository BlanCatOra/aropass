//! Aropass — Windows-native desktop client built on GPUI.
//!
//! The binary only wires the platform, theme, and window together; all state
//! transitions live in [`app`] and every screen is rendered from [`ui`].

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod assets;
mod demo;
mod i18n;
mod logic;
mod session;
mod tray;
mod ui;
mod windows_hello;

use gpui_kit::{
    AnyElement, App, AppContext as _, Bounds, Context, InteractiveElement, IntoElement,
    ParentElement, Render, Styled, TaskExt as _, TitlebarOptions, Window, WindowBounds,
    WindowOptions, div, point, px, size,
};

use app::{
    AropassApp, CancelEntryEditShortcut, FocusSearchShortcut, LockVaultShortcut, NewEntryShortcut,
    ShowAuthenticatorShortcut, ShowPasswordsShortcut, ShowSyncCenterShortcut,
    ShowVaultToolsShortcut, ShowWatchtowerShortcut,
};
use ui::palette::Palette;

impl Render for AropassApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_shark_ticker(cx);
        let palette = Palette::for_mode(self.dark, self.theme_seed, cx);
        let width = window.viewport_size().width;
        let body: AnyElement = if self.is_unlocked() {
            ui::workspace::render(self, palette, cx, width)
        } else {
            ui::unlock::render(self, palette, cx, width)
        };

        div()
            .size_full()
            .bg(palette.bg)
            .text_color(palette.fg)
            .on_action(cx.listener(|this, _: &LockVaultShortcut, window, cx| {
                this.shortcut_lock(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowPasswordsShortcut, _window, cx| {
                this.shortcut_view(1, cx);
            }))
            .on_action(
                cx.listener(|this, _: &ShowAuthenticatorShortcut, _window, cx| {
                    this.shortcut_view(2, cx);
                }),
            )
            .on_action(
                cx.listener(|this, _: &ShowWatchtowerShortcut, _window, cx| {
                    this.shortcut_view(3, cx);
                }),
            )
            .on_action(
                cx.listener(|this, _: &ShowSyncCenterShortcut, _window, cx| {
                    this.shortcut_view(4, cx);
                }),
            )
            .on_action(
                cx.listener(|this, _: &ShowVaultToolsShortcut, _window, cx| {
                    this.shortcut_view(5, cx);
                }),
            )
            .on_action(cx.listener(|this, _: &FocusSearchShortcut, window, cx| {
                this.shortcut_focus_search(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewEntryShortcut, window, cx| {
                this.shortcut_new_entry(window, cx);
            }))
            .on_action(
                cx.listener(|this, _: &CancelEntryEditShortcut, _window, cx| {
                    this.shortcut_cancel_edit(cx);
                }),
            )
            .child(body)
    }
}

fn window_options() -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
            point(px(90.0), px(70.0)),
            size(px(1240.0), px(820.0)),
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some("Aropass".into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn main() {
    gpui_kit::application()
        .with_assets(assets::AropassAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            app::bind_shortcut_keys(cx);
            gpui_kit::open_window(window_options(), cx, |window, cx| {
                let view = cx.new(|cx| AropassApp::new(window, cx));
                view.update(cx, |app, cx| app.start_ticker(cx));
                view
            })
            .detach_and_log_err(cx);
        });
}
