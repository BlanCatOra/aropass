//! Sidebar navigation plus the three-pane workspace shell.

use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement, Pixels,
    StatefulInteractiveElement, Styled, Window, div, px,
};
use gpui_kit::base::motion::animate_keyframes;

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

/// Window-width driven layout metrics. Every screen reads these instead of
/// assuming a fixed 1240px canvas, so maximized and narrow windows reflow.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    pub width: Pixels,
}

impl Layout {
    #[must_use]
    pub fn new(width: Pixels) -> Self {
        Self { width }
    }

    /// Very narrow windows switch to an icon rail and a single content pane.
    #[must_use]
    pub fn compact(self) -> bool {
        self.width < px(720.0)
    }

    /// Narrow windows keep both content panes but shrink navigation to an
    /// icon rail so the detail pane never becomes a sliver.
    #[must_use]
    pub fn rail(self) -> bool {
        self.width < px(1000.0)
    }

    /// Wide windows gain a second detail column and roomier list rows.
    #[must_use]
    pub fn wide(self) -> bool {
        self.width >= px(1500.0)
    }

    #[must_use]
    pub fn sidebar_width(self) -> Pixels {
        if self.rail() {
            px(68.0)
        } else if self.width < px(1180.0) {
            px(200.0)
        } else {
            px(232.0)
        }
    }

    #[must_use]
    pub fn list_width(self) -> Pixels {
        if self.width < px(1180.0) {
            px(300.0)
        } else if self.width < px(1600.0) {
            px(340.0)
        } else {
            px(400.0)
        }
    }
}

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
            .rounded(px(6.0))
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
    compact: bool,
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
    let mut row = div()
        .id(("nav", view as usize))
        .w_full()
        .flex()
        .items_center()
        .when(compact, |this| this.justify_center())
        .when(!compact, |this| this.gap_2())
        .px_3()
        .py_2()
        .rounded(px(8.0))
        .when(active, |this| this.bg(p.sidebar_active))
        .when(!active, |this| this.hover(move |style| style.bg(p.hover)))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| this.navigate(view, cx)))
        .child(widgets::txt(glyph).text_size(px(13.0)).text_color(fg));
    if !compact {
        row = row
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
            );
    }
    row.into_any_element()
}

fn sidebar(
    app: &AropassApp,
    p: Palette,
    layout: Layout,
    enter_opacity: f32,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let s = app.locale.s();
    let compact = layout.rail();
    let mut nav = v_flex().w_full().gap_1();
    for (index, view) in NAV_VIEWS.iter().enumerate() {
        nav = nav.child(nav_row(
            index,
            *view,
            app.view == *view,
            compact,
            app,
            p,
            cx,
        ));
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

    let shell = v_flex()
        .h_full()
        .w(layout.sidebar_width())
        .flex_shrink_0()
        .bg(
            // On deep water a faint veil lets the ocean breathe through the
            // rail. On warm paper the same translucency turns dark ASCII cells
            // into dirty grey blotches behind labels, so paper stays opaque
            // and the sharks live only in the detail canvas.
            if app.shark_mode == SharkMode::Ocean
                && app.view == View::Passwords
                && p.bg.l < 0.5
            {
                p.sidebar.opacity(0.84)
            } else {
                p.sidebar
            },
        )
        .px_3()
        .py_4()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .px_2()
                .when(compact, |this| this.justify_center())
                .child(
                    div()
                        .w(px(28.0))
                        .h(px(28.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(8.0))
                        // Brand artwork is the Aropass shield, never a letter
                        // stamp. One warm vermilion tile keeps the mark visible
                        // on both paper and abyss surfaces.
                        .bg(gpui_kit::hsla(0.018, 0.86, 0.58, 1.0))
                        .child(
                            gpui_kit::svg()
                                .path("brand/aropass-shield-mono.svg")
                                .size(px(19.0))
                                .text_color(gpui_kit::hsla(0.0, 0.0, 1.0, 1.0)),
                        ),
                )
                .when(!compact, |this| {
                    this.child(
                        widgets::txt(s.app_name)
                            .font_family(widgets::SERIF_FAMILY)
                            .text_size(px(17.0))
                            .font_weight(gpui_kit::FontWeight::BOLD)
                            .text_color(p.sidebar_fg),
                    )
                })
                .when(!compact, |this| {
                    this.child(widgets::chip(
                        app.locale.items_count(entry_count),
                        p.on_primary_container,
                        p.primary_container,
                    ))
                }),
        )
        .when(!compact, |this| {
            this.child(widgets::caption(vault_line, p).px_2().text_size(px(10.5)))
        })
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
        .when(compact, |this| {
            this.child(
                Button::new("lock-vault")
                    .secondary()
                    .rounded(px(8.0))
                    .xsmall()
                    .label("⏻")
                    .w_full()
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                        this.lock(window, cx);
                    })),
            )
        })
        .child(widgets::divider(p))
        .when(!compact, |this| {
            this.child(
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
                            .secondary()
                            .rounded(px(8.0))
                            .label(s.lock_vault)
                            .w_full()
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                this.lock(window, cx);
                            })),
                    ),
            )
        });
    shell.opacity(enter_opacity).into_any_element()
}

fn content(
    app: &AropassApp,
    p: Palette,
    layout: Layout,
    window: &mut Window,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    use super::motion_tokens::{pane_key, with_enter_keyframes, with_enter_timing, with_switch_timing};
    // Top-level navigation is a page switch: 180 ms ease-out, the shared switch
    // token (Android Crossfade / extension `.panel.ap-enter` use the same value).
    let enter = with_enter_keyframes(|kf| {
        with_switch_timing(|tm| {
            animate_keyframes(pane_key(app.view as usize), kf, tm.clone(), window, cx)
        })
    });
    let pane = match app.view {
        View::Passwords => {
            let compact = layout.compact();
            let has_detail = app.selected.is_some() || app.editor.is_some();
            let show_list = !compact || !has_detail;
            let show_detail = !compact || has_detail;
            // Compact mode swaps list -> detail in place; give that detail a
            // short keyed enter so the swap is not a hard cut.
            let detail_enter = if compact && has_detail {
                let key = format!("workspace-detail:{}", app.selected.as_deref().unwrap_or("new"));
                with_enter_keyframes(|kf| {
                    with_enter_timing(|tm| {
                        animate_keyframes(key, kf, tm.clone(), window, cx)
                    })
                })
                .value
            } else {
                1.0
            };
            let mut panes = h_flex().flex_1().min_w_0().min_h_0();
            if show_list {
                panes = panes.child(list::render(app, p, layout, cx));
            }
            if show_detail {
                panes = panes.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .opacity(detail_enter)
                        .when(app.selected.is_some() || app.editor.is_some(), |this| {
                            this.bg(p.bg.opacity(0.94))
                        })
                        .child(detail::render(app, p, layout, cx)),
                );
            }
            v_flex()
                .flex_1()
                .min_w_0()
                .h_full()
                .child(panes)
                .child(status_strip(app, p, cx))
                .into_any_element()
        }
        View::Authenticator => centered(authenticator::render(app, p, cx)),
        View::Watchtower => centered(watchtower::render(app, p, cx)),
        View::Sync => centered(sync_panel::render(app, p, cx)),
        View::Settings => centered(settings::render(app, p, cx)),
    };
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .h_full()
        .opacity(enter.value)
        .child(pane)
        .into_any_element()
}

/// Keep form-heavy screens readable on ultrawide displays instead of
/// stretching every field across the entire window.
fn centered(view: AnyElement) -> AnyElement {
    h_flex()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .items_stretch()
        .justify_center()
        .child(
            div()
                .w_full()
                .max_w(px(1240.0))
                .min_w_0()
                .child(view),
        )
        .into_any_element()
}

/// Render the unlocked workspace with the full-screen ocean behind it.
pub fn render(
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
    window: &mut Window,
    width: Pixels,
) -> AnyElement {
    let layout = Layout::new(width);
    let mut root = div().relative().size_full().overflow_hidden().bg(p.bg);

    if super::shark::canvas_visibility(app.shark_mode).workspace && app.is_shark_active() {
        root = root.child(super::shark::render_shark_backdrop(
            app,
            p,
            cx,
            Rc::clone(&app.full_shark),
        ));
    }

    // Unlock -> workspace: the sidebar fades in with the same keyframes AND the
    // same switch timing as the content pane, so both halves appear in sync.
    // The sidebar key is stable across view switches (it stays at rest there)
    // and is replayed when a fresh workspace mounts after re-unlocking.
    use super::motion_tokens::{with_enter_keyframes, with_switch_timing};
    let sidebar_enter = with_enter_keyframes(|kf| {
        with_switch_timing(|tm| {
            animate_keyframes("workspace-sidebar", kf, tm.clone(), window, cx)
        })
    })
    .value;

    root.child(
        h_flex()
            .items_stretch()
            .relative()
            .size_full()
            .child(sidebar(app, p, layout, sidebar_enter, cx))
            .child(content(app, p, layout, window, cx)),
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
