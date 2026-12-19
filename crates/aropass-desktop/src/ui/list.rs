//! Middle pane: live search, entry rows, favourites, and issue badges.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::{Sizable, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use aropass_core::VaultEntry;
use aropass_view_logic::{analyze_watchtower, filter_active_entries};

use crate::app::AropassApp;
use crate::i18n::SharkMode;
use crate::logic::{entry_matches_folder, has_unfiled_entries};

use super::palette::Palette;
use super::widgets;

fn entry_row(
    index: usize,
    entry: &VaultEntry,
    flagged: bool,
    selected: bool,
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let s = app.locale.s();
    let entry_id = entry.id.clone();
    let fav_id = entry.id.clone();
    let favorite = entry.favorite;
    let has_otp = entry.otp.is_some();
    let subtitle = if entry.username.is_empty() {
        entry
            .url
            .clone()
            .unwrap_or_else(|| String::from(s.no_username))
    } else {
        entry.username.clone()
    };

    let mut right = h_flex().gap_1().items_center();
    if flagged {
        right = right.child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(p.warning));
    }
    if has_otp {
        right = right.child(widgets::chip(s.badge_2fa, p.success, p.muted));
    }
    let star_color = if favorite { p.warning } else { p.muted_fg };
    right = right.child(
        div()
            .id(("star", index))
            .cursor_pointer()
            .px_1()
            .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
                this.toggle_favorite(&fav_id, cx);
            }))
            .child(
                widgets::txt(if favorite { "★" } else { "☆" })
                    .text_size(px(13.0))
                    .text_color(star_color),
            ),
    );

    div()
        .id(("entry", index))
        .w_full()
        .px_3()
        .py_2()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .rounded(px(10.0))
        .when(selected, |this| this.bg(p.secondary_container))
        .when(!selected, |this| this.hover(move |style| style.bg(p.hover)))
        .cursor_pointer()
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.focus_entry(&entry_id, cx);
        }))
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .items_center()
                .gap_2()
                .child(super::brand_icons::badge(
                    &entry.title,
                    entry.url.as_deref(),
                    32.0,
                    p,
                ))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            widgets::txt(entry.title.clone())
                                .text_size(px(13.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(p.fg)
                                .truncate(),
                        )
                        .child(
                            widgets::txt(subtitle)
                                .text_size(px(11.0))
                                .text_color(p.muted_fg)
                                .truncate(),
                        ),
                ),
        )
        .child(right)
        .into_any_element()
}

fn hero_status(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let verified = app
        .vault_verified_until
        .is_some_and(|deadline| app.now < deadline);
    let (icon, title) = if verified {
        ("brand/aropass-check-mono.svg", s.hero_synced)
    } else {
        ("brand/aropass-shield-mono.svg", s.hero_protected)
    };
    let total = app
        .session
        .as_ref()
        .map_or(0, |session| session.active_entry_count());

    h_flex()
        .w_full()
        .min_w_0()
        .items_center()
        .gap_2()
        .p_3()
        .rounded(p.card_radius())
        .bg(p.primary_container)
        .child(
            div()
                .w(px(32.0))
                .h(px(32.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded_full()
                .bg(p.primary.opacity(0.16))
                .child(
                    gpui_kit::svg()
                        .path(icon)
                        .size(px(18.0))
                        .text_color(p.on_primary_container),
                ),
        )
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap(px(2.0))
                .child(
                    widgets::txt(title)
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.on_primary_container)
                        .truncate(),
                )
                .child(
                    widgets::txt(app.locale.entries_count(total))
                        .text_size(px(10.5))
                        .text_color(p.on_primary_container.opacity(0.82)),
                ),
        )
        .child(
            Button::new("verify-vault")
                .primary()
                .xsmall()
                .rounded(px(6.0))
                .label(s.hero_sync_now)
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    this.verify_vault_now(cx);
                })),
        )
        .into_any_element()
}

fn folder_pill(
    index: usize,
    label: String,
    active: bool,
    filter: Option<String>,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    // Ink & Seal tabs: one ink-filled active tab; the rest are quiet text.
    // No row of tinted capsules competing with the entry list.
    let (fg, bg) = if active {
        (p.primary_fg, p.primary)
    } else {
        (p.muted_fg, p.muted.opacity(0.0))
    };
    div()
        .id(("folder-pill", index))
        .px_2()
        .py_1()
        .rounded(px(6.0))
        .bg(bg)
        .cursor_pointer()
        .hover(move |style| style.bg(p.hover).opacity(1.0))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.set_folder_filter(filter.clone(), cx);
        }))
        .child(widgets::txt(label).text_size(px(10.5)).text_color(fg))
        .into_any_element()
}

/// Compact wrapped filter pills: `All`, each folder, and `Unfiled` when needed.
fn folder_pills(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let s = app.locale.s();
    let mut row = h_flex().w_full().min_w_0().gap_1().flex_wrap();
    let mut index = 0usize;
    row = row.child(folder_pill(
        index,
        s.folder_all.to_owned(),
        app.selected_folder.is_none(),
        None,
        p,
        cx,
    ));
    index += 1;

    let mut show_unfiled = false;
    if let Some(snapshot) = app.session.as_ref().map(|session| &session.snapshot) {
        // Merge locale aliases and legacy localized template folder names into
        // one category: the canonical token drives filtering, while the pill
        // label follows the active UI language.
        let mut folders: Vec<(String, String)> = Vec::new();
        for raw in snapshot.list_folders() {
            let key = crate::app::normalize_folder_storage(&raw);
            if key.is_empty() || folders.iter().any(|(existing, _)| existing == &key) {
                continue;
            }
            let label = crate::app::display_folder_name(&raw, app.locale);
            folders.push((key, label));
        }
        folders.sort_by(|left, right| {
            left.1
                .to_lowercase()
                .cmp(&right.1.to_lowercase())
                .then_with(|| left.1.cmp(&right.1))
        });
        for (key, label) in folders {
            let active = app.selected_folder.as_deref() == Some(key.as_str());
            row = row.child(folder_pill(index, label, active, Some(key), p, cx));
            index += 1;
        }
        show_unfiled = has_unfiled_entries(snapshot);
    }
    if show_unfiled {
        let active = app.selected_folder.as_deref() == Some("");
        row = row.child(folder_pill(
            index,
            s.unfiled.to_owned(),
            active,
            Some(String::new()),
            p,
            cx,
        ));
    }
    row.into_any_element()
}

/// Render the searchable entry list.
pub fn render(
    app: &AropassApp,
    p: Palette,
    layout: super::workspace::Layout,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let s = app.locale.s();
    let query = app.query.read(cx).value().to_string();
    let mut rows: Vec<AnyElement> = Vec::new();
    let mut count = 0usize;
    let total = app
        .session
        .as_ref()
        .map_or(0, |session| session.active_entry_count());

    if let Some(snapshot) = app.session.as_ref().map(|session| &session.snapshot) {
        let entries: Vec<&VaultEntry> = filter_active_entries(snapshot, &query)
            .into_iter()
            .filter(|entry| entry_matches_folder(entry, app.selected_folder.as_deref()))
            .collect();
        count = entries.len();
        let report = analyze_watchtower(snapshot);
        for (index, entry) in entries.iter().enumerate() {
            let flagged = report.is_entry_flagged(&entry.id);
            let selected = app.selected.as_deref() == Some(entry.id.as_str());
            rows.push(entry_row(index, entry, flagged, selected, app, p, cx));
        }
    }

    if rows.is_empty() {
        rows.push(
            v_flex()
                .p_4()
                .gap_1()
                .child(
                    widgets::txt(s.empty_list_title)
                        .text_size(px(12.0))
                        .text_color(p.muted_fg),
                )
                .into_any_element(),
        );
    }

    v_flex()
        .h_full()
        .when(layout.compact(), |this| this.w_full())
        .when(!layout.compact(), |this| this.w(layout.list_width()))
        .min_w_0()
        .flex_shrink_0()
        .bg(
            // Only the dark ocean gets a translucent list surface. Warm paper
            // keeps an opaque ledger column so ink glyphs never sit under row
            // text; the detail pane remains the one place the sharks surface.
            if app.shark_mode == SharkMode::Ocean && p.bg.l < 0.5 {
                p.surface_container_low.opacity(0.86)
            } else {
                p.surface_container_low
            },
        )
        .gap_2()
        .py_3()
        .child(div().w_full().px_3().child(hero_status(app, p, cx)))
        .child(
            v_flex()
                .w_full()
                .min_w_0()
                .gap_2()
                .px_3()
                .child(
                    Input::new(&app.query)
                        .id("entry-search")
                        .suffix(widgets::key_hint("Ctrl K", p)),
                )
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .justify_between()
                        .items_center()
                        .child(widgets::caption(
                            app.locale.entries_of_total(count, total),
                            p,
                        ))
                        .child(
                            Button::new("new-entry")
                                .primary()
                                .xsmall()
                                .label(s.btn_new_entry)
                                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                    this.start_new_entry(window, cx);
                                })),
                        ),
                ),
        )
        .child(
            div()
                .w_full()
                .min_w_0()
                .px_3()
                .child(folder_pills(app, p, cx)),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("entry-list-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px_2()
                .child(v_flex().w_full().min_w_0().gap_1().children(rows)),
        )
        .into_any_element()
}
