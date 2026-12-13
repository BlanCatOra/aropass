//! Watchtower screen: weak, reused, and single-factor credentials.

use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::{
    AnyElement, ClickEvent, Context, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use aropass_view_logic::{ReusedPasswordGroup, WatchtowerReport, WeakPasswordFinding, analyze_watchtower};

use crate::app::AropassApp;

use super::palette::Palette;
use super::widgets::{self, Tone};

fn finding_row(
    index: usize,
    entry_id: &str,
    title: &str,
    detail: impl IntoElement,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let target = entry_id.to_owned();
    div()
        .id(("finding", index))
        .w_full()
        .px_3()
        .py_2()
        .rounded(px(10.0))
        .cursor_pointer()
        .hover(move |style| style.bg(p.hover))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.focus_entry(&target, cx);
        }))
        .child(
            h_flex()
                .gap_3()
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            widgets::txt(title)
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(p.fg),
                        )
                        .child(detail),
                )
                .child(widgets::caption("Open →", p)),
        )
        .into_any_element()
}

fn weak_section(
    findings: &[WeakPasswordFinding],
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let mut rows: Vec<AnyElement> = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        let mut reasons = h_flex().gap_1();
        for reason in &finding.reasons {
            reasons = reasons.child(widgets::chip(reason.label(), p.warning, p.muted));
        }
        rows.push(finding_row(
            index,
            &finding.entry_id,
            &finding.title,
            reasons.into_any_element(),
            p,
            cx,
        ));
    }
    let mut card = widgets::card(p).gap_2().child(
        h_flex()
            .justify_between()
            .items_center()
            .child(widgets::field_label("WEAK PASSWORDS", p))
            .child(widgets::count_badge(findings.len(), p)),
    );
    for row in rows {
        card = card.child(row);
    }
    card.into_any_element()
}

fn reused_section(
    groups: &[ReusedPasswordGroup],
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let mut rows: Vec<AnyElement> = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        let first_id = group.entry_ids.first().cloned().unwrap_or_default();
        let titles = group.titles.join(" · ");
        let count_chip = widgets::chip(
            format!("{} entries", group.len()),
            p.danger,
            p.muted,
        );
        rows.push(finding_row(
            index,
            &first_id,
            &titles,
            count_chip.into_any_element(),
            p,
            cx,
        ));
    }
    let mut card = widgets::card(p).gap_2().child(
        h_flex()
            .justify_between()
            .items_center()
            .child(widgets::field_label("REUSED PASSWORDS", p))
            .child(widgets::count_badge(groups.len(), p)),
    );
    for row in rows {
        card = card.child(row);
    }
    card.into_any_element()
}

fn missing_2fa_section(
    report: &WatchtowerReport,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    let mut rows: Vec<AnyElement> = Vec::new();
    for (index, finding) in report.missing_two_factor.iter().enumerate() {
        rows.push(finding_row(
            index,
            &finding.entry_id,
            &finding.title,
            widgets::chip("no 2FA", p.muted_fg, p.muted).into_any_element(),
            p,
            cx,
        ));
    }
    let mut card = widgets::card(p).gap_2().child(
        h_flex()
            .justify_between()
            .items_center()
            .child(widgets::field_label("MISSING TWO-FACTOR", p))
            .child(widgets::count_badge(report.missing_two_factor.len(), p)),
    );
    for row in rows {
        card = card.child(row);
    }
    card.into_any_element()
}

/// Render the audit dashboard.
pub fn render(app: &AropassApp, p: Palette, cx: &mut Context<AropassApp>) -> AnyElement {
    let report = app
        .snapshot()
        .map(analyze_watchtower)
        .unwrap_or_default();

    let mut body = v_flex().gap_3().w_full();
    body = body.child(
        h_flex()
            .gap_3()
            .child(widgets::stat_tile(
                report.weak_count(),
                "weak passwords",
                p.warning,
                p,
            ))
            .child(widgets::stat_tile(
                report.reused_entry_count(),
                "reused credentials",
                p.danger,
                p,
            ))
            .child(widgets::stat_tile(
                report.missing_two_factor_count(),
                "missing 2FA",
                p.info,
                p,
            ))
            .child(widgets::stat_tile(
                report.scanned_entries,
                "entries scanned",
                p.success,
                p,
            )),
    );

    if report.is_clean() {
        body = body.child(
            widgets::card(p)
                .gap_1()
                .child(
                    widgets::txt("All clear")
                        .text_size(px(15.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(p.success),
                )
                .child(widgets::caption(
                    "Every entry uses a unique, long password and has a second factor attached.",
                    p,
                )),
        );
    } else {
        if !report.weak_passwords.is_empty() {
            body = body.child(weak_section(&report.weak_passwords, p, cx));
        }
        if !report.reused_passwords.is_empty() {
            body = body.child(reused_section(&report.reused_passwords, p, cx));
        }
        if !report.missing_two_factor.is_empty() {
            body = body.child(missing_2fa_section(&report, p, cx));
        }
        body = body.child(widgets::banner(
            "Runs entirely offline against the decrypted snapshot. Click any row to open the entry.",
            Tone::Neutral,
            p,
        ));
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
                    format!("{} flagged", report.flagged_entry_count()),
                    p.primary_fg,
                    p.primary,
                )),
        )
        .child(widgets::divider(p))
        .child(
            div()
                .id("watchtower-scroll")
                .w_full()
                .min_w_0()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
        .child(super::workspace::status_strip(app, p, cx))
        .into_any_element()
}
