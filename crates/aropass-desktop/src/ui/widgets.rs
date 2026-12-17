//! Small presentation primitives shared by every screen.

use gpui_kit::component::label::Label;
use gpui_kit::component::v_flex;
use gpui_kit::{
    AnyElement, ClickEvent, Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, div, px,
};

use crate::app::AropassApp;

use super::palette::Palette;

/// Semantic color of an inline banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Success,
    Warning,
    Danger,
}

impl Tone {
    /// Tinted container and the foreground that reads clearly on it.
    fn container(self, p: Palette) -> (Hsla, Hsla) {
        match self {
            Self::Info => (p.primary_container, p.on_primary_container),
            Self::Success => (p.success.opacity(0.14), p.success),
            Self::Warning => (p.warning.opacity(0.14), p.warning),
            Self::Danger => (p.danger.opacity(0.14), p.danger),
        }
    }
}

/// Plain text node.
pub fn txt(value: impl Into<SharedString>) -> Div {
    let text: SharedString = value.into();
    div().child(text)
}

/// Editorial serif used for brand and page titles (Ink & Seal).
/// Noto Serif SC carries both Latin and CJK glyphs with the right weight.
pub const SERIF_FAMILY: &str = "Noto Serif SC";

/// One-line page heading, set in the editorial serif rather than UI sans.
pub fn heading(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value)
        .font_family(SERIF_FAMILY)
        .text_size(px(23.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p.fg)
}

/// Secondary one-line description.
pub fn caption(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value).text_size(px(12.0)).text_color(p.muted_fg)
}

/// Compact question-mark button that toggles one in-context help topic.
pub fn help_icon_button(
    id: &'static str,
    topic: &'static str,
    is_open: bool,
    p: Palette,
    cx: &mut Context<AropassApp>,
) -> AnyElement {
    div()
        .id(id)
        .w(px(22.0))
        .h(px(22.0))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded_full()
        .bg(if is_open {
            p.primary_container
        } else {
            p.muted
        })
        .text_color(if is_open {
            p.on_primary_container
        } else {
            p.muted_fg
        })
        .cursor_pointer()
        .hover(move |style| style.bg(p.hover))
        .on_click(cx.listener(move |this, _: &ClickEvent, _window, cx| {
            this.toggle_help_topic(topic, cx);
        }))
        .child(
            txt("?")
                .text_size(px(12.0))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .into_any_element()
}

/// Lightweight help card shown directly below its owning heading.
pub fn help_popover_box(lines: &[SharedString], p: Palette) -> Div {
    let mut popover = v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .p_3()
        .rounded(px(12.0))
        .bg(p.primary_container);
    for (index, line) in lines.iter().enumerate() {
        let mut text = txt(line.clone())
            .w_full()
            .min_w_0()
            .text_size(px(11.5))
            .text_color(p.on_primary_container);
        if index == 0 && lines.len() > 1 {
            text = text.font_weight(FontWeight::SEMIBOLD);
        }
        popover = popover.child(text);
    }
    popover
}

/// Uppercase field label.
pub fn field_label(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value)
        .text_size(px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p.muted_fg)
}

/// Compact keycap hint shown inside an input, e.g. `Ctrl K` in search.
pub fn key_hint(label: impl Into<SharedString>, p: Palette) -> Div {
    div()
        .px(px(6.0))
        .py(px(2.0))
        .rounded(px(5.0))
        .bg(p.muted)
        .border_1()
        .border_color(p.outline_variant)
        .child(
            txt(label)
                .text_size(px(10.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(p.muted_fg),
        )
}

/// Rounded status pill.
pub fn chip(value: impl Into<SharedString>, fg: Hsla, bg: Hsla) -> Div {
    div().px_2().py_1().rounded_full().bg(bg).child(
        txt(value)
            .text_size(px(10.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg),
    )
}

/// One-pixel tonal hairline, subtle enough to group without boxing in.
pub fn divider(p: Palette) -> Div {
    div().h(px(1.0)).w_full().bg(p.outline_variant)
}

/// Card container: one tonal step above the page, soft corners, no hard border.
pub fn card(p: Palette) -> Div {
    v_flex()
        .bg(p.surface_container_low)
        .rounded(p.card_radius())
        .p_4()
}

/// Grouped container whose rows sit on their own lighter surface.
pub fn segmented_card(p: Palette) -> Div {
    v_flex()
        .w_full()
        .min_w_0()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(p.card_radius())
        .bg(p.surface_container)
}

/// One tonal row inside a [`segmented_card`].
pub fn section_row(p: Palette) -> Div {
    v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .px_3()
        .py_2()
        .rounded(px(12.0))
        .bg(p.surface_container_lowest)
}

/// Inline banner shown under a form.
pub fn banner(value: impl Into<SharedString>, tone: Tone, p: Palette) -> Div {
    let (bg, fg) = tone.container(p);
    div()
        .w_full()
        .px_3()
        .py_2()
        .rounded(px(12.0))
        .bg(bg)
        .child(txt(value).text_size(px(12.0)).text_color(fg))
}

/// Secret value that can be revealed or masked.
pub fn secret(value: impl Into<SharedString>, revealed: bool) -> Label {
    Label::new(value).masked(!revealed)
}

/// Dashboard tile: label on top, large value below.
pub fn stat_tile(value: usize, label: impl Into<SharedString>, accent: Hsla, p: Palette) -> Div {
    v_flex()
        .flex_1()
        .gap_1()
        .p_3()
        .rounded(p.card_radius())
        .bg(p.surface_container)
        .child(
            txt(value.to_string())
                .text_size(px(24.0))
                .font_weight(FontWeight::BOLD)
                .text_color(accent),
        )
        .child(txt(label).text_size(px(11.0)).text_color(p.muted_fg))
}

/// Monospace-ish code block used for OTP digits and secrets.
pub fn code(value: impl Into<SharedString>, size: f32, color: Hsla) -> Div {
    txt(value)
        .text_size(px(size))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
}

/// Small numeric counter shown next to a section heading.
pub fn count_badge(count: usize, p: Palette) -> Div {
    txt(count.to_string())
        .text_size(px(11.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p.muted_fg)
}
