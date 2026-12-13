//! Small presentation primitives shared by every screen.

use gpui_kit::component::label::Label;
use gpui_kit::component::v_flex;
use gpui_kit::{Div, FontWeight, Hsla, ParentElement, SharedString, Styled, div, px};

use super::palette::Palette;

/// Semantic color of an inline banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Success,
    Warning,
    Danger,
    Neutral,
}

impl Tone {
    fn color(self, p: Palette) -> Hsla {
        match self {
            Self::Info => p.info,
            Self::Success => p.success,
            Self::Warning => p.warning,
            Self::Danger => p.danger,
            Self::Neutral => p.muted_fg,
        }
    }
}

/// Plain text node.
pub fn txt(value: impl Into<SharedString>) -> Div {
    let text: SharedString = value.into();
    div().child(text)
}

/// One-line page heading.
pub fn heading(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value)
        .text_size(px(20.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p.fg)
}

/// Secondary one-line description.
pub fn caption(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value).text_size(px(12.0)).text_color(p.muted_fg)
}

/// Uppercase field label.
pub fn field_label(value: impl Into<SharedString>, p: Palette) -> Div {
    txt(value)
        .text_size(px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p.muted_fg)
}

/// Rounded status pill.
pub fn chip(value: impl Into<SharedString>, fg: Hsla, bg: Hsla) -> Div {
    div()
        .px_2()
        .py_1()
        .rounded_full()
        .bg(bg)
        .child(txt(value).text_size(px(10.5)).font_weight(FontWeight::MEDIUM).text_color(fg))
}

/// One-pixel separator.
pub fn divider(p: Palette) -> Div {
    div().h(px(1.0)).w_full().bg(p.border)
}

/// Card container with surface background and hairline border.
pub fn card(p: Palette) -> Div {
    v_flex()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(p.card_radius())
        .p_4()
}

/// Inline banner shown under a form.
pub fn banner(value: impl Into<SharedString>, tone: Tone, p: Palette) -> Div {
    let color = tone.color(p);
    div()
        .w_full()
        .px_3()
        .py_2()
        .rounded(px(6.0))
        .bg(color.opacity(0.12))
        .child(txt(value).text_size(px(12.0)).text_color(color))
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
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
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
