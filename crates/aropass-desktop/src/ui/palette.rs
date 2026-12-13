//! Snapshot of the active theme colors used while building element trees.
//!
//! Copying the [`Hsla`] values up front keeps the render code free of long-lived
//! borrows into the global theme.

use gpui_kit::component::Theme;
use gpui_kit::{App, Hsla, Pixels, px};

/// Colors and metrics for one frame.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Hsla,
    pub fg: Hsla,
    pub muted: Hsla,
    pub muted_fg: Hsla,
    pub border: Hsla,
    pub surface: Hsla,
    pub primary: Hsla,
    pub primary_fg: Hsla,
    pub danger: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub info: Hsla,
    pub sidebar: Hsla,
    pub sidebar_fg: Hsla,
    pub sidebar_active: Hsla,
    pub sidebar_active_fg: Hsla,
    pub hover: Hsla,
    pub radius: Pixels,
}

impl Palette {
    /// Read the current theme from the application context.
    #[must_use]
    pub fn of(cx: &App) -> Self {
        let theme = Theme::global(cx);
        let colors = theme.colors;
        Self {
            bg: colors.background,
            fg: colors.foreground,
            muted: colors.muted,
            muted_fg: colors.muted_foreground,
            border: colors.border,
            surface: colors.popover,
            primary: colors.primary,
            primary_fg: colors.primary_foreground,
            danger: colors.danger,
            success: colors.success,
            warning: colors.warning,
            info: colors.info,
            sidebar: colors.sidebar,
            sidebar_fg: colors.sidebar_foreground,
            sidebar_active: colors.sidebar_accent,
            sidebar_active_fg: colors.sidebar_accent_foreground,
            hover: colors.list_hover,
            radius: theme.radius,
        }
    }

    /// Radius used for cards and panels.
    #[must_use]
    pub fn card_radius(self) -> Pixels {
        self.radius + px(4.0)
    }
}
