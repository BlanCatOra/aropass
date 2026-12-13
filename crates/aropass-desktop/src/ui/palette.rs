//! Material 3 tonal palette for the desktop shell.
//!
//! The palette is a small hand-tuned table rather than a copy of the global
//! component theme: five curated seeds, each with a light and a dark ramp, so
//! every surface, container, and accent keeps the same calm contrast no
//! matter which seed the user picks.

use gpui_kit::component::Theme;
use gpui_kit::{App, Hsla, Pixels, hsla, px};

use crate::logic::ThemeSeed;

/// Colors and metrics for one frame.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Page background.
    pub bg: Hsla,
    /// Surface ramp, from the lightest container in dark mode to the highest
    /// tonal container used for grouped rows and code wells.
    pub surface_container_lowest: Hsla,
    pub surface_container_low: Hsla,
    pub surface_container: Hsla,
    pub surface_container_high: Hsla,
    pub surface_container_highest: Hsla,

    /// Accent and its containers.
    pub primary: Hsla,
    pub primary_fg: Hsla,
    pub primary_container: Hsla,
    pub on_primary_container: Hsla,
    pub secondary_container: Hsla,
    pub on_secondary_container: Hsla,

    /// Text and separators.
    pub fg: Hsla,
    pub muted_fg: Hsla,
    pub border: Hsla,
    pub outline_variant: Hsla,

    /// Semantic accents.
    pub danger: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub info: Hsla,

    /// Navigation rail.
    pub sidebar: Hsla,
    pub sidebar_fg: Hsla,
    pub sidebar_active: Hsla,
    pub sidebar_active_fg: Hsla,

    pub hover: Hsla,
    pub muted: Hsla,
    pub surface: Hsla,
    pub radius: Pixels,
}

impl Palette {
    /// Read the current theme from the application context.
    ///
    /// This is the theme-derived entry point for callers that have no explicit
    /// seed; the window passes `for_mode` so a seed choice takes effect at once.
    #[allow(dead_code)]
    #[must_use]
    pub fn of(cx: &App) -> Self {
        let theme = Theme::global(cx);
        let dark = theme.mode.is_dark();
        Self::for_mode(dark, ThemeSeed::AropassBlue, cx)
    }

    /// Palette for an explicit mode and seed.
    ///
    /// The render context is accepted so callers can pass it straight through;
    /// the tonal table itself is fixed per seed and style.
    #[must_use]
    pub fn for_mode(dark: bool, seed: ThemeSeed, _cx: &App) -> Self {
        Self::tonal(dark, seed)
    }

    /// Window-free palette construction, used by tests and by `for_mode`.
    #[must_use]
    pub fn tonal(dark: bool, seed: ThemeSeed) -> Self {
        if dark {
            Self::dark_tones(seed)
        } else {
            Self::light_tones(seed)
        }
    }

    /// Radius shared by cards, panels, and grouped surfaces.
    #[must_use]
    pub fn card_radius(self) -> Pixels {
        self.radius
    }

    fn light_tones(seed: ThemeSeed) -> Self {
        let hue = seed_hue(seed);
        let chroma = seed_chroma(seed);
        let tint = surface_tint(chroma);
        let root = hsla(hue, tint, 0.972, 1.0);
        let low = hsla(hue, tint, 0.953, 1.0);
        let container = hsla(hue, tint, 0.924, 1.0);
        let secondary_container = hsla(hue, chroma * 0.3, 0.902, 1.0);

        Self {
            bg: root,
            surface_container_lowest: hsla(hue, tint, 0.995, 1.0),
            surface_container_low: low,
            surface_container: container,
            surface_container_high: hsla(hue, tint, 0.895, 1.0),
            surface_container_highest: hsla(hue, tint, 0.862, 1.0),
            primary: hsla(hue, chroma, 0.382, 1.0),
            primary_fg: hsla(hue, 0.35, 0.985, 1.0),
            primary_container: hsla(hue, chroma * 0.5, 0.888, 1.0),
            on_primary_container: hsla(hue, chroma * 0.8, 0.205, 1.0),
            secondary_container,
            on_secondary_container: hsla(hue, chroma * 0.55, 0.185, 1.0),
            fg: hsla(hue, chroma * 0.22, 0.128, 1.0),
            muted_fg: hsla(hue, tint, 0.400, 1.0),
            border: hsla(hue, tint, 0.836, 1.0),
            outline_variant: hsla(hue, tint, 0.872, 1.0),
            danger: hsla(0.005, 0.74, 0.440, 1.0),
            success: hsla(0.408, 0.55, 0.315, 1.0),
            warning: hsla(0.092, 0.86, 0.350, 1.0),
            info: hsla(0.569, 0.80, 0.382, 1.0),
            sidebar: low,
            sidebar_fg: hsla(hue, chroma * 0.2, 0.150, 1.0),
            sidebar_active: secondary_container,
            sidebar_active_fg: hsla(hue, chroma * 0.55, 0.185, 1.0),
            hover: hsla(hue, tint, 0.905, 1.0),
            muted: hsla(hue, tint, 0.905, 1.0),
            surface: container,
            radius: px(14.0),
        }
    }

    fn dark_tones(seed: ThemeSeed) -> Self {
        let hue = seed_hue(seed);
        let chroma = seed_chroma(seed);
        let tint = surface_tint(chroma);
        let root = hsla(hue, tint, 0.082, 1.0);
        let low = hsla(hue, tint, 0.132, 1.0);
        let container = hsla(hue, tint, 0.162, 1.0);
        let secondary_container = hsla(hue, chroma * 0.28, 0.252, 1.0);

        Self {
            bg: root,
            surface_container_lowest: hsla(hue, tint, 0.108, 1.0),
            surface_container_low: low,
            surface_container: container,
            surface_container_high: hsla(hue, tint, 0.196, 1.0),
            surface_container_highest: hsla(hue, tint, 0.238, 1.0),
            primary: hsla(hue, chroma * 0.9, 0.722, 1.0),
            primary_fg: hsla(hue, 0.45, 0.128, 1.0),
            primary_container: hsla(hue, chroma * 0.45, 0.272, 1.0),
            on_primary_container: hsla(hue, chroma * 0.5, 0.880, 1.0),
            secondary_container,
            on_secondary_container: hsla(hue, chroma * 0.35, 0.884, 1.0),
            fg: hsla(hue, tint, 0.918, 1.0),
            muted_fg: hsla(hue, tint, 0.660, 1.0),
            border: hsla(hue, tint, 0.302, 1.0),
            outline_variant: hsla(hue, tint, 0.262, 1.0),
            danger: hsla(0.004, 0.80, 0.680, 1.0),
            success: hsla(0.408, 0.52, 0.640, 1.0),
            warning: hsla(0.096, 0.88, 0.700, 1.0),
            info: hsla(0.569, 0.75, 0.700, 1.0),
            sidebar: low,
            sidebar_fg: hsla(hue, tint, 0.888, 1.0),
            sidebar_active: secondary_container,
            sidebar_active_fg: hsla(hue, chroma * 0.35, 0.884, 1.0),
            hover: hsla(hue, tint, 0.205, 1.0),
            muted: hsla(hue, tint, 0.185, 1.0),
            surface: container,
            radius: px(14.0),
        }
    }
}

/// Hue of each seed, as a 0–1 fraction for [`hsla`].
fn seed_hue(seed: ThemeSeed) -> f32 {
    match seed {
        ThemeSeed::AropassBlue => 221.0 / 360.0,
        ThemeSeed::Teal => 174.0 / 360.0,
        ThemeSeed::Indigo => 258.0 / 360.0,
        ThemeSeed::Sage => 128.0 / 360.0,
        ThemeSeed::Amber => 36.0 / 360.0,
    }
}

/// Accent saturation of each seed.
fn seed_chroma(seed: ThemeSeed) -> f32 {
    match seed {
        ThemeSeed::AropassBlue => 0.86,
        ThemeSeed::Teal => 0.52,
        ThemeSeed::Indigo => 0.68,
        ThemeSeed::Sage => 0.30,
        ThemeSeed::Amber => 0.88,
    }
}

/// Neutral surfaces keep only a whisper of the seed hue.
fn surface_tint(chroma: f32) -> f32 {
    (chroma * 0.15).clamp(0.05, 0.14)
}
