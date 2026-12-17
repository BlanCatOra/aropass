//! Material 3 tonal palettes and component-theme synchronization.
//!
//! Each seed has explicit light and dark tones. Neutral surfaces share the
//! same elevation ramp while accents keep readable foreground pairings.

use gpui_kit::component::Theme;
use gpui_kit::{App, Hsla, Pixels, hsla, px};

use crate::logic::ThemeSeed;

/// Colors and metrics for one frame.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    /// Page background.
    pub bg: Hsla,
    /// Surface ramp, from the lowest container to the highest tonal container.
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

#[derive(Debug, Clone, Copy)]
struct HexTones {
    bg: u32,
    surface_container_lowest: u32,
    surface_container_low: u32,
    surface_container: u32,
    surface_container_high: u32,
    surface_container_highest: u32,
    primary: u32,
    primary_fg: u32,
    primary_container: u32,
    on_primary_container: u32,
    secondary_container: u32,
    on_secondary_container: u32,
    fg: u32,
    muted_fg: u32,
    border: u32,
    outline_variant: u32,
}

impl Palette {
    /// Palette for an explicit mode and seed.
    #[must_use]
    pub fn for_mode(dark: bool, seed: ThemeSeed, _cx: &App) -> Self {
        Self::tonal(dark, seed)
    }

    /// Window-free palette construction, used by tests and by `for_mode`.
    #[must_use]
    pub fn tonal(dark: bool, seed: ThemeSeed) -> Self {
        let tones = if dark {
            dark_hex_tones(seed)
        } else {
            light_hex_tones(seed)
        };
        Self::from_hex(dark, tones)
    }

    /// Radius shared by cards, panels, and grouped surfaces.
    #[must_use]
    pub fn card_radius(self) -> Pixels {
        self.radius
    }

    fn from_hex(dark: bool, tones: HexTones) -> Self {
        let low = rgb_hex(tones.surface_container_low);
        let container = rgb_hex(tones.surface_container);
        let high = rgb_hex(tones.surface_container_high);
        let secondary_container = rgb_hex(tones.secondary_container);
        let on_secondary_container = rgb_hex(tones.on_secondary_container);
        let fg = rgb_hex(tones.fg);

        Self {
            bg: rgb_hex(tones.bg),
            surface_container_lowest: rgb_hex(tones.surface_container_lowest),
            surface_container_low: low,
            surface_container: container,
            surface_container_high: high,
            surface_container_highest: rgb_hex(tones.surface_container_highest),
            primary: rgb_hex(tones.primary),
            primary_fg: rgb_hex(tones.primary_fg),
            primary_container: rgb_hex(tones.primary_container),
            on_primary_container: rgb_hex(tones.on_primary_container),
            secondary_container,
            on_secondary_container,
            fg,
            muted_fg: rgb_hex(tones.muted_fg),
            border: rgb_hex(tones.border),
            outline_variant: rgb_hex(tones.outline_variant),
            danger: rgb_hex(if dark { 0xF08A6E } else { 0xC4462E }),
            success: rgb_hex(if dark { 0x7FE8D6 } else { 0x0D7C73 }),
            warning: rgb_hex(if dark { 0xE0B15C } else { 0x8A5A12 }),
            info: rgb_hex(if dark { 0x9EDCE4 } else { 0x3156C9 }),
            sidebar: low,
            sidebar_fg: fg,
            sidebar_active: secondary_container,
            sidebar_active_fg: on_secondary_container,
            hover: if dark { high } else { container },
            muted: if dark { container } else { high },
            surface: container,
            radius: px(12.0),
        }
    }
}

/// Convert a packed sRGB color to HSL using the standard color-model equations.
#[must_use]
pub fn rgb_hex(hex: u32) -> Hsla {
    let red = f32::from(((hex >> 16) & 0xFF) as u8) / 255.0;
    let green = f32::from(((hex >> 8) & 0xFF) as u8) / 255.0;
    let blue = f32::from((hex & 0xFF) as u8) / 255.0;
    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let delta = max - min;
    let lightness = (max + min) / 2.0;

    if delta <= f32::EPSILON {
        return hsla(0.0, 0.0, lightness, 1.0);
    }

    let saturation = delta / (1.0 - (2.0 * lightness - 1.0).abs());
    let hue = if (max - red).abs() <= f32::EPSILON {
        ((green - blue) / delta).rem_euclid(6.0) / 6.0
    } else if (max - green).abs() <= f32::EPSILON {
        ((blue - red) / delta + 2.0) / 6.0
    } else {
        ((red - green) / delta + 4.0) / 6.0
    };
    hsla(hue, saturation, lightness, 1.0)
}

fn shift_lightness(color: Hsla, amount: f32) -> Hsla {
    hsla(
        color.h,
        color.s,
        (color.l + amount).clamp(0.0, 1.0),
        color.a,
    )
}

/// Synchronize semantic component tokens with the active Aropass palette.
pub fn sync_gpui_theme(dark: bool, seed: ThemeSeed, cx: &mut App) {
    let palette = Palette::tonal(dark, seed);
    let accent_hover = if dark { 0.02 } else { -0.025 };
    let accent_active = if dark { -0.035 } else { -0.045 };
    let container_direction = if dark { 1.0 } else { -1.0 };

    let primary_hover = shift_lightness(palette.primary, accent_hover);
    let primary_active = shift_lightness(palette.primary, accent_active);
    let secondary_hover = shift_lightness(palette.secondary_container, container_direction * 0.02);
    let secondary_active = shift_lightness(palette.secondary_container, container_direction * 0.04);
    let danger_hover = shift_lightness(palette.danger, accent_hover);
    let danger_active = shift_lightness(palette.danger, accent_active);
    let danger_foreground = if dark {
        rgb_hex(0x690005)
    } else {
        rgb_hex(0xFFFFFF)
    };
    let switch_thumb = if dark { palette.bg } else { rgb_hex(0xFFFFFF) };

    Theme::update(cx, |theme| {
        theme.colors.primary = palette.primary;
        theme.colors.primary_hover = primary_hover;
        theme.colors.primary_active = primary_active;
        theme.colors.primary_foreground = palette.primary_fg;

        theme.colors.button_primary = palette.primary;
        theme.colors.button_primary_hover = primary_hover;
        theme.colors.button_primary_active = primary_active;
        theme.colors.button_primary_foreground = palette.primary_fg;

        theme.colors.secondary = palette.secondary_container;
        theme.colors.secondary_hover = secondary_hover;
        theme.colors.secondary_active = secondary_active;
        theme.colors.secondary_foreground = palette.on_secondary_container;

        theme.colors.button_secondary = palette.secondary_container;
        theme.colors.button_secondary_hover = secondary_hover;
        theme.colors.button_secondary_active = secondary_active;
        theme.colors.button_secondary_foreground = palette.on_secondary_container;

        theme.colors.button = palette.surface_container_high;
        theme.colors.button_hover = palette.hover;
        theme.colors.button_active = palette.surface_container_highest;
        theme.colors.button_foreground = palette.fg;

        theme.colors.accent = palette.primary_container;
        theme.colors.accent_foreground = palette.on_primary_container;
        theme.colors.background = palette.bg;
        theme.colors.foreground = palette.fg;
        theme.colors.muted = palette.muted;
        theme.colors.muted_foreground = palette.muted_fg;
        theme.colors.border = palette.border;
        theme.colors.input = palette.border;
        theme.colors.ring = palette.primary;
        theme.colors.popover = palette.surface_container;
        theme.colors.popover_foreground = palette.fg;
        theme.colors.list = palette.surface_container_low;
        theme.colors.list_hover = palette.hover;
        theme.colors.list_active = palette.secondary_container;
        theme.colors.list_active_border = palette.primary;

        theme.colors.switch = palette.outline_variant;
        theme.colors.switch_thumb = switch_thumb;

        theme.colors.danger = palette.danger;
        theme.colors.danger_hover = danger_hover;
        theme.colors.danger_active = danger_active;
        theme.colors.danger_foreground = danger_foreground;

        theme.colors.button_danger = palette.danger;
        theme.colors.button_danger_hover = danger_hover;
        theme.colors.button_danger_active = danger_active;
        theme.colors.button_danger_foreground = danger_foreground;
    });
}

fn light_hex_tones(seed: ThemeSeed) -> HexTones {
    match seed {
        ThemeSeed::AropassViolet => HexTones {
            // Ink & Seal: warm archival paper, ink-black actions, vermilion accents.
            bg: 0xF3F0EA,
            surface_container_lowest: 0xFFFDF9,
            surface_container_low: 0xFBF8F2,
            surface_container: 0xF6F2EB,
            surface_container_high: 0xEFE9E0,
            surface_container_highest: 0xE5DDD1,
            primary: 0x17161A,
            primary_fg: 0xFFFAF2,
            primary_container: 0xECE5DA,
            on_primary_container: 0x17161A,
            secondary_container: 0xE9E1D6,
            on_secondary_container: 0x2D2824,
            fg: 0x1B1A1D,
            muted_fg: 0x625E66,
            border: 0xB9AE9D,
            outline_variant: 0xD8CEC0,
        },
        ThemeSeed::AropassBlue => HexTones {
            bg: 0xF8F9FF,
            surface_container_lowest: 0xFFFFFF,
            surface_container_low: 0xF2F3FA,
            surface_container: 0xECEEF4,
            surface_container_high: 0xE6E8EE,
            surface_container_highest: 0xE1E2E9,
            primary: 0x445E91,
            primary_fg: 0xFFFFFF,
            primary_container: 0xD8E2FF,
            on_primary_container: 0x001A41,
            secondary_container: 0xD9E2F9,
            on_secondary_container: 0x141B2C,
            fg: 0x191C20,
            muted_fg: 0x44474F,
            border: 0xC5C6D0,
            outline_variant: 0xDFE2EC,
        },
        ThemeSeed::Teal => HexTones {
            bg: 0xF4FAF7,
            surface_container_lowest: 0xFFFFFF,
            surface_container_low: 0xEDF4F1,
            surface_container: 0xE7EEEB,
            surface_container_high: 0xE1E8E5,
            surface_container_highest: 0xDBE2DF,
            primary: 0x146B5B,
            primary_fg: 0xFFFFFF,
            primary_container: 0xA8F2DE,
            on_primary_container: 0x00201A,
            secondary_container: 0xCCE8E1,
            on_secondary_container: 0x0F1D19,
            fg: 0x161D1B,
            muted_fg: 0x3F4946,
            border: 0xBFC9C5,
            outline_variant: 0xD8E2DE,
        },
        ThemeSeed::Indigo => HexTones {
            bg: 0xFAF8FF,
            surface_container_lowest: 0xFFFFFF,
            surface_container_low: 0xF3F1FA,
            surface_container: 0xEDEBF4,
            surface_container_high: 0xE7E5EF,
            surface_container_highest: 0xE2E0E9,
            primary: 0x505A9A,
            primary_fg: 0xFFFFFF,
            primary_container: 0xDFE0FF,
            on_primary_container: 0x10165B,
            secondary_container: 0xE2E1F9,
            on_secondary_container: 0x1A1B2C,
            fg: 0x1B1B21,
            muted_fg: 0x47464F,
            border: 0xC8C5D0,
            outline_variant: 0xDEDAE7,
        },
        ThemeSeed::Sage => HexTones {
            bg: 0xF7FAF3,
            surface_container_lowest: 0xFFFFFF,
            surface_container_low: 0xF0F4ED,
            surface_container: 0xEAF0E7,
            surface_container_high: 0xE4EAE1,
            surface_container_highest: 0xDFE5DC,
            primary: 0x486750,
            primary_fg: 0xFFFFFF,
            primary_container: 0xC9ECD0,
            on_primary_container: 0x092111,
            secondary_container: 0xDDE7DA,
            on_secondary_container: 0x171D17,
            fg: 0x181D18,
            muted_fg: 0x414941,
            border: 0xC1C9BF,
            outline_variant: 0xDDE5DA,
        },
        ThemeSeed::Amber => HexTones {
            bg: 0xFFF8F2,
            surface_container_lowest: 0xFFFFFF,
            surface_container_low: 0xF9F2EA,
            surface_container: 0xF3ECE4,
            surface_container_high: 0xEDE6DE,
            surface_container_highest: 0xE8E1D9,
            primary: 0x875200,
            primary_fg: 0xFFFFFF,
            primary_container: 0xFFDCB8,
            on_primary_container: 0x2C1600,
            secondary_container: 0xF7DFC8,
            on_secondary_container: 0x251A0F,
            fg: 0x201B16,
            muted_fg: 0x4F453B,
            border: 0xD3C4B4,
            outline_variant: 0xE9DED2,
        },
    }
}

fn dark_hex_tones(seed: ThemeSeed) -> HexTones {
    match seed {
        ThemeSeed::AropassViolet => HexTones {
            // Abyss Atlas: deep-sea ink with luminous sonar teal and a brass glint.
            bg: 0x0B1216,
            surface_container_lowest: 0x070D11,
            surface_container_low: 0x0F191E,
            surface_container: 0x132127,
            surface_container_high: 0x1A2B31,
            surface_container_highest: 0x21353B,
            primary: 0x7FE8D6,
            primary_fg: 0x052622,
            primary_container: 0x123C3A,
            on_primary_container: 0xC8FFF4,
            secondary_container: 0x1C3036,
            on_secondary_container: 0xD9ECEA,
            fg: 0xF0EDE5,
            muted_fg: 0xA9C1C2,
            border: 0x3B555B,
            outline_variant: 0x263B41,
        },
        ThemeSeed::AropassBlue => HexTones {
            bg: 0x111318,
            surface_container_lowest: 0x0C0E13,
            surface_container_low: 0x191C20,
            surface_container: 0x1D2024,
            surface_container_high: 0x282A2F,
            surface_container_highest: 0x33353A,
            primary: 0xADC6FF,
            primary_fg: 0x102F60,
            primary_container: 0x2E4671,
            on_primary_container: 0xD8E2FF,
            secondary_container: 0x3E4759,
            on_secondary_container: 0xD9E2F9,
            fg: 0xE1E2E9,
            muted_fg: 0xC5C6D0,
            border: 0x44474F,
            outline_variant: 0x33353A,
        },
        ThemeSeed::Teal => HexTones {
            bg: 0x0F1513,
            surface_container_lowest: 0x0A100E,
            surface_container_low: 0x171D1B,
            surface_container: 0x1B211F,
            surface_container_high: 0x252C2A,
            surface_container_highest: 0x303633,
            primary: 0x8CD5C3,
            primary_fg: 0x00372D,
            primary_container: 0x005144,
            on_primary_container: 0xA8F2DE,
            secondary_container: 0x354B45,
            on_secondary_container: 0xCCE8E1,
            fg: 0xDBE2DF,
            muted_fg: 0xBFC9C5,
            border: 0x3F4946,
            outline_variant: 0x303633,
        },
        ThemeSeed::Indigo => HexTones {
            bg: 0x131218,
            surface_container_lowest: 0x0E0D13,
            surface_container_low: 0x1B1A20,
            surface_container: 0x1F1E25,
            surface_container_high: 0x2A292F,
            surface_container_highest: 0x353439,
            primary: 0xBBC3FF,
            primary_fg: 0x24307F,
            primary_container: 0x384281,
            on_primary_container: 0xDFE0FF,
            secondary_container: 0x444559,
            on_secondary_container: 0xE2E1F9,
            fg: 0xE4E1E9,
            muted_fg: 0xC8C5D0,
            border: 0x47464F,
            outline_variant: 0x353439,
        },
        ThemeSeed::Sage => HexTones {
            bg: 0x101510,
            surface_container_lowest: 0x0B100C,
            surface_container_low: 0x181D18,
            surface_container: 0x1C211C,
            surface_container_high: 0x262C26,
            surface_container_highest: 0x313732,
            primary: 0xADDEB4,
            primary_fg: 0x14391F,
            primary_container: 0x304F37,
            on_primary_container: 0xC9ECD0,
            secondary_container: 0x3A4B3B,
            on_secondary_container: 0xDDE7DA,
            fg: 0xDFE5DC,
            muted_fg: 0xC1C9BF,
            border: 0x414941,
            outline_variant: 0x313732,
        },
        ThemeSeed::Amber => HexTones {
            bg: 0x18120C,
            surface_container_lowest: 0x120D08,
            surface_container_low: 0x201B16,
            surface_container: 0x252019,
            surface_container_high: 0x302A23,
            surface_container_highest: 0x3B342C,
            primary: 0xF5BA72,
            primary_fg: 0x472A00,
            primary_container: 0x643D00,
            on_primary_container: 0xFFDCB8,
            secondary_container: 0x564431,
            on_secondary_container: 0xF7DFC8,
            fg: 0xE8E1D9,
            muted_fg: 0xD3C4B4,
            border: 0x4F453B,
            outline_variant: 0x3B342C,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgb_hex_uses_standard_hsl_channels() {
        let red = rgb_hex(0xFF0000);
        assert!(red.h.abs() <= f32::EPSILON);
        assert!((red.s - 1.0).abs() <= f32::EPSILON);
        assert!((red.l - 0.5).abs() <= f32::EPSILON);

        let white = rgb_hex(0xFFFFFF);
        assert!(white.s.abs() <= f32::EPSILON);
        assert!((white.l - 1.0).abs() <= f32::EPSILON);
        assert!(rgb_hex(0x000000).l.abs() <= f32::EPSILON);
    }

    #[test]
    fn every_dark_primary_is_soft_and_separates_from_its_foreground() {
        for seed in ThemeSeed::ALL {
            let palette = Palette::tonal(true, seed);
            assert!(
                palette.primary.l < 0.90,
                "{} dark primary is too bright: {}",
                seed.label(),
                palette.primary.l
            );
            assert!(
                (palette.primary.l - palette.primary_fg.l).abs() > 0.35,
                "{} dark primary lacks foreground separation",
                seed.label()
            );
        }
    }
}
