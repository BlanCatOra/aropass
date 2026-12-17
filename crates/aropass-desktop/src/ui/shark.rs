//! A clean-room Rust/Compose-compatible port of stackedlol/ascii-sharks.
//!
//! The simulation is independent of GPUI. `AsciiRenderer` rasterizes analytic
//! shark paths into shaded cells, five-sample edges, carved glyphs, boid fish,
//! heat sparks and a diffusing wake. GPUI only paints the resulting primitives.
//! Original reference: https://github.com/stackedlol/ascii-sharks (MIT,
//! Copyright (c) 2026 drewdi). See THIRD_PARTY_NOTICES.md.

use std::cell::RefCell;
use std::collections::HashMap;
use std::f32::consts::{PI, TAU};
use std::rc::Rc;

use gpui_kit::{
    AnyElement, Bounds, Context, Hsla, IntoElement, ParentElement, Rgba, ShapedLine, SharedString,
    Styled, TextAlign, TextRun, Window, canvas, div, fill, font, point, px, size,
};

use crate::app::AropassApp;
use crate::i18n::{SharkMode, SharkStyle};

use super::palette::Palette;

const SHARK_NODES: usize = 20;
const FLAG_BODY: u8 = 1;
const FLAG_EDGE: u8 = 2;
const FLAG_FIN: u8 = 3;
const FLAG_RIDGE: u8 = 4;
const FLAG_EYE: u8 = 5;
const FLAG_MARK: u8 = 6;
const FLAG_SPOT: u8 = 7;
const FLAG_FLECK: u8 = 8;
const FLAG_MOUTH: u8 = 9;

const SKIN_RAMP: [char; 9] = [':', ';', 't', '%', 'S', 'X', '8', '#', '@'];
const FIN_GLYPHS: [char; 5] = ['%', ';', 't', 'S', ':'];
const RIDGE: [char; 3] = ['@', '8', '%'];
const EDGE_HEAVY: [char; 2] = [':', ';'];
const EDGE_LIGHT: [char; 4] = ['.', '\'', ',', '`'];
const MARK_GLYPHS: [char; 3] = ['#', '%', '@'];
const SPOT_GLYPHS: [char; 3] = ['o', 'o', '°'];
const FLECK_GLYPHS: [char; 3] = ['·', '°', '·'];
const ACCENTS: [Rgba; 7] = [
    rgb(224.0 / 255.0, 137.0 / 255.0, 44.0 / 255.0, 1.0),
    rgb(224.0 / 255.0, 58.0 / 255.0, 50.0 / 255.0, 1.0),
    rgb(180.0 / 255.0, 74.0 / 255.0, 224.0 / 255.0, 1.0),
    rgb(51.0 / 255.0, 200.0 / 255.0, 204.0 / 255.0, 1.0),
    rgb(60.0 / 255.0, 181.0 / 255.0, 74.0 / 255.0, 1.0),
    rgb(49.0 / 255.0, 80.0 / 255.0, 232.0 / 255.0, 1.0),
    rgb(217.0 / 255.0, 193.0 / 255.0, 74.0 / 255.0, 1.0),
];
const FISH_ALPHAS: [f32; 5] = [0.30, 0.42, 0.55, 0.70, 0.88];
const FIVE_SAMPLES: [(f32, f32); 5] = [
    (0.50, 0.50),
    (0.25, 0.30),
    (0.75, 0.30),
    (0.25, 0.72),
    (0.75, 0.72),
];

const fn rgb(r: f32, g: f32, b: f32, a: f32) -> Rgba {
    Rgba { r, g, b, a }
}

fn rgba(color: Rgba) -> Hsla {
    color.into()
}

fn with_alpha(color: Rgba, alpha: f32) -> Rgba {
    Rgba {
        a: alpha.clamp(0.0, 1.0),
        ..color
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Vec2 {
    x: f32,
    y: f32,
}

impl Vec2 {
    const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    fn add(self, other: Self) -> Self {
        Self::new(self.x + other.x, self.y + other.y)
    }

    fn sub(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y)
    }

    fn mul(self, value: f32) -> Self {
        Self::new(self.x * value, self.y * value)
    }

    fn dot(self, other: Self) -> f32 {
        self.x.mul_add(other.x, self.y * other.y)
    }

    fn len(self) -> f32 {
        self.dot(self).sqrt()
    }

    fn norm(self) -> Self {
        let length = self.len();
        if length > 0.000_01 {
            self.mul(1.0 / length)
        } else {
            Self::new(1.0, 0.0)
        }
    }

    fn perp(self) -> Self {
        Self::new(-self.y, self.x)
    }

    fn limit(self, maximum: f32) -> Self {
        let length = self.len();
        if length > maximum && length > 0.000_01 {
            self.mul(maximum / length)
        } else {
            self
        }
    }

    fn from_angle(angle: f32) -> Self {
        Self::new(angle.cos(), angle.sin())
    }
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    (b - a).mul_add(t, a)
}

fn clamp(value: f32, low: f32, high: f32) -> f32 {
    value.max(low).min(high)
}

fn smoothstep(low: f32, high: f32, value: f32) -> f32 {
    let t = clamp((value - low) / (high - low), 0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn fract(value: f32) -> f32 {
    value - value.floor()
}

fn hash1(value: i32) -> f32 {
    fract((value as f32 * 0.103_1).sin() * 43_758.547)
}

fn hash3(x: i32, y: i32, z: i32) -> f32 {
    let mut h =
        x.wrapping_mul(374_761_393) ^ y.wrapping_mul(668_265_263) ^ z.wrapping_mul(1_442_695_041);
    h = (h ^ ((h as u32 >> 13) as i32)).wrapping_mul(1_274_126_177);
    h ^= (h as u32 >> 16) as i32;
    (h as u32) as f32 / 4_294_967_296.0
}

fn angle_diff(from: f32, to: f32) -> f32 {
    let mut difference = (to - from) % TAU;
    if difference > PI {
        difference -= TAU;
    }
    if difference < -PI {
        difference += TAU;
    }
    difference
}

fn classic_half_width(s: f32) -> f32 {
    if s < 0.13 {
        return 0.09 * ((s / 0.13) * PI / 2.0).sin().powf(0.95);
    }
    if s < 0.30 {
        return 0.09 + 0.016 * smoothstep(0.13, 0.30, s);
    }
    if s < 0.84 {
        return 0.019 + 0.087 * (1.0 - (s - 0.30) / 0.54).powf(1.25);
    }
    let k = (s - 0.84) / 0.16;
    0.019 * (1.0 - k) + 0.012 * (k * PI).sin()
}

const WHALE_OUTLINE: [(f32, f32); 12] = [
    (0.0, 0.074),
    (0.025, 0.1),
    (0.06, 0.115),
    (0.12, 0.125),
    (0.22, 0.128),
    (0.35, 0.118),
    (0.5, 0.096),
    (0.62, 0.074),
    (0.74, 0.05),
    (0.82, 0.032),
    (0.88, 0.024),
    (1.0, 0.012),
];

fn whale_half_width(s: f32) -> f32 {
    for pair in WHALE_OUTLINE.windows(2) {
        let (s0, w0) = pair[0];
        let (s1, w1) = pair[1];
        if s <= s1 {
            return w0 + (w1 - w0) * smoothstep(s0, s1, s);
        }
    }
    WHALE_OUTLINE[WHALE_OUTLINE.len() - 1].1
}

#[derive(Clone, Copy)]
struct HeadShape {
    span: f32,
    sweep: f32,
    depth: f32,
    notch: f32,
}

#[derive(Clone, Copy)]
struct Lobe {
    tip_s: f32,
    tip_r: f32,
    lead: f32,
    trail: f32,
}

#[derive(Clone, Copy)]
struct Lobes {
    upper: Lobe,
    lower: Lobe,
}

#[derive(Clone, Copy)]
struct Shape {
    half_width: fn(f32) -> f32,
    pectoral: [f32; 4],
    falcate: bool,
    pelvic: [f32; 4],
    caudal: f32,
    dorsal: [f32; 2],
    second_dorsal: [f32; 2],
    head: Option<HeadShape>,
    eye: Option<[f32; 2]>,
    gills: [f32; 2],
    tint: [f32; 3],
    flat_head: bool,
    mouth: Option<f32>,
    lobes: Option<Lobes>,
    dorsal_across: f32,
    eye_across: f32,
    ridges: bool,
    spots: bool,
}

/// Six analytic silhouettes from the reference renderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Species {
    Classic,
    Hammerhead,
    GreatHammer,
    Mako,
    Tiger,
    Whale,
}

impl Species {
    #[cfg(test)]
    pub const ALL: [Self; 6] = [
        Self::Classic,
        Self::Hammerhead,
        Self::GreatHammer,
        Self::Mako,
        Self::Tiger,
        Self::Whale,
    ];

    fn shape(self) -> Shape {
        let base = Shape {
            half_width: classic_half_width,
            pectoral: [0.15, 0.43, 0.55, 0.26],
            falcate: true,
            pelvic: [0.57, 0.65, 0.69, 0.085],
            caudal: 0.085,
            dorsal: [0.33, 0.47],
            second_dorsal: [0.71, 0.76],
            head: None,
            eye: Some([0.10, 0.14]),
            gills: [0.19, 0.29],
            tint: [0.92, 0.97, 1.05],
            flat_head: false,
            mouth: None,
            lobes: None,
            dorsal_across: 0.3,
            eye_across: 0.6,
            ridges: false,
            spots: false,
        };
        match self {
            Self::Classic => base,
            Self::Hammerhead => Shape {
                half_width: |s| {
                    if s < 0.06 {
                        0.045
                    } else if s < 0.30 {
                        0.045 + 0.061 * smoothstep(0.06, 0.30, s)
                    } else {
                        classic_half_width(s) * 0.92
                    }
                },
                pectoral: [0.17, 0.40, 0.50, 0.22],
                pelvic: [0.56, 0.63, 0.67, 0.075],
                caudal: 0.11,
                dorsal: [0.28, 0.44],
                second_dorsal: [0.70, 0.74],
                head: Some(HeadShape {
                    span: 0.17,
                    sweep: 0.035,
                    depth: 0.09,
                    notch: 0.0,
                }),
                eye: None,
                gills: [0.16, 0.26],
                tint: [0.80, 0.90, 1.16],
                ..base
            },
            Self::GreatHammer => Shape {
                half_width: |s| {
                    if s < 0.05 {
                        0.04
                    } else if s < 0.30 {
                        0.04 + 0.07 * smoothstep(0.05, 0.30, s)
                    } else {
                        classic_half_width(s) * 0.95
                    }
                },
                pectoral: [0.16, 0.38, 0.49, 0.24],
                pelvic: [0.55, 0.62, 0.67, 0.085],
                caudal: 0.13,
                dorsal: [0.24, 0.45],
                second_dorsal: [0.68, 0.74],
                head: Some(HeadShape {
                    span: 0.21,
                    sweep: 0.006,
                    depth: 0.085,
                    notch: 0.014,
                }),
                eye: None,
                gills: [0.15, 0.25],
                tint: [0.86, 0.93, 1.02],
                ..base
            },
            Self::Mako => Shape {
                half_width: |s| {
                    if s < 0.17 {
                        0.088 * ((s / 0.17) * PI / 2.0).sin().powf(1.5)
                    } else if s < 0.32 {
                        0.088 + 0.012 * smoothstep(0.17, 0.32, s)
                    } else if s < 0.86 {
                        0.014 + 0.086 * (1.0 - (s - 0.32) / 0.54).powf(1.45)
                    } else {
                        let k = (s - 0.86) / 0.14;
                        0.014 * (1.0 - k) + 0.01 * (k * PI).sin()
                    }
                },
                pectoral: [0.18, 0.40, 0.50, 0.21],
                pelvic: [0.58, 0.64, 0.68, 0.06],
                caudal: 0.13,
                dorsal: [0.34, 0.45],
                second_dorsal: [0.76, 0.79],
                eye: Some([0.11, 0.15]),
                gills: [0.20, 0.30],
                tint: [0.78, 0.90, 1.20],
                ..base
            },
            Self::Tiger => Shape {
                half_width: |s| {
                    if s < 0.13 {
                        0.10 * ((s / 0.13) * PI / 2.0).sin().powf(0.45)
                    } else if s < 0.30 {
                        0.10 + 0.014 * smoothstep(0.13, 0.30, s)
                    } else if s < 0.84 {
                        0.019 + 0.095 * (1.0 - (s - 0.30) / 0.54).powf(1.20)
                    } else {
                        let k = (s - 0.84) / 0.16;
                        0.019 * (1.0 - k) + 0.012 * (k * PI).sin()
                    }
                },
                pectoral: [0.15, 0.42, 0.53, 0.25],
                caudal: 0.095,
                dorsal: [0.33, 0.46],
                second_dorsal: [0.71, 0.75],
                eye: Some([0.08, 0.12]),
                gills: [0.19, 0.28],
                tint: [1.02, 0.95, 0.84],
                ..base
            },
            Self::Whale => Shape {
                half_width: whale_half_width,
                pectoral: [0.17, 0.36, 0.52, 0.30],
                falcate: false,
                pelvic: [0.60, 0.68, 0.74, 0.07],
                caudal: 0.0,
                dorsal: [0.47, 0.57],
                second_dorsal: [0.74, 0.77],
                eye: Some([0.035, 0.062]),
                gills: [0.11, 0.20],
                tint: [0.80, 0.92, 1.12],
                flat_head: true,
                mouth: Some(0.024),
                lobes: Some(Lobes {
                    upper: Lobe {
                        tip_s: 0.99,
                        tip_r: 0.27,
                        lead: 0.85,
                        trail: 0.965,
                    },
                    lower: Lobe {
                        tip_s: 0.985,
                        tip_r: 0.17,
                        lead: 0.865,
                        trail: 0.96,
                    },
                }),
                dorsal_across: 0.16,
                eye_across: 0.8,
                ridges: true,
                spots: true,
                ..base
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SpeciesScale {
    pub species: Species,
    pub scale: f32,
}

const OCEAN_CAST: [SpeciesScale; 6] = [
    SpeciesScale {
        species: Species::Classic,
        scale: 1.00,
    },
    SpeciesScale {
        species: Species::Hammerhead,
        scale: 0.76,
    },
    SpeciesScale {
        species: Species::GreatHammer,
        scale: 0.82,
    },
    SpeciesScale {
        species: Species::Mako,
        scale: 0.66,
    },
    SpeciesScale {
        species: Species::Tiger,
        scale: 0.90,
    },
    SpeciesScale {
        species: Species::Whale,
        scale: 1.28,
    },
];
const SOLO_CAST: [SpeciesScale; 1] = [SpeciesScale {
    species: Species::Classic,
    scale: 1.0,
}];

#[derive(Debug, Clone, Copy)]
pub struct SharkConfig {
    pub cast: &'static [SpeciesScale],
    pub fish: usize,
    pub max_size: f32,
    pub clear_centre: bool,
    pub contain: bool,
    pub dark_alpha: f32,
    pub light_alpha: f32,
}

impl SharkConfig {
    pub const fn ocean() -> Self {
        Self {
            cast: &OCEAN_CAST,
            fish: 80,
            max_size: 1.35,
            clear_centre: true,
            contain: false,
            dark_alpha: 0.62,
            light_alpha: 0.62,
        }
    }

    pub const fn solo() -> Self {
        Self {
            cast: &SOLO_CAST,
            fish: 42,
            max_size: 1.15,
            clear_centre: true,
            contain: true,
            dark_alpha: 0.92,
            light_alpha: 0.92,
        }
    }

    pub const fn solo_detail() -> Self {
        Self {
            clear_centre: false,
            ..Self::solo()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SharkSeed {
    id: i32,
    species: Species,
    scale: f32,
    length: f32,
    position: Vec2,
    heading: f32,
}

#[derive(Debug, Clone)]
struct Shark {
    id: i32,
    species: Species,
    length: f32,
    x: f32,
    y: f32,
    heading: f32,
    speed: f32,
    size: f32,
    phase: f32,
    turn: f32,
    turn_target: f32,
    nodes: [Vec2; SHARK_NODES],
    depth: f32,
}

impl Shark {
    fn new(seed: SharkSeed) -> Self {
        let mut shark = Self {
            id: seed.id,
            species: seed.species,
            length: seed.length,
            x: seed.position.x,
            y: seed.position.y,
            heading: seed.heading,
            speed: 30.0,
            size: seed.scale,
            phase: hash1(seed.id + 11) * TAU,
            turn: 0.0,
            turn_target: 0.0,
            nodes: [Vec2::default(); SHARK_NODES],
            depth: seed.scale.clamp(0.0, 1.0),
        };
        shark.reset_geometry();
        shark
    }

    fn direction(&self) -> Vec2 {
        Vec2::from_angle(self.heading)
    }

    fn reset_geometry(&mut self) {
        let direction = self.direction();
        let segment = self.length / (SHARK_NODES - 1) as f32;
        for (index, node) in self.nodes.iter_mut().enumerate() {
            *node = Vec2::new(
                self.x - direction.x * segment * index as f32,
                self.y - direction.y * segment * index as f32,
            );
        }
    }
}

fn fit_in_frame(nodes: &mut [Vec2; SHARK_NODES], inset: f32, width: f32, height: f32) {
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for node in nodes.iter() {
        min_x = min_x.min(node.x);
        min_y = min_y.min(node.y);
        max_x = max_x.max(node.x);
        max_y = max_y.max(node.y);
    }
    let dx = if min_x < inset {
        inset - min_x
    } else if max_x > width - inset {
        width - inset - max_x
    } else {
        0.0
    };
    let dy = if min_y < inset {
        inset - min_y
    } else if max_y > height - inset {
        height - inset - max_y
    } else {
        0.0
    };
    if dx != 0.0 || dy != 0.0 {
        for node in nodes {
            *node = node.add(Vec2::new(dx, dy));
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Fish {
    id: i32,
    species: usize,
    school: usize,
    position: Vec2,
    velocity: Vec2,
    size: f32,
    phase: f32,
    alarm: f32,
    heat: f32,
}

impl Fish {
    fn new(id: i32, width: f32, height: f32) -> Self {
        let species = id as usize % 5;
        let angle = hash1(id * 7 + 3) * TAU;
        let nominal = [7.2, 8.8, 8.0, 10.4, 5.6][species];
        Self {
            id,
            species,
            school: id as usize / 5,
            position: Vec2::new(hash1(id * 11 + 5) * width, hash1(id * 13 + 9) * height),
            velocity: Vec2::from_angle(angle).mul(nominal * 0.72),
            size: 0.75 + hash1(id * 17 + 2) * 0.5,
            phase: hash1(id * 19 + 4) * TAU,
            alarm: 0.0,
            heat: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Splash {
    position: Vec2,
    age: f32,
    life: f32,
}

#[derive(Debug, Clone, Copy)]
struct StageMetrics {
    config: SharkConfig,
    width: f32,
    height: f32,
}

/// Shared physics and wake state, owned by the app and borrowed by each canvas.
#[derive(Debug, Clone)]
pub struct SharkOcean {
    pub config: SharkConfig,
    pub width: f32,
    pub height: f32,
    pub cw: f32,
    pub ch: f32,
    pub cols: usize,
    pub rows: usize,
    pub elapsed: f32,
    sharks: Vec<Shark>,
    fish: Vec<Fish>,
    energy: Vec<f32>,
    splashes: Vec<Splash>,
}

impl SharkOcean {
    #[must_use]
    pub fn new(config: SharkConfig) -> Self {
        let mut ocean = Self {
            config,
            width: 0.0,
            height: 0.0,
            cw: 10.0,
            ch: 15.0,
            cols: 0,
            rows: 0,
            elapsed: 0.0,
            sharks: Vec::new(),
            fish: Vec::new(),
            energy: Vec::new(),
            splashes: Vec::new(),
        };
        ocean.resize(960.0, 640.0);
        ocean
    }

    pub fn resize(&mut self, width: f32, height: f32) -> bool {
        if width <= 1.0 || height <= 1.0 {
            return false;
        }
        if (self.width - width).abs() <= 1.0 && (self.height - height).abs() <= 1.0 {
            return false;
        }
        self.width = width;
        self.height = height;
        self.cw = (width / 124.0).round().clamp(8.0, 13.0);
        self.ch = (self.cw * 1.45).round();
        self.cols = (width / self.cw).ceil() as usize;
        self.rows = (height / self.ch).ceil() as usize;
        self.energy = vec![0.0; self.cols * self.rows];
        self.splashes.clear();
        let min_side = width.min(height);
        let base_length = (min_side * 0.44).clamp(170.0, 430.0);
        let count = self.config.cast.len();
        self.sharks = self
            .config
            .cast
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let scale = entry.scale.min(self.config.max_size);
                let length = base_length * scale;
                let inset = length * 0.30;
                let orbit_radius = if self.config.contain {
                    let vertical = height / 2.0 - inset - length * 0.10;
                    let horizontal = (width / 2.0 - inset) / ((width / min_side) * 0.9);
                    (min_side * 0.10).max(
                        (min_side * (0.28 + hash1(index as i32 + 41) * 0.12))
                            .min(vertical)
                            .min(horizontal),
                    )
                } else {
                    min_side * (0.28 + hash1(index as i32 + 41) * 0.12)
                };
                let angle =
                    index as f32 / count as f32 * TAU + (hash1(index as i32 + 80) - 0.5) * 0.8;
                let orbit_direction = if index % 2 == 0 { 1.0 } else { -1.0 };
                let position = Vec2::new(
                    width / 2.0 + angle.cos() * orbit_radius * (width / min_side) * 0.9,
                    height / 2.0 + angle.sin() * orbit_radius,
                );
                let mut shark = Shark::new(SharkSeed {
                    id: index as i32 + 1,
                    species: entry.species,
                    scale,
                    length,
                    position,
                    heading: angle + orbit_direction * PI / 2.0,
                });
                if self.config.contain {
                    fit_in_frame(&mut shark.nodes, inset, width, height);
                    shark.x = shark.nodes[0].x;
                    shark.y = shark.nodes[0].y;
                }
                shark
            })
            .collect();
        self.sharks.sort_by(|a, b| a.length.total_cmp(&b.length));
        let area_scale = ((width * height) / (1280.0 * 800.0)).clamp(0.55, 1.35);
        let count = ((self.config.fish as f32 * area_scale).round() as usize)
            .max(if self.config.fish > 0 { 8 } else { 0 });
        self.fish = (0..count)
            .map(|id| Fish::new(id as i32, width, height))
            .collect();
        true
    }

    pub fn splash(&mut self, x: f32, y: f32) {
        self.splashes.push(Splash {
            position: Vec2::new(x, y),
            age: 0.0,
            life: 1.6,
        });
        for fish in &mut self.fish {
            let delta = fish.position.sub(Vec2::new(x, y));
            let distance = delta.len();
            if distance < 180.0 {
                let strength = 1.0 - distance / 180.0;
                fish.alarm = fish.alarm.max(0.65 + strength * 0.35);
                fish.velocity = fish.velocity.add(delta.norm().mul(24.0 * strength));
            }
        }
    }

    pub fn step(&mut self, dt: f32) {
        let dt = dt.clamp(0.001, 0.05);
        self.elapsed += dt;
        self.step_wake(dt);
        let fish_snapshot = self.fish.clone();
        let stage = StageMetrics {
            config: self.config,
            width: self.width,
            height: self.height,
        };
        for shark in &mut self.sharks {
            Self::step_shark(shark, stage, &fish_snapshot, dt);
        }
        self.step_fish(dt);
    }

    fn step_shark(shark: &mut Shark, stage: StageMetrics, fish: &[Fish], dt: f32) {
        let StageMetrics {
            config,
            width,
            height,
        } = stage;
        let length = shark.length;
        let noise = (shark.phase * 0.31 + shark.id as f32).sin() * 0.30
            + (shark.phase * 0.83 + shark.id as f32 * 2.3).sin() * 0.18;
        let mut target = noise * 0.9;
        let position = Vec2::new(shark.x, shark.y);
        let direction = shark.direction();
        let inset = length * 0.30;
        if position.x < inset
            || position.x > width - inset
            || position.y < inset
            || position.y > height - inset
        {
            let desired = Vec2::new(width * 0.5, height * 0.5).sub(position).norm();
            let cross = direction.x * desired.y - direction.y * desired.x;
            target += cross * 2.4;
        }
        let mut best_distance = length * 0.9 + 160.0;
        let mut hunt = None;
        for item in fish {
            let delta = item.position.sub(position);
            let distance = delta.len();
            if distance < best_distance && delta.norm().dot(direction) > 0.20 {
                best_distance = distance;
                hunt = Some(delta.norm());
            }
        }
        if let Some(desired) = hunt {
            target += (direction.x * desired.y - direction.y * desired.x) * 0.8;
        }
        if config.clear_centre {
            let ex = (position.x - width * 0.5) / (width * 0.30);
            let ey = (position.y - height * 0.5) / (height * 0.16);
            if ex * ex + ey * ey < 1.0 {
                target += if shark.id % 2 == 0 { 0.75 } else { -0.75 };
            }
        }
        shark.turn_target = target.clamp(-1.15, 1.15);
        shark.turn = lerp(shark.turn, shark.turn_target, clamp(dt * 3.0, 0.0, 1.0));
        let max_turn = 0.8_f32.min(shark.speed / (length * 0.22)) * dt;
        shark.heading += clamp(shark.turn * dt, -max_turn, max_turn);
        let cruise = 30.0 + length * 0.04;
        shark.speed = lerp(shark.speed, cruise, clamp(dt * 1.1, 0.0, 1.0));
        shark.phase += dt * (2.0 + shark.speed / 24.0);
        let direction = shark.direction();
        shark.x += direction.x * shark.speed * dt;
        shark.y += direction.y * shark.speed * dt;
        if config.contain {
            shark.x = shark
                .x
                .clamp(inset.min(width * 0.45), (width - inset).max(width * 0.45));
            shark.y = shark.y.clamp(
                inset.min(height * 0.45),
                (height - inset).max(height * 0.45),
            );
        }
        shark.nodes[0] = Vec2::new(shark.x, shark.y);

        // Reference follow-the-leader spine: fixed segment length and stiff joints.
        let segment = length / (SHARK_NODES - 1) as f32;
        let max_bend = 0.16;
        let mut previous_angle = shark.heading + PI;
        for index in 1..SHARK_NODES {
            let previous = shark.nodes[index - 1];
            let current = shark.nodes[index];
            let raw_angle = (current.y - previous.y).atan2(current.x - previous.x);
            let angle =
                previous_angle + clamp(angle_diff(previous_angle, raw_angle), -max_bend, max_bend);
            shark.nodes[index] = previous.add(Vec2::from_angle(angle).mul(segment));
            previous_angle = angle;
        }
        if config.contain {
            fit_in_frame(&mut shark.nodes, inset, width, height);
            shark.x = shark.nodes[0].x;
            shark.y = shark.nodes[0].y;
        }
    }

    fn step_fish(&mut self, dt: f32) {
        let snapshot = self.fish.clone();
        for index in 0..self.fish.len() {
            let original = snapshot[index];
            let mut fish = original;
            let nominal = [7.2, 8.8, 8.0, 10.4, 5.6][fish.species];
            let neighbours = [46.0, 58.0, 52.0, 66.0, 34.0][fish.species];
            let personal = [5.5, 4.2, 4.8, 6.4, 4.0][fish.species];
            let alignment = [1.2, 1.7, 1.4, 1.3, 0.8][fish.species];
            let cohesion = [0.95, 0.70, 0.82, 0.66, 1.15][fish.species];
            let separation = [1.4, 1.1, 1.2, 1.5, 1.6][fish.species];
            let wander = [0.5, 0.35, 0.45, 0.30, 0.8][fish.species];
            let mut centre = Vec2::default();
            let mut average_velocity = Vec2::default();
            let mut separate = Vec2::default();
            let mut count = 0.0;
            let mut contagion = 0.0_f32;
            for other in &snapshot {
                if other.id == fish.id {
                    continue;
                }
                let delta = other.position.sub(fish.position);
                let distance = delta.len();
                if other.school == fish.school && distance < neighbours && distance > 0.001 {
                    centre = centre.add(other.position);
                    average_velocity = average_velocity.add(other.velocity);
                    count += 1.0;
                    if distance < personal {
                        separate = separate.add(
                            delta.mul(-separation * (personal - distance) / (distance * personal)),
                        );
                    }
                }
                if other.alarm > 0.1 && distance < 110.0 {
                    contagion = contagion.max(other.alarm * (1.0 - distance / 110.0));
                }
            }
            let mut acceleration = separate;
            if count > 0.0 {
                centre = centre.mul(1.0 / count);
                average_velocity = average_velocity.mul(1.0 / count);
                acceleration = acceleration
                    .add(centre.sub(fish.position).norm().mul(cohesion))
                    .add(average_velocity.norm().mul(alignment));
            }
            let current = Vec2::new(
                (fish.position.y * 0.021 + self.elapsed * 0.32).sin() * 0.25,
                (fish.position.x * 0.018 - self.elapsed * 0.27).cos() * 0.20,
            );
            acceleration = acceleration.add(current).add(Vec2::new(
                (self.elapsed * 1.7 + fish.phase).sin() * wander,
                (self.elapsed * 1.3 + fish.phase * 1.7).cos() * wander,
            ));

            let fish_direction = fish.velocity.norm();
            let mut nearest = None;
            let mut nearest_distance = 140.0_f32;
            for shark in &self.sharks {
                let delta = Vec2::new(shark.x, shark.y).sub(fish.position);
                let distance = delta.len();
                let visible = delta.norm().dot(fish_direction) >= -0.6;
                if visible && distance < nearest_distance {
                    nearest = Some((shark, delta));
                    nearest_distance = distance;
                }
                let snout = Vec2::new(shark.x, shark.y)
                    .add(shark.direction().mul(self.cw * 1.4 * shark.size));
                if fish.position.sub(snout).len() < 16.0 * shark.size {
                    fish.heat = 1.0;
                    fish.alarm = 1.0;
                }
            }
            if let Some((shark, delta)) = nearest {
                let danger = 1.0 - nearest_distance / 140.0;
                fish.alarm = fish.alarm.max(danger);
                let away = delta.norm().mul(-1.0);
                let side = if fish_direction.x * delta.y - fish_direction.y * delta.x > 0.0 {
                    1.0
                } else {
                    -1.0
                };
                let fountain = away.perp().mul(side * (0.35 + danger));
                acceleration = acceleration
                    .add(away.mul(5.0 * danger + 1.2))
                    .add(fountain.mul(3.2 * danger));
                let flank = shark.direction().dot(delta.norm()).abs();
                if flank < 0.45 {
                    acceleration =
                        acceleration.add(shark.direction().perp().mul(side * 2.0 * danger));
                }
            }
            if contagion > fish.alarm {
                fish.alarm = lerp(fish.alarm, contagion, clamp(dt * 7.0, 0.0, 1.0));
            }
            let max_speed = nominal * if fish.alarm > 0.15 { 1.85 } else { 1.0 };
            fish.velocity = fish
                .velocity
                .add(acceleration.mul(dt * 8.0))
                .limit(max_speed);
            fish.position = fish.position.add(fish.velocity.mul(dt * self.cw * 0.18));
            fish.phase += dt * (2.0 + fish.velocity.len() * 0.08);
            fish.alarm = (fish.alarm - dt * 0.55).max(0.0);
            fish.heat = (fish.heat - dt * 2.4).max(0.0);

            let margin = 26.0;
            if fish.position.x < -margin
                || fish.position.x > self.width + margin
                || fish.position.y < -margin
                || fish.position.y > self.height + margin
            {
                let horizontal = fish.position.x < -margin || fish.position.x > self.width + margin;
                if horizontal {
                    fish.position.x = if fish.position.x < 0.0 {
                        -8.0
                    } else {
                        self.width + 8.0
                    };
                    fish.position.y = hash1(fish.id + (self.elapsed * 10.0) as i32) * self.height;
                    fish.velocity = Vec2::new(
                        if fish.position.x < 0.0 {
                            nominal
                        } else {
                            -nominal
                        },
                        0.0,
                    );
                } else {
                    fish.position.y = if fish.position.y < 0.0 {
                        -8.0
                    } else {
                        self.height + 8.0
                    };
                    fish.position.x = hash1(fish.id + (self.elapsed * 10.0) as i32) * self.width;
                    fish.velocity = Vec2::new(
                        0.0,
                        if fish.position.y < 0.0 {
                            nominal
                        } else {
                            -nominal
                        },
                    );
                }
                fish.alarm = 0.0;
            }
            self.fish[index] = fish;
        }
    }

    fn deposit(&mut self, x: f32, y: f32, amount: f32) {
        let col = (x / self.cw).round() as isize;
        let row = (y / self.ch).round() as isize;
        if col >= 0 && row >= 0 && (col as usize) < self.cols && (row as usize) < self.rows {
            let index = row as usize * self.cols + col as usize;
            self.energy[index] = (self.energy[index] + amount).min(6.0);
        }
    }

    fn step_wake(&mut self, dt: f32) {
        let previous = self.energy.clone();
        let decay = (-dt * 1.5).exp();
        for row in 0..self.rows {
            for col in 0..self.cols {
                let index = row * self.cols + col;
                let mut value = previous[index] * decay;
                if col > 0 {
                    value += previous[index - 1] * dt * 0.125;
                }
                if col + 1 < self.cols {
                    value += previous[index + 1] * dt * 0.125;
                }
                if row > 0 {
                    value += previous[index - self.cols] * dt * 0.125;
                }
                if row + 1 < self.rows {
                    value += previous[index + self.cols] * dt * 0.125;
                }
                self.energy[index] = value.min(6.0);
            }
        }
        let mut deposits = Vec::new();
        for shark in &self.sharks {
            for (offset, node) in shark.nodes[14..19].iter().enumerate() {
                deposits.push((
                    node.x,
                    node.y,
                    0.50 * shark.size * (1.0 - offset as f32 / 8.0),
                ));
            }
        }
        for fish in &self.fish {
            if fish.velocity.len() > 3.0 {
                deposits.push((fish.position.x, fish.position.y, 0.06 + fish.alarm * 0.12));
            }
        }
        for splash in &mut self.splashes {
            splash.age += dt;
            let radius = 48.0 * smoothstep(0.0, 1.0, splash.age / splash.life);
            let strength = 1.0 - splash.age / splash.life;
            for index in 0..36 {
                let angle = index as f32 / 36.0 * TAU;
                let jitter = hash1(index + 71) * 8.0;
                let x = splash.position.x + angle.cos() * (radius + jitter);
                let y = splash.position.y + angle.sin() * (radius + jitter);
                deposits.push((x, y, 0.85 * strength.max(0.0)));
            }
        }
        for (x, y, amount) in deposits {
            self.deposit(x, y, amount);
        }
        self.splashes.retain(|splash| splash.age < splash.life);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AsciiGlyph {
    pub ch: char,
    pub x: f32,
    pub y: f32,
    pub color: Rgba,
}

#[derive(Debug, Clone, Copy)]
pub struct WakeDot {
    pub x: f32,
    pub y: f32,
    pub size: f32,
    pub color: Rgba,
}

#[derive(Debug, Clone)]
pub struct AsciiCell {
    pub x: f32,
    pub y: f32,
    #[allow(dead_code)]
    pub coverage: f32,
    #[allow(dead_code)]
    pub flags: u8,
    pub fill: Option<Rgba>,
    pub glyph: AsciiGlyph,
}

#[derive(Debug, Clone)]
pub struct AsciiFrame {
    pub cw: f32,
    pub ch: f32,
    pub cols: usize,
    pub rows: usize,
    pub grid_color: Rgba,
    pub wakes: Vec<WakeDot>,
    pub fish: Vec<AsciiGlyph>,
    pub cells: Vec<AsciiCell>,
}

#[derive(Debug, Clone, Copy)]
struct RasterCell {
    coverage: f32,
    shade: f32,
    key: u32,
    flags: u8,
    depth: f32,
    species: Species,
}

struct RasterContext {
    species: Species,
    shape: Shape,
    spine: [Vec2; SHARK_NODES],
    arc: [f32; SHARK_NODES],
    arc_total: f32,
    fin_tip_left: f32,
    fin_tip_right: f32,
    cw: f32,
    ch: f32,
}

impl RasterContext {
    fn new(shark: &Shark, cw: f32, ch: f32) -> Self {
        let length = shark.length;
        let swim = clamp(shark.speed / 60.0, 0.4, 1.4);
        let shape = shark.species.shape();
        let mut spine = [Vec2::default(); SHARK_NODES];
        for (index, point) in spine.iter_mut().enumerate() {
            let s = index as f32 / (SHARK_NODES - 1) as f32;
            let a = index.saturating_sub(1);
            let b = (index + 1).min(SHARK_NODES - 1);
            let mut tangent = shark.nodes[a].sub(shark.nodes[b]);
            let tangent_length = tangent.len().max(1.0);
            tangent = tangent.mul(1.0 / tangent_length);
            let amplitude = length * 0.05 * (0.1 + 0.9 * s.powf(1.8)) * swim;
            let offset = amplitude * (shark.phase - s * 5.2).sin();
            *point = shark.nodes[index].add(Vec2::new(-tangent.y * offset, tangent.x * offset));
        }
        let mut arc = [0.0; SHARK_NODES];
        for index in 1..SHARK_NODES {
            arc[index] = arc[index - 1] + spine[index].sub(spine[index - 1]).len();
        }
        let bank = clamp(shark.turn * 0.45, -0.35, 0.35);
        let flex = 1.0 + 0.06 * (shark.phase * 0.5).sin();
        let reach = shape.pectoral[3];
        Self {
            species: shark.species,
            shape,
            spine,
            arc,
            arc_total: arc[SHARK_NODES - 1].max(1.0),
            fin_tip_right: length * reach * flex * (1.0 - bank),
            fin_tip_left: length * reach * flex * (1.0 + bank),
            cw,
            ch,
        }
    }
}

#[derive(Clone, Copy)]
struct SampleHit {
    inside: bool,
    flag: u8,
    shade: f32,
    s: f32,
    v: f32,
    distance: f32,
}

pub struct AsciiRenderer;

impl AsciiRenderer {
    /// Rasterize one ocean in the requested style.
    ///
    /// `Prism` keeps the upstream look: 1px cell grid, shaded blocks, carved
    /// glyphs and chromatic shimmer. `Mono` paints pure glyphs only — no grid,
    /// no filled blocks, no chromatic accents.
    #[must_use]
    pub fn render(ocean: &SharkOcean, dark: bool, style: SharkStyle) -> AsciiFrame {
        let alpha = if dark {
            ocean.config.dark_alpha
        } else {
            ocean.config.light_alpha
        };
        let grid_color = if style.show_grid() {
            if dark {
                rgb(1.0, 1.0, 1.0, 0.035)
            } else {
                rgb(0.12, 0.12, 0.12, 0.035)
            }
        } else {
            rgb(0.0, 0.0, 0.0, 0.0)
        };
        let mut frame = AsciiFrame {
            cw: ocean.cw,
            ch: ocean.ch,
            cols: ocean.cols,
            rows: ocean.rows,
            grid_color,
            wakes: Vec::new(),
            fish: Vec::new(),
            cells: Vec::new(),
        };
        for row in 0..ocean.rows {
            for col in 0..ocean.cols {
                let energy = ocean.energy[row * ocean.cols + col];
                if energy > 0.45 {
                    let dot = if energy > 1.4 { 3.0 } else { 2.0 };
                    let color = match (style, dark) {
                        (SharkStyle::Mono, _) => mono_ink(dark, 0.62, 0.8),
                        (SharkStyle::Prism, true) => rgb(110.0 / 255.0, 230.0 / 255.0, 1.0, 1.0),
                        // Paper wakes are cool slate specks, not black dots:
                        // the page should still read as warm paper at a glance.
                        (SharkStyle::Prism, false) => rgb(0.24, 0.30, 0.37, 1.0),
                    };
                    let ceiling = match (style, dark) {
                        (SharkStyle::Mono, _) => 0.40,
                        (SharkStyle::Prism, true) => 0.75,
                        (SharkStyle::Prism, false) => 0.22,
                    };
                    frame.wakes.push(WakeDot {
                        x: col as f32 * ocean.cw + ocean.cw * 0.66 - dot * 0.5,
                        y: row as f32 * ocean.ch + ocean.ch * 0.64 - dot * 0.5,
                        size: dot,
                        color: with_alpha(color, clamp((energy - 0.35) * 0.55, 0.12, ceiling)),
                    });
                }
            }
        }
        for fish in &ocean.fish {
            let brightness = clamp(
                (0.25 + fish.velocity.len() / 16.0 + fish.alarm * 0.35) * fish.size,
                0.0,
                0.999,
            );
            let bucket = (brightness * 5.0) as usize;
            let (color, ceiling) = match (style, dark) {
                (SharkStyle::Mono, _) => (mono_ink(dark, 0.55, 0.7), 0.45),
                (SharkStyle::Prism, true) => (rgb(0.90, 0.93, 1.0, 1.0), 0.9),
                (SharkStyle::Prism, false) => (rgb(0.26, 0.31, 0.37, 1.0), 0.32),
            };
            frame.fish.push(AsciiGlyph {
                ch: '-',
                x: fish.position.x,
                y: fish.position.y,
                color: with_alpha(color, FISH_ALPHAS[bucket] * ceiling),
            });
            if style.fills_cells() && fish.heat > 0.04 {
                frame.fish.push(AsciiGlyph {
                    ch: if fish.heat > 0.55 { '*' } else { '·' },
                    x: fish.position.x + ocean.cw * 0.45,
                    y: fish.position.y - ocean.ch * 0.35,
                    color: with_alpha(ACCENTS[0], fish.heat),
                });
            }
        }
        let mut occupied: HashMap<(usize, usize), RasterCell> = HashMap::new();
        let mut sharks: Vec<&Shark> = ocean.sharks.iter().collect();
        sharks.sort_by(|a, b| a.length.total_cmp(&b.length));
        for shark in sharks {
            raster_shark(ocean, shark, &mut occupied);
        }
        let mut cells: Vec<_> = occupied.into_iter().collect();
        cells.sort_by_key(|((col, row), _)| (*row, *col));
        for ((col, row), cell) in cells {
            let x = col as f32 * ocean.cw;
            let y = row as f32 * ocean.ch;
            let centre_alpha = centre_alpha(ocean, x + ocean.cw * 0.5, y + ocean.ch * 0.5);
            if centre_alpha <= 0.005 {
                continue;
            }
            let opacity = alpha * centre_alpha;
            frame
                .cells
                .push(shade_cell(cell, ocean.elapsed, dark, opacity, x, y, style));
        }
        frame
    }
}

/// Monochrome glyph ink: cool silver-slate in dark mode, graphite in light mode.
fn mono_ink(dark: bool, shade: f32, depth: f32) -> Rgba {
    let t = clamp(shade * (0.55 + 0.45 * depth), 0.0, 1.0);
    let (soft, strong) = if dark {
        ([108.0, 118.0, 138.0], [168.0, 178.0, 200.0])
    } else {
        ([102.0, 108.0, 122.0], [45.0, 50.0, 62.0])
    };
    rgb(
        lerp(soft[0], strong[0], t) / 255.0,
        lerp(soft[1], strong[1], t) / 255.0,
        lerp(soft[2], strong[2], t) / 255.0,
        1.0,
    )
}

fn centre_alpha(ocean: &SharkOcean, x: f32, y: f32) -> f32 {
    if !ocean.config.clear_centre {
        return 1.0;
    }
    let dx = (x - ocean.width * 0.5) / (ocean.width * 0.5);
    let dy = (y - ocean.height * 0.5) / (ocean.height * 0.5);
    smoothstep(0.16, 0.58, (dx * dx + dy * dy).sqrt())
}

#[allow(clippy::too_many_arguments)]
fn in_triangle(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32, cx: f32, cy: f32) -> bool {
    let d1 = (px - bx) * (ay - by) - (ax - bx) * (py - by);
    let d2 = (px - cx) * (by - cy) - (bx - cx) * (py - cy);
    let d3 = (px - ax) * (cy - ay) - (cx - ax) * (py - ay);
    let negative = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let positive = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(negative && positive)
}

fn in_lobe(s: f32, r: f32, lobe: Lobe) -> bool {
    if r < 0.0 || r > lobe.tip_r {
        return false;
    }
    let k = r / lobe.tip_r;
    let lead = lobe.lead + (lobe.tip_s - lobe.lead) * k;
    let trail = lobe.trail + (lobe.tip_s - lobe.trail) * k * k;
    s >= lead && s <= trail
}

fn spotted(context: &RasterContext, s: f32, v: f32, length: f32) -> u8 {
    if !(0.03..=0.84).contains(&s) {
        return 0;
    }
    let head = s < 0.20;
    let pu = context.cw * if head { 1.5 } else { 1.9 };
    let pv = context.ch * if head { 1.15 } else { 1.45 };
    let gu = s * length / pu;
    let gv = v / pv;
    let cu = gu.floor() as i32;
    let cv = gv.floor() as i32;
    if hash3(cu, cv, 29) < 0.14 {
        return 0;
    }
    let du = (gu - cu as f32 - 0.25 - 0.5 * hash3(cu, cv, 5)) * pu;
    let dv = (gv - cv as f32 - 0.25 - 0.5 * hash3(cu, cv, 17)) * pv;
    let radius = if head { 3.2 } else { 4.1 };
    if du * du + dv * dv >= radius * radius {
        return 0;
    }
    if head { FLAG_FLECK } else { FLAG_SPOT }
}

fn marked(context: &RasterContext, s: f32, v: f32, length: f32, across: f32) -> bool {
    if context.species != Species::Tiger || !(0.20..=0.90).contains(&s) || across > 0.85 {
        return false;
    }
    let wobble = 0.35 * (v / length * 25.0 + s * 5.0).sin();
    let bar = (s * PI * 2.0 * 9.0 + wobble).sin();
    bar > 0.65 - 0.5 * smoothstep(0.20, 0.42, s) + 0.4 * smoothstep(0.80, 0.90, s)
}

/// Classify a point against the continuous, undulating reference spine.
fn sample_shark(context: &RasterContext, px: f32, py: f32, length: f32) -> SampleHit {
    let mut best = f32::INFINITY;
    let mut best_s = 0.0;
    let mut best_sign = 1.0;
    let mut best_nx = 0.0;
    let mut best_ny = 0.0;
    let mut ahead = false;
    for index in 0..SHARK_NODES - 1 {
        let a = context.spine[index];
        let b = context.spine[index + 1];
        let sx = b.x - a.x;
        let sy = b.y - a.y;
        let length2 = (sx * sx + sy * sy).max(1.0);
        let raw = ((px - a.x) * sx + (py - a.y) * sy) / length2;
        let u = raw.clamp(0.0, 1.0);
        let qx = a.x + sx * u;
        let qy = a.y + sy * u;
        let distance2 = (px - qx).powi(2) + (py - qy).powi(2);
        if distance2 < best {
            best = distance2;
            let segment_length = length2.sqrt();
            best_s = (context.arc[index] + u * segment_length) / context.arc_total;
            best_sign = if sx * (py - a.y) - sy * (px - a.x) >= 0.0 {
                1.0
            } else {
                -1.0
            };
            best_nx = -sy / segment_length * best_sign;
            best_ny = sx / segment_length * best_sign;
            ahead = index == 0 && raw < 0.0;
        }
    }
    let a = best.sqrt();
    let s = best_s;
    let u = s * length;
    let shape = context.shape;
    let width = (shape.half_width)(s) * length;
    let mut result = SampleHit {
        inside: false,
        flag: FLAG_BODY,
        shade: 0.0,
        s,
        v: a * best_sign,
        distance: a,
    };
    if shape.flat_head && ahead {
        return result;
    }

    if let Some(head) = shape.head
        && u < length * (head.sweep + head.depth + head.notch)
    {
        let span = length * head.span;
        let r = a / span;
        let front = length * head.sweep * r * r + length * head.notch * (1.0 - r / 0.14).max(0.0);
        let depth = length * head.depth * (1.0 - 0.2 * r.powi(4));
        if r <= 1.0 && u >= front && u <= front + depth {
            result.inside = true;
            result.flag = if r > 0.84 { FLAG_EYE } else { FLAG_BODY };
            result.shade = if r > 0.84 {
                0.0
            } else {
                0.62 - 0.20 * r
                    + if u < front + length * 0.012 {
                        0.10
                    } else {
                        0.0
                    }
            };
            return result;
        }
    }

    if a <= width {
        let across = a / width.max(1.0);
        let facing = (best_nx * -0.6 + best_ny * -0.8) * across;
        let mut shade = 0.58 - across * across * 0.42 + facing * 0.26;
        let mut flag = FLAG_BODY;
        let spot = if shape.spots {
            spotted(context, s, a * best_sign, length)
        } else {
            0
        };
        if let Some(mouth) = shape.mouth
            && s < mouth
            && across < 0.86
        {
            flag = FLAG_MOUTH;
            shade = 0.0;
        }
        if flag != FLAG_MOUTH {
            if s > shape.dorsal[0] && s < shape.dorsal[1] && across < shape.dorsal_across {
                flag = FLAG_RIDGE;
                shade = 1.0;
            } else if s > shape.second_dorsal[0] && s < shape.second_dorsal[1] && across < 0.4 {
                shade = shade.max(0.82);
            } else if let Some(eye) = shape.eye
                && s > eye[0]
                && s < eye[1]
                && across > shape.eye_across
            {
                flag = FLAG_EYE;
                shade = 0.0;
            }
            if flag == FLAG_BODY && s > shape.gills[0] && s < shape.gills[1] && across > 0.58 {
                let slit = (((s - shape.gills[0]) / (shape.gills[1] - shape.gills[0])) * 5.0)
                    .floor() as i32;
                if slit % 2 == 0 {
                    shade *= 0.45;
                }
            } else if flag == FLAG_BODY && spot != 0 {
                flag = spot;
            } else if flag == FLAG_BODY && !shape.flat_head && s < 0.05 {
                shade = shade.max(0.70);
            } else if flag == FLAG_BODY
                && shape.ridges
                && s > 0.20
                && s < 0.80
                && (across < 0.09 || (across - 0.50).abs() < 0.07)
            {
                shade = (shade + 0.14).min(1.0);
            } else if flag == FLAG_BODY && marked(context, s, a * best_sign, length, across) {
                flag = FLAG_MARK;
            }
        }
        result.inside = true;
        result.flag = flag;
        result.shade = shade;
        return result;
    }

    let tip = if best_sign > 0.0 {
        context.fin_tip_right
    } else {
        context.fin_tip_left
    };
    let p = shape.pectoral;
    let pectoral = in_triangle(
        u,
        a,
        length * p[0],
        0.0,
        length * p[1],
        0.0,
        length * p[2],
        tip,
    );
    let cutout = shape.falcate
        && in_triangle(
            u,
            a,
            length * p[1],
            0.0,
            length * (p[1] + (p[2] - p[1]) * 0.33),
            tip * 0.55,
            length * p[2],
            tip,
        );
    if pectoral && !cutout {
        result.inside = true;
        result.flag = if shape.spots {
            let spot = spotted(context, s, a * best_sign, length);
            if spot == 0 { FLAG_FIN } else { spot }
        } else if marked(context, s, a * best_sign, length, 0.0) {
            FLAG_MARK
        } else {
            FLAG_FIN
        };
        result.shade = 0.38 + 0.22 * (1.0 - clamp(a / tip, 0.0, 1.0));
        return result;
    }

    let pelvic = shape.pelvic;
    let fin = in_triangle(
        u,
        a,
        length * pelvic[0],
        0.0,
        length * pelvic[1],
        0.0,
        length * pelvic[2],
        length * pelvic[3],
    ) || (shape.caudal > 0.0
        && in_triangle(
            u,
            a,
            length * 0.86,
            0.0,
            length * 0.95,
            0.0,
            length,
            length * shape.caudal,
        ));
    if fin {
        result.inside = true;
        result.flag = FLAG_FIN;
        result.shade = 0.36;
        return result;
    }
    if let Some(lobes) = shape.lobes {
        let lobe = if best_sign > 0.0 {
            lobes.upper
        } else {
            lobes.lower
        };
        if in_lobe(s, a / length, lobe) {
            result.inside = true;
            result.flag = FLAG_FIN;
            result.shade = 0.30 + 0.20 * (1.0 - a / (length * lobe.tip_r));
        }
    }
    result
}

fn raster_shark(
    ocean: &SharkOcean,
    shark: &Shark,
    occupied: &mut HashMap<(usize, usize), RasterCell>,
) {
    let length = shark.length;
    let context = RasterContext::new(shark, ocean.cw, ocean.ch);
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for point in context.spine {
        min_x = min_x.min(point.x);
        min_y = min_y.min(point.y);
        max_x = max_x.max(point.x);
        max_y = max_y.max(point.y);
    }
    let reach = length * 0.36;
    let c0 = ((min_x - reach) / ocean.cw).floor().max(0.0) as i32;
    let c1 = ((max_x + reach) / ocean.cw)
        .floor()
        .min(ocean.cols as f32 - 1.0) as i32;
    let r0 = ((min_y - reach) / ocean.ch).floor().max(0.0) as i32;
    let r1 = ((max_y + reach) / ocean.ch)
        .floor()
        .min(ocean.rows as f32 - 1.0) as i32;
    if c0 > c1 || r0 > r1 {
        return;
    }
    let skip_beyond = reach + ocean.cw.hypot(ocean.ch);
    for row in r0..=r1 {
        for col in c0..=c1 {
            let x = col as f32 * ocean.cw;
            let y = row as f32 * ocean.ch;
            let center = sample_shark(
                &context,
                x + FIVE_SAMPLES[0].0 * ocean.cw,
                y + FIVE_SAMPLES[0].1 * ocean.ch,
                length,
            );
            if !center.inside && center.distance > skip_beyond {
                continue;
            }
            let mut hits = usize::from(center.inside);
            for (sx, sy) in FIVE_SAMPLES.iter().skip(1) {
                if sample_shark(&context, x + sx * ocean.cw, y + sy * ocean.ch, length).inside {
                    hits += 1;
                }
            }
            if hits == 0 {
                continue;
            }
            let coverage = hits as f32 / 5.0;
            let key = (hash3(
                (center.s * 52.0).round() as i32,
                (center.v / (ocean.cw * 0.9)).round() as i32,
                shark.id,
            ) * 4_294_967_295.0) as u32;
            let interior = center.inside && coverage >= 0.6;
            let shade = if interior {
                let flicker = (hash3(col, row, (ocean.elapsed * 6.0).floor() as i32) - 0.5) * 0.06;
                clamp(center.shade + flicker, 0.0, 1.0)
            } else {
                coverage
            };
            // Sharks arrive sorted by length, so the nearer animal overwrites.
            occupied.insert(
                (col as usize, row as usize),
                RasterCell {
                    coverage,
                    shade,
                    key,
                    flags: if interior { center.flag } else { FLAG_EDGE },
                    depth: shark.depth,
                    species: shark.species,
                },
            );
        }
    }
}

fn tone(level: f32, tint: [f32; 3], dark: bool) -> Rgba {
    if dark {
        return rgb(
            (level * tint[0]).round().min(255.0) / 255.0,
            (level * tint[1]).round().min(255.0) / 255.0,
            (level * tint[2] + 4.0).round().min(255.0) / 255.0,
            1.0,
        );
    }
    let paper = [247.0, 246.0, 243.0];
    let ink = [35.0, 35.0, 35.0];
    let k = clamp(level / 255.0, 0.0, 1.0);
    let mut channels = [0.0; 3];
    for index in 0..3 {
        channels[index] = ((ink[index] + (paper[index] - ink[index]) * k)
            * (1.0 + (tint[index] - 1.0) * 0.5))
            .round()
            .clamp(0.0, paper[index]);
    }
    rgb(
        channels[0] / 255.0,
        channels[1] / 255.0,
        channels[2] / 255.0,
        1.0,
    )
}

fn glyph_for(cell: RasterCell) -> char {
    let key = cell.key;
    let shade = cell.shade;
    match cell.flags {
        FLAG_RIDGE => RIDGE[(key as usize >> 8) % RIDGE.len()],
        FLAG_EYE => 'o',
        FLAG_MARK => MARK_GLYPHS[(key as usize >> 8) % MARK_GLYPHS.len()],
        FLAG_SPOT => SPOT_GLYPHS[(key as usize >> 8) % SPOT_GLYPHS.len()],
        FLAG_FLECK => FLECK_GLYPHS[(key as usize >> 8) % FLECK_GLYPHS.len()],
        FLAG_MOUTH => '=',
        FLAG_FIN => FIN_GLYPHS[(key as usize >> 8) % FIN_GLYPHS.len()],
        _ => {
            let jitter = ((key >> 4) % 3) as i32 - 1;
            let index = (((1.0 - shade) * 8.99).floor() as i32 + jitter).clamp(0, 8) as usize;
            SKIN_RAMP[index]
        }
    }
}

/// Warm-paper Prism: graphite and cool slate glyphs with a pale ink wash,
/// instead of the dark filled tiles used on the abyss. This keeps the sharks
/// legible as delicate etching on `#F3F0EA` paper without dirtying it.
fn paper_cell(cell: RasterCell, alpha: f32, x: f32, y: f32) -> AsciiCell {
    let shade = cell.shade;
    let dim = 0.7 + 0.3 * cell.depth;
    let tint = cell.species.shape().tint;
    let ch = glyph_for(cell);
    if cell.flags == FLAG_EDGE {
        // Hairline contour: lighter graphite strokes for the soft edge glyphs.
        let strength = (0.34 + 0.30 * shade) * dim;
        let color = paper_ink(strength, tint, alpha * 0.78);
        return AsciiCell {
            x,
            y,
            coverage: cell.coverage,
            flags: cell.flags,
            fill: None,
            glyph: AsciiGlyph {
                ch,
                x,
                y,
                color,
            },
        };
    }
    let density = match cell.flags {
        FLAG_RIDGE | FLAG_EYE => 0.05,
        FLAG_SPOT | FLAG_FLECK | FLAG_MARK => 0.08,
        _ => 0.06 + 0.15 * shade,
    };
    // Cool blue-grey wash, deliberately faint: never a solid block.
    let fill = with_alpha(rgb(0.31, 0.37, 0.44, 1.0), (alpha * density).min(0.2));
    let strength = match cell.flags {
        FLAG_EYE | FLAG_RIDGE => 0.95,
        FLAG_SPOT | FLAG_FLECK => 0.35,
        _ => (0.52 + 0.42 * shade) * dim,
    };
    let color = paper_ink(strength, tint, alpha * 0.9);
    AsciiCell {
        x,
        y,
        coverage: cell.coverage,
        flags: cell.flags,
        fill: Some(fill),
        glyph: AsciiGlyph {
            ch,
            x,
            y,
            color,
        },
    }
}

/// Mix deep charcoal with a lighter slate by `strength` (0 = pale, 1 = ink).
fn paper_ink(strength: f32, tint: [f32; 3], alpha: f32) -> Rgba {
    let s = clamp(strength, 0.0, 1.0);
    let mut channels = [0.0f32; 3];
    for (index, channel) in channels.iter_mut().enumerate() {
        let light = [104.0, 112.0, 128.0][index];
        let dark = [36.0, 40.0, 50.0][index];
        let tone = light + (dark - light) * s;
        *channel = (tone * (0.8 + 0.2 * tint[index])).clamp(0.0, 255.0) / 255.0;
    }
    rgb(channels[0], channels[1], channels[2], alpha)
}

fn shade_cell(
    cell: RasterCell,
    elapsed: f32,
    dark: bool,
    alpha: f32,
    x: f32,
    y: f32,
    style: SharkStyle,
) -> AsciiCell {
    if !dark && style == SharkStyle::Prism {
        return paper_cell(cell, alpha, x, y);
    }
    let key = cell.key;
    let shade = cell.shade;
    let dim = 0.7 + 0.3 * cell.depth;
    let tint = cell.species.shape().tint;
    let tick = (elapsed * 2.4 + (key % 997) as f32 / 97.0).floor() as i32;
    let roll = hash3(key as i32, tick, 7);
    let accent = ACCENTS[key as usize % ACCENTS.len()];
    if cell.flags == FLAG_EDGE {
        let set = if shade >= 0.5 {
            &EDGE_HEAVY[..]
        } else {
            &EDGE_LIGHT[..]
        };
        let ch = set[(key as usize >> 8) % set.len()];
        let mut color = tone((70.0 + shade * 80.0) * dim, tint, dark);
        if dark && roll < 0.07 {
            color = accent;
        }
        if style == SharkStyle::Mono {
            color = mono_ink(dark, (70.0 + shade * 80.0) * dim / 240.0, cell.depth);
        }
        return AsciiCell {
            x,
            y,
            coverage: cell.coverage,
            flags: cell.flags,
            fill: None,
            glyph: AsciiGlyph {
                ch,
                x,
                y,
                color: with_alpha(color, alpha),
            },
        };
    }
    let level = match cell.flags {
        FLAG_RIDGE => 226.0,
        FLAG_EYE => 12.0,
        FLAG_MARK => 24.0 + shade * 22.0,
        FLAG_SPOT | FLAG_FLECK => 40.0 + shade * 130.0,
        FLAG_MOUTH => 72.0,
        FLAG_FIN => 40.0 + shade * 120.0,
        _ => 46.0 + shade * 160.0,
    } * dim;
    let ch = glyph_for(cell);
    if style == SharkStyle::Mono {
        return AsciiCell {
            x,
            y,
            coverage: cell.coverage,
            flags: cell.flags,
            fill: None,
            glyph: AsciiGlyph {
                ch,
                x,
                y,
                color: with_alpha(mono_ink(dark, level / 240.0, cell.depth), alpha),
            },
        };
    }
    let color = match cell.flags {
        FLAG_EYE => {
            if dark {
                rgb(154.0 / 255.0, 160.0 / 255.0, 173.0 / 255.0, 1.0)
            } else {
                rgb(247.0 / 255.0, 246.0 / 255.0, 243.0 / 255.0, 1.0)
            }
        }
        FLAG_MARK => tone(70.0, tint, dark),
        FLAG_SPOT | FLAG_FLECK => {
            if dark {
                rgb(242.0 / 255.0, 246.0 / 255.0, 1.0, 1.0)
            } else {
                rgb(247.0 / 255.0, 246.0 / 255.0, 243.0 / 255.0, 1.0)
            }
        }
        FLAG_MOUTH => {
            if dark {
                rgb(201.0 / 255.0, 210.0 / 255.0, 230.0 / 255.0, 1.0)
            } else {
                rgb(247.0 / 255.0, 246.0 / 255.0, 243.0 / 255.0, 1.0)
            }
        }
        _ if dark && roll < 0.09 => accent,
        _ if roll < 0.13 => {
            if dark {
                rgb(1.0, 1.0, 1.0, 1.0)
            } else {
                rgb(247.0 / 255.0, 246.0 / 255.0, 243.0 / 255.0, 1.0)
            }
        }
        _ if shade > 0.55 => {
            if dark {
                rgb(14.0 / 255.0, 15.0 / 255.0, 19.0 / 255.0, 1.0)
            } else {
                rgb(35.0 / 255.0, 35.0 / 255.0, 35.0 / 255.0, 1.0)
            }
        }
        _ => {
            if dark {
                rgb(27.0 / 255.0, 29.0 / 255.0, 36.0 / 255.0, 1.0)
            } else {
                rgb(22.0 / 255.0, 22.0 / 255.0, 22.0 / 255.0, 1.0)
            }
        }
    };
    AsciiCell {
        x,
        y,
        coverage: cell.coverage,
        flags: cell.flags,
        fill: Some(with_alpha(tone(level, tint, dark), alpha)),
        glyph: AsciiGlyph {
            ch,
            x,
            y,
            color: with_alpha(color, alpha),
        },
    }
}

#[derive(Hash, PartialEq, Eq)]
struct GlyphKey {
    ch: char,
    color: u32,
    font_size: i32,
}

struct PaintGlyph {
    line: ShapedLine,
    origin: (f32, f32),
    line_height: f32,
}

struct PreparedFrame {
    frame: AsciiFrame,
    glyphs: Vec<PaintGlyph>,
    origin: (f32, f32),
}

fn glyph_text(ch: char) -> &'static str {
    match ch {
        ':' => ":",
        ';' => ";",
        't' => "t",
        '%' => "%",
        'S' => "S",
        'X' => "X",
        '8' => "8",
        '#' => "#",
        '@' => "@",
        '.' => ".",
        '\'' => "'",
        ',' => ",",
        '`' => "`",
        'o' => "o",
        '°' => "°",
        '·' => "·",
        '=' => "=",
        '-' => "-",
        '*' => "*",
        _ => "@",
    }
}

fn color_key(color: Rgba) -> u32 {
    let r = (color.r.clamp(0.0, 1.0) * 255.0).round() as u32;
    let g = (color.g.clamp(0.0, 1.0) * 255.0).round() as u32;
    let b = (color.b.clamp(0.0, 1.0) * 255.0).round() as u32;
    let a = (color.a.clamp(0.0, 1.0) * 63.0).round() as u32;
    (r << 24) | (g << 16) | (b << 8) | a
}

fn prepare_glyphs(
    frame: &AsciiFrame,
    window: &Window,
    cache: &Rc<RefCell<HashMap<GlyphKey, ShapedLine>>>,
) -> Vec<PaintGlyph> {
    let font_size = (frame.ch * 0.74).round().max(7.0);
    let font_size_key = font_size as i32;
    let mono = font("Consolas").bold();
    let mut prepared = Vec::new();
    let all = frame
        .fish
        .iter()
        .chain(frame.cells.iter().map(|cell| &cell.glyph));
    for glyph in all {
        let key = GlyphKey {
            ch: glyph.ch,
            color: color_key(glyph.color),
            font_size: font_size_key,
        };
        let cached = cache.borrow().get(&key).cloned();
        let line = if let Some(line) = cached {
            line
        } else {
            let text = SharedString::new_static(glyph_text(glyph.ch));
            let color = Hsla::from(glyph.color);
            let runs = [TextRun {
                len: text.len(),
                font: mono.clone(),
                color,
                ..TextRun::default()
            }];
            let shaped = window
                .text_system()
                .shape_line(text, px(font_size), &runs, None);
            if let Ok(mut cache) = cache.try_borrow_mut() {
                if cache.len() > 2048 {
                    cache.clear();
                }
                cache.insert(key, shaped.clone());
            }
            shaped
        };
        prepared.push(PaintGlyph {
            line,
            origin: (glyph.x + (frame.cw - font_size * 0.62) * 0.5, glyph.y),
            line_height: frame.ch,
        });
    }
    prepared
}

/// Which of the three canvases a placement paints, for one workspace state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanvasVisibility {
    /// Unlock / first-run backdrop.
    pub unlock: bool,
    /// Full translucent Passwords workspace.
    pub workspace: bool,
    /// Empty right-hand detail pane.
    pub detail: bool,
}

/// `Off` paints nothing; `Solo` fills the quiet panels; `Ocean` fills the vault.
#[must_use]
pub const fn canvas_visibility(mode: SharkMode) -> CanvasVisibility {
    match mode {
        SharkMode::Off => CanvasVisibility {
            unlock: false,
            workspace: false,
            detail: false,
        },
        SharkMode::Solo => CanvasVisibility {
            unlock: true,
            workspace: false,
            detail: true,
        },
        SharkMode::Ocean => CanvasVisibility {
            unlock: true,
            workspace: true,
            detail: false,
        },
    }
}

/// Paint a true cell renderer behind existing UI, with no input hit target.
pub fn render_shark_backdrop(
    app: &AropassApp,
    p: Palette,
    cx: &mut Context<AropassApp>,
    ocean: Rc<RefCell<SharkOcean>>,
) -> AnyElement {
    let _ = cx;
    let dark = p.bg.l < 0.5;
    let style = app.shark_style;
    let cache: Rc<RefCell<HashMap<GlyphKey, ShapedLine>>> = Rc::new(RefCell::new(HashMap::new()));
    let prepare_ocean = Rc::clone(&ocean);
    let prepare_cache = Rc::clone(&cache);
    div()
        .absolute()
        .inset_0()
        .overflow_hidden()
        .child(
            canvas(
                move |bounds, window, _cx| {
                    if let Ok(mut ocean) = prepare_ocean.try_borrow_mut() {
                        ocean.resize(bounds.size.width.into(), bounds.size.height.into());
                    }
                    let frame = prepare_ocean.borrow();
                    let frame = AsciiRenderer::render(&frame, dark, style);
                    let glyphs = prepare_glyphs(&frame, window, &prepare_cache);
                    PreparedFrame {
                        frame,
                        glyphs,
                        origin: (bounds.origin.x.into(), bounds.origin.y.into()),
                    }
                },
                move |_bounds, prepared, window, cx| {
                    let (origin_x, origin_y) = prepared.origin;
                    let cw = prepared.frame.cw;
                    let ch = prepared.frame.ch;
                    if prepared.frame.grid_color.a > 0.0 {
                        for col in 0..=prepared.frame.cols {
                            let x = origin_x + col as f32 * cw;
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(px(x), px(origin_y)),
                                    size(px(1.0), px(prepared.frame.rows as f32 * ch)),
                                ),
                                rgba(prepared.frame.grid_color),
                            ));
                        }
                        for row in 0..=prepared.frame.rows {
                            let y = origin_y + row as f32 * ch;
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(px(origin_x), px(y)),
                                    size(px(prepared.frame.cols as f32 * cw), px(1.0)),
                                ),
                                rgba(prepared.frame.grid_color),
                            ));
                        }
                    }
                    for wake in &prepared.frame.wakes {
                        window.paint_quad(fill(
                            Bounds::new(
                                point(px(origin_x + wake.x), px(origin_y + wake.y)),
                                size(px(wake.size), px(wake.size)),
                            ),
                            rgba(wake.color),
                        ));
                    }
                    for cell in &prepared.frame.cells {
                        if let Some(color) = cell.fill {
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(px(origin_x + cell.x + 1.0), px(origin_y + cell.y + 1.0)),
                                    size(px((cw - 1.0).max(0.0)), px((ch - 1.0).max(0.0))),
                                ),
                                rgba(color),
                            ));
                        }
                    }
                    for glyph in prepared.glyphs {
                        let _ = glyph.line.paint(
                            point(px(origin_x + glyph.origin.0), px(origin_y + glyph.origin.1)),
                            px(glyph.line_height),
                            TextAlign::Left,
                            None,
                            window,
                            cx,
                        );
                    }
                },
            )
            .size_full(),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{SharkMode, SharkStyle, parse_shark_preferences};

    static CLASSIC_GATE_CAST: [SpeciesScale; 1] = [SpeciesScale {
        species: Species::Classic,
        scale: 1.0,
    }];

    /// Spread between the largest and smallest channel; near 0 for monochrome ink.
    fn chroma(color: Rgba) -> f32 {
        let high = color.r.max(color.g).max(color.b);
        let low = color.r.min(color.g).min(color.b);
        high - low
    }

    fn classic_gate_ocean() -> SharkOcean {
        let config = SharkConfig {
            cast: &CLASSIC_GATE_CAST,
            fish: 0,
            clear_centre: false,
            ..SharkConfig::ocean()
        };
        let mut ocean = SharkOcean::new(config);
        ocean.resize(1240.0, 850.0);
        ocean
    }

    #[test]
    fn classic_proportions_match_reference_gate() {
        let ocean = classic_gate_ocean();
        assert_eq!(ocean.sharks[0].length, 374.0);
        let frame = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for cell in &frame.cells {
            min_x = min_x.min(cell.x);
            min_y = min_y.min(cell.y);
            max_x = max_x.max(cell.x);
            max_y = max_y.max(cell.y);
        }
        let columns = (max_x - min_x) / frame.cw + 1.0;
        let rows = (max_y - min_y) / frame.ch + 1.0;
        let shark = &ocean.sharks[0];
        assert!(
            columns.max(rows) >= 24.0,
            "major span {columns} x {rows}; head={:?}; tail={:?}; length={}",
            shark.nodes[0],
            shark.nodes[SHARK_NODES - 1],
            shark.length,
        );
        assert!(columns.min(rows) >= 9.0, "pectoral span {columns} x {rows}");
    }

    #[test]
    fn dark_body_has_silver_grey_luminance() {
        let frame = AsciiRenderer::render(&classic_gate_ocean(), true, SharkStyle::Prism);
        let brightest = frame
            .cells
            .iter()
            .filter(|cell| cell.flags == FLAG_BODY && cell.fill.is_some())
            .filter_map(|cell| cell.fill)
            .map(|color| color.r.max(color.g).max(color.b) * 255.0)
            .fold(0.0, f32::max);
        assert!(brightest >= 155.0, "brightest body channel {brightest}");
    }

    #[test]
    fn body_uses_exact_upstream_glyph_ramp() {
        let frame = AsciiRenderer::render(&classic_gate_ocean(), true, SharkStyle::Prism);
        let bodies: Vec<&AsciiCell> = frame
            .cells
            .iter()
            .filter(|cell| cell.flags == FLAG_BODY)
            .collect();
        assert!(!bodies.is_empty());
        assert!(bodies.iter().all(|cell| SKIN_RAMP.contains(&cell.glyph.ch)));
        assert!(
            !bodies
                .iter()
                .any(|cell| ['+', '>', '*', '/'].contains(&cell.glyph.ch))
        );
    }

    #[test]
    fn follow_leader_segments_keep_reference_length() {
        let mut ocean = classic_gate_ocean();
        for _ in 0..12 {
            ocean.step(0.042);
        }
        let shark = &ocean.sharks[0];
        let segment = shark.length / 19.0;
        for pair in shark.nodes.windows(2) {
            assert!((pair[0].sub(pair[1]).len() - segment).abs() < 0.01);
        }
    }

    #[test]
    fn shark_preferences_default_and_read_legacy_spellings() {
        assert_eq!(
            parse_shark_preferences(""),
            (SharkMode::Ocean, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"shark\":false}"),
            (SharkMode::Off, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"shark\":true}"),
            (SharkMode::Ocean, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"mode\":\"single\"}"),
            (SharkMode::Solo, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"mode\":\"school\"}"),
            (SharkMode::Ocean, SharkStyle::Prism)
        );
    }

    #[test]
    fn shark_preferences_round_trip_every_combination() {
        for mode in SharkMode::ALL {
            for style in SharkStyle::ALL {
                let raw = format!("{{\"mode\":\"{}\",\"style\":\"{}\"}}", mode.code(), style.code());
                assert_eq!(parse_shark_preferences(&raw), (mode, style), "{raw}");
            }
        }
        assert_eq!(
            parse_shark_preferences("{\"style\":\"mono\"}"),
            (SharkMode::Ocean, SharkStyle::Mono)
        );
        assert_eq!(
            parse_shark_preferences("{\"shark_mode\":\"solo\",\"shark_style\":\"prism\"}"),
            (SharkMode::Solo, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"mode\":\"off\",\"style\":\"mono\"}"),
            (SharkMode::Off, SharkStyle::Mono)
        );
    }

    #[test]
    fn placement_off_hides_all_canvases_and_others_stay_free_combinations() {
        assert_eq!(
            canvas_visibility(SharkMode::Off),
            CanvasVisibility {
                unlock: false,
                workspace: false,
                detail: false,
            }
        );
        assert_eq!(
            canvas_visibility(SharkMode::Solo),
            CanvasVisibility {
                unlock: true,
                workspace: false,
                detail: true,
            }
        );
        assert_eq!(
            canvas_visibility(SharkMode::Ocean),
            CanvasVisibility {
                unlock: true,
                workspace: true,
                detail: false,
            }
        );
        assert!(!SharkMode::Off.is_active());
        // `Off` draws nothing for either style, so the style dimension is inert.
        let active: Vec<(SharkMode, SharkStyle)> = SharkMode::ALL
            .into_iter()
            .filter(|mode| mode.is_active())
            .flat_map(|mode| SharkStyle::ALL.map(|style| (mode, style)))
            .collect();
        assert_eq!(active.len(), 4);
    }

    #[test]
    fn style_switches_grid_blocks_and_palette_for_every_combination() {
        let solo = || {
            let mut ocean = SharkOcean::new(SharkConfig::solo_detail());
            ocean.resize(760.0, 520.0);
            ocean
        };
        for (label, ocean) in [("solo", solo()), ("ocean", classic_gate_ocean())] {
            for dark in [true, false] {
                let mono = AsciiRenderer::render(&ocean, dark, SharkStyle::Mono);
                assert!(
                    mono.cells.iter().all(|cell| cell.fill.is_none()),
                    "{label} mono must not fill any cell block"
                );
                assert_eq!(mono.grid_color.a, 0.0, "{label} mono must not draw a grid");
                assert!(mono.cells.iter().all(|cell| chroma(cell.glyph.color) <= 0.16));
                assert!(mono.wakes.iter().all(|dot| chroma(dot.color) <= 0.16));
                assert!(
                    mono.fish
                        .iter()
                        .all(|glyph| glyph.ch == '-' && chroma(glyph.color) <= 0.16),
                    "{label} mono keeps monochrome boid fish only"
                );
                let bodies: Vec<&AsciiCell> = mono
                    .cells
                    .iter()
                    .filter(|cell| cell.flags == FLAG_BODY)
                    .collect();
                assert!(!bodies.is_empty(), "{label} mono produced no body cells");
                assert!(bodies.iter().all(|cell| SKIN_RAMP.contains(&cell.glyph.ch)));
                assert!(
                    !mono
                        .cells
                        .iter()
                        .any(|cell| ['+', '>', '*', '/'].contains(&cell.glyph.ch))
                );

                let prism = AsciiRenderer::render(&ocean, dark, SharkStyle::Prism);
                assert!(
                    prism.grid_color.a > 0.0,
                    "{label} prism must draw the subtle grid in Solo and Ocean"
                );
                assert!(prism.cells.iter().any(|cell| cell.fill.is_some()));
                let prism_bodies: Vec<&AsciiCell> = prism
                    .cells
                    .iter()
                    .filter(|cell| cell.flags == FLAG_BODY)
                    .collect();
                assert!(!prism_bodies.is_empty());
                assert!(
                    prism_bodies
                        .iter()
                        .all(|cell| SKIN_RAMP.contains(&cell.glyph.ch))
                );
                if dark {
                    let brightest = prism_bodies
                        .iter()
                        .filter(|cell| cell.fill.is_some())
                        .filter_map(|cell| cell.fill)
                        .map(|color| color.r.max(color.g).max(color.b) * 255.0)
                        .fold(0.0, f32::max);
                    assert!(brightest >= 155.0, "{label} prism luminance {brightest}");
                }
            }
        }
    }

    #[test]
    fn paper_prism_etches_with_light_wash_instead_of_dark_tiles() {
        let mut ocean = SharkOcean::new(SharkConfig::ocean());
        ocean.resize(760.0, 520.0);
        let frame = AsciiRenderer::render(&ocean, false, SharkStyle::Prism);
        let filled: Vec<_> = frame.cells.iter().filter_map(|cell| cell.fill).collect();
        assert!(!filled.is_empty(), "paper prism still shades its cells");
        assert!(
            filled.iter().all(|fill| fill.a <= 0.2 + f32::EPSILON),
            "paper fills must stay a faint wash, never opaque dark tiles"
        );
        let glyphs: Vec<_> = frame.cells.iter().map(|cell| cell.glyph.color).collect();
        assert!(!glyphs.is_empty());
        for glyph in &glyphs {
            let luminance = glyph.r.max(glyph.g).max(glyph.b);
            assert!(
                luminance < 0.56,
                "paper ink should stay dark enough to read on warm paper"
            );
            assert!(
                chroma(*glyph) <= 0.3,
                "paper ink should stay near-neutral graphite/slate"
            );
        }
        // Every body cell keeps its glyph, unlike Mono which paints no fill.
        assert!(frame.cells.iter().any(|cell| cell.fill.is_some()));
        // Dark tiles remain untouched on the abyss.
        let abyss = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
        assert!(
            abyss.cells
                .iter()
                .filter_map(|cell| cell.fill)
                .any(|fill| fill.a > 0.5),
            "dark abyss keeps its luminous solid blocks"
        );
    }

    #[test]
    fn cell_metrics_match_reference_clamps() {
        let mut ocean = SharkOcean::new(SharkConfig::ocean());
        ocean.resize(1920.0, 1080.0);
        assert_eq!(ocean.cw, 13.0);
        assert_eq!(ocean.ch, 19.0);
        ocean.resize(640.0, 480.0);
        assert_eq!(ocean.cw, 8.0);
        assert_eq!(ocean.ch, 12.0);
        assert_eq!(ocean.energy.len(), ocean.cols * ocean.rows);
    }

    #[test]
    fn five_sample_renderer_separates_blocks_and_soft_edges() {
        let ocean = SharkOcean::new(SharkConfig::solo_detail());
        let frame = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
        assert!(!frame.cells.is_empty());
        assert!(frame.cells.iter().any(|cell| cell.fill.is_some()));
        assert!(frame.cells.iter().any(|cell| cell.fill.is_none()));
        assert_eq!(FIVE_SAMPLES.len(), 5);
        assert!(frame.cells.iter().all(|cell| cell.glyph.ch != ' '));
        assert!(frame.grid_color.a > 0.0);
    }

    #[test]
    fn shimmer_is_body_anchored_and_changes_on_staggered_clock() {
        let mut ocean = SharkOcean::new(SharkConfig::solo_detail());
        let first = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
        ocean.elapsed += 1.0;
        let second = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
        let first_colors: Vec<u32> = first
            .cells
            .iter()
            .map(|cell| color_key(cell.glyph.color))
            .collect();
        let second_colors: Vec<u32> = second
            .cells
            .iter()
            .map(|cell| color_key(cell.glyph.color))
            .collect();
        assert_ne!(first_colors, second_colors);
        assert!(second.cells.iter().any(|cell| cell.glyph.ch != ' '));
    }

    #[test]
    fn wake_deposits_diffuses_and_splash_scatters_fish() {
        let mut ocean = SharkOcean::new(SharkConfig::ocean());
        ocean.step(0.042);
        assert!(ocean.energy.iter().any(|energy| *energy > 0.0));
        let before = ocean.energy.clone();
        ocean.step(0.042);
        assert_ne!(before, ocean.energy);
        let centre = Vec2::new(ocean.width * 0.5, ocean.height * 0.5);
        ocean.splash(centre.x, centre.y);
        assert_eq!(ocean.splashes.len(), 1);
        assert!(ocean.fish.iter().any(|fish| fish.alarm > 0.0));
        for _ in 0..12 {
            ocean.step(0.042);
        }
        assert!(ocean.energy.iter().any(|energy| *energy > 0.45));
    }

    #[test]
    fn every_species_produces_geometry_and_fish_use_alarm_contagion() {
        for species in Species::ALL {
            let cast = Box::leak(Box::new([SpeciesScale {
                species,
                scale: 0.8,
            }]));
            let config = SharkConfig {
                cast,
                fish: 20,
                clear_centre: false,
                ..SharkConfig::ocean()
            };
            let mut ocean = SharkOcean::new(config);
            for _ in 0..4 {
                ocean.step(0.042);
            }
            let frame = AsciiRenderer::render(&ocean, true, SharkStyle::Prism);
            assert!(!frame.cells.is_empty(), "{species:?} produced no cells");
            assert!(frame.fish.iter().any(|glyph| glyph.ch == '-'));
            assert!(ocean.fish.len() >= 8);
        }
        let mut ocean = SharkOcean::new(SharkConfig::ocean());
        ocean.fish[0].alarm = 1.0;
        ocean.fish[1].position = ocean.fish[0].position.add(Vec2::new(4.0, 0.0));
        ocean.step_fish(0.042);
        assert!(ocean.fish[1].alarm > 0.0);
    }
}
