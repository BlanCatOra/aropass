//! Shared motion tokens for the desktop client — the single source of truth
//! for durations and easings, mirroring `motion-spec.md`.
//!
//! GPUI's `Keyframes`/`Timing` carry an `Easing` that may hold an `Rc`, so they
//! are not `Sync` and cannot live in a `LazyLock`. They are UI-thread-only, so
//! a `thread_local!` gives the same build-once behaviour safely.

use std::cell::LazyCell;
use std::time::Duration;

use gpui_kit::base::motion::{Easing, Keyframe, Keyframes, Timing};

/// Enter: fade used when a detail pane appears (compact list -> detail).
pub const ENTER: Duration = Duration::from_millis(167);
/// Tab / page switch: the workspace pane replays this keyed fade on every
/// navigation change. Opus review: all three platforms use 180 ms.
pub const SWITCH: Duration = Duration::from_millis(180);
/// Exit feedback.
#[allow(dead_code)]
pub const EXIT: Duration = Duration::from_millis(120);
/// One-shot emphasis pulse / card fill.
#[allow(dead_code)]
pub const EMPH: Duration = Duration::from_millis(333);

#[allow(clippy::expect_used)]
fn enter_keyframes() -> Keyframes<f32> {
    Keyframes::try_new([
        Keyframe::new(0.0, 0.0_f32).ease(Easing::EaseOut),
        Keyframe::new(1.0, 1.0_f32),
    ])
    .expect("motion: valid enter keyframes")
}

thread_local! {
    /// 0 -> 1 opacity. The easing belongs on the *starting* frame: GPUI samples
    /// `from.easing`, so putting it on the last frame (as before) was a no-op.
    static ENTER_KEYFRAMES: LazyCell<Keyframes<f32>> = LazyCell::new(enter_keyframes);

    static ENTER_TIMING: LazyCell<Timing> =
        LazyCell::new(|| Timing::new(ENTER).ease(Easing::EaseOut));

    static SWITCH_TIMING: LazyCell<Timing> =
        LazyCell::new(|| Timing::new(SWITCH).ease(Easing::EaseOut));
}

/// Borrow the prebuilt 0 -> 1 opacity keyframes (built once per UI thread).
pub fn with_enter_keyframes<R>(f: impl FnOnce(&Keyframes<f32>) -> R) -> R {
    ENTER_KEYFRAMES.with(|k| f(k))
}

/// Borrow the prebuilt enter timing (built once per UI thread).
pub fn with_enter_timing<R>(f: impl FnOnce(&Timing) -> R) -> R {
    ENTER_TIMING.with(|t| f(t))
}

/// Borrow the page-switch timing (180 ms ease-out, shared token).
pub fn with_switch_timing<R>(f: impl FnOnce(&Timing) -> R) -> R {
    SWITCH_TIMING.with(|t| f(t))
}

/// Transition id namespace for a given view, so navigation keys can never
/// collide with other keyed element state.
pub fn pane_key(view_index: usize) -> String {
    format!("workspace-pane:{view_index}")
}
