//! Window-free state machines behind the desktop UI.
//!
//! Everything here is pure data plus small helpers, so the auto-lock timer,
//! clipboard countdown, opt-in identity policy, and formatting rules can be
//! unit-tested without a GPUI window or a GPU.

use std::path::{Path, PathBuf};

use aropass_core::{CloudIdentityState, VaultEntry, VaultSnapshot};
use aropass_crypto::compute_opt_in_device_fingerprint;
#[cfg(test)]
use aropass_sync_bw::BitwardenKdf;
use aropass_view_logic::{
    PasswordGenOptions, WeaknessReason, evaluate_password, password_entropy_bits,
};

use crate::app::View;

/// Domain label mixed into every desktop opt-in digest.
pub const OPT_IN_DOMAIN: &[u8] = b"aropass-desktop-optin-v1";

/// Map a `Ctrl+1`..`Ctrl+5` sidebar shortcut to its destination.
#[must_use]
pub const fn view_for_shortcut_index(index: u8) -> Option<View> {
    match index {
        1 => Some(View::Passwords),
        2 => Some(View::Authenticator),
        3 => Some(View::Watchtower),
        4 => Some(View::Sync),
        5 => Some(View::Settings),
        _ => None,
    }
}

/// Strength tier shown by the password / entropy badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordStrength {
    /// Empty, flagged by the audit, or under 28 bits.
    Weak,
    /// 28–59 estimated bits.
    Fair,
    /// 60–127 estimated bits.
    Strong,
    /// 128 bits or more.
    VeryStrong,
}

#[cfg(test)]
impl PasswordStrength {
    /// Badge text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
            Self::VeryStrong => "Very strong",
        }
    }
}

/// Estimated strength of a secret: tier plus entropy bits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PasswordRating {
    /// Tier drawn inside the badge.
    pub strength: PasswordStrength,
    /// Estimated entropy in bits.
    pub entropy_bits: f64,
}

/// Bucket raw entropy into a strength tier.
#[must_use]
pub fn strength_from_entropy(entropy_bits: f64) -> PasswordStrength {
    if entropy_bits < 28.0 {
        PasswordStrength::Weak
    } else if entropy_bits < 60.0 {
        PasswordStrength::Fair
    } else if entropy_bits < 128.0 {
        PasswordStrength::Strong
    } else {
        PasswordStrength::VeryStrong
    }
}

/// Character classes observed in a concrete secret.
fn observed_charsets(password: &str) -> (bool, bool, bool, bool) {
    let (mut upper, mut lower, mut digits, mut symbols) = (false, false, false, false);
    for c in password.chars() {
        if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_digit() {
            digits = true;
        } else {
            symbols = true;
        }
    }
    (upper, lower, digits, symbols)
}

/// Classify a concrete secret using the same rules as the Watchtower audit.
#[must_use]
pub fn rate_password(password: &str) -> PasswordRating {
    let (upper, lower, digits, symbols) = observed_charsets(password);
    let options = PasswordGenOptions {
        length: password.chars().count(),
        uppercase: upper,
        lowercase: lower,
        digits,
        symbols,
        exclude_ambiguous: false,
    };
    let entropy_bits = password_entropy_bits(&options);
    let reasons = evaluate_password(password);
    let mut strength = strength_from_entropy(entropy_bits);
    if password.is_empty()
        || reasons.iter().any(|reason| {
            matches!(
                reason,
                WeaknessReason::TooShort | WeaknessReason::RepeatedPattern
            )
        })
    {
        strength = PasswordStrength::Weak;
    } else if reasons.contains(&WeaknessReason::NoCharacterDiversity)
        && strength > PasswordStrength::Fair
    {
        strength = PasswordStrength::Fair;
    }
    PasswordRating {
        strength,
        entropy_bits,
    }
}

/// Native Messaging host file expected next to the desktop binary.
pub const NATIVE_HOST_BINARY: &str = "aropass-native-host.exe";

/// Which browser manifest flavour the Vault & Tools card previews.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrowserHostTarget {
    /// Chromium `allowed_origins` manifest for Chrome and Edge.
    #[default]
    Chromium,
    /// Firefox `allowed_extensions` manifest.
    Firefox,
}

impl BrowserHostTarget {
    /// Both flavours, in display order.
    pub const ALL: [Self; 2] = [Self::Chromium, Self::Firefox];

    /// Button label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Chromium => "Chrome / Edge",
            Self::Firefox => "Firefox",
        }
    }

    /// Stable element id used by GPUI state.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Chromium => "manifest-tab-chrome",
            Self::Firefox => "manifest-tab-firefox",
        }
    }
}

/// Sibling `aropass-native-host.exe` next to `current_exe()`, falling back to
/// a bare file name when the executable path is unavailable.
#[must_use]
pub fn default_native_host_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(NATIVE_HOST_BINARY)))
        .map_or_else(
            || String::from(NATIVE_HOST_BINARY),
            |path| path.display().to_string(),
        )
}

/// Build the live manifest preview shown in the Settings card.
///
/// An empty extension id is rejected before any JSON is built; an empty host
/// path falls back to the bundled sibling binary name.
pub fn native_host_manifest_preview(
    target: BrowserHostTarget,
    host_path: &str,
    extension_id: &str,
) -> Result<String, String> {
    let extension_id = extension_id.trim();
    if extension_id.is_empty() {
        return Err(String::from(
            "Enter the Chrome / Edge extension ID or the Firefox add-on ID first.",
        ));
    }
    let host_path = host_path.trim();
    let path = if host_path.is_empty() {
        NATIVE_HOST_BINARY
    } else {
        host_path
    };
    let manifest = match target {
        BrowserHostTarget::Chromium => {
            aropass_native_host::chrome_host_manifest(path, extension_id)
        }
        BrowserHostTarget::Firefox => {
            aropass_native_host::firefox_host_manifest(path, extension_id)
        }
    };
    manifest.map_err(|err| err.to_string())
}

/// Curated Material 3 theme seeds the shell can render.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeSeed {
    /// The house graphite and brass palette.
    #[default]
    AropassViolet,
    /// Calm blue with a slightly cool cast.
    AropassBlue,
    /// Muted teal with a soft green cast.
    Teal,
    /// Deep indigo with a violet bias.
    Indigo,
    /// Low-chroma sage for a restrained, natural palette.
    Sage,
    /// Warm amber for a higher-energy accent.
    Amber,
}

impl ThemeSeed {
    /// Every seed, in display order.
    pub const ALL: [Self; 6] = [
        Self::AropassViolet,
        Self::AropassBlue,
        Self::Teal,
        Self::Indigo,
        Self::Sage,
        Self::Amber,
    ];

    /// Stable element id used by GPUI state.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::AropassViolet => "theme-seed-aropass-violet",
            Self::AropassBlue => "theme-seed-aropass-blue",
            Self::Teal => "theme-seed-teal",
            Self::Indigo => "theme-seed-indigo",
            Self::Sage => "theme-seed-sage",
            Self::Amber => "theme-seed-amber",
        }
    }

    /// Button label drawn in the Appearance card.
    #[cfg(test)]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AropassViolet => "Aropass Graphite",
            Self::AropassBlue => "Aropass Blue",
            Self::Teal => "Teal",
            Self::Indigo => "Indigo",
            Self::Sage => "Sage",
            Self::Amber => "Amber",
        }
    }
}

/// Which backend the Sync Center tab bar is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncTab {
    /// Existing FlClash-aligned WebDAV end-to-end encrypted sync.
    #[default]
    WebDav,
    /// Bitwarden cloud or self-hosted Vaultwarden protocol.
    Bitwarden,
    /// Opt-in Aropass Cloud Sync (disabled until the user explicitly enables it).
    Cloud,
}

impl SyncTab {
    /// Every tab, in display order (WebDAV first, matching the default).
    pub const ALL: [Self; 3] = [Self::WebDav, Self::Bitwarden, Self::Cloud];

    /// Stable element id used by GPUI state.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::WebDav => "sync-tab-webdav",
            Self::Bitwarden => "sync-tab-bitwarden",
            Self::Cloud => "sync-tab-cloud",
        }
    }
}

/// Idle timeout after which an unlocked vault locks itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoLockTimeout {
    /// Never lock automatically (the user locks by hand).
    #[default]
    Off,
    /// Lock after five idle minutes.
    FiveMinutes,
    /// Lock after fifteen idle minutes.
    FifteenMinutes,
    /// Lock after thirty idle minutes.
    ThirtyMinutes,
}

impl AutoLockTimeout {
    /// Selectable options, in display order.
    pub const ALL: [Self; 4] = [
        Self::Off,
        Self::FiveMinutes,
        Self::FifteenMinutes,
        Self::ThirtyMinutes,
    ];

    /// Stable element id used by GPUI state.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Off => "autolock-off",
            Self::FiveMinutes => "autolock-5",
            Self::FifteenMinutes => "autolock-15",
            Self::ThirtyMinutes => "autolock-30",
        }
    }

    /// Idle budget in seconds; `None` means automatic locking is switched off.
    #[must_use]
    pub const fn secs(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::FiveMinutes => Some(300),
            Self::FifteenMinutes => Some(900),
            Self::ThirtyMinutes => Some(1_800),
        }
    }
}

/// Decide whether an idle unlocked vault should lock itself.
///
/// `Off` never fires; every other option fires exactly when the elapsed idle
/// time reaches the configured budget.
#[must_use]
pub fn should_auto_lock(timeout: AutoLockTimeout, last_activity_ms: u64, now_ms: u64) -> bool {
    match timeout.secs() {
        None => false,
        Some(secs) => now_ms.saturating_sub(last_activity_ms) >= secs.saturating_mul(1_000),
    }
}

/// Clipboard auto-clear countdown for copied secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardGuard {
    /// Whether copied secrets are wiped automatically.
    pub enabled: bool,
    /// Grace period in seconds before the clipboard is cleared.
    pub clear_after_secs: u64,
    /// Absolute deadline in milliseconds since the Unix epoch, when armed.
    pub deadline_ms: Option<u64>,
}

impl ClipboardGuard {
    /// Default grace period: long enough to paste, short enough to matter.
    pub const DEFAULT_CLEAR_SECS: u64 = 20;

    /// Guard switched on with the default grace period.
    #[must_use]
    pub const fn new(enabled: bool) -> Self {
        Self {
            enabled,
            clear_after_secs: Self::DEFAULT_CLEAR_SECS,
            deadline_ms: None,
        }
    }

    /// Arm the countdown for a fresh copy, if the guard is enabled.
    pub fn arm(&mut self, now_ms: u64) {
        self.deadline_ms = if self.enabled {
            Some(now_ms.saturating_add(self.clear_after_secs.saturating_mul(1_000)))
        } else {
            None
        };
    }

    /// Forget the countdown, e.g. after the clipboard was cleared or the vault locked.
    pub fn disarm(&mut self) {
        self.deadline_ms = None;
    }

    /// Switch the guard on or off; turning it off immediately disarms.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.disarm();
        }
    }

    /// Remaining whole seconds, rounded up, or `None` when idle/expired.
    #[must_use]
    pub fn remaining_secs(&self, now_ms: u64) -> Option<u64> {
        let deadline = self.deadline_ms?;
        if now_ms >= deadline {
            return None;
        }
        Some((deadline - now_ms).div_ceil(1_000))
    }

    /// True once the deadline has been reached.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.deadline_ms.is_some_and(|deadline| now_ms >= deadline)
    }

    /// Consume a due expiry: returns `true` exactly once, then disarms.
    pub fn take_expiry(&mut self, now_ms: u64) -> bool {
        if self.is_expired(now_ms) {
            self.disarm();
            true
        } else {
            false
        }
    }
}

/// Render validated KDF parameters returned by `prelogin`.
#[cfg(test)]
#[must_use]
pub fn format_kdf_summary(kdf: BitwardenKdf) -> String {
    match kdf {
        BitwardenKdf::Pbkdf2Sha256 { iterations } => {
            format!("PBKDF2-SHA256 · {iterations} iterations")
        }
        BitwardenKdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => format!(
            "Argon2id · {iterations} iterations · {memory_mib} MiB memory · {parallelism} lanes"
        ),
    }
}

/// Lowercase hex encoding used for opt-in digests.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// One-way opt-in device digest (64 hex chars) over normalized local signals.
#[must_use]
pub fn derive_opt_in_digest_hex(signals: &[&str]) -> String {
    to_hex(&compute_opt_in_device_fingerprint(OPT_IN_DOMAIN, signals))
}

/// Deterministic RFC 4122-shaped account UUID derived from local opt-in signals.
#[must_use]
pub fn derive_opt_in_account_uuid(signals: &[&str]) -> String {
    let digest = compute_opt_in_device_fingerprint(OPT_IN_DOMAIN, signals);
    format_uuid_v4(&digest)
}

fn format_uuid_v4(digest: &[u8; 32]) -> String {
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = to_hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Build the explicit opt-in identity: reuse an existing UUID when present,
/// otherwise derive a deterministic one, and always bind a one-way digest.
#[must_use]
pub fn opt_in_identity(existing_uuid: Option<&str>, signals: &[&str]) -> CloudIdentityState {
    let account_uuid = existing_uuid
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(|| derive_opt_in_account_uuid(signals), str::to_owned);
    CloudIdentityState::Enabled {
        account_uuid,
        opt_in_device_digest_hex: derive_opt_in_digest_hex(signals),
    }
}

/// Shortened digest for display: first 16 hex chars plus an ellipsis.
#[must_use]
pub fn truncate_digest(hex: &str) -> String {
    let head: String = hex.chars().take(16).collect();
    if hex.chars().count() > 16 {
        format!("{head}…")
    } else {
        head
    }
}

/// `YYYY-MM-DD HH:MM UTC` for a Unix timestamp, using integer calendar math.
#[must_use]
pub fn format_unix_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX);
    let secs_of_day = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60
    )
}

// Howard Hinnant's `civil_from_days`, valid for any day count since 1970-01-01.
fn civil_from_days(days_since_epoch: i64) -> (i64, u64, u64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    let month = u64::try_from(month).unwrap_or(1);
    let day = u64::try_from(day).unwrap_or(1);
    (year, month, day)
}

/// Width of the unlock card frame.
#[cfg(test)]
pub const UNLOCK_CARD_W: f32 = 560.0;
/// Padding inside the unlock card.
#[cfg(test)]
pub const UNLOCK_CARD_PAD: f32 = 24.0;
/// Minimum width the primary unlock button keeps before the row wraps.
#[cfg(test)]
pub const UNLOCK_PRIMARY_MIN_W: f32 = 260.0;

/// Usable interior width of the unlock card after padding.
#[cfg(test)]
#[must_use]
pub fn unlock_content_w(card_w: f32, pad: f32) -> f32 {
    card_w - pad * 2.0
}

/// True when an active entry passes the folder filter.
///
/// `None` means "All", `Some("")` means "Unfiled" (no trimmed folder), and
/// `Some(name)` matches entries whose folder resolves to the same category.
/// Known template categories (including legacy localized folder names such as
/// `SSH 密钥`) compare equal to their language-independent canonical token.
#[must_use]
pub fn entry_matches_folder(entry: &VaultEntry, filter: Option<&str>) -> bool {
    if entry.is_deleted() {
        return false;
    }
    let entry_folder = entry.folder.as_deref().map(str::trim).unwrap_or("");
    match filter {
        None => true,
        Some("") => entry_folder.is_empty(),
        Some(name) => {
            let wanted = crate::app::normalize_folder_storage(name);
            !wanted.is_empty() && crate::app::normalize_folder_storage(entry_folder) == wanted
        }
    }
}

/// True when at least one active entry has no folder (the "Unfiled" pill).
#[must_use]
pub fn has_unfiled_entries(snapshot: &VaultSnapshot) -> bool {
    snapshot
        .entries
        .values()
        .any(|entry| entry_matches_folder(entry, Some("")))
}

/// Human-readable attachment size (`KB` / `MB`).
#[must_use]
pub fn format_file_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= MIB {
        format!("{:.1} MB", value / MIB)
    } else {
        format!("{:.1} KB", value / KIB)
    }
}

/// Best-effort MIME type derived from a file name extension.
#[must_use]
pub fn guess_mime_type(filename: &str) -> &'static str {
    let extension = filename
        .rsplit('.')
        .next()
        .filter(|_| filename.contains('.'))
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("txt" | "md") => "text/plain",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("xml") => "application/xml",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Resolve where `Export` writes an attachment: a blank destination means the
/// default Downloads folder, a directory destination gets the file name
/// appended, and anything else is treated as the exact target file.
#[must_use]
pub fn resolve_attachment_export_path(
    destination: &str,
    filename: &str,
    default_dir: &Path,
) -> PathBuf {
    let trimmed = destination.trim();
    if trimmed.is_empty() {
        return default_dir.join(filename);
    }
    let looks_like_dir = trimmed.ends_with('/') || trimmed.ends_with('\\');
    let path = PathBuf::from(trimmed);
    if looks_like_dir || path.is_dir() {
        path.join(filename)
    } else {
        path
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ui::palette::Palette;

    #[test]
    fn theme_seed_catalog_is_unique_and_defaults_to_the_house_graphite() {
        assert_eq!(ThemeSeed::ALL.len(), 6);
        assert_eq!(ThemeSeed::default(), ThemeSeed::AropassViolet);

        let mut ids = std::collections::HashSet::new();
        let mut labels = std::collections::HashSet::new();
        for seed in ThemeSeed::ALL {
            assert!(ids.insert(seed.id()), "duplicate seed id {}", seed.id());
            assert!(
                labels.insert(seed.label()),
                "duplicate seed label {}",
                seed.label()
            );
            assert!(!seed.id().is_empty() && !seed.label().is_empty());
        }
        assert_eq!(ThemeSeed::ALL[0], ThemeSeed::AropassViolet);
        assert_eq!(ThemeSeed::ALL[5], ThemeSeed::Amber);
        assert_eq!(ThemeSeed::AropassViolet.id(), "theme-seed-aropass-violet");
        assert_eq!(ThemeSeed::AropassViolet.label(), "Aropass Graphite");
        assert_eq!(ThemeSeed::Teal.label(), "Teal");
    }

    #[test]
    fn palette_tones_follow_the_seed_and_the_mode() {
        for seed in ThemeSeed::ALL {
            let light = Palette::tonal(false, seed);
            let dark = Palette::tonal(true, seed);

            // Light and dark never collapse onto the same tones.
            assert_ne!(light.bg, dark.bg);
            assert_ne!(light.fg, dark.fg);
            assert_ne!(light.sidebar, dark.sidebar);
            // Accent text stays distinct from its own fill in both modes.
            assert_ne!(light.primary, light.primary_fg);
            assert_ne!(dark.primary, dark.primary_fg);
            // The surface ramp is ordered, not flat.
            assert_ne!(
                dark.surface_container_lowest,
                dark.surface_container_highest
            );
            assert_ne!(
                light.surface_container_lowest,
                light.surface_container_highest
            );
        }

        for (index, first) in ThemeSeed::ALL.iter().enumerate() {
            for second in &ThemeSeed::ALL[index + 1..] {
                assert_ne!(
                    Palette::tonal(false, *first).primary,
                    Palette::tonal(false, *second).primary,
                    "{} and {} share a light accent",
                    first.label(),
                    second.label()
                );
                assert_ne!(
                    Palette::tonal(true, *first).surface_container,
                    Palette::tonal(true, *second).surface_container,
                    "{} and {} share a dark surface",
                    first.label(),
                    second.label()
                );
            }
        }
    }

    #[test]
    fn sync_center_defaults_to_webdav_and_cloud_is_disabled() {
        assert_eq!(SyncTab::default(), SyncTab::WebDav);
        assert_eq!(SyncTab::ALL[0], SyncTab::WebDav);
        assert_eq!(CloudIdentityState::default(), CloudIdentityState::Disabled);
        assert!(!CloudIdentityState::default().is_enabled());
    }

    #[test]
    fn auto_lock_off_never_fires_and_timed_options_fire_on_budget() {
        assert!(!should_auto_lock(AutoLockTimeout::Off, 0, u64::MAX));
        assert_eq!(AutoLockTimeout::default(), AutoLockTimeout::Off);

        let five = AutoLockTimeout::FiveMinutes;
        let budget_ms = five.secs().unwrap() * 1_000;
        assert!(!should_auto_lock(five, 1_000, 1_000 + budget_ms - 1));
        assert!(should_auto_lock(five, 1_000, 1_000 + budget_ms));

        let fifteen = AutoLockTimeout::FifteenMinutes;
        assert!(!should_auto_lock(fifteen, 0, 899_999));
        assert!(should_auto_lock(fifteen, 0, 900_000));

        let thirty = AutoLockTimeout::ThirtyMinutes;
        assert!(!should_auto_lock(thirty, 10_000, 10_000 + 900_000));
        assert!(should_auto_lock(thirty, 10_000, 10_000 + 1_800_000));
        // Clock skew (now before last activity) must not lock.
        assert!(!should_auto_lock(thirty, 50_000, 20_000));
    }

    #[test]
    fn clipboard_guard_counts_down_then_expires_exactly_once() {
        let mut guard = ClipboardGuard::new(true);
        assert_eq!(guard.remaining_secs(0), None);
        assert!(!guard.is_expired(1_000));

        guard.arm(1_000);
        assert_eq!(guard.remaining_secs(1_000), Some(20));
        assert_eq!(guard.remaining_secs(11_000), Some(10));
        assert_eq!(guard.remaining_secs(20_999), Some(1));
        assert!(guard.is_expired(21_000));

        assert!(guard.take_expiry(21_000));
        assert!(!guard.take_expiry(21_001));
        assert_eq!(guard.deadline_ms, None);

        // Disabled guards never arm, and switching off disarms an armed countdown.
        let mut off = ClipboardGuard::new(false);
        off.arm(5_000);
        assert_eq!(off.deadline_ms, None);
        assert!(!off.is_expired(u64::MAX));
        guard.arm(30_000);
        guard.set_enabled(false);
        assert_eq!(guard.deadline_ms, None);
        assert_eq!(ClipboardGuard::DEFAULT_CLEAR_SECS, 20);
    }

    #[test]
    fn kdf_summary_names_both_bitwarden_kdf_families() {
        let pbkdf2 = format_kdf_summary(BitwardenKdf::Pbkdf2Sha256 {
            iterations: 600_000,
        });
        assert!(pbkdf2.contains("PBKDF2-SHA256"));
        assert!(pbkdf2.contains("600000"));

        let argon = format_kdf_summary(BitwardenKdf::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4,
        });
        assert!(argon.contains("Argon2id"));
        assert!(argon.contains("64 MiB"));
        assert!(argon.contains("4 lanes"));
    }

    #[test]
    fn opt_in_identity_is_deterministic_and_one_way() {
        let signals = ["desktop-vault", "salt-0011"];
        let first = opt_in_identity(None, &signals);
        let second = opt_in_identity(None, &signals);
        assert_eq!(first, second);
        assert!(first.is_enabled());
        let CloudIdentityState::Enabled {
            account_uuid,
            opt_in_device_digest_hex,
        } = first.clone()
        else {
            panic!("opt in must be enabled");
        };
        assert_eq!(account_uuid.len(), 36);
        assert_eq!(account_uuid.chars().nth(14), Some('4'));
        assert_eq!(opt_in_device_digest_hex.len(), 64);
        assert!(
            opt_in_device_digest_hex
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );

        // A different signal never reproduces the same digest.
        assert_ne!(
            opt_in_device_digest_hex,
            derive_opt_in_digest_hex(&["desktop-vault", "salt-0110"])
        );

        // Reusing an existing UUID keeps it verbatim.
        let reused = opt_in_identity(Some("  acct-uuid-7  "), &signals);
        assert_eq!(
            reused,
            CloudIdentityState::Enabled {
                account_uuid: String::from("acct-uuid-7"),
                opt_in_device_digest_hex: derive_opt_in_digest_hex(&signals),
            }
        );
        assert_eq!(
            truncate_digest(&"ab".repeat(32)),
            format!("{}…", "ab".repeat(8))
        );
        assert_eq!(truncate_digest("abcd"), "abcd");
    }

    #[test]
    fn unix_timestamps_render_in_utc() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(format_unix_utc(1_709_164_800), "2024-02-29 00:00 UTC");
    }

    #[test]
    fn unlock_card_interior_fits_both_buttons() {
        let interior = unlock_content_w(UNLOCK_CARD_W, UNLOCK_CARD_PAD);
        assert!(interior > 0.0);
        assert_eq!(interior, 512.0);
        // Regression guard: ensure the card interior is wider than the older 480 px layout.
        assert_ne!(interior, 480.0);
        // The primary button keeps its floor and still leaves room for the demo button.
        assert!(UNLOCK_PRIMARY_MIN_W + 150.0 + 8.0 <= interior);
    }

    #[test]
    fn sidebar_shortcut_indices_map_to_the_five_views() {
        assert_eq!(view_for_shortcut_index(1), Some(View::Passwords));
        assert_eq!(view_for_shortcut_index(2), Some(View::Authenticator));
        assert_eq!(view_for_shortcut_index(3), Some(View::Watchtower));
        assert_eq!(view_for_shortcut_index(4), Some(View::Sync));
        assert_eq!(view_for_shortcut_index(5), Some(View::Settings));
        // Out-of-range digits never resolve to a destination.
        assert_eq!(view_for_shortcut_index(0), None);
        assert_eq!(view_for_shortcut_index(6), None);
        assert_eq!(view_for_shortcut_index(255), None);
    }

    #[test]
    fn password_strength_tiers_cover_empty_short_fair_and_high_entropy() {
        let empty = rate_password("");
        assert_eq!(empty.strength, PasswordStrength::Weak);
        assert!(empty.entropy_bits.abs() < f64::EPSILON);

        let short = rate_password("abc");
        assert_eq!(short.strength, PasswordStrength::Weak);

        // Ten mixed characters clear the audit floor but stay under 60 bits.
        let fair = rate_password("abc123def4");
        assert_eq!(fair.strength, PasswordStrength::Fair);
        assert!(fair.entropy_bits > 40.0 && fair.entropy_bits < 60.0);

        // Any length of a repeated block is still weak regardless of entropy.
        assert_eq!(
            rate_password("aaaaaaaaaaaaaaaa").strength,
            PasswordStrength::Weak
        );
        // One character class can never read as more than fair.
        assert_eq!(
            rate_password("abcdefghijklmnopqrst").strength,
            PasswordStrength::Fair
        );

        let very_strong = rate_password("Tr0ub4dor&3-Horse-Staple!");
        assert_eq!(very_strong.strength, PasswordStrength::VeryStrong);
        assert!(very_strong.entropy_bits >= 128.0);

        // Tier bucketing is monotonic across the documented cut-offs.
        assert_eq!(strength_from_entropy(0.0), PasswordStrength::Weak);
        assert_eq!(strength_from_entropy(27.9), PasswordStrength::Weak);
        assert_eq!(strength_from_entropy(28.0), PasswordStrength::Fair);
        assert_eq!(strength_from_entropy(59.9), PasswordStrength::Fair);
        assert_eq!(strength_from_entropy(60.0), PasswordStrength::Strong);
        assert_eq!(strength_from_entropy(127.9), PasswordStrength::Strong);
        assert_eq!(strength_from_entropy(128.0), PasswordStrength::VeryStrong);
        assert_eq!(PasswordStrength::Weak.label(), "Weak");
    }

    #[test]
    fn native_host_manifest_previews_are_valid_and_specific() {
        let host = "tools/aropass-native-host.exe";
        let chrome =
            native_host_manifest_preview(BrowserHostTarget::Chromium, host, "abcdefghijklmnop")
                .unwrap();
        assert!(chrome.starts_with('{') && chrome.ends_with('}'));
        assert!(chrome.contains(aropass_native_host::NATIVE_HOST_NAME));
        assert!(chrome.contains("\"type\": \"stdio\""));
        assert!(chrome.contains("aropass-native-host.exe"));
        assert!(chrome.contains("chrome-extension://abcdefghijklmnop/"));
        assert!(!chrome.contains("allowed_extensions"));

        let firefox =
            native_host_manifest_preview(BrowserHostTarget::Firefox, host, " aronass@example.org ")
                .unwrap();
        assert!(firefox.starts_with('{') && firefox.ends_with('}'));
        assert!(firefox.contains(aropass_native_host::NATIVE_HOST_NAME));
        assert!(firefox.contains("\"allowed_extensions\""));
        assert!(firefox.contains("aronass@example.org"));
        assert!(!firefox.contains("chrome-extension://"));

        // Empty ids are rejected before a manifest is built.
        let err =
            native_host_manifest_preview(BrowserHostTarget::Chromium, host, "   ").unwrap_err();
        assert!(err.contains("extension ID"));

        // Empty paths fall back to the bundled sibling binary name.
        let fallback =
            native_host_manifest_preview(BrowserHostTarget::Chromium, "  ", "abcdefghijklmnop")
                .unwrap();
        assert!(fallback.contains(NATIVE_HOST_BINARY));
        assert!(!default_native_host_path().is_empty());
        assert_eq!(BrowserHostTarget::default(), BrowserHostTarget::Chromium);
        assert_eq!(BrowserHostTarget::ALL.len(), 2);
    }

    fn foldered_entry_for(folder: Option<&str>, deleted_at_ms: Option<u64>) -> VaultEntry {
        VaultEntry {
            id: String::from("id"),
            title: String::from("Title"),
            username: String::new(),
            password: String::new(),
            url: None,
            notes: String::new(),
            otp: None,
            folder: folder.map(ToOwned::to_owned),
            favorite: false,
            updated_at_ms: 1,
            deleted_at_ms,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    #[test]
    fn folder_filter_matches_all_unfiled_and_named_folders() {
        let work = foldered_entry_for(Some("  Work "), None);
        let unfiled = foldered_entry_for(None, None);
        let blank = foldered_entry_for(Some("   "), None);
        let tombstone = foldered_entry_for(Some("Work"), Some(10));

        assert!(entry_matches_folder(&work, None));
        assert!(entry_matches_folder(&unfiled, None));
        assert!(entry_matches_folder(&work, Some("Work")));
        assert!(!entry_matches_folder(&unfiled, Some("Work")));
        assert!(!entry_matches_folder(&work, Some("")));
        assert!(entry_matches_folder(&unfiled, Some("")));
        assert!(entry_matches_folder(&blank, Some("")));
        assert!(!entry_matches_folder(&tombstone, None));
        assert!(!entry_matches_folder(&tombstone, Some("Work")));
        assert!(!entry_matches_folder(&work, Some("  ")));

        let mut snapshot = VaultSnapshot::default();
        snapshot.entries.insert(String::from("a"), work);
        snapshot.entries.insert(String::from("b"), unfiled);
        snapshot.entries.insert(String::from("c"), tombstone);
        // b is unfiled, c is deleted so it does not count, a is foldered.
        assert!(has_unfiled_entries(&snapshot));
        snapshot.entries.remove("b");
        assert!(!has_unfiled_entries(&snapshot));

        // Folder names may contain non-ASCII characters.
        let named = foldered_entry_for(Some("工作"), None);
        assert!(entry_matches_folder(&named, Some("工作")));
    }

    #[test]
    fn folder_filter_treats_legacy_localized_template_names_as_one_category() {
        let legacy = foldered_entry_for(Some("SSH 密钥"), None);
        assert!(entry_matches_folder(&legacy, Some("SSH key")));
        assert!(entry_matches_folder(&legacy, Some("SSH 鍵")));
        let canonical = foldered_entry_for(Some("SSH key"), None);
        assert!(entry_matches_folder(&canonical, Some("SSH 密钥")));
        assert!(!entry_matches_folder(&canonical, Some("Bank card")));
        let custom = foldered_entry_for(Some("  Project Atlas "), None);
        assert!(entry_matches_folder(&custom, Some("Project Atlas")));
        assert!(!entry_matches_folder(&custom, Some("Project")));
    }

    #[test]
    fn attachment_sizes_render_in_kb_and_mb() {
        assert_eq!(format_file_size(0), "0.0 KB");
        assert_eq!(format_file_size(512), "0.5 KB");
        assert_eq!(format_file_size(1024), "1.0 KB");
        assert_eq!(format_file_size(1024 * 1024), "1.0 MB");
        assert_eq!(format_file_size(10 * 1024 * 1024), "10.0 MB");
        assert_eq!(format_file_size(1572864), "1.5 MB");
    }

    #[test]
    fn mime_types_and_export_paths_resolve_cleanly() {
        assert_eq!(guess_mime_type("photo.PNG"), "image/png");
        assert_eq!(guess_mime_type("scan.jpeg"), "image/jpeg");
        assert_eq!(guess_mime_type("report.pdf"), "application/pdf");
        assert_eq!(guess_mime_type("notes.txt"), "text/plain");
        assert_eq!(guess_mime_type("data.bin"), "application/octet-stream");
        assert_eq!(guess_mime_type("no-extension"), "application/octet-stream");

        let default_dir = Path::new(r"C:\AppData\Test\Downloads");
        assert_eq!(
            resolve_attachment_export_path("", "secret.pdf", default_dir),
            default_dir.join("secret.pdf")
        );
        assert_eq!(
            resolve_attachment_export_path(r"D:\Exports\", "secret.pdf", default_dir),
            PathBuf::from(r"D:\Exports\").join("secret.pdf")
        );
        assert_eq!(
            resolve_attachment_export_path(r"D:\Exports\renamed.pdf", "secret.pdf", default_dir),
            PathBuf::from(r"D:\Exports\renamed.pdf")
        );
    }
}
