//! Application state, vault lifecycle, and background job orchestration for
//! the Windows desktop client.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aropass_core::{
    CloudIdentityState, VaultEntry, VaultSnapshot, export_bitwarden_json, import_bitwarden_json,
    import_browser_csv, merge_snapshots,
};
use aropass_otp::{
    OtpAccount, OtpAlgorithm, OtpKind, decode_base32_secret, decode_google_migration_uri,
    parse_ms_authenticator_csv, parse_otpauth_uri,
};
use aropass_storage::{atomic_write_bytes, rekey_vault_file_with_backup};
use aropass_sync_bw::{
    AuthOutcome, BitwardenClient, LoginRequest, ServerEndpoints, TwoFactorSubmission,
    derive_master_key, derive_master_password_hash, merge_bitwarden_into_snapshot,
    stretch_master_key, unwrap_protected_symmetric_key,
};
use aropass_sync_cloud::{
    ActivateCloudRequest, CloudEndpoints, CloudSealKey, CloudSyncClient, CloudSyncError,
    PricingQuoteRequest,
};
use aropass_sync_webdav::{DavClient, DavConfig, DavCredentials};
use aropass_view_logic::{
    PassphraseOptions, PasswordGenOptions, generate_passphrase, generate_password,
};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::theme::ThemeMode;
use gpui_kit::component::Theme;
use gpui_kit::*;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::demo;
use crate::logic::{
    AutoLockTimeout, BrowserHostTarget, ClipboardGuard, SyncTab, ThemeSeed, format_kdf_summary,
    format_unix_utc, native_host_manifest_preview, opt_in_identity, should_auto_lock, to_hex,
    truncate_digest, view_for_shortcut_index,
};
use crate::session::{
    OpenedVault, VaultSession, create_vault_file, derive_cloud_key, derive_webdav_key,
    open_vault_file, persist_vault, read_vault_salt, vault_kdf_params,
};

gpui_kit::actions!(
    aropass_desktop,
    [
        LockVaultShortcut,
        ShowPasswordsShortcut,
        ShowAuthenticatorShortcut,
        ShowWatchtowerShortcut,
        ShowSyncCenterShortcut,
        ShowVaultToolsShortcut,
        FocusSearchShortcut,
        NewEntryShortcut,
        CancelEntryEditShortcut,
    ]
);

/// Register the unlocked-workspace keyboard shortcuts for the window.
pub fn bind_shortcut_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-l", LockVaultShortcut, None),
        KeyBinding::new("ctrl-1", ShowPasswordsShortcut, None),
        KeyBinding::new("ctrl-2", ShowAuthenticatorShortcut, None),
        KeyBinding::new("ctrl-3", ShowWatchtowerShortcut, None),
        KeyBinding::new("ctrl-4", ShowSyncCenterShortcut, None),
        KeyBinding::new("ctrl-5", ShowVaultToolsShortcut, None),
        KeyBinding::new("ctrl-f", FocusSearchShortcut, None),
        KeyBinding::new("ctrl-n", NewEntryShortcut, None),
        KeyBinding::new("escape", CancelEntryEditShortcut, None),
        // Escape inside an open editor wins over the text input's own blur
        // binding, so it closes the editor instead of only dropping focus.
        KeyBinding::new(
            "escape",
            CancelEntryEditShortcut,
            Some("EntryEditor > Input"),
        ),
        KeyBinding::new("escape", CancelEntryEditShortcut, Some("EntryEditor")),
    ]);
}

/// Top-level navigation destinations in the main workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Passwords,
    Authenticator,
    Watchtower,
    Sync,
    Settings,
}

impl View {
    /// Sidebar label for this destination.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Passwords => "Passwords",
            Self::Authenticator => "Authenticator",
            Self::Watchtower => "Watchtower",
            Self::Sync => "Sync Center",
            Self::Settings => "Vault & Tools",
        }
    }

    /// One-line description shown under the page heading.
    #[must_use]
    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Passwords => "Local encrypted logins, notes, and one-time codes",
            Self::Authenticator => "Live 6-digit, 8-digit, and Steam Guard codes",
            Self::Watchtower => "Weak, reused, and single-factor credentials",
            Self::Sync => "WebDAV, Bitwarden / Vaultwarden, and opt-in Aropass Cloud",
            Self::Settings => "Portability, master password rotation, and session hardening",
        }
    }
}

/// Character generator mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenMode {
    Password,
    Passphrase,
}

/// A boolean option on the generator panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenFlag {
    Uppercase,
    Lowercase,
    Digits,
    Symbols,
    ExcludeAmbiguous,
    Capitalize,
    IncludeNumber,
}

/// Password / passphrase generator panel state.
pub struct GeneratorPanel {    pub mode: GenMode,
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    pub word_count: usize,
    pub capitalize: bool,
    pub include_number: bool,
    pub output: Option<SharedString>,
    pub error: Option<SharedString>,
}

impl GeneratorPanel {
    fn new() -> Self {
        Self {
            mode: GenMode::Password,
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            word_count: 4,
            capitalize: true,
            include_number: true,
            output: None,
            error: None,
        }
    }

    pub fn password_options(&self) -> PasswordGenOptions {
        PasswordGenOptions {
            length: self.length,
            uppercase: self.uppercase,
            lowercase: self.lowercase,
            digits: self.digits,
            symbols: self.symbols,
            exclude_ambiguous: self.exclude_ambiguous,
        }
    }

    pub fn passphrase_options(&self) -> PassphraseOptions {
        PassphraseOptions {
            word_count: self.word_count,
            separator: "-".to_owned(),
            capitalize: self.capitalize,
            include_number: self.include_number,
        }
    }
}

/// Inline editor buffers for creating or updating an entry.
pub struct EntryEditor {
    pub entry_id: Option<String>,
    pub title: Entity<InputState>,
    pub username: Entity<InputState>,
    pub password: Entity<InputState>,
    pub url: Entity<InputState>,
    pub notes: Entity<InputState>,
    pub otp_secret: Entity<InputState>,
    pub otp_issuer: Entity<InputState>,
    pub favorite: bool,
    pub reveal: bool,
    /// Keeps the strength badge live while the password field is edited.
    _password_subscription: Subscription,
}

impl EntryEditor {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, entry: Option<&VaultEntry>) -> Self {
        let title = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Service name")
                .default_value(entry.map(|e| e.title.clone()).unwrap_or_default())
        });
        let username = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Account or e-mail")
                .default_value(entry.map(|e| e.username.clone()).unwrap_or_default())
        });
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Password")
                .masked(true)
                .default_value(entry.map(|e| e.password.clone()).unwrap_or_default())
        });
        let password_subscription = cx.subscribe(&password, |_app, _input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let url = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://example.com")
                .default_value(entry.and_then(|e| e.url.clone()).unwrap_or_default())
        });
        let notes = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Notes")
                .default_value(entry.map(|e| e.notes.clone()).unwrap_or_default())
        });
        let otp_secret = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("otpauth:// URI or Base32 secret")
                .default_value(entry.and_then(|e| e.otp.as_ref()).map(|o| o.secret_base32()).unwrap_or_default())
        });
        let otp_issuer = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Issuer (optional)")
                .default_value(entry.and_then(|e| e.otp.as_ref()).map(|o| o.issuer.clone()).unwrap_or_default())
        });

        Self {
            entry_id: entry.map(|e| e.id.clone()),
            title,
            username,
            password,
            url,
            notes,
            otp_secret,
            otp_issuer,
            favorite: entry.is_some_and(|e| e.favorite),
            reveal: false,
            _password_subscription: password_subscription,
        }
    }
}

/// Result banner for import / export / rotation cards.
pub enum ImportStatus {
    Idle,
    Working(SharedString),
    Success(SharedString),
    Failure(SharedString),
}

/// Progress of a remote operation (WebDAV, Bitwarden, or opt-in cloud).
pub enum SyncStatus {
    Idle,
    Testing,
    Syncing,
    Success(SharedString),
    Failure(SharedString),
}

impl SyncStatus {
    /// True while work is in flight, used to disable action buttons.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        matches!(self, Self::Testing | Self::Syncing)
    }
}

/// WebDAV tab state.
pub struct WebDavPanel {
    pub url: Entity<InputState>,
    pub username: Entity<InputState>,
    pub password: Entity<InputState>,
    pub app_dir: Entity<InputState>,
    pub filename: Entity<InputState>,
    pub allow_insecure: bool,
    pub status: SyncStatus,
    pub last_result: Option<SharedString>,
}

impl WebDavPanel {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>) -> Self {
        Self {
            url: cx.new(|cx| InputState::new(window, cx).placeholder("https://dav.example.com/remote.php/dav")),
            username: cx.new(|cx| InputState::new(window, cx).placeholder("WebDAV username")),
            password: cx.new(|cx| InputState::new(window, cx).placeholder("WebDAV password").masked(true)),
            app_dir: cx.new(|cx| InputState::new(window, cx).default_value("Aropass")),
            filename: cx.new(|cx| InputState::new(window, cx).default_value("vault.aropass")),
            allow_insecure: false,
            status: SyncStatus::Idle,
            last_result: None,
        }
    }
}

/// Bitwarden / Vaultwarden tab state.
pub struct BitwardenPanel {
    pub server_url: Entity<InputState>,
    pub email: Entity<InputState>,
    pub master_password: Entity<InputState>,
    pub two_factor_provider: Entity<InputState>,
    pub two_factor_token: Entity<InputState>,
    pub allow_http_loopback: bool,
    pub status: SyncStatus,
    pub kdf_summary: Option<SharedString>,
    pub two_factor_prompt: Option<SharedString>,
    pub last_result: Option<SharedString>,
}

impl BitwardenPanel {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>) -> Self {
        Self {
            server_url: cx.new(|cx| {
                InputState::new(window, cx).placeholder("https://vault.bitwarden.com or https://bw.example.org")
            }),
            email: cx.new(|cx| InputState::new(window, cx).placeholder("you@example.com")),
            master_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Master password")
                    .masked(true)
            }),
            two_factor_provider: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("0 = authenticator")
                    .default_value("0")
            }),
            two_factor_token: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("6-digit token (optional)")
                    .masked(true)
            }),
            allow_http_loopback: false,
            status: SyncStatus::Idle,
            kdf_summary: None,
            two_factor_prompt: None,
            last_result: None,
        }
    }
}

/// Opt-in Aropass Cloud Sync tab state.
pub struct CloudPanel {
    pub base_url: Entity<InputState>,
    pub invite_code: Entity<InputState>,
    pub redeem_code: Entity<InputState>,
    pub identity: CloudIdentityState,
    pub status: SyncStatus,
    pub plan_quote: Option<SharedString>,
    pub entitlement: Option<SharedString>,
    pub expiry_notice: Option<SharedString>,
    pub etag: Option<String>,
}

impl CloudPanel {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>) -> Self {
        Self {
            base_url: cx.new(|cx| {
                InputState::new(window, cx).default_value("https://sync.aropass.example")
            }),
            invite_code: cx.new(|cx| InputState::new(window, cx).placeholder("Invitation / referral code (optional)")),
            redeem_code: cx.new(|cx| InputState::new(window, cx).placeholder("Crockford or promo code")),
            identity: CloudIdentityState::Disabled,
            status: SyncStatus::Idle,
            plan_quote: None,
            entitlement: None,
            expiry_notice: None,
            etag: None,
        }
    }
}

/// Three-backend Sync Center: WebDAV, Bitwarden / Vaultwarden, opt-in cloud.
pub struct SyncCenter {
    pub tab: SyncTab,
    pub webdav: WebDavPanel,
    pub bitwarden: BitwardenPanel,
    pub cloud: CloudPanel,
}

impl SyncCenter {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>) -> Self {
        Self {
            tab: SyncTab::default(),
            webdav: WebDavPanel::new(window, cx),
            bitwarden: BitwardenPanel::new(window, cx),
            cloud: CloudPanel::new(window, cx),
        }
    }

    /// True while any backend has work in flight.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.webdav.status.is_busy()
            || self.bitwarden.status.is_busy()
            || self.cloud.status.is_busy()
    }
}

/// Import / export / rotation panel backing the Vault & Tools screen.
pub struct ToolsPanel {
    pub import_json_path: Entity<InputState>,
    pub import_json_text: Entity<InputState>,
    pub import_csv_path: Entity<InputState>,
    pub import_csv_text: Entity<InputState>,
    pub export_path: Entity<InputState>,
    pub import_status: ImportStatus,
    pub export_status: ImportStatus,
    pub current_password: Entity<InputState>,
    pub new_password: Entity<InputState>,
    pub confirm_password: Entity<InputState>,
    pub rotate_status: ImportStatus,
    /// Browser Extension Companion: extension / add-on id.
    pub extension_id: Entity<InputState>,
    /// Browser Extension Companion: native host binary path.
    pub native_host_path: Entity<InputState>,
    /// Which manifest flavour the live preview renders.
    pub manifest_target: BrowserHostTarget,
    /// Copy result banner for the manifest buttons.
    pub manifest_status: ImportStatus,
}

impl ToolsPanel {
    fn new(window: &mut Window, cx: &mut Context<AropassApp>) -> Self {
        Self {
            import_json_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\bitwarden_export.json")
            }),
            import_json_text: cx.new(|cx| {
                InputState::new(window, cx).placeholder("…or paste the unencrypted Bitwarden JSON here")
            }),
            import_csv_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\browser_passwords.csv")
            }),
            import_csv_text: cx.new(|cx| {
                InputState::new(window, cx).placeholder("…or paste Chrome / Edge / Firefox CSV rows here")
            }),
            export_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\aropass_export.json")
            }),
            import_status: ImportStatus::Idle,
            export_status: ImportStatus::Idle,
            current_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Current master password")
                    .masked(true)
            }),
            new_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("New master password")
                    .masked(true)
            }),
            confirm_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Confirm new master password")
                    .masked(true)
            }),
            rotate_status: ImportStatus::Idle,
            extension_id: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("aropass@example.org or a Chromium extension ID")
                    .default_value("aropass@example.org")
            }),
            native_host_path: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("C:\\path\\to\\aropass-native-host.exe")
                    .default_value(crate::logic::default_native_host_path())
            }),
            manifest_target: BrowserHostTarget::default(),
            manifest_status: ImportStatus::Idle,
        }
    }
}

/// Root application view.
pub struct AropassApp {
    pub unlock_path: Entity<InputState>,
    pub unlock_password: Entity<InputState>,
    pub unlock_error: Option<SharedString>,
    pub busy: Option<SharedString>,

    pub session: Option<VaultSession>,
    pub view: View,
    pub query: Entity<InputState>,
    pub selected: Option<String>,
    pub editor: Option<EntryEditor>,
    pub reveal_password: bool,

    pub generator: GeneratorPanel,
    pub import_text: Entity<InputState>,
    pub import_status: ImportStatus,
    pub sync: SyncCenter,
    pub tools: ToolsPanel,

    /// Session hardening: idle auto-lock budget and last user interaction.
    pub auto_lock: AutoLockTimeout,
    pub last_activity_ms: u64,
    /// Session hardening: clipboard auto-clear countdown.
    pub clipboard: ClipboardGuard,

    pub dark: bool,
    /// Material 3 tonal seed behind every surface and accent.
    pub theme_seed: ThemeSeed,
    pub status: Option<SharedString>,
    pub now: u64,

    ticker: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

fn random_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    salt
}

fn random_token() -> String {
    let mut buf = [0u8; 8];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(16);
    for byte in buf {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Monotonic-enough unique entry id (never a UUID, never a device fingerprint).
fn new_entry_id() -> String {
    format!("e-{}-{}", now_ms(), random_token())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Default vault location: the user's home folder, resolved at runtime so no
/// personal path is ever compiled into the binary.
fn default_vault_path() -> String {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| String::from("."));
    format!("{home}\\Aropass\\main.aropass")
}

fn build_otp(issuer: &str, account: &str, raw: &str) -> Result<Option<OtpAccount>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with("otpauth://") {
        return parse_otpauth_uri(trimmed)
            .map(Some)
            .map_err(|err| format!("Invalid otpauth URI: {err}"));
    }
    let secret =
        decode_base32_secret(trimmed).map_err(|err| format!("Invalid Base32 secret: {err}"))?;
    Ok(Some(OtpAccount {
        issuer: issuer.to_owned(),
        account_name: account.to_owned(),
        secret,
        algorithm: OtpAlgorithm::Sha1,
        digits: 6,
        kind: OtpKind::Totp { period: 30 },
    }))
}

impl AropassApp {
    /// Build the root view, wire input subscriptions, and start the 1-second
    /// clock that drives live OTP codes.
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Theme::change(ThemeMode::Dark, None, cx);

        let unlock_path = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to your .aropass file")
                .default_value(default_vault_path())
        });
        let unlock_password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Master password")
                .masked(true)
        });
        let query = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search title, user, URL, folder, issuer")
        });
        let import_text = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("otpauth://… or otpauth-migration://offline?data=… or Microsoft CSV")
        });
        let sync = SyncCenter::new(window, cx);
        let tools = ToolsPanel::new(window, cx);

        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe(&query, |_app, _input, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        }));
        subscriptions.push(
            cx.subscribe(&unlock_password, |app, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    app.unlock_clicked(cx);
                }
            }),
        );

        Self {
            unlock_path,
            unlock_password,
            unlock_error: None,
            busy: None,
            session: None,
            view: View::Passwords,
            query,
            selected: None,
            editor: None,
            reveal_password: false,
            generator: GeneratorPanel::new(),
            import_text,
            import_status: ImportStatus::Idle,
            sync,
            tools,
            auto_lock: AutoLockTimeout::default(),
            last_activity_ms: now_ms(),
            clipboard: ClipboardGuard::new(true),
            dark: true,
            theme_seed: ThemeSeed::default(),
            status: None,
            now: now_secs(),
            ticker: None,
            _subscriptions: subscriptions,
        }
    }

    /// True when a vault is unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    /// Current decrypted snapshot, when unlocked.
    #[must_use]
    pub fn snapshot(&self) -> Option<&VaultSnapshot> {
        self.session.as_ref().map(|s| &s.snapshot)
    }

    /// Start the one-second ticker that refreshes OTP countdowns, clipboard
    /// expiry, and the idle auto-lock budget.
    pub fn start_ticker(&mut self, cx: &mut Context<Self>) {
        if self.ticker.is_some() {
            return;
        }
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(1))
                    .await;
                let updated = this.update_in(cx, |app, window, cx| app.tick(window, cx));
                if updated.is_ok() {
                    continue;
                }
                // The view may not be attached to a window yet; keep the clock
                // alive and stop only once the entity itself is gone.
                let alive = this.update(cx, |app, cx| {
                    app.now = now_secs();
                    cx.notify();
                });
                if alive.is_err() {
                    break;
                }
            }
        });
        self.ticker = Some(task);
    }

    /// One tick of session hardening: refresh the clock, clear a stale
    /// clipboard, then honour the idle auto-lock budget.
    pub fn tick(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.now = now_secs();
        let now = now_ms();

        if let Some(left) = self.clipboard.remaining_secs(now) {
            self.status = Some(format!("Clipboard clears in {left}s.").into());
        }
        if self.clipboard.take_expiry(now) {
            cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
            self.status = Some("Clipboard cleared automatically.".into());
        }

        if self.session.is_some() && should_auto_lock(self.auto_lock, self.last_activity_ms, now) {
            let budget = self.auto_lock.label();
            self.lock(window, cx);
            self.status = Some(format!("Vault auto-locked after {budget} without input.").into());
        }

        cx.notify();
    }

    /// Record a user interaction so the idle auto-lock timer restarts.
    pub fn mark_activity(&mut self) {
        self.last_activity_ms = now_ms();
    }

    /// Current wall-clock milliseconds, used for live countdown rendering.
    #[must_use]
    pub fn now_millis(&self) -> u64 {
        now_ms()
    }

    /// Select a timed (or disabled) idle auto-lock budget.
    pub fn set_auto_lock(&mut self, timeout: AutoLockTimeout, cx: &mut Context<Self>) {
        self.auto_lock = timeout;
        self.mark_activity();
        self.status = Some(format!("Auto-lock: {}", timeout.caption()).into());
        cx.notify();
    }

    /// Turn clipboard auto-clear on or off.
    pub fn set_clipboard_clear(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.clipboard.set_enabled(enabled);
        self.status = Some(
            if enabled {
                format!(
                    "Clipboard auto-clear armed: copied secrets are wiped after {}s.",
                    self.clipboard.clear_after_secs
                )
            } else {
                String::from("Clipboard auto-clear disabled.")
            }
            .into(),
        );
        cx.notify();
    }

    // ---------------------------------------------------------------- unlock

    /// Open an existing encrypted vault, or create a new one when the path does
    /// not exist yet. Key derivation runs off the UI thread.
    pub fn unlock_clicked(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let path_text = self.unlock_path.read(cx).value().trim().to_owned();
        let password = self.unlock_password.read(cx).value().to_string();
        if path_text.is_empty() {
            self.unlock_error = Some("Enter the path to your vault file.".into());
            cx.notify();
            return;
        }
        if password.is_empty() {
            self.unlock_error = Some("Master password is required.".into());
            cx.notify();
            return;
        }
        let path = PathBuf::from(&path_text);
        let exists = path.exists();
        self.unlock_error = None;
        self.busy = Some(
            if exists {
                "Deriving key and unlocking…"
            } else {
                "Creating a new encrypted vault…"
            }
            .into(),
        );
        cx.notify();

        let pw = Zeroizing::new(password);
        let task_pw = pw.clone();
        let task_path = path.clone();
        let handle = cx.background_executor().spawn(async move {
            if exists {
                open_vault_file(&task_path, &task_pw).map(|opened| (opened, false))
            } else {
                let salt = random_salt();
                let snapshot = VaultSnapshot::default();
                create_vault_file(&task_path, &task_pw, &salt, &snapshot)
                    .map(|()| (OpenedVault { snapshot, salt }, true))
            }
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_unlock_result(pw, path, result, cx))
                .ok();
        })
        .detach();
    }

    fn on_unlock_result(
        &mut self,
        password: Zeroizing<String>,
        path: PathBuf,
        result: Result<(OpenedVault, bool), String>,
        cx: &mut Context<Self>,
    ) {
        self.busy = None;
        match result {
            Ok((opened, created)) => {
                self.session = Some(VaultSession::open(
                    Some(path.clone()),
                    password,
                    opened.salt,
                    opened.snapshot,
                ));
                self.selected = None;
                self.editor = None;
                self.view = View::Passwords;
                self.mark_activity();
                self.status = Some(
                    if created {
                        format!("New vault created at {}", path.display())
                    } else {
                        format!("Vault unlocked: {}", path.display())
                    }
                    .into(),
                );
            }
            Err(err) => {
                self.unlock_error = Some(err.into());
            }
        }
        cx.notify();
    }

    /// Load the in-memory sample vault (no file, no KDF, instant preview).
    pub fn open_demo(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.session = Some(VaultSession::open(
            None,
            Zeroizing::new(demo::DEMO_PASSWORD.to_owned()),
            random_salt(),
            demo::demo_snapshot(),
        ));
        self.selected = None;
        self.editor = None;
        self.view = View::Passwords;
        self.unlock_error = None;
        self.mark_activity();
        self.status =
            Some("Demo vault loaded in memory — nothing is written to disk.".into());
        cx.notify();
    }

    /// Lock the vault: drop the decrypted snapshot and the master password.
    pub fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.session = None;
        self.editor = None;
        self.selected = None;
        self.view = View::Passwords;
        self.generator.output = None;
        self.import_status = ImportStatus::Idle;
        self.sync.webdav.status = SyncStatus::Idle;
        self.sync.bitwarden.status = SyncStatus::Idle;
        self.sync.bitwarden.two_factor_prompt = None;
        self.sync.cloud.status = SyncStatus::Idle;
        self.sync.cloud.plan_quote = None;
        self.sync.cloud.entitlement = None;
        self.sync.cloud.expiry_notice = None;
        self.sync.cloud.etag = None;
        // Opt-in cloud identity is session scope: locking drops the UUID and digest.
        self.sync.cloud.identity = CloudIdentityState::Disabled;
        self.tools.import_status = ImportStatus::Idle;
        self.tools.export_status = ImportStatus::Idle;
        self.tools.rotate_status = ImportStatus::Idle;
        self.clipboard.disarm();
        self.status = Some("Vault locked. Decrypted secrets were wiped from memory.".into());
        self.query
            .update(cx, |state, cx| state.set_value("", window, cx));
        cx.notify();
    }

    // ------------------------------------------------------------- navigation

    /// Switch the main workspace destination.
    pub fn navigate(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        self.editor = None;
        self.mark_activity();
        cx.notify();
    }

    // ------------------------------------------------------------- shortcuts

    /// `Ctrl+L`: lock immediately, wiping the snapshot and master password.
    pub fn shortcut_lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.is_some() {
            self.lock(window, cx);
        }
    }

    /// `Ctrl+1`..`Ctrl+5`: jump straight to one of the five sidebar views.
    pub fn shortcut_view(&mut self, index: u8, cx: &mut Context<Self>) {
        if self.session.is_none() {
            return;
        }
        if let Some(view) = view_for_shortcut_index(index) {
            self.navigate(view, cx);
        }
    }

    /// `Ctrl+F`: go to Passwords and focus the live search input.
    pub fn shortcut_focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.is_none() {
            return;
        }
        if self.view != View::Passwords {
            self.navigate(View::Passwords, cx);
        }
        let handle = self.query.read(cx).focus_handle(cx);
        window.focus(&handle, cx);
        self.mark_activity();
        cx.notify();
    }

    /// `Ctrl+N`: go to Passwords and open an empty entry editor.
    pub fn shortcut_new_entry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.is_none() {
            return;
        }
        if self.editor.is_some() {
            self.status =
                Some("Finish or cancel the open entry before starting a new one.".into());
            cx.notify();
            return;
        }
        if self.view != View::Passwords {
            self.navigate(View::Passwords, cx);
        }
        self.start_new_entry(window, cx);
    }

    /// `Escape`: close an open entry editor without saving.
    pub fn shortcut_cancel_edit(&mut self, cx: &mut Context<Self>) {
        if self.session.is_none() || self.view != View::Passwords || self.editor.is_none() {
            return;
        }
        self.cancel_edit(cx);
        self.status = Some("Editing cancelled — no changes saved.".into());
        cx.notify();
    }

    /// Select an entry and jump to the password list.
    pub fn focus_entry(&mut self, entry_id: &str, cx: &mut Context<Self>) {
        self.view = View::Passwords;
        self.editor = None;
        self.selected = Some(entry_id.to_owned());
        self.mark_activity();
        cx.notify();
    }

    /// Apply an explicit theme mode.
    pub fn set_dark(&mut self, dark: bool, cx: &mut Context<Self>) {
        self.dark = dark;
        let mode = if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Theme::change(mode, None, cx);
        cx.notify();
    }

    /// Switch the Material 3 tonal seed used by the whole shell.
    pub fn set_theme_seed(&mut self, seed: ThemeSeed, cx: &mut Context<Self>) {
        if self.theme_seed == seed {
            return;
        }
        self.theme_seed = seed;
        self.mark_activity();
        cx.notify();
    }

    /// Flip the generated-secret visibility of the open detail pane.
    pub fn toggle_reveal_password(&mut self, cx: &mut Context<Self>) {
        self.reveal_password = !self.reveal_password;
        cx.notify();
    }

    // --------------------------------------------------------------- entries

    /// Open an empty editor for a brand new entry.
    pub fn start_new_entry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.editor = Some(EntryEditor::new(window, cx, None));
        self.selected = None;
        cx.notify();
    }

    /// Open the editor prefilled with the selected entry.
    pub fn start_edit_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let entry = self
            .selected
            .as_ref()
            .and_then(|id| self.snapshot().and_then(|s| s.entries.get(id)))
            .cloned();
        if let Some(entry) = entry {
            self.editor = Some(EntryEditor::new(window, cx, Some(&entry)));
            cx.notify();
        }
    }

    /// Discard editor buffers.
    pub fn cancel_edit(&mut self, cx: &mut Context<Self>) {
        self.editor = None;
        cx.notify();
    }

    /// Commit the editor buffers into the snapshot and persist.
    pub fn save_editor(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.editor.as_ref() else {
            return;
        };
        let entry_id = editor.entry_id.clone();
        let title = editor.title.read(cx).value().trim().to_owned();
        let username = editor.username.read(cx).value().trim().to_owned();
        let password = editor.password.read(cx).value().to_string();
        let url = editor.url.read(cx).value().trim().to_owned();
        let notes = editor.notes.read(cx).value().to_string();
        let otp_secret = editor.otp_secret.read(cx).value().to_owned();
        let otp_issuer = editor.otp_issuer.read(cx).value().trim().to_owned();
        let favorite = editor.favorite;

        if title.is_empty() {
            self.status = Some("Entry needs a title.".into());
            cx.notify();
            return;
        }

        let otp = match build_otp(&otp_issuer, &username, &otp_secret) {
            Ok(otp) => otp,
            Err(err) => {
                self.status = Some(err.into());
                cx.notify();
                return;
            }
        };

        let id = entry_id.unwrap_or_else(new_entry_id);
        let entry = VaultEntry {
            id: id.clone(),
            title,
            username,
            password,
            url: if url.is_empty() { None } else { Some(url) },
            notes,
            otp,
            folder: None,
            favorite,
            updated_at_ms: now_ms(),
            deleted_at_ms: None,
        };

        if let Some(session) = self.session.as_mut() {
            session.snapshot.entries.insert(id.clone(), entry);
            session.dirty = true;
        }
        self.selected = Some(id);
        self.editor = None;
        self.status = Some("Entry saved.".into());
        self.persist(cx);
        cx.notify();
    }

    /// Soft-delete the selected entry.
    pub fn delete_selected(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let stamp = now_ms();
        let removed = {
            let Some(session) = self.session.as_mut() else {
                return;
            };
            match session.snapshot.entries.get_mut(&id) {
                Some(entry) => {
                    entry.deleted_at_ms = Some(stamp);
                    entry.updated_at_ms = stamp;
                    session.dirty = true;
                    true
                }
                None => false,
            }
        };
        if removed {
            self.selected = None;
            self.editor = None;
            self.status = Some("Entry deleted (tombstone kept for sync).".into());
            self.persist(cx);
        }
            cx.notify();
    }

    /// Flip the favourite flag of an entry.
    pub fn toggle_favorite(&mut self, entry_id: &str, cx: &mut Context<Self>) {
        if let Some(session) = self.session.as_mut()
            && let Some(entry) = session.snapshot.entries.get_mut(entry_id)
        {
            entry.favorite = !entry.favorite;
            entry.updated_at_ms = now_ms();
            session.dirty = true;
        }
        self.persist(cx);
        cx.notify();
    }

    // ------------------------------------------------------------- clipboard

    /// Copy text to the OS clipboard, arm the auto-clear countdown, and report
    /// it in the status line.
    pub fn copy_text(&mut self, text: &str, label: &str, cx: &mut Context<Self>) {
        if text.is_empty() {
            self.status = Some(format!("Nothing to copy for {label}.").into());
            cx.notify();
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
        self.mark_activity();
        let now = now_ms();
        self.clipboard.arm(now);
        self.status = Some(
            match self.clipboard.remaining_secs(now) {
                Some(left) => format!("{label} copied — clipboard clears in {left}s."),
                None => format!("{label} copied to clipboard."),
            }
            .into(),
        );
        cx.notify();
    }

    /// Active auto-clear control: wipe the clipboard now and drop the countdown.
    pub fn clear_clipboard_now(&mut self, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
        let was_armed = self.clipboard.deadline_ms.is_some();
        self.clipboard.disarm();
        self.status = Some(
            if was_armed {
                "Clipboard cleared on demand; countdown cancelled."
            } else {
                "Clipboard cleared."
            }
            .into(),
        );
        self.mark_activity();
        cx.notify();
    }

    // ------------------------------------------------------------ generation

    /// Regenerate the generator output using the current options.
    pub fn generate(&mut self, cx: &mut Context<Self>) {
        let result = match self.generator.mode {
            GenMode::Password => generate_password(&self.generator.password_options()),
            GenMode::Passphrase => generate_passphrase(&self.generator.passphrase_options()),
        };
        match result {
            Ok(value) => {
                self.generator.output = Some(value.into());
                self.generator.error = None;
            }
            Err(err) => {
                self.generator.output = None;
                self.generator.error = Some(err.to_string().into());
            }
        }
        cx.notify();
    }

    /// Adjust the password length, clamped to the generator's safe range.
    pub fn adjust_length(&mut self, delta: i32, cx: &mut Context<Self>) {
        let next = (self.generator.length as i32 + delta).clamp(5, 128) as usize;
        self.generator.length = next;
        self.generate(cx);
    }

    /// Adjust the passphrase word count.
    pub fn adjust_words(&mut self, delta: i32, cx: &mut Context<Self>) {
        let next = (self.generator.word_count as i32 + delta).clamp(3, 12) as usize;
        self.generator.word_count = next;
        self.generate(cx);
    }

    /// Switch between password and passphrase generation.
    pub fn set_gen_mode(&mut self, mode: GenMode, cx: &mut Context<Self>) {
        self.generator.mode = mode;
        self.generate(cx);
    }

    /// Update one boolean generator option and regenerate immediately.
    pub fn set_gen_flag(&mut self, flag: GenFlag, value: bool, cx: &mut Context<Self>) {
        match flag {
            GenFlag::Uppercase => self.generator.uppercase = value,
            GenFlag::Lowercase => self.generator.lowercase = value,
            GenFlag::Digits => self.generator.digits = value,
            GenFlag::Symbols => self.generator.symbols = value,
            GenFlag::ExcludeAmbiguous => self.generator.exclude_ambiguous = value,
            GenFlag::Capitalize => self.generator.capitalize = value,
            GenFlag::IncludeNumber => self.generator.include_number = value,
        }
        self.generate(cx);
    }

    /// Flip the masked state of the editor's password field.
    pub fn toggle_editor_reveal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        editor.reveal = !editor.reveal;
        let masked = !editor.reveal;
        let password = editor.password.clone();
        password.update(cx, |state, cx| state.set_masked(masked, window, cx));
        cx.notify();
    }

    /// Set the editor's favourite flag.
    pub fn set_editor_favorite(&mut self, favorite: bool, cx: &mut Context<Self>) {
        if let Some(editor) = self.editor.as_mut() {
            editor.favorite = favorite;
        }
        cx.notify();
    }

    /// Push the generated secret into the open editor, or copy it.
    pub fn adopt_generated(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(value) = self.generator.output.clone() else {
            self.status = Some("Generate a secret first.".into());
            cx.notify();
            return;
        };
        if let Some(editor) = self.editor.as_ref() {
            let target = editor.password.clone();
            target.update(cx, |state, cx| state.set_value(value.to_string(), window, cx));
            self.status = Some("Generated secret applied to the entry.".into());
        } else {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
            self.status = Some("Generated secret copied to clipboard.".into());
        }
        cx.notify();
    }

    // --------------------------------------------------------------- import

    /// Parse pasted authenticator material and add it to the vault.
    pub fn import_otp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.import_text.read(cx).value().trim().to_owned();
        if text.is_empty() {
            self.import_status = ImportStatus::Failure("Paste an import payload first.".into());
            cx.notify();
            return;
        }

        let parsed = if text.starts_with("otpauth-migration://") {
            decode_google_migration_uri(&text)
        } else if text.starts_with("otpauth://") {
            parse_otpauth_uri(&text).map(|account| vec![account])
        } else {
            parse_ms_authenticator_csv(&text)
        };

        let accounts = match parsed {
            Ok(accounts) => accounts,
            Err(err) => {
                self.import_status = ImportStatus::Failure(format!("Import failed: {err}").into());
                cx.notify();
                return;
            }
        };
        if accounts.is_empty() {
            self.import_status = ImportStatus::Failure("No authenticators found.".into());
            cx.notify();
            return;
        }

        let count = accounts.len();
        let stamp = now_ms();
        if let Some(session) = self.session.as_mut() {
            for account in accounts {
                let id = new_entry_id();
                let title = if account.issuer.is_empty() {
                    account.account_name.clone()
                } else {
                    account.issuer.clone()
                };
                let entry = VaultEntry {
                    id: id.clone(),
                    title,
                    username: account.account_name.clone(),
                    password: String::new(),
                    url: None,
                    notes: String::from("Imported authenticator"),
                    otp: Some(account),
                    folder: Some(String::from("Authenticator")),
                    favorite: false,
                    updated_at_ms: stamp,
                    deleted_at_ms: None,
                };
                session.snapshot.entries.insert(id, entry);
            }
            session.dirty = true;
        }
        self.import_status =
            ImportStatus::Success(format!("Imported {count} authenticator(s) into the vault.").into());
        self.import_text
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.persist(cx);
        cx.notify();
    }

    // ----------------------------------------------------------------- sync

    /// Switch the Sync Center tab.
    pub fn set_sync_tab(&mut self, tab: SyncTab, cx: &mut Context<Self>) {
        self.sync.tab = tab;
        self.mark_activity();
        cx.notify();
    }

    fn build_dav_client(&self, cx: &App) -> Result<DavClient, String> {
        let url = self.sync.webdav.url.read(cx).value().trim().to_owned();
        if url.is_empty() {
            return Err("Enter the WebDAV server URL.".to_owned());
        }
        let config = DavConfig::new(
            &url,
            self.sync.webdav.app_dir.read(cx).value().trim().to_owned(),
            self.sync.webdav.filename.read(cx).value().trim().to_owned(),
            self.sync.webdav.allow_insecure,
        )
        .map_err(|err| err.to_string())?;
        let creds = DavCredentials {
            username: self.sync.webdav.username.read(cx).value().trim().to_owned(),
            password: Zeroizing::new(self.sync.webdav.password.read(cx).value().to_string()),
        };
        DavClient::new(config, creds).map_err(|err| err.to_string())
    }

    /// Run `OPTIONS /` against the configured server on a dedicated runtime.
    pub fn test_connection(&mut self, cx: &mut Context<Self>) {
        let client = match self.build_dav_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.webdav.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.webdav.status = SyncStatus::Testing;
        self.mark_activity();
        cx.notify();
        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime.block_on(async { client.ping().await }).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                app.sync.webdav.status = match result {
                    Ok(()) => {
                        let stamp = format_unix_utc(now_secs());
                        app.sync.webdav.last_result =
                            Some(format!("OPTIONS / 200 at {stamp}").into());
                        SyncStatus::Success("Connection OK (OPTIONS 200/204).".into())
                    }
                    Err(err) => SyncStatus::Failure(err.into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Run a full E2EE synchronization pass: download, merge, reseal, upload.
    pub fn sync_now(&mut self, cx: &mut Context<Self>) {
        if self.sync_busy() {
            return;
        }
        let client = match self.build_dav_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.webdav.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        let Some(session) = self.session.as_ref() else {
            self.sync.webdav.status = SyncStatus::Failure("Unlock a vault before syncing.".into());
            cx.notify();
            return;
        };
        let snapshot = session.snapshot.clone();
        let password = session.password.clone();
        let salt = session.salt;
        let params = vault_kdf_params();
        self.sync.webdav.status = SyncStatus::Syncing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let key = derive_webdav_key(&password, &salt)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.sync_vault_snapshot(&snapshot, &key, &salt, params).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_sync_result(result, cx)).ok();
        })
        .detach();
    }

    /// True while any Sync Center backend is in flight.
    #[must_use]
    pub fn sync_busy(&self) -> bool {
        self.sync.is_busy()
    }

    fn on_sync_result(
        &mut self,
        result: Result<aropass_sync_webdav::SyncOutcome, String>,
        cx: &mut Context<Self>,
    ) {
        match result {
            Ok(outcome) => {
                let entry_count = outcome.snapshot.entries.len();
                if let Some(session) = self.session.as_mut() {
                    session.snapshot = outcome.snapshot;
                    session.dirty = true;
                }
                let stamp = format_unix_utc(now_secs());
                self.sync.webdav.last_result =
                    Some(format!("{entry_count} items · {stamp}").into());
                self.sync.webdav.status = SyncStatus::Success(
                    if outcome.conflict_retried {
                        format!("Synced {entry_count} items after a 412 retry.")
                    } else {
                        format!("Synced {entry_count} items to the server.")
                    }
                    .into(),
                );
                self.persist(cx);
            }
            Err(err) => {
                self.sync.webdav.status = SyncStatus::Failure(err.into());
            }
        }
        cx.notify();
    }

    /// Allow or forbid plain-HTTP WebDAV endpoints.
    pub fn set_allow_insecure(&mut self, allow: bool, cx: &mut Context<Self>) {
        self.sync.webdav.allow_insecure = allow;
        cx.notify();
    }

    // ---------------------------------------------------- Bitwarden / Vaultwarden

    fn bitwarden_client(&self, cx: &App) -> Result<(BitwardenClient, BitwardenInputs), String> {
        let raw_url = self.sync.bitwarden.server_url.read(cx).value().trim().to_owned();
        if raw_url.is_empty() {
            return Err(String::from(
                "Enter https://vault.bitwarden.com, https://vault.bitwarden.eu, or your Vaultwarden URL.",
            ));
        }
        let endpoints = if self.sync.bitwarden.allow_http_loopback {
            ServerEndpoints::from_base_allow_http_loopback(&raw_url)
        } else {
            ServerEndpoints::from_base(&raw_url)
        }
        .map_err(|err| err.to_string())?;

        let email = self.sync.bitwarden.email.read(cx).value().trim().to_owned();
        if email.is_empty() {
            return Err(String::from("Enter the account e-mail used for Bitwarden."));
        }
        let password = self.sync.bitwarden.master_password.read(cx).value().to_string();
        if password.is_empty() {
            return Err(String::from("Enter the Bitwarden master password."));
        }
        let provider_text = self
            .sync
            .bitwarden
            .two_factor_provider
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let token = self
            .sync
            .bitwarden
            .two_factor_token
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let two_factor = if token.is_empty() {
            None
        } else {
            let provider = provider_text.parse::<u32>().map_err(|_| {
                String::from("Two-factor provider must be a number (0 = authenticator app).")
            })?;
            Some(TwoFactorSubmission {
                provider,
                token,
                remember: false,
            })
        };

        let client = BitwardenClient::new(endpoints).map_err(|err| err.to_string())?;
        Ok((
            client,
            BitwardenInputs {
                email,
                password: Zeroizing::new(password),
                two_factor,
            },
        ))
    }

    /// Allow plaintext HTTP on loopback only, for local Vaultwarden testing.
    pub fn set_bw_allow_loopback(&mut self, allow: bool, cx: &mut Context<Self>) {
        self.sync.bitwarden.allow_http_loopback = allow;
        cx.notify();
    }

    /// Query `/identity/accounts/prelogin` and show the validated KDF parameters.
    pub fn bitwarden_check_kdf(&mut self, cx: &mut Context<Self>) {
        if self.sync.bitwarden.status.is_busy() {
            return;
        }
        let (client, inputs) = match self.bitwarden_client(cx) {
            Ok(bundle) => bundle,
            Err(err) => {
                self.sync.bitwarden.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.bitwarden.status = SyncStatus::Testing;
        self.sync.bitwarden.two_factor_prompt = None;
        self.mark_activity();
        cx.notify();
        let email = inputs.email;

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.prelogin(&email).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(kdf) => {
                        app.sync.bitwarden.kdf_summary = Some(format_kdf_summary(kdf).into());
                        app.sync.bitwarden.status = SyncStatus::Success(
                            "KDF parameters validated against the safety floor.".into(),
                        );
                    }
                    Err(err) => {
                        app.sync.bitwarden.kdf_summary = None;
                        app.sync.bitwarden.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Prelogin → derive → login → unwrap vault key → `GET /api/sync` → merge.
    pub fn bitwarden_sync(&mut self, cx: &mut Context<Self>) {
        if self.sync.bitwarden.status.is_busy() {
            return;
        }
        if self.session.is_none() {
            self.sync.bitwarden.status =
                SyncStatus::Failure("Unlock a vault before syncing Bitwarden.".into());
            cx.notify();
            return;
        }
        let (client, inputs) = match self.bitwarden_client(cx) {
            Ok(bundle) => bundle,
            Err(err) => {
                self.sync.bitwarden.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.bitwarden.status = SyncStatus::Syncing;
        self.sync.bitwarden.two_factor_prompt = None;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime.block_on(async move { run_bitwarden_sync(&client, inputs).await })
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_bitwarden_sync(result, cx)).ok();
        })
        .detach();
    }

    fn on_bitwarden_sync(
        &mut self,
        result: Result<BitwardenSync, String>,
        cx: &mut Context<Self>,
    ) {
        match result {
            Ok(BitwardenSync::NeedsTwoFactor { providers }) => {
                let list = providers
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                self.sync.bitwarden.two_factor_prompt = Some(
                    format!(
                        "This account needs a second factor. Supported provider ids: {list} \
                         (0 = authenticator app, 1 = e-mail, 3 = YubiKey). Fill in the provider \
                         and token, then sync again."
                    )
                    .into(),
                );
                self.sync.bitwarden.status = SyncStatus::Failure(
                    "Two-factor required — no vault data was downloaded.".into(),
                );
            }
            Ok(BitwardenSync::Synced {
                entries,
                folders,
                skipped,
            }) => {
                let count = entries.len();
                if let Some(session) = self.session.as_mut() {
                    session.snapshot = merge_bitwarden_into_snapshot(&session.snapshot, &entries);
                    session.dirty = true;
                }
                let stamp = format_unix_utc(now_secs());
                self.sync.bitwarden.last_result =
                    Some(format!("{count} items · {stamp}").into());
                self.sync.bitwarden.status = SyncStatus::Success(
                    format!(
                        "Merged {count} Bitwarden item(s) from {folders} folder(s); \
                         {skipped} unsupported cipher(s) skipped."
                    )
                    .into(),
                );
                self.persist(cx);
            }
            Err(err) => {
                self.sync.bitwarden.status = SyncStatus::Failure(err.into());
            }
        }
        cx.notify();
    }

    // ---------------------------------------------------------- opt-in cloud

    /// Local signals mixed into the opt-in digest. Only read after explicit opt-in.
    fn opt_in_signals(&self) -> Vec<String> {
        let mut signals = Vec::new();
        match self.session.as_ref().and_then(|session| session.path.as_ref()) {
            Some(path) => signals.push(path.display().to_string()),
            None => signals.push(String::from("demo-vault")),
        }
        let salt = self.session.as_ref().map_or([0_u8; 32], |session| session.salt);
        signals.push(to_hex(&salt));
        signals
    }

    /// Toggle the opt-in switch: ON derives identity + digest, OFF resets to Disabled.
    pub fn set_cloud_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if enabled {
            if !self.sync.cloud.identity.is_enabled() {
                let signals = self.opt_in_signals();
                let refs: Vec<&str> = signals.iter().map(String::as_str).collect();
                self.sync.cloud.identity = opt_in_identity(None, &refs);
            }
            let summary = match &self.sync.cloud.identity {
                CloudIdentityState::Disabled => String::from("disabled"),
                CloudIdentityState::Enabled {
                    account_uuid,
                    opt_in_device_digest_hex,
                } => format!(
                    "Account {account_uuid} · opt-in digest {}",
                    truncate_digest(opt_in_device_digest_hex)
                ),
            };
            self.status = Some(format!("Aropass Cloud Sync enabled — {summary}").into());
        } else {
            self.sync.cloud.identity = CloudIdentityState::Disabled;
            self.sync.cloud.status = SyncStatus::Idle;
            self.sync.cloud.plan_quote = None;
            self.sync.cloud.entitlement = None;
            self.sync.cloud.expiry_notice = None;
            self.sync.cloud.etag = None;
            self.status = Some(
                "Aropass Cloud Sync disabled — UUID and device digest dropped, zero requests sent."
                    .into(),
            );
        }
        self.mark_activity();
        cx.notify();
    }

    fn cloud_client(&self, cx: &App) -> Result<CloudSyncClient, String> {
        let raw = self.sync.cloud.base_url.read(cx).value().trim().to_owned();
        if raw.is_empty() {
            return Err(String::from("Enter the Aropass Cloud base URL."));
        }
        let endpoints = CloudEndpoints::from_base(&raw).map_err(|err| err.to_string())?;
        CloudSyncClient::new(endpoints).map_err(|err| err.to_string())
    }

    /// Fetch a geo-pricing quote. Sends zero PII and works before opting in.
    pub fn cloud_check_pricing(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.cloud.status = SyncStatus::Testing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.fetch_pricing_quote(&PricingQuoteRequest::default()).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(quote) => {
                        let plans = if quote.plans.is_empty() {
                            String::from("no plans published")
                        } else {
                            quote
                                .plans
                                .iter()
                                .map(|plan| {
                                    format!(
                                        "{} {} / {}",
                                        plan.currency, plan.display_price, plan.cycle
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("  ·  ")
                        };
                        app.sync.cloud.plan_quote = Some(
                            format!("{} tier · {plans}", quote.tier).into(),
                        );
                        app.sync.cloud.status = SyncStatus::Success(
                            "Pricing quote received (no identity or device data sent).".into(),
                        );
                    }
                    Err(err) => {
                        app.sync.cloud.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Every authenticated cloud action funnels through this gate.
    fn require_cloud_identity(&mut self, cx: &mut Context<Self>) -> Option<CloudIdentityState> {
        if self.sync.cloud.identity.is_enabled() {
            return Some(self.sync.cloud.identity.clone());
        }
        self.sync.cloud.status =
            SyncStatus::Failure("Enable Aropass Cloud Sync (Opt-In) first.".into());
        cx.notify();
        None
    }

    fn cloud_identity_and_digest(&self) -> Option<(String, String)> {
        match &self.sync.cloud.identity {
            CloudIdentityState::Disabled => None,
            CloudIdentityState::Enabled {
                account_uuid,
                opt_in_device_digest_hex,
            } => Some((account_uuid.clone(), opt_in_device_digest_hex.clone())),
        }
    }

    /// Register the opted-in device (7-day trial / referral bonus) or re-attach.
    pub fn cloud_activate(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let Some(identity) = self.require_cloud_identity(cx) else {
            return;
        };
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        let Some((_, digest)) = self.cloud_identity_and_digest() else {
            return;
        };
        let referral = self.sync.cloud.invite_code.read(cx).value().trim().to_owned();
        let request = ActivateCloudRequest {
            opt_in_device_fp_hex: digest,
            account_uuid: match &identity {
                CloudIdentityState::Disabled => None,
                CloudIdentityState::Enabled { account_uuid, .. } => Some(account_uuid.clone()),
            },
            referral_code: if referral.is_empty() { None } else { Some(referral) },
        };
        self.sync.cloud.status = SyncStatus::Syncing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.activate_opt_in(&request).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(response) => {
                        app.sync.cloud.entitlement = Some(
                            format!(
                                "Trial {days}d (+{bonus}d referral) · expires {} · referral {}",
                                format_unix_utc(response.entitlement_until_unix),
                                response.referral_code,
                                days = response.trial_granted_days,
                                bonus = response.referral_bonus_days
                            )
                            .into(),
                        );
                        app.sync.cloud.expiry_notice = None;
                        app.sync.cloud.status = SyncStatus::Success(
                            if response.already_registered {
                                "Cloud account re-attached to this device.".into()
                            } else {
                                "Cloud account activated with the opt-in trial.".into()
                            },
                        );
                    }
                    Err(err) => {
                        app.sync.cloud.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Refresh the trial / paid entitlement summary.
    pub fn cloud_status(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let Some(identity) = self.require_cloud_identity(cx) else {
            return;
        };
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.cloud.status = SyncStatus::Testing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.fetch_status(&identity).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(status) => {
                        app.sync.cloud.entitlement = Some(
                            format!(
                                "{} · until {} · writes {} · reads {}",
                                if status.entitlement_active { "active" } else { "expired" },
                                format_unix_utc(status.entitlement_until_unix),
                                if status.cloud_write_allowed { "allowed" } else { "paused" },
                                if status.read_and_export_allowed { "open" } else { "blocked" }
                            )
                            .into(),
                        );
                        app.sync.cloud.status = SyncStatus::Success(
                            format!("Referral code {}.", status.referral_code).into(),
                        );
                    }
                    Err(err) => {
                        app.sync.cloud.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Redeem an Afdian / Crockford / promo code for the opted-in account.
    pub fn cloud_redeem(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let Some(identity) = self.require_cloud_identity(cx) else {
            return;
        };
        let code = self.sync.cloud.redeem_code.read(cx).value().trim().to_owned();
        if code.is_empty() {
            self.sync.cloud.status =
                SyncStatus::Failure("Enter a redemption or promo code.".into());
            cx.notify();
            return;
        }
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.cloud.status = SyncStatus::Syncing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.redeem_code(&identity, &code, Some("desktop")).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(redeemed) => {
                        app.sync.cloud.entitlement = Some(
                            format!(
                                "{} · +{} days · paid until {}",
                                redeemed.outcome,
                                redeemed.added_days,
                                format_unix_utc(redeemed.paid_until_unix)
                            )
                            .into(),
                        );
                        app.sync.cloud.status =
                            SyncStatus::Success("Redemption accepted.".into());
                    }
                    Err(err) => {
                        app.sync.cloud.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Pull the remote E2EE envelope, decrypt locally, and LWW-merge into the vault.
    pub fn cloud_pull(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let Some(identity) = self.require_cloud_identity(cx) else {
            return;
        };
        let Some(session) = self.session.as_ref() else {
            self.sync.cloud.status =
                SyncStatus::Failure("Unlock a vault before pulling from the cloud.".into());
            cx.notify();
            return;
        };
        let password = session.password.clone();
        let salt = session.salt;
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.cloud.status = SyncStatus::Syncing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let key = derive_cloud_key(&password, &salt)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime
                .block_on(async { client.pull_snapshot(&identity, &key).await })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(Some(pulled)) => {
                        let remote_count = pulled.snapshot.entries.len();
                        if let Some(session) = app.session.as_mut() {
                            session.snapshot = merge_snapshots(&session.snapshot, &pulled.snapshot);
                            session.dirty = true;
                        }
                        app.sync.cloud.etag = if pulled.etag.is_empty() {
                            None
                        } else {
                            Some(pulled.etag.clone())
                        };
                        app.sync.cloud.status = SyncStatus::Success(
                            format!(
                                "Pulled and merged {remote_count} remote item(s); entitlement {}.",
                                if pulled.entitlement_active { "active" } else { "expired (reads stay open)" }
                            )
                            .into(),
                        );
                        app.persist(cx);
                    }
                    Ok(None) => {
                        app.sync.cloud.status = SyncStatus::Success(
                            "No cloud vault stored for this account yet.".into(),
                        );
                    }
                    Err(err) => {
                        app.sync.cloud.status = SyncStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Seal locally and push with LWW conflict retry.
    pub fn cloud_push(&mut self, cx: &mut Context<Self>) {
        if self.sync.cloud.status.is_busy() {
            return;
        }
        let Some(identity) = self.require_cloud_identity(cx) else {
            return;
        };
        let Some(session) = self.session.as_ref() else {
            self.sync.cloud.status =
                SyncStatus::Failure("Unlock a vault before pushing to the cloud.".into());
            cx.notify();
            return;
        };
        let snapshot = session.snapshot.clone();
        let password = session.password.clone();
        let salt = session.salt;
        let params = vault_kdf_params();
        let expected_etag = self.sync.cloud.etag.clone();
        let client = match self.cloud_client(cx) {
            Ok(client) => client,
            Err(err) => {
                self.sync.cloud.status = SyncStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.sync.cloud.status = SyncStatus::Syncing;
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let key = derive_cloud_key(&password, &salt).map_err(CloudPushFailure::Other)?;
            let seal = CloudSealKey {
                vault_key: &key,
                salt: &salt,
                kdf_params: params,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| CloudPushFailure::Other(err.to_string()))?;
            runtime
                .block_on(async {
                    client
                        .push_snapshot_with_lww(
                            &identity,
                            seal,
                            &snapshot,
                            expected_etag.as_deref(),
                            2,
                        )
                        .await
                })
                .map_err(CloudPushFailure::from)
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(pushed) => {
                        if let Some(session) = app.session.as_mut() {
                            session.snapshot = pushed.merged_snapshot;
                            session.dirty = true;
                        }
                        if !pushed.etag.is_empty() {
                            app.sync.cloud.etag = Some(pushed.etag);
                        }
                        app.sync.cloud.status = SyncStatus::Success(
                            format!(
                                "Pushed version {} ({}).",
                                pushed.version,
                                if pushed.merged_remote {
                                    "merged the remote state first"
                                } else {
                                    "no conflict"
                                }
                            )
                            .into(),
                        );
                        app.sync.cloud.expiry_notice = None;
                        app.persist(cx);
                    }
                    Err(CloudPushFailure::Expired) => {
                        app.sync.cloud.expiry_notice = Some(
                            "Subscription expired: cloud writes are paused, but local unlock, \
                             export, and cloud reads (Pull) stay 100% open. Nothing is deleted."
                                .into(),
                        );
                        app.sync.cloud.status = SyncStatus::Failure(
                            "Cloud write paused — subscription expired. Pull still works.".into(),
                        );
                    }
                    Err(CloudPushFailure::Other(message)) => {
                        app.sync.cloud.status = SyncStatus::Failure(message.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ------------------------------------------------------------ vault & tools

    /// Import an unencrypted Bitwarden JSON export from a file path or inline text.
    pub fn import_bitwarden(&mut self, cx: &mut Context<Self>) {
        if self.session.is_none() {
            self.tools.import_status = ImportStatus::Failure("Unlock a vault first.".into());
            cx.notify();
            return;
        }
        let path = self.tools.import_json_path.read(cx).value().trim().to_owned();
        let inline = self.tools.import_json_text.read(cx).value().to_string();
        let source = match PayloadSource::from_inputs(&path, &inline, "Bitwarden JSON") {
            Ok(source) => source,
            Err(err) => {
                self.tools.import_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.import_status =
            ImportStatus::Working("Reading and parsing the Bitwarden export…".into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read()?;
            import_bitwarden_json(&text, now).map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries);
                        app.tools.import_status = ImportStatus::Success(
                            format!("Imported {count} Bitwarden item(s); encrypted vault saved.")
                                .into(),
                        );
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.import_status =
                            ImportStatus::Failure(format!("Bitwarden import failed: {err}").into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Import a Chrome / Edge / Firefox password CSV from a file path or inline text.
    pub fn import_browser_csv(&mut self, cx: &mut Context<Self>) {
        if self.session.is_none() {
            self.tools.import_status = ImportStatus::Failure("Unlock a vault first.".into());
            cx.notify();
            return;
        }
        let path = self.tools.import_csv_path.read(cx).value().trim().to_owned();
        let inline = self.tools.import_csv_text.read(cx).value().to_string();
        let source = match PayloadSource::from_inputs(&path, &inline, "browser CSV") {
            Ok(source) => source,
            Err(err) => {
                self.tools.import_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.import_status =
            ImportStatus::Working("Reading and parsing the browser CSV…".into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read()?;
            import_browser_csv(&text, now).map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries);
                        app.tools.import_status = ImportStatus::Success(
                            format!("Imported {count} browser login(s); encrypted vault saved.")
                                .into(),
                        );
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.import_status =
                            ImportStatus::Failure(format!("CSV import failed: {err}").into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// LWW-merge freshly imported entries into the live session.
    fn merge_imported(&mut self, entries: Vec<VaultEntry>) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if entries.is_empty() {
            return;
        }
        let mut incoming = VaultSnapshot {
            schema_version: session.snapshot.schema_version,
            entries: std::collections::BTreeMap::new(),
        };
        for entry in entries {
            incoming.entries.insert(entry.id.clone(), entry);
        }
        session.snapshot = merge_snapshots(&session.snapshot, &incoming);
        session.dirty = true;
    }

    /// Export every active entry into standard Bitwarden JSON at the chosen path.
    pub fn export_bitwarden(&mut self, cx: &mut Context<Self>) {
        let Some(session) = self.session.as_ref() else {
            self.tools.export_status = ImportStatus::Failure("Unlock a vault first.".into());
            cx.notify();
            return;
        };
        let destination = self.tools.export_path.read(cx).value().trim().to_owned();
        if destination.is_empty() {
            self.tools.export_status =
                ImportStatus::Failure("Enter a destination .json path.".into());
            cx.notify();
            return;
        }
        let snapshot = session.snapshot.clone();
        let active = session.active_entry_count();
        self.tools.export_status = ImportStatus::Working("Sealing the portable export…".into());
        self.mark_activity();
        cx.notify();
        let target = destination.clone();

        let handle = cx.background_executor().spawn(async move {
            let json = export_bitwarden_json(&snapshot).map_err(|err| err.to_string())?;
            atomic_write_bytes(&PathBuf::from(&target), json.as_bytes())
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                app.tools.export_status = match result {
                    Ok(()) => ImportStatus::Success(
                        format!("Exported {active} active item(s) to {destination}.").into(),
                    ),
                    Err(err) => ImportStatus::Failure(format!("Export failed: {err}").into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Switch the live Native Messaging manifest preview flavour.
    pub fn set_manifest_target(&mut self, target: BrowserHostTarget, cx: &mut Context<Self>) {
        self.tools.manifest_target = target;
        self.tools.manifest_status = ImportStatus::Idle;
        cx.notify();
    }

    /// Generate and copy the Chrome / Edge or Firefox host manifest.
    pub fn copy_native_host_manifest(&mut self, target: BrowserHostTarget, cx: &mut Context<Self>) {
        let extension_id = self.tools.extension_id.read(cx).value().to_string();
        let host_path = self.tools.native_host_path.read(cx).value().to_string();
        match native_host_manifest_preview(target, &host_path, &extension_id) {
            Ok(manifest) => {
                cx.write_to_clipboard(ClipboardItem::new_string(manifest));
                self.tools.manifest_target = target;
                self.tools.manifest_status = ImportStatus::Success(
                    format!("{} host manifest copied to the clipboard.", target.label()).into(),
                );
            }
            Err(err) => {
                self.tools.manifest_status = ImportStatus::Failure(err.into());
            }
        }
        self.mark_activity();
        cx.notify();
    }

    /// Re-key the vault file to a new master password with a rotated salt and
    /// an encrypted pre-rekey backup.
    pub fn rotate_master_password(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let current = self.tools.current_password.read(cx).value().to_string();
        let new = self.tools.new_password.read(cx).value().to_string();
        let confirm = self.tools.confirm_password.read(cx).value().to_string();

        if current.is_empty() || new.is_empty() {
            self.tools.rotate_status =
                ImportStatus::Failure("Fill in the current and new master password.".into());
            cx.notify();
            return;
        }
        if new != confirm {
            self.tools.rotate_status =
                ImportStatus::Failure("New passwords do not match.".into());
            cx.notify();
            return;
        }
        if new.len() < 8 {
            self.tools.rotate_status =
                ImportStatus::Failure("Use at least 8 characters for the new password.".into());
            cx.notify();
            return;
        }
        let Some(path) = self.session.as_ref().and_then(|session| session.path.clone()) else {
            self.tools.rotate_status = ImportStatus::Failure(
                "This vault has no file on disk (demo vault) — nothing to re-key.".into(),
            );
            cx.notify();
            return;
        };

        let params = vault_kdf_params();
        let backup_dir = path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
            .join("backups");
        self.tools.rotate_status =
            ImportStatus::Working("Re-keying the vault with Argon2id…".into());
        self.mark_activity();
        cx.notify();

        let new_for_task = new.clone();
        let handle = cx.background_executor().spawn(async move {
            rekey_vault_file_with_backup(
                &path,
                &backup_dir,
                current.as_bytes(),
                new_for_task.as_bytes(),
                params,
                3,
            )
            .map_err(|err| err.to_string())?;
            let salt = read_vault_salt(&path)?;
            Ok::<(PathBuf, [u8; 32]), String>((backup_dir, salt))
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update_in(cx, |app, window, cx| {
                match result {
                    Ok((backup_dir, salt)) => {
                        if let Some(session) = app.session.as_mut() {
                            session.password = Zeroizing::new(new);
                            session.salt = salt;
                            session.dirty = false;
                        }
                        app.tools.rotate_status = ImportStatus::Success(
                            format!(
                                "Master password rotated with a fresh salt; backup kept in {}.",
                                backup_dir.display()
                            )
                            .into(),
                        );
                        app.status = Some(
                            "Master password rotated. Re-derive WebDAV and cloud keys on next use."
                                .into(),
                        );
                        for input in [
                            &app.tools.current_password,
                            &app.tools.new_password,
                            &app.tools.confirm_password,
                        ] {
                            let entity = input.clone();
                            entity.update(cx, |state, cx| state.set_value("", window, cx));
                        }
                    }
                    Err(err) => {
                        app.tools.rotate_status =
                            ImportStatus::Failure(format!("Rotation failed: {err}").into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ------------------------------------------------------------ persistence

    /// Seal the current snapshot and atomically replace the vault file in the
    /// background. Demo sessions are never written to disk.
    pub fn persist(&mut self, cx: &mut Context<Self>) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        let Some(path) = session.path.clone() else {
            return;
        };
        let snapshot = session.snapshot.clone();
        let password = session.password.clone();
        let salt = session.salt;
        let params = vault_kdf_params();
        let handle = cx.background_executor().spawn(async move {
            persist_vault(&path, &password, &salt, &snapshot, params)
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                if let Err(err) = result {
                    app.status = Some(format!("Could not save vault: {err}").into());
                    cx.notify();
                } else if let Some(session) = app.session.as_mut() {
                    session.dirty = false;
                }
            })
            .ok();
        })
        .detach();
    }
}

/// Where an import payload comes from: a file on disk or pasted text.
enum PayloadSource {
    File(PathBuf),
    Inline(String),
}

impl PayloadSource {
    /// Prefer the file path when both are filled in, otherwise use inline text.
    fn from_inputs(path: &str, inline: &str, what: &str) -> Result<Self, String> {
        let path = path.trim();
        if path.is_empty() {
            let inline = inline.trim();
            if inline.is_empty() {
                return Err(format!(
                    "Enter a {what} file path or paste the {what} contents."
                ));
            }
            return Ok(Self::Inline(inline.to_owned()));
        }
        Ok(Self::File(PathBuf::from(path)))
    }

    fn read(&self) -> Result<String, String> {
        match self {
            Self::Inline(text) => Ok(text.clone()),
            Self::File(path) => fs::read_to_string(path)
                .map_err(|err| format!("Could not read {}: {err}", path.display())),
        }
    }
}

/// Secrets gathered from the Bitwarden tab for one background login attempt.
struct BitwardenInputs {
    email: String,
    password: Zeroizing<String>,
    two_factor: Option<TwoFactorSubmission>,
}

/// Result of a Bitwarden sync pass, including the 2FA handshake.
enum BitwardenSync {
    NeedsTwoFactor { providers: Vec<u32> },
    Synced {
        entries: Vec<VaultEntry>,
        folders: usize,
        skipped: usize,
    },
}

/// Cloud write failure split so the UI can honour the no-lock-in guarantee.
enum CloudPushFailure {
    Expired,
    Other(String),
}

impl From<CloudSyncError> for CloudPushFailure {
    fn from(err: CloudSyncError) -> Self {
        match err {
            CloudSyncError::SubscriptionExpired => Self::Expired,
            other => Self::Other(other.to_string()),
        }
    }
}

/// prelogin → derive → stretch → login → unwrap vault key → `GET /api/sync`.
async fn run_bitwarden_sync(
    client: &BitwardenClient,
    inputs: BitwardenInputs,
) -> Result<BitwardenSync, String> {
    let kdf = client
        .prelogin(&inputs.email)
        .await
        .map_err(|err| err.to_string())?;
    let master = derive_master_key(inputs.password.as_bytes(), &inputs.email, kdf)
        .map_err(|err| err.to_string())?;
    let stretched = stretch_master_key(&master).map_err(|err| err.to_string())?;
    let master_password_hash = derive_master_password_hash(&master, inputs.password.as_bytes());

    let request = LoginRequest {
        email: inputs.email.clone(),
        master_password_hash,
        device_identifier: format!("aropass-desktop-{}", random_token()),
        device_name: String::from("Aropass Desktop"),
        two_factor: inputs.two_factor.clone(),
    };

    let outcome = client
        .login_password(&request)
        .await
        .map_err(|err| err.to_string())?;
    let session = match outcome {
        AuthOutcome::TwoFactorRequired { providers } => {
            return Ok(BitwardenSync::NeedsTwoFactor { providers });
        }
        AuthOutcome::Authenticated(session) => session,
    };

    let protected_key = session.protected_symmetric_key.clone().ok_or_else(|| {
        String::from(
            "This account returned no protected symmetric key, so the vault cannot be decrypted.",
        )
    })?;
    let vault_key =
        unwrap_protected_symmetric_key(&stretched, &protected_key).map_err(|err| err.to_string())?;
    let synced = client
        .sync_vault(&session.access_token, &vault_key)
        .await
        .map_err(|err| err.to_string())?;

    Ok(BitwardenSync::Synced {
        entries: synced.entries,
        folders: synced.folders.len(),
        skipped: synced.skipped_cipher_count,
    })
}
