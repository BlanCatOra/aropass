//! Application state, vault lifecycle, and background job orchestration for
//! the Windows desktop client.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aropass_core::{
    CloudIdentityState, PasskeyCredential, VaultAttachment, VaultEntry, VaultSnapshot,
    export_bitwarden_json, export_keepass_xml, import_1password_1pux, import_1password_csv,
    import_bitwarden_json, import_browser_csv, import_keepass_kdbx, import_keepass_xml,
    merge_snapshots,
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
    PassphraseOptions, PasswordGenOptions, analyze_watchtower, generate_passphrase,
    generate_password,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use gpui_kit::component::Theme;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::theme::ThemeMode;
use gpui_kit::*;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::demo;
use crate::i18n::{
    LanguagePreference, Locale, SharkMode, SharkStyle, load_language_preference,
    load_shark_preferences, save_language_preference, save_shark_preferences,
};
use crate::logic::{
    AutoLockTimeout, BrowserHostTarget, ClipboardGuard, SyncTab, ThemeSeed, format_unix_utc,
    guess_mime_type, native_host_manifest_preview, opt_in_identity, resolve_attachment_export_path,
    should_auto_lock, to_hex, truncate_digest, view_for_shortcut_index,
};
use crate::session::{
    OpenedVault, VaultSession, create_vault_file, derive_cloud_key, derive_webdav_key,
    open_vault_file, persist_vault, read_vault_salt, vault_kdf_params,
};
use crate::tray::{
    DesktopPrefs, TrayController, TrayEvent, load_desktop_prefs, save_desktop_prefs,
};
use crate::ui::shark::{SharkConfig, SharkOcean};
use crate::windows_hello::{HelloAvailability, has_hello_enrollment};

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
        KeyBinding::new("ctrl-k", FocusSearchShortcut, None),
        // Ctrl+F stays as a familiar browser-style alias for the same action.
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
pub struct GeneratorPanel {
    pub mode: GenMode,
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
/// First-class starting templates for the things Aropass stores beyond logins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryTemplate {
    Login,
    SshKey,
    BankCard,
    Identity,
    Personal,
    SecureNote,
}

impl EntryTemplate {
    pub const ALL: [Self; 6] = [
        Self::Login,
        Self::SshKey,
        Self::BankCard,
        Self::Identity,
        Self::Personal,
        Self::SecureNote,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Login => "template-login",
            Self::SshKey => "template-ssh",
            Self::BankCard => "template-bank-card",
            Self::Identity => "template-id",
            Self::Personal => "template-personal",
            Self::SecureNote => "template-note",
        }
    }

    /// Stable, language-independent folder token persisted in the vault.
    /// The English label doubles as the canonical value, so vaults created in
    /// English and vaults created in any other locale share one folder.
    #[must_use]
    pub const fn canonical_folder(self) -> &'static str {
        self.label(Locale::En)
    }

    /// Localized category label shown in the UI and filled into the editor.
    /// It is normalized back to [`Self::canonical_folder`] on save.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        match (self, locale) {
            (Self::Login, Locale::ZhCn) => "登录",
            (Self::Login, Locale::Ja) => "ログイン",
            (Self::Login, Locale::Ko) => "로그인",
            (Self::Login, Locale::Es) => "Inicio de sesión",
            (Self::Login, Locale::Fr) => "Connexion",
            (Self::Login, _) => "Login",
            (Self::SshKey, Locale::ZhCn) => "SSH 密钥",
            (Self::SshKey, Locale::Ja) => "SSH 鍵",
            (Self::SshKey, Locale::Ko) => "SSH 키",
            (Self::SshKey, Locale::Es) => "Clave SSH",
            (Self::SshKey, Locale::Fr) => "Clé SSH",
            (Self::SshKey, _) => "SSH key",
            (Self::BankCard, Locale::ZhCn) => "银行卡",
            (Self::BankCard, Locale::Ja) => "銀行カード",
            (Self::BankCard, Locale::Ko) => "은행 카드",
            (Self::BankCard, Locale::Es) => "Tarjeta bancaria",
            (Self::BankCard, Locale::Fr) => "Carte bancaire",
            (Self::BankCard, _) => "Bank card",
            (Self::Identity, Locale::ZhCn) => "证件",
            (Self::Identity, Locale::Ja) => "身分証明書",
            (Self::Identity, Locale::Ko) => "신분증",
            (Self::Identity, Locale::Es) => "Documento de identidad",
            (Self::Identity, Locale::Fr) => "Pièce d'identité",
            (Self::Identity, _) => "ID document",
            (Self::Personal, Locale::ZhCn) => "个人信息",
            (Self::Personal, Locale::Ja) => "個人情報",
            (Self::Personal, Locale::Ko) => "개인정보",
            (Self::Personal, Locale::Es) => "Datos personales",
            (Self::Personal, Locale::Fr) => "Informations personnelles",
            (Self::Personal, _) => "Personal info",
            (Self::SecureNote, Locale::ZhCn) => "安全笔记",
            (Self::SecureNote, Locale::Ja) => "セキュアメモ",
            (Self::SecureNote, Locale::Ko) => "보안 메모",
            (Self::SecureNote, Locale::Es) => "Nota segura",
            (Self::SecureNote, Locale::Fr) => "Note sécurisée",
            (Self::SecureNote, _) => "Secure note",
        }
    }

    /// Compact field hint written only when the notes field is empty.
    #[must_use]
    pub const fn notes(self, locale: Locale) -> &'static str {
        match (self, locale) {
            (Self::Login, Locale::ZhCn) => "账号 · 邮箱 · 恢复方式",
            (Self::Login, Locale::Ja) => "アカウント · メール · 復旧方法",
            (Self::Login, Locale::Ko) => "계정 · 이메일 · 복구 방법",
            (Self::Login, Locale::Es) => "Cuenta · Correo · Método de recuperación",
            (Self::Login, Locale::Fr) => "Compte · E-mail · Méthode de récupération",
            (Self::Login, _) => "Account · Email · Recovery method",
            (Self::SshKey, Locale::ZhCn) => "主机 · 端口 22 · 用户名 · 公钥 · 私钥口令（如启用）",
            (Self::SshKey, Locale::Ja) => {
                "ホスト · ポート 22 · ユーザー · 公開鍵 · パスフレーズ（任意）"
            }
            (Self::SshKey, Locale::Ko) => {
                "호스트 · 포트 22 · 사용자 · 공개 키 · 암호구 (있는 경우)"
            }
            (Self::SshKey, Locale::Es) => {
                "Host · Puerto 22 · Usuario · Clave pública · Frase de contraseña (si existe)"
            }
            (Self::SshKey, Locale::Fr) => {
                "Hôte · Port 22 · Utilisateur · Clé publique · Phrase secrète (si définie)"
            }
            (Self::SshKey, _) => "Host · Port 22 · User · Public key · Passphrase (if any)",
            (Self::BankCard, Locale::ZhCn) => "持卡人 · 卡号 · 有效期 · 安全码提示（不存明文）",
            (Self::BankCard, Locale::Ja) => {
                "名義人 · カード番号 · 有効期限 · セキュリティコードのヒント（平文は保存しない）"
            }
            (Self::BankCard, Locale::Ko) => {
                "카드 소유자 · 카드 번호 · 유효기간 · 보안 코드 힌트 (평문 저장 안 함)"
            }
            (Self::BankCard, Locale::Es) => {
                "Titular · Número de tarjeta · Caducidad · Pista del código de seguridad (sin texto plano)"
            }
            (Self::BankCard, Locale::Fr) => {
                "Titulaire · Numéro de carte · Expiration · Indice du code de sécurité (pas en clair)"
            }
            (Self::BankCard, _) => {
                "Cardholder · Card number · Expiry · Security code hint (not plaintext)"
            }
            (Self::Identity, Locale::ZhCn) => "证件类型 · 姓名 · 证件号码 · 有效期至",
            (Self::Identity, Locale::Ja) => "書類の種類 · 氏名 · 番号 · 有効期限",
            (Self::Identity, Locale::Ko) => "신분증 종류 · 이름 · 번호 · 유효기간",
            (Self::Identity, Locale::Es) => "Tipo de documento · Nombre · Número · Válido hasta",
            (Self::Identity, Locale::Fr) => "Type de document · Nom · Numéro · Valable jusqu'au",
            (Self::Identity, _) => "Document type · Name · Number · Valid until",
            (Self::Personal, Locale::ZhCn) => "常用地址 · 联系方式 · 紧急联系人",
            (Self::Personal, Locale::Ja) => "住所 · 連絡先 · 緊急連絡先",
            (Self::Personal, Locale::Ko) => "주소 · 연락처 · 비상 연락처",
            (Self::Personal, Locale::Es) => "Dirección · Contacto · Contacto de emergencia",
            (Self::Personal, Locale::Fr) => "Adresse · Contact · Contact d'urgence",
            (Self::Personal, _) => "Address · Contact · Emergency contact",
            (Self::SecureNote, Locale::ZhCn) => "标题 · 内容",
            (Self::SecureNote, Locale::Ja) => "タイトル · 内容",
            (Self::SecureNote, Locale::Ko) => "제목 · 내용",
            (Self::SecureNote, Locale::Es) => "Título · Contenido",
            (Self::SecureNote, Locale::Fr) => "Titre · Contenu",
            (Self::SecureNote, _) => "Title · Content",
        }
    }
}

/// Resolve a stored folder name — canonical token or any legacy localized
/// template label from an earlier build — to its template category.
#[must_use]
pub fn template_for_folder(folder: &str) -> Option<EntryTemplate> {
    let trimmed = folder.trim();
    if trimmed.is_empty() {
        return None;
    }
    EntryTemplate::ALL.into_iter().find(|template| {
        Locale::ALL
            .into_iter()
            .any(|locale| template.label(locale).eq_ignore_ascii_case(trimmed))
    })
}

/// Canonical folder token for storage. Known template categories (including
/// legacy localized names) collapse to one language-independent value; custom
/// user folders are only trimmed.
#[must_use]
pub fn normalize_folder_storage(folder: &str) -> String {
    match template_for_folder(folder) {
        Some(template) => template.canonical_folder().to_owned(),
        None => folder.trim().to_owned(),
    }
}

/// Render a stored folder in the active UI language. Known categories and
/// their legacy aliases follow the locale; custom folders pass through.
#[must_use]
pub fn display_folder_name(folder: &str, locale: Locale) -> String {
    match template_for_folder(folder) {
        Some(template) => template.label(locale).to_owned(),
        None => folder.trim().to_owned(),
    }
}

/// What a template click should write into the two fields it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePlan {
    /// New folder text to write, or `None` when user content must be kept.
    pub folder: Option<String>,
    /// New notes text to write, or `None` when user content must be kept.
    pub notes: Option<String>,
    /// True when at least one non-empty field holds user text and was kept.
    pub kept_user_text: bool,
}

/// Decide how a template click updates the editor without clobbering user
/// text: empty fields are filled, and values left untouched from the previous
/// template click are replaced when another template is chosen.
#[must_use]
pub fn plan_template_apply(
    template: EntryTemplate,
    locale: Locale,
    current_folder: &str,
    current_notes: &str,
    auto_filled_folder: Option<&str>,
    auto_filled_notes: Option<&str>,
) -> TemplatePlan {
    let writable = |current: &str, auto_filled: Option<&str>| {
        let trimmed = current.trim();
        trimmed.is_empty()
            || auto_filled.is_some_and(|auto| !auto.trim().is_empty() && trimmed == auto.trim())
    };
    let folder_writable = writable(current_folder, auto_filled_folder);
    let notes_writable = writable(current_notes, auto_filled_notes);
    TemplatePlan {
        folder: folder_writable.then(|| template.label(locale).to_owned()),
        notes: notes_writable.then(|| template.notes(locale).to_owned()),
        kept_user_text: !folder_writable || !notes_writable,
    }
}

pub struct EntryEditor {
    pub entry_id: Option<String>,
    pub title: Entity<InputState>,
    pub username: Entity<InputState>,
    pub password: Entity<InputState>,
    pub url: Entity<InputState>,
    pub folder: Entity<InputState>,
    pub notes: Entity<InputState>,
    pub otp_secret: Entity<InputState>,
    pub otp_issuer: Entity<InputState>,
    pub favorite: bool,
    pub reveal: bool,
    /// Folder text last written by a template click; `None` once the user has
    /// typed over it or before any template was applied.
    auto_filled_folder: Option<String>,
    /// Notes text last written by a template click.
    auto_filled_notes: Option<String>,
    /// Keeps the strength badge live while the password field is edited.
    _password_subscription: Subscription,
}

fn rebuild_input(
    current: &Entity<InputState>,
    placeholder: Option<&'static str>,
    masked: bool,
    window: &mut Window,
    cx: &mut Context<AropassApp>,
) -> Entity<InputState> {
    let value = current.read(cx).value().to_string();
    cx.new(|cx| {
        let mut state = InputState::new(window, cx).default_value(value);
        if let Some(ph) = placeholder {
            state = state.placeholder(ph);
        }
        if masked {
            state = state.masked(true);
        }
        state
    })
}

impl EntryEditor {
    fn new(
        window: &mut Window,
        cx: &mut Context<AropassApp>,
        locale: Locale,
        entry: Option<&VaultEntry>,
    ) -> Self {
        let s = locale.s();
        let title = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_service_name)
                .default_value(entry.map(|e| e.title.clone()).unwrap_or_default())
        });
        let username = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_account_email)
                .default_value(entry.map(|e| e.username.clone()).unwrap_or_default())
        });
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_password)
                .masked(true)
                .default_value(entry.map(|e| e.password.clone()).unwrap_or_default())
        });
        let password_subscription =
            cx.subscribe(&password, |_app, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            });
        let url = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://example.com")
                .default_value(entry.and_then(|e| e.url.clone()).unwrap_or_default())
        });
        let folder = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_folder)
                .default_value(
                    entry
                        .and_then(|e| e.folder.as_deref())
                        .map_or_else(String::new, |folder| display_folder_name(folder, locale)),
                )
        });
        let notes = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_notes)
                .default_value(entry.map(|e| e.notes.clone()).unwrap_or_default())
        });
        let otp_secret = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_otp_secret)
                .default_value(
                    entry
                        .and_then(|e| e.otp.as_ref())
                        .map(|o| o.secret_base32())
                        .unwrap_or_default(),
                )
        });
        let otp_issuer = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_otp_issuer)
                .default_value(
                    entry
                        .and_then(|e| e.otp.as_ref())
                        .map(|o| o.issuer.clone())
                        .unwrap_or_default(),
                )
        });

        Self {
            entry_id: entry.map(|e| e.id.clone()),
            title,
            username,
            password,
            url,
            folder,
            notes,
            otp_secret,
            otp_issuer,
            favorite: entry.is_some_and(|e| e.favorite),
            reveal: false,
            auto_filled_folder: None,
            auto_filled_notes: None,
            _password_subscription: password_subscription,
        }
    }

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        let s = locale.s();
        self.title = rebuild_input(&self.title, Some(s.ph_service_name), false, window, cx);
        self.username = rebuild_input(&self.username, Some(s.ph_account_email), false, window, cx);
        self.password = rebuild_input(
            &self.password,
            Some(s.ph_password),
            !self.reveal,
            window,
            cx,
        );
        self.url = rebuild_input(&self.url, Some("https://example.com"), false, window, cx);
        self.folder = rebuild_input(&self.folder, Some(s.ph_folder), false, window, cx);
        self.notes = rebuild_input(&self.notes, Some(s.ph_notes), false, window, cx);
        self.otp_secret = rebuild_input(&self.otp_secret, Some(s.ph_otp_secret), false, window, cx);
        self.otp_issuer = rebuild_input(&self.otp_issuer, Some(s.ph_otp_issuer), false, window, cx);
        self._password_subscription =
            cx.subscribe(&self.password, |_app, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            });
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
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, locale: Locale) -> Self {
        let s = locale.s();
        Self {
            url: cx.new(|cx| {
                InputState::new(window, cx).placeholder("https://dav.example.com/remote.php/dav")
            }),
            username: cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_webdav_user)),
            password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_webdav_pass)
                    .masked(true)
            }),
            app_dir: cx.new(|cx| InputState::new(window, cx).default_value("Aropass")),
            filename: cx.new(|cx| InputState::new(window, cx).default_value("vault.aropass")),
            allow_insecure: false,
            status: SyncStatus::Idle,
            last_result: None,
        }
    }

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        let s = locale.s();
        self.username = rebuild_input(&self.username, Some(s.ph_webdav_user), false, window, cx);
        self.password = rebuild_input(&self.password, Some(s.ph_webdav_pass), true, window, cx);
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
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, locale: Locale) -> Self {
        let s = locale.s();
        Self {
            server_url: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("https://vault.bitwarden.com or https://bw.example.org")
            }),
            email: cx.new(|cx| InputState::new(window, cx).placeholder("you@example.com")),
            master_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_master_password)
                    .masked(true)
            }),
            two_factor_provider: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_bw_2fa_provider)
                    .default_value("0")
            }),
            two_factor_token: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_bw_2fa_token)
                    .masked(true)
            }),
            allow_http_loopback: false,
            status: SyncStatus::Idle,
            kdf_summary: None,
            two_factor_prompt: None,
            last_result: None,
        }
    }

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        let s = locale.s();
        self.master_password = rebuild_input(
            &self.master_password,
            Some(s.ph_master_password),
            true,
            window,
            cx,
        );
        self.two_factor_provider = rebuild_input(
            &self.two_factor_provider,
            Some(s.ph_bw_2fa_provider),
            false,
            window,
            cx,
        );
        self.two_factor_token = rebuild_input(
            &self.two_factor_token,
            Some(s.ph_bw_2fa_token),
            true,
            window,
            cx,
        );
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
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, locale: Locale) -> Self {
        let s = locale.s();
        Self {
            base_url: cx.new(|cx| {
                InputState::new(window, cx).default_value("https://sync.aropass.example")
            }),
            invite_code: cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_cloud_invite)),
            redeem_code: cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_cloud_redeem)),
            identity: CloudIdentityState::Disabled,
            status: SyncStatus::Idle,
            plan_quote: None,
            entitlement: None,
            expiry_notice: None,
            etag: None,
        }
    }

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        let s = locale.s();
        self.invite_code = rebuild_input(
            &self.invite_code,
            Some(s.ph_cloud_invite),
            false,
            window,
            cx,
        );
        self.redeem_code = rebuild_input(
            &self.redeem_code,
            Some(s.ph_cloud_redeem),
            false,
            window,
            cx,
        );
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
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, locale: Locale) -> Self {
        Self {
            tab: SyncTab::default(),
            webdav: WebDavPanel::new(window, cx, locale),
            bitwarden: BitwardenPanel::new(window, cx, locale),
            cloud: CloudPanel::new(window, cx, locale),
        }
    }

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        self.webdav.rebind_locale(locale, window, cx);
        self.bitwarden.rebind_locale(locale, window, cx);
        self.cloud.rebind_locale(locale, window, cx);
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
    /// KeePass XML import: file path or pasted document.
    pub import_keepass_xml_path: Entity<InputState>,
    pub import_keepass_xml_text: Entity<InputState>,
    /// KeePass KDBX (`.kdbx`) binary import.
    pub import_kdbx_path: Entity<InputState>,
    pub import_kdbx_password: Entity<InputState>,
    /// 1Password `.1pux` archive and CSV export import.
    pub import_1pux_path: Entity<InputState>,
    pub import_1p_csv_path: Entity<InputState>,
    pub import_1p_csv_text: Entity<InputState>,
    pub export_path: Entity<InputState>,
    pub import_status: ImportStatus,
    pub export_status: ImportStatus,
    /// Status banners for the KeePass (XML + KDBX) and 1Password sections.
    pub keepass_status: ImportStatus,
    pub onepassword_status: ImportStatus,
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
    fn new(window: &mut Window, cx: &mut Context<AropassApp>, locale: Locale) -> Self {
        let s = locale.s();
        Self {
            import_json_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\bitwarden_export.json")
            }),
            import_json_text: cx
                .new(|cx| InputState::new(window, cx).placeholder(s.ph_bw_json_inline)),
            import_csv_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\browser_passwords.csv")
            }),
            import_csv_text: cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_csv_inline)),
            import_keepass_xml_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\keepass_export.xml")
            }),
            import_keepass_xml_text: cx
                .new(|cx| InputState::new(window, cx).placeholder(s.ph_keepass_xml_inline)),
            import_kdbx_path: cx
                .new(|cx| InputState::new(window, cx).placeholder("C:\\path\\to\\database.kdbx")),
            import_kdbx_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_kdbx_password)
                    .masked(true)
            }),
            import_1pux_path: cx
                .new(|cx| InputState::new(window, cx).placeholder("C:\\path\\to\\1password.1pux")),
            import_1p_csv_path: cx
                .new(|cx| InputState::new(window, cx).placeholder("C:\\path\\to\\1password.csv")),
            import_1p_csv_text: cx
                .new(|cx| InputState::new(window, cx).placeholder(s.ph_1p_csv_inline)),
            export_path: cx.new(|cx| {
                InputState::new(window, cx).placeholder("C:\\path\\to\\aropass_export.json")
            }),
            import_status: ImportStatus::Idle,
            export_status: ImportStatus::Idle,
            keepass_status: ImportStatus::Idle,
            onepassword_status: ImportStatus::Idle,
            current_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_current_pw)
                    .masked(true)
            }),
            new_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_new_pw)
                    .masked(true)
            }),
            confirm_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_confirm_new_pw)
                    .masked(true)
            }),
            rotate_status: ImportStatus::Idle,
            extension_id: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(s.ph_ext_id)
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

    fn rebind_locale(&mut self, locale: Locale, window: &mut Window, cx: &mut Context<AropassApp>) {
        let s = locale.s();
        self.import_json_text = rebuild_input(
            &self.import_json_text,
            Some(s.ph_bw_json_inline),
            false,
            window,
            cx,
        );
        self.import_csv_text = rebuild_input(
            &self.import_csv_text,
            Some(s.ph_csv_inline),
            false,
            window,
            cx,
        );
        self.import_keepass_xml_text = rebuild_input(
            &self.import_keepass_xml_text,
            Some(s.ph_keepass_xml_inline),
            false,
            window,
            cx,
        );
        self.import_kdbx_password = rebuild_input(
            &self.import_kdbx_password,
            Some(s.ph_kdbx_password),
            true,
            window,
            cx,
        );
        self.import_1p_csv_text = rebuild_input(
            &self.import_1p_csv_text,
            Some(s.ph_1p_csv_inline),
            false,
            window,
            cx,
        );
        self.current_password = rebuild_input(
            &self.current_password,
            Some(s.ph_current_pw),
            true,
            window,
            cx,
        );
        self.new_password = rebuild_input(&self.new_password, Some(s.ph_new_pw), true, window, cx);
        self.confirm_password = rebuild_input(
            &self.confirm_password,
            Some(s.ph_confirm_new_pw),
            true,
            window,
            cx,
        );
        self.extension_id = rebuild_input(&self.extension_id, Some(s.ph_ext_id), false, window, cx);
    }
}

/// Root application view.
pub struct AropassApp {
    pub unlock_path: Entity<InputState>,
    pub unlock_password: Entity<InputState>,
    pub unlock_error: Option<SharedString>,
    pub busy: Option<SharedString>,
    pub active_help_topic: Option<&'static str>,

    pub session: Option<VaultSession>,
    pub view: View,
    pub query: Entity<InputState>,
    pub selected: Option<String>,
    /// Active folder filter: `None` = All, `Some("")` = Unfiled, `Some(name)`.
    pub selected_folder: Option<String>,
    pub editor: Option<EntryEditor>,
    pub reveal_password: bool,

    /// Quick folder assignment box shown in the entry detail pane.
    pub folder_edit: Entity<InputState>,
    /// Attach-file path input and attachment export destination input.
    pub attachment_path: Entity<InputState>,
    pub attachment_export_path: Entity<InputState>,
    pub attachment_status: ImportStatus,
    /// Compact Add Passkey form inputs and its status banner.
    pub passkey_rp_id: Entity<InputState>,
    pub passkey_user_name: Entity<InputState>,
    pub passkey_cred_id: Entity<InputState>,
    pub passkey_status: ImportStatus,

    /// System-tray resident preferences and the live tray host handle.
    pub desktop_prefs: DesktopPrefs,
    tray: Option<TrayController>,

    /// Windows Hello availability probe, enrollment state, and last result.
    pub hello_availability: HelloAvailability,
    pub hello_checking: bool,
    pub hello_enrolled: bool,
    pub hello_status: ImportStatus,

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
    /// User language preference (`System`, `ZhCn`, or `En`).
    pub lang_pref: LanguagePreference,
    /// Whether the unlock screen's language popover is open.
    pub unlock_lang_open: bool,
    /// Whether the unlock screen is in "new vault" mode.
    pub unlock_create_mode: bool,
    /// Auto-dismiss deadline for the GitHub star toast.
    pub star_toast_until: Option<u64>,
    /// Resolved UI locale driven by `lang_pref` and OS locale.
    pub locale: Locale,
    pub status: Option<SharedString>,
    pub now: u64,
    /// Short-lived visual confirmation after the local vault audit completes.
    pub vault_verified_until: Option<u64>,

    /// `Off` / `Solo` / `Ocean` placement, persisted outside the encrypted vault.
    pub shark_mode: SharkMode,
    /// `Mono` / `Prism` look, freely combinable with any active placement.
    pub shark_style: SharkStyle,
    /// Ocean canvas behind the unlock card or the whole Passwords workspace.
    pub full_shark: Rc<RefCell<SharkOcean>>,
    /// Solo canvas behind the unlock card.
    pub solo_unlock_shark: Rc<RefCell<SharkOcean>>,
    /// Independent contained Solo canvas for the empty detail pane.
    pub solo_detail_shark: Rc<RefCell<SharkOcean>>,

    ticker: Option<Task<()>>,
    shark_ticker: Option<Task<()>>,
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

/// Default attachment export folder: `%USERPROFILE%\Downloads`.
fn default_downloads_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map_or_else(
            || PathBuf::from("."),
            |home| PathBuf::from(home).join("Downloads"),
        )
}

fn build_otp(
    issuer: &str,
    account: &str,
    raw: &str,
    locale: Locale,
) -> Result<Option<OtpAccount>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with("otpauth://") {
        return parse_otpauth_uri(trimmed)
            .map(Some)
            .map_err(|err| locale.invalid_otpauth(err));
    }
    let secret = decode_base32_secret(trimmed).map_err(|err| locale.invalid_base32(err))?;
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
    fn build_subscriptions(
        query: &Entity<InputState>,
        unlock_password: &Entity<InputState>,
        cx: &mut Context<Self>,
    ) -> Vec<Subscription> {
        vec![
            cx.subscribe(query, |_app, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            }),
            cx.subscribe(unlock_password, |app, _input, event: &InputEvent, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    app.unlock_clicked(cx);
                }
            }),
        ]
    }

    /// Build the root view, wire input subscriptions, and start the 1-second
    /// clock that drives live OTP codes.
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let theme_seed = ThemeSeed::default();
        Theme::change(ThemeMode::Dark, None, cx);
        crate::ui::palette::sync_gpui_theme(true, theme_seed, cx);
        let lang_pref = load_language_preference();
        let locale = lang_pref.resolve(sys_locale::get_locale().as_deref());
        let s = locale.s();

        let default_vault = default_vault_path();
        let hello_enrolled = has_hello_enrollment(Path::new(&default_vault));
        let unlock_path = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_vault_file)
                .default_value(default_vault)
        });
        let unlock_password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(s.ph_master_password)
                .masked(true)
        });
        let query = cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_search));
        let import_text = cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_import_otp));
        let folder_edit = cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_folder));
        let attachment_path =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_attach_path));
        let attachment_export_path =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_export_dir));
        let passkey_rp_id =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_passkey_rp_id));
        let passkey_user_name =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_passkey_user_name));
        let passkey_cred_id =
            cx.new(|cx| InputState::new(window, cx).placeholder(s.ph_passkey_cred_id));
        let sync = SyncCenter::new(window, cx, locale);
        let tools = ToolsPanel::new(window, cx, locale);
        let subscriptions = Self::build_subscriptions(&query, &unlock_password, cx);
        let (shark_mode, shark_style) = load_shark_preferences();
        let desktop_prefs = load_desktop_prefs();
        let tray = if desktop_prefs.tray_enabled {
            TrayController::spawn().ok()
        } else {
            None
        };

        Self {
            unlock_path,
            unlock_password,
            unlock_error: None,
            busy: None,
            active_help_topic: None,
            session: None,
            view: View::Passwords,
            query,
            selected: None,
            selected_folder: None,
            editor: None,
            reveal_password: false,
            folder_edit,
            attachment_path,
            attachment_export_path,
            attachment_status: ImportStatus::Idle,
            passkey_rp_id,
            passkey_user_name,
            passkey_cred_id,
            passkey_status: ImportStatus::Idle,
            desktop_prefs,
            tray,
            hello_availability: HelloAvailability::Unavailable,
            hello_checking: false,
            hello_enrolled,
            hello_status: ImportStatus::Idle,
            generator: GeneratorPanel::new(),
            import_text,
            import_status: ImportStatus::Idle,
            sync,
            tools,
            auto_lock: AutoLockTimeout::default(),
            last_activity_ms: now_ms(),
            clipboard: ClipboardGuard::new(true),
            dark: true,
            theme_seed,
            lang_pref,
            unlock_lang_open: false,
            unlock_create_mode: false,
            star_toast_until: None,
            locale,
            status: None,
            now: now_secs(),
            vault_verified_until: None,
            shark_mode,
            shark_style,
            full_shark: Rc::new(RefCell::new(SharkOcean::new(SharkConfig::ocean()))),
            solo_unlock_shark: Rc::new(RefCell::new(SharkOcean::new(SharkConfig::solo()))),
            solo_detail_shark: Rc::new(RefCell::new(SharkOcean::new(SharkConfig::solo_detail()))),
            ticker: None,
            shark_ticker: None,
            _subscriptions: subscriptions,
        }
    }

    /// Clear the selected entry (used by the compact detail back button).
    pub fn clear_selection(&mut self, cx: &mut Context<Self>) {
        self.selected = None;
        cx.notify();
    }

    /// Switch language preference (`System` / `zh-CN` / `en`), persist it, and
    /// refresh input placeholders and active status banners.
    pub fn set_language(
        &mut self,
        pref: LanguagePreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.lang_pref = pref;
        self.unlock_lang_open = false;
        self.locale = pref.resolve(sys_locale::get_locale().as_deref());
        save_language_preference(pref);

        let s = self.locale.s();
        self.unlock_path =
            rebuild_input(&self.unlock_path, Some(s.ph_vault_file), false, window, cx);
        self.unlock_password = rebuild_input(
            &self.unlock_password,
            Some(s.ph_master_password),
            true,
            window,
            cx,
        );
        self.query = rebuild_input(&self.query, Some(s.ph_search), false, window, cx);
        self.import_text =
            rebuild_input(&self.import_text, Some(s.ph_import_otp), false, window, cx);
        self.folder_edit = rebuild_input(&self.folder_edit, Some(s.ph_folder), false, window, cx);
        self.attachment_path = rebuild_input(
            &self.attachment_path,
            Some(s.ph_attach_path),
            false,
            window,
            cx,
        );
        self.attachment_export_path = rebuild_input(
            &self.attachment_export_path,
            Some(s.ph_export_dir),
            false,
            window,
            cx,
        );
        self.passkey_rp_id = rebuild_input(
            &self.passkey_rp_id,
            Some(s.ph_passkey_rp_id),
            false,
            window,
            cx,
        );
        self.passkey_user_name = rebuild_input(
            &self.passkey_user_name,
            Some(s.ph_passkey_user_name),
            false,
            window,
            cx,
        );
        self.passkey_cred_id = rebuild_input(
            &self.passkey_cred_id,
            Some(s.ph_passkey_cred_id),
            false,
            window,
            cx,
        );
        self._subscriptions = Self::build_subscriptions(&self.query, &self.unlock_password, cx);

        self.sync.rebind_locale(self.locale, window, cx);
        self.tools.rebind_locale(self.locale, window, cx);
        if let Some(editor) = self.editor.as_mut() {
            editor.rebind_locale(self.locale, window, cx);
        }

        self.mark_activity();
        cx.notify();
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

    /// Whether any canvas is currently visible and should consume frame ticks.
    #[must_use]
    pub fn is_shark_active(&self) -> bool {
        match self.shark_mode {
            SharkMode::Off => false,
            SharkMode::Ocean => !self.is_unlocked() || self.view == View::Passwords,
            SharkMode::Solo => {
                !self.is_unlocked()
                    || (self.view == View::Passwords
                        && self.selected.is_none()
                        && self.editor.is_none())
            }
        }
    }

    /// Select and persist `Off` / `Solo` / `Ocean`, starting or cancelling the ticker now.
    pub fn set_shark_mode(&mut self, mode: SharkMode, cx: &mut Context<Self>) {
        self.shark_mode = mode;
        save_shark_preferences(self.shark_mode, self.shark_style);
        self.sync_shark_ticker(cx);
        self.mark_activity();
        cx.notify();
    }

    /// Select and persist `Mono` / `Prism` without reseeding the simulation.
    pub fn set_shark_style(&mut self, style: SharkStyle, cx: &mut Context<Self>) {
        self.shark_style = style;
        save_shark_preferences(self.shark_mode, self.shark_style);
        self.mark_activity();
        cx.notify();
    }

    /// Start the one-second ticker that refreshes OTP countdowns, clipboard
    /// expiry, and the idle auto-lock budget.
    pub fn start_ticker(&mut self, cx: &mut Context<Self>) {
        if self.ticker.is_some() {
            return;
        }
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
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
        self.sync_shark_ticker(cx);
    }

    /// Cancel the animation task immediately when its last visible canvas unmounts.
    pub fn sync_shark_ticker(&mut self, cx: &mut Context<Self>) {
        if self.is_shark_active() {
            self.start_shark_ticker(cx);
        } else {
            self.shark_ticker = None;
        }
    }

    /// Drive only the visible ocean at ~24 FPS; `Off` never creates a timer task.
    fn start_shark_ticker(&mut self, cx: &mut Context<Self>) {
        if self.shark_ticker.is_some() {
            return;
        }
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(42))
                    .await;
                let stepped = this.update(cx, |app, cx| {
                    if app.is_shark_active() {
                        match app.shark_mode {
                            SharkMode::Off => {}
                            SharkMode::Solo => {
                                app.solo_unlock_shark.borrow_mut().step(0.042);
                                app.solo_detail_shark.borrow_mut().step(0.042);
                            }
                            SharkMode::Ocean => app.full_shark.borrow_mut().step(0.042),
                        }
                        cx.notify();
                    }
                });
                if stepped.is_err() {
                    break;
                }
            }
        });
        self.shark_ticker = Some(task);
    }

    /// One tick of session hardening: refresh the clock, clear a stale
    /// clipboard, then honour the idle auto-lock budget.
    pub fn tick(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.now = now_secs();
        let now = now_ms();

        self.poll_tray(window, cx);

        if let Some(left) = self.clipboard.remaining_secs(now) {
            self.status = Some(self.locale.clipboard_clears_in(left).into());
        }
        if self.clipboard.take_expiry(now) {
            cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
            self.status = Some(self.locale.s().status_clipboard_cleared.into());
        }

        if self.session.is_some() && should_auto_lock(self.auto_lock, self.last_activity_ms, now) {
            let timeout = self.auto_lock;
            self.lock(window, cx);
            self.status = Some(self.locale.auto_locked(timeout).into());
        }

        cx.notify();
    }

    /// Drain any pending tray commands without blocking the UI thread.
    fn poll_tray(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tray) = self.tray.as_ref() else {
            return;
        };
        let mut events = Vec::new();
        while let Some(event) = tray.try_recv() {
            events.push(event);
        }
        for event in events {
            match event {
                TrayEvent::Show => {
                    window.activate_window();
                }
                TrayEvent::QuickLock => {
                    if self.session.is_some() {
                        self.lock(window, cx);
                        if self.desktop_prefs.minimize_to_tray {
                            window.minimize_window();
                        }
                    }
                }
                TrayEvent::Quit => {
                    cx.quit();
                    return;
                }
            }
        }
    }

    /// Turn the tray host on or off and persist the choice.
    pub fn set_tray_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.desktop_prefs.tray_enabled = enabled;
        save_desktop_prefs(self.desktop_prefs);
        if enabled {
            if self.tray.is_some() {
                self.status = Some(self.locale.s().status_tray_enabled.into());
            } else {
                match TrayController::spawn() {
                    Ok(controller) => {
                        self.tray = Some(controller);
                        self.status = Some(self.locale.s().status_tray_enabled.into());
                    }
                    Err(err) => {
                        self.desktop_prefs.tray_enabled = false;
                        save_desktop_prefs(self.desktop_prefs);
                        self.status = Some(self.locale.tray_error(err).into());
                    }
                }
            }
        } else {
            // Dropping the controller signals the helper and kills it if needed.
            self.tray = None;
            self.status = Some(self.locale.s().status_tray_disabled.into());
        }
        self.mark_activity();
        cx.notify();
    }

    /// Persist whether a quick lock should minimize the window to the tray.
    pub fn set_minimize_to_tray(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.desktop_prefs.minimize_to_tray = enabled;
        save_desktop_prefs(self.desktop_prefs);
        self.mark_activity();
        cx.notify();
    }

    /// Lock immediately from the tray or the compact Settings button.
    pub fn quick_lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.is_some() {
            self.lock(window, cx);
            if self.desktop_prefs.minimize_to_tray {
                window.minimize_window();
            }
        }
    }

    /// Recompute whether the current vault has a Windows Hello enrollment.
    pub fn refresh_hello_enrollment(&mut self) {
        self.hello_enrolled = self
            .session
            .as_ref()
            .and_then(|session| session.path.as_deref())
            .is_some_and(has_hello_enrollment);
    }

    /// Probe Windows Hello availability off the UI thread.
    pub fn refresh_hello_status(&mut self, cx: &mut Context<Self>) {
        if self.hello_checking {
            return;
        }
        self.hello_checking = true;
        self.refresh_hello_enrollment();
        cx.notify();
        let handle = cx
            .background_executor()
            .spawn(async { crate::windows_hello::check_availability() });
        cx.spawn(async move |this, cx| {
            let availability = handle.await;
            this.update(cx, |app, cx| {
                app.hello_availability = availability;
                app.hello_checking = false;
                app.refresh_hello_enrollment();
                cx.notify();
            })
            .ok();
        })
        .detach();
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
        self.status = Some(self.locale.auto_lock_selected(timeout).into());
        cx.notify();
    }

    /// Turn clipboard auto-clear on or off.
    pub fn set_clipboard_clear(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.clipboard.set_enabled(enabled);
        self.status = Some(if enabled {
            self.locale
                .clipboard_armed_status(self.clipboard.clear_after_secs)
                .into()
        } else {
            self.locale.s().status_clipboard_auto_off.into()
        });
        cx.notify();
    }

    // ---------------------------------------------------------------- unlock

    /// Open an existing encrypted vault, or create a new one when the path does
    /// not exist yet. Key derivation runs off the UI thread.
    pub fn unlock_clicked(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let s = self.locale.s();
        let path_text = self.unlock_path.read(cx).value().trim().to_owned();
        let password = self.unlock_password.read(cx).value().to_string();
        if path_text.is_empty() {
            self.unlock_error = Some(s.err_enter_vault_path.into());
            cx.notify();
            return;
        }
        if password.is_empty() {
            self.unlock_error = Some(s.err_master_pw_required.into());
            cx.notify();
            return;
        }
        let path = PathBuf::from(&path_text);
        let exists = path.exists();
        if self.unlock_create_mode {
            if exists {
                self.unlock_error = Some(s.err_vault_exists.into());
                cx.notify();
                return;
            }
        } else if !exists {
            self.unlock_error = Some(s.err_vault_not_found.into());
            cx.notify();
            return;
        }
        self.unlock_error = None;
        self.busy = Some(
            if exists {
                s.busy_unlocking
            } else {
                s.busy_creating_vault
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

    /// Fetch missing service favicons in the background using only entry
    /// title/issuer/URL metadata; never touches passwords or OTP secrets.
    pub fn preload_brand_icons(&mut self, cx: &mut Context<Self>) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        let candidates = crate::ui::brand_icons::domains_for_entries(
            session
                .snapshot
                .entries
                .values()
                .filter(|entry| !entry.is_deleted())
                .map(|entry| {
                    (
                        entry.title.as_str(),
                        entry
                            .otp
                            .as_ref()
                            .map(|otp| otp.issuer.as_str())
                            .filter(|issuer| !issuer.is_empty()),
                        entry.url.as_deref(),
                    )
                }),
        );
        let batch = crate::ui::brand_icons::queue_prefetch(candidates);
        if batch.is_empty() {
            return;
        }
        let watched: Vec<String> = batch.domains.iter().cloned().collect();
        cx.spawn(async move |this, cx| {
            let mut seen: BTreeSet<String> = watched
                .iter()
                .filter(|domain| crate::ui::brand_icons::cached_icon(domain).is_some())
                .cloned()
                .collect();
            loop {
                let newly_ready: Vec<String> = watched
                    .iter()
                    .filter(|domain| {
                        !seen.contains(*domain)
                            && crate::ui::brand_icons::cached_icon(domain).is_some()
                    })
                    .cloned()
                    .collect();
                if !newly_ready.is_empty() {
                    seen.extend(newly_ready);
                    if this.update(cx, |_app, cx| cx.notify()).is_err() {
                        break;
                    }
                }
                if batch.is_done() {
                    break;
                }
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(200))
                    .await;
            }
            let _ = this.update(cx, |_app, cx| cx.notify());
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
                self.preload_brand_icons(cx);
                self.vault_verified_until = None;
                self.selected = None;
                self.selected_folder = None;
                self.editor = None;
                self.view = View::Passwords;
                self.active_help_topic = None;
                self.hello_enrolled = has_hello_enrollment(&path);
                self.hello_status = ImportStatus::Idle;
                self.mark_activity();
                self.status = Some(
                    self.locale
                        .vault_opened_status(created, &path.display().to_string())
                        .into(),
                );
                self.unlock_create_mode = false;
            }
            Err(err) => {
                self.unlock_error = Some(err.into());
            }
        }
        cx.notify();
    }

    /// Ask Windows Hello to verify the user and unlock the vault file at the
    /// path in the unlock screen. Any failure falls back cleanly to the master
    /// password field.
    pub fn unlock_with_hello(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let s = self.locale.s();
        let path_text = self.unlock_path.read(cx).value().trim().to_owned();
        if path_text.is_empty() {
            self.unlock_error = Some(s.err_enter_vault_path.into());
            cx.notify();
            return;
        }
        let path = PathBuf::from(&path_text);
        if !path.exists() {
            self.unlock_error = Some(s.err_hello_unavailable.into());
            cx.notify();
            return;
        }
        self.unlock_error = None;
        self.busy = Some(s.busy_hello_unlocking.into());
        self.mark_activity();
        cx.notify();

        let task_path = path.clone();
        let handle = cx.background_executor().spawn(async move {
            let password = crate::windows_hello::unlock_with_hello(&task_path)?;
            let opened = open_vault_file(&task_path, &password)?;
            Ok::<(OpenedVault, Zeroizing<String>), String>((opened, password))
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_hello_unlock_result(path, result, cx))
                .ok();
        })
        .detach();
    }

    fn on_hello_unlock_result(
        &mut self,
        path: PathBuf,
        result: Result<(OpenedVault, Zeroizing<String>), String>,
        cx: &mut Context<Self>,
    ) {
        self.busy = None;
        match result {
            Ok((opened, password)) => {
                self.session = Some(VaultSession::open(
                    Some(path.clone()),
                    password,
                    opened.salt,
                    opened.snapshot,
                ));
                self.preload_brand_icons(cx);
                self.vault_verified_until = None;
                self.selected = None;
                self.selected_folder = None;
                self.editor = None;
                self.view = View::Passwords;
                self.active_help_topic = None;
                self.hello_enrolled = has_hello_enrollment(&path);
                self.hello_status = ImportStatus::Idle;
                self.mark_activity();
                self.status = Some(
                    self.locale
                        .vault_opened_status(false, &path.display().to_string())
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
        self.preload_brand_icons(cx);
        self.vault_verified_until = None;
        self.selected = None;
        self.selected_folder = None;
        self.editor = None;
        self.view = View::Passwords;
        self.active_help_topic = None;
        self.unlock_lang_open = false;
        self.unlock_create_mode = false;
        self.star_toast_until = None;
        self.unlock_error = None;
        self.hello_enrolled = false;
        self.mark_activity();
        self.status = Some(self.locale.s().status_demo_loaded.into());
        cx.notify();
    }

    /// Lock the vault: drop the decrypted snapshot and the master password.
    pub fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.session = None;
        self.vault_verified_until = None;
        self.active_help_topic = None;
        self.editor = None;
        self.selected = None;
        self.selected_folder = None;
        self.view = View::Passwords;
        self.generator.output = None;
        self.import_status = ImportStatus::Idle;
        self.attachment_status = ImportStatus::Idle;
        self.passkey_status = ImportStatus::Idle;
        self.hello_status = ImportStatus::Idle;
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
        self.tools.keepass_status = ImportStatus::Idle;
        self.tools.onepassword_status = ImportStatus::Idle;
        self.tools.rotate_status = ImportStatus::Idle;
        self.clipboard.disarm();
        self.status = Some(self.locale.s().status_vault_locked.into());
        self.query
            .update(cx, |state, cx| state.set_value("", window, cx));
        cx.notify();
    }

    /// Re-run the local vault audit and show a brief verification confirmation.
    pub fn verify_vault_now(&mut self, cx: &mut Context<Self>) {
        let Some(session) = self.session.as_ref() else {
            return;
        };
        let _ = analyze_watchtower(&session.snapshot);
        for ocean in [
            &self.full_shark,
            &self.solo_unlock_shark,
            &self.solo_detail_shark,
        ] {
            if let Ok(mut ocean) = ocean.try_borrow_mut() {
                let x = ocean.width * 0.5;
                let y = ocean.height * 0.5;
                ocean.splash(x, y);
            }
        }
        self.vault_verified_until = Some(self.now.saturating_add(3));
        self.status = Some(self.locale.s().hero_synced.into());
        self.mark_activity();
        cx.notify();
    }

    // ------------------------------------------------------------- navigation

    /// Toggle one compact, in-context help topic.
    pub fn toggle_help_topic(&mut self, topic: &'static str, cx: &mut Context<Self>) {
        self.active_help_topic = if self.active_help_topic == Some(topic) {
            None
        } else {
            Some(topic)
        };
        self.mark_activity();
        cx.notify();
    }

    /// Switch the main workspace destination.
    pub fn navigate(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        self.active_help_topic = None;
        self.editor = None;
        self.sync_shark_ticker(cx);
        if view == View::Settings {
            self.refresh_hello_status(cx);
        }
        self.mark_activity();
        cx.notify();
    }

    /// Filter the entry list by folder: `None` = All, `Some("")` = Unfiled.
    pub fn set_folder_filter(&mut self, folder: Option<String>, cx: &mut Context<Self>) {
        self.selected_folder = folder;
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

    /// `Ctrl+K` (or `Ctrl+F`): go to Passwords and focus the live search input.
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
            self.status = Some(self.locale.s().status_finish_edit_first.into());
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
        self.status = Some(self.locale.s().status_edit_cancelled.into());
        cx.notify();
    }

    /// Select an entry and jump to the password list.
    pub fn focus_entry(&mut self, entry_id: &str, cx: &mut Context<Self>) {
        self.view = View::Passwords;
        self.active_help_topic = None;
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
        crate::ui::palette::sync_gpui_theme(dark, self.theme_seed, cx);
        cx.notify();
    }

    /// Switch the Material 3 tonal seed used by the whole shell.
    pub fn set_theme_seed(&mut self, seed: ThemeSeed, cx: &mut Context<Self>) {
        if self.theme_seed == seed {
            return;
        }
        self.theme_seed = seed;
        let mode = if self.dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Theme::change(mode, None, cx);
        crate::ui::palette::sync_gpui_theme(self.dark, seed, cx);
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
    /// Apply a non-destructive entry template: fills the folder if empty and
    /// writes a field skeleton into notes if notes are empty; never overwrites
    /// anything the user already typed.
    pub fn apply_entry_template(
        &mut self,
        template: EntryTemplate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(editor) = self.editor.as_ref() else {
            return;
        };
        let folder = editor.folder.clone();
        let notes = editor.notes.clone();
        let auto_folder = editor.auto_filled_folder.clone();
        let auto_notes = editor.auto_filled_notes.clone();
        let plan = plan_template_apply(
            template,
            self.locale,
            folder.read(cx).value().as_ref(),
            notes.read(cx).value().as_ref(),
            auto_folder.as_deref(),
            auto_notes.as_deref(),
        );
        if let Some(text) = plan.folder.as_ref() {
            folder.update(cx, |input, cx| input.set_value(text.clone(), window, cx));
        }
        if let Some(text) = plan.notes.as_ref() {
            notes.update(cx, |input, cx| input.set_value(text.clone(), window, cx));
        }
        if let Some(editor) = self.editor.as_mut() {
            if let Some(text) = plan.folder {
                editor.auto_filled_folder = Some(text);
            }
            if let Some(text) = plan.notes {
                editor.auto_filled_notes = Some(text);
            }
        }
        self.status = Some(if plan.kept_user_text {
            self.locale.template_kept_status().into()
        } else {
            self.locale
                .template_applied_status(template.label(self.locale))
                .into()
        });
        cx.notify();
    }

    pub fn start_new_entry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.editor = Some(EntryEditor::new(window, cx, self.locale, None));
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
            self.editor = Some(EntryEditor::new(window, cx, self.locale, Some(&entry)));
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
        let folder_text = normalize_folder_storage(editor.folder.read(cx).value().as_ref());
        let notes = editor.notes.read(cx).value().to_string();
        let otp_secret = editor.otp_secret.read(cx).value().to_owned();
        let otp_issuer = editor.otp_issuer.read(cx).value().trim().to_owned();
        let favorite = editor.favorite;

        if title.is_empty() {
            self.status = Some(self.locale.s().status_entry_needs_title.into());
            cx.notify();
            return;
        }

        let otp = match build_otp(&otp_issuer, &username, &otp_secret, self.locale) {
            Ok(otp) => otp,
            Err(err) => {
                self.status = Some(err.into());
                cx.notify();
                return;
            }
        };

        // Editing an entry keeps its encrypted attachments and passkeys intact.
        let existing = entry_id
            .as_ref()
            .and_then(|id| {
                self.snapshot()
                    .and_then(|snapshot| snapshot.entries.get(id))
            })
            .cloned();
        let id = entry_id.unwrap_or_else(new_entry_id);
        let entry = VaultEntry {
            id: id.clone(),
            title,
            username,
            password,
            url: if url.is_empty() { None } else { Some(url) },
            notes,
            otp,
            folder: if folder_text.is_empty() {
                None
            } else {
                Some(folder_text)
            },
            favorite,
            updated_at_ms: now_ms(),
            deleted_at_ms: None,
            attachments: existing
                .as_ref()
                .map(|entry| entry.attachments.clone())
                .unwrap_or_default(),
            passkeys: existing
                .map(|entry| entry.passkeys.clone())
                .unwrap_or_default(),
        };

        if let Some(session) = self.session.as_mut() {
            session.snapshot.entries.insert(id.clone(), entry);
            session.dirty = true;
        }
        self.selected = Some(id);
        self.editor = None;
        self.status = Some(self.locale.s().status_entry_saved.into());
        self.persist(cx);
        // New or edited entries may introduce a service host whose favicon
        // is not cached yet; queue it now instead of waiting for next unlock.
        self.preload_brand_icons(cx);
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
            self.status = Some(self.locale.s().status_entry_deleted.into());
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

    // ----------------------------------------------------------- entry extras

    fn selected_entry_is_active(&self, entry_id: &str) -> bool {
        self.snapshot()
            .and_then(|snapshot| snapshot.entries.get(entry_id))
            .is_some_and(|entry| !entry.is_deleted())
    }

    fn update_selected_entry_folder(
        &mut self,
        folder: Option<String>,
        cx: &mut Context<Self>,
    ) -> bool {
        let folder = folder
            .map(|name| normalize_folder_storage(&name))
            .filter(|name| !name.is_empty());
        let Some(id) = self.selected.clone() else {
            self.status = Some(self.locale.s().err_no_selected_entry.into());
            cx.notify();
            return false;
        };
        let stamp = now_ms();
        let changed = if let Some(session) = self.session.as_mut() {
            match session.snapshot.entries.get_mut(&id) {
                Some(entry) if !entry.is_deleted() => {
                    entry.folder = folder;
                    entry.updated_at_ms = stamp;
                    session.dirty = true;
                    true
                }
                _ => false,
            }
        } else {
            false
        };
        if changed {
            self.status = Some(self.locale.s().status_folder_updated.into());
            self.persist(cx);
        } else {
            self.status = Some(self.locale.s().err_no_selected_entry.into());
        }
        cx.notify();
        changed
    }

    /// Apply the quick folder input to the selected entry (blank clears it).
    pub fn apply_folder_to_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let folder = self.folder_edit.read(cx).value().trim().to_owned();
        let normalized = if folder.is_empty() {
            None
        } else {
            Some(folder)
        };
        if self.update_selected_entry_folder(normalized, cx) {
            self.folder_edit
                .update(cx, |state, cx| state.set_value("", window, cx));
        }
    }

    /// Clear the selected entry's folder back to Unfiled.
    pub fn clear_selected_entry_folder(&mut self, cx: &mut Context<Self>) {
        self.update_selected_entry_folder(None, cx);
    }

    /// Read a file from disk, enforce the 10 MiB guard, and attach it to the
    /// selected entry inside the encrypted snapshot.
    pub fn attach_file_to_selected(&mut self, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.attachment_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let Some(entry_id) = self
            .selected
            .clone()
            .filter(|id| self.selected_entry_is_active(id))
        else {
            self.attachment_status = ImportStatus::Failure(s.err_no_selected_entry.into());
            cx.notify();
            return;
        };
        let path_text = self.attachment_path.read(cx).value().trim().to_owned();
        if path_text.is_empty() {
            self.attachment_status = ImportStatus::Failure(s.err_attach_path.into());
            cx.notify();
            return;
        }
        self.attachment_status = ImportStatus::Working(s.busy_attach.into());
        self.mark_activity();
        cx.notify();

        let path = PathBuf::from(&path_text);
        let read_path = path.clone();
        let handle = cx.background_executor().spawn(async move {
            let bytes = fs::read(&read_path)?;
            let filename = read_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("attachment"));
            Ok::<(String, Vec<u8>), std::io::Error>((filename, bytes))
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update_in(cx, |app, window, cx| {
                match result {
                    Ok((filename, bytes)) => {
                        let stamp = now_ms();
                        let id = format!("att-{stamp}-{}", random_token());
                        let mime = guess_mime_type(&filename).to_owned();
                        match VaultAttachment::from_bytes(id, filename, mime, &bytes, stamp) {
                            Ok(attachment) => {
                                let saved = if let Some(session) = app.session.as_mut() {
                                    match session.snapshot.entries.get_mut(&entry_id) {
                                        Some(entry) if !entry.is_deleted() => {
                                            entry.attachments.push(attachment);
                                            entry.updated_at_ms = stamp;
                                            session.dirty = true;
                                            true
                                        }
                                        _ => false,
                                    }
                                } else {
                                    false
                                };
                                if saved {
                                    app.attachment_status = ImportStatus::Success(
                                        app.locale.s().status_attachment_added.into(),
                                    );
                                    app.mark_activity();
                                    app.attachment_path
                                        .update(cx, |state, cx| state.set_value("", window, cx));
                                    app.persist(cx);
                                } else {
                                    app.attachment_status = ImportStatus::Failure(
                                        app.locale.s().err_no_selected_entry.into(),
                                    );
                                }
                            }
                            Err(err) => {
                                app.attachment_status = ImportStatus::Failure(
                                    app.locale.attachment_add_err(err.to_string()).into(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        app.attachment_status =
                            ImportStatus::Failure(app.locale.read_file_err(&path_text, err).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Export one attachment to the destination input or the Downloads folder.
    pub fn export_attachment(
        &mut self,
        entry_id: &str,
        attachment_id: &str,
        cx: &mut Context<Self>,
    ) {
        let locale = self.locale;
        let s = locale.s();
        let Some(attachment) = self
            .session
            .as_ref()
            .and_then(|session| session.snapshot.entries.get(entry_id))
            .and_then(|entry| {
                entry
                    .attachments
                    .iter()
                    .find(|attachment| attachment.id == attachment_id)
            })
            .cloned()
        else {
            self.attachment_status = ImportStatus::Failure(s.err_attachment_missing.into());
            cx.notify();
            return;
        };
        let destination = self.attachment_export_path.read(cx).value().to_string();
        let target = resolve_attachment_export_path(
            &destination,
            &attachment.filename,
            &default_downloads_dir(),
        );
        let target_text = target.display().to_string();
        self.attachment_status = ImportStatus::Working(s.busy_export.into());
        self.mark_activity();
        cx.notify();

        let handle = cx.background_executor().spawn(async move {
            let bytes = attachment.decode_bytes().map_err(|err| err.to_string())?;
            atomic_write_bytes(&target, &bytes).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                app.attachment_status = match result {
                    Ok(()) => {
                        ImportStatus::Success(locale.attachment_export_ok(&target_text).into())
                    }
                    Err(err) => ImportStatus::Failure(locale.attachment_export_err(err).into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Remove an attachment from the selected entry and persist.
    pub fn delete_attachment(
        &mut self,
        entry_id: &str,
        attachment_id: &str,
        cx: &mut Context<Self>,
    ) {
        let stamp = now_ms();
        let removed = if let Some(session) = self.session.as_mut() {
            match session.snapshot.entries.get_mut(entry_id) {
                Some(entry) if !entry.is_deleted() => {
                    let before = entry.attachments.len();
                    entry
                        .attachments
                        .retain(|attachment| attachment.id != attachment_id);
                    let changed = entry.attachments.len() != before;
                    if changed {
                        entry.updated_at_ms = stamp;
                        session.dirty = true;
                    }
                    changed
                }
                _ => false,
            }
        } else {
            false
        };
        if removed {
            self.attachment_status =
                ImportStatus::Success(self.locale.s().status_attachment_deleted.into());
            self.persist(cx);
        } else {
            self.attachment_status =
                ImportStatus::Failure(self.locale.s().err_attachment_missing.into());
        }
        cx.notify();
    }

    /// Add a WebAuthn passkey record to the selected entry.
    pub fn add_passkey_to_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.passkey_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let Some(entry_id) = self
            .selected
            .clone()
            .filter(|id| self.selected_entry_is_active(id))
        else {
            self.passkey_status = ImportStatus::Failure(s.err_no_selected_entry.into());
            cx.notify();
            return;
        };
        let rp_id = self.passkey_rp_id.read(cx).value().trim().to_owned();
        let user_name = self.passkey_user_name.read(cx).value().trim().to_owned();
        let credential_id = self.passkey_cred_id.read(cx).value().trim().to_owned();
        if rp_id.is_empty() {
            self.passkey_status = ImportStatus::Failure(s.err_passkey_rp_required.into());
            cx.notify();
            return;
        }
        if credential_id.is_empty() {
            self.passkey_status = ImportStatus::Failure(s.err_passkey_cred_required.into());
            cx.notify();
            return;
        }
        let stamp = now_ms();
        let passkey = PasskeyCredential {
            id: format!("pk-{stamp}-{}", random_token()),
            rp_id: rp_id.clone(),
            rp_name: rp_id,
            user_handle_b64: BASE64_STANDARD.encode(user_name.as_bytes()),
            user_name,
            credential_id_b64: credential_id,
            private_key_pkcs8_b64: String::new(),
            sign_count: 0,
            created_at_ms: stamp,
        };
        let added = if let Some(session) = self.session.as_mut() {
            match session.snapshot.entries.get_mut(&entry_id) {
                Some(entry) if !entry.is_deleted() => {
                    entry.passkeys.push(passkey);
                    entry.updated_at_ms = stamp;
                    session.dirty = true;
                    true
                }
                _ => false,
            }
        } else {
            false
        };
        if added {
            self.passkey_status = ImportStatus::Success(s.status_passkey_added.into());
            for input in [
                &self.passkey_rp_id,
                &self.passkey_user_name,
                &self.passkey_cred_id,
            ] {
                let entity = input.clone();
                entity.update(cx, |state, cx| state.set_value("", window, cx));
            }
            self.mark_activity();
            self.persist(cx);
        } else {
            self.passkey_status = ImportStatus::Failure(s.err_no_selected_entry.into());
        }
        cx.notify();
    }

    /// Remove one passkey from an entry and persist.
    pub fn delete_passkey(&mut self, entry_id: &str, passkey_id: &str, cx: &mut Context<Self>) {
        let stamp = now_ms();
        let removed = if let Some(session) = self.session.as_mut() {
            match session.snapshot.entries.get_mut(entry_id) {
                Some(entry) if !entry.is_deleted() => {
                    let before = entry.passkeys.len();
                    entry.passkeys.retain(|passkey| passkey.id != passkey_id);
                    let changed = entry.passkeys.len() != before;
                    if changed {
                        entry.updated_at_ms = stamp;
                        session.dirty = true;
                    }
                    changed
                }
                _ => false,
            }
        } else {
            false
        };
        if removed {
            self.passkey_status =
                ImportStatus::Success(self.locale.s().status_passkey_deleted.into());
            self.persist(cx);
        } else {
            self.passkey_status = ImportStatus::Failure(self.locale.s().err_passkey_missing.into());
        }
        cx.notify();
    }

    // ---------------------------------------------------------- windows hello

    /// Enroll the current vault's master password behind Windows Hello + DPAPI.
    pub fn enroll_windows_hello(&mut self, cx: &mut Context<Self>) {
        let s = self.locale.s();
        let Some(session) = self.session.as_ref() else {
            self.hello_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        };
        let Some(path) = session.path.clone() else {
            self.hello_status = ImportStatus::Failure(s.err_hello_demo.into());
            cx.notify();
            return;
        };
        let password = session.password.clone();
        self.hello_status = ImportStatus::Working(s.busy_hello_enrolling.into());
        self.mark_activity();
        cx.notify();

        let handle = cx
            .background_executor()
            .spawn(async move { crate::windows_hello::enroll_hello(&path, &password) });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(()) => {
                        app.refresh_hello_enrollment();
                        app.hello_status =
                            ImportStatus::Success(app.locale.s().status_hello_enrolled.into());
                        app.refresh_hello_status(cx);
                    }
                    Err(err) => {
                        app.hello_status = ImportStatus::Failure(err.into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Forget the Windows Hello enrollment for this machine.
    pub fn disable_windows_hello(&mut self, cx: &mut Context<Self>) {
        let s = self.locale.s();
        match crate::windows_hello::disable_hello() {
            Ok(_) => {
                self.hello_enrolled = false;
                self.hello_status = ImportStatus::Success(s.status_hello_disabled.into());
                self.status = Some(s.status_hello_disabled.into());
            }
            Err(err) => {
                self.hello_status = ImportStatus::Failure(err.into());
            }
        }
        cx.notify();
    }

    // ------------------------------------------------------------- clipboard

    /// Copy text to the OS clipboard, arm the auto-clear countdown, and report
    /// it in the status line.
    pub fn copy_text(&mut self, text: &str, label: &str, cx: &mut Context<Self>) {
        if text.is_empty() {
            self.status = Some(self.locale.nothing_to_copy(label).into());
            cx.notify();
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
        self.mark_activity();
        let now = now_ms();
        self.clipboard.arm(now);
        self.status = Some(
            self.locale
                .copied_status(label, self.clipboard.remaining_secs(now))
                .into(),
        );
        cx.notify();
    }

    /// Active auto-clear control: wipe the clipboard now and drop the countdown.
    pub fn clear_clipboard_now(&mut self, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
        let was_armed = self.clipboard.deadline_ms.is_some();
        self.clipboard.disarm();
        let s = self.locale.s();
        self.status = Some(
            if was_armed {
                s.status_clipboard_on_demand
            } else {
                s.status_clipboard_cleared_plain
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
        let s = self.locale.s();
        let Some(value) = self.generator.output.clone() else {
            self.status = Some(s.status_generate_first.into());
            cx.notify();
            return;
        };
        if let Some(editor) = self.editor.as_ref() {
            let target = editor.password.clone();
            target.update(cx, |state, cx| {
                state.set_value(value.to_string(), window, cx)
            });
            self.status = Some(s.status_secret_applied.into());
        } else {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
            self.status = Some(s.status_secret_copied.into());
        }
        cx.notify();
    }

    // --------------------------------------------------------------- import

    /// Parse pasted authenticator material and add it to the vault.
    pub fn import_otp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let s = self.locale.s();
        let text = self.import_text.read(cx).value().trim().to_owned();
        if text.is_empty() {
            self.import_status = ImportStatus::Failure(s.err_paste_otp_payload.into());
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
                self.import_status = ImportStatus::Failure(self.locale.import_failed(err).into());
                cx.notify();
                return;
            }
        };
        if accounts.is_empty() {
            self.import_status = ImportStatus::Failure(s.err_no_otp_found.into());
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
                    attachments: Vec::new(),
                    passkeys: Vec::new(),
                };
                session.snapshot.entries.insert(id, entry);
            }
            session.dirty = true;
        }
        self.import_status =
            ImportStatus::Success(self.locale.imported_authenticators(count).into());
        self.import_text
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.persist(cx);
        self.preload_brand_icons(cx);
        cx.notify();
    }

    // ----------------------------------------------------------------- sync

    /// Switch the Sync Center tab.
    pub fn set_sync_tab(&mut self, tab: SyncTab, cx: &mut Context<Self>) {
        self.sync.tab = tab;
        self.active_help_topic = None;
        self.mark_activity();
        cx.notify();
    }

    fn build_dav_client(&self, cx: &App) -> Result<DavClient, String> {
        let url = self.sync.webdav.url.read(cx).value().trim().to_owned();
        if url.is_empty() {
            return Err(self.locale.s().err_webdav_url_required.to_owned());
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
            runtime
                .block_on(async { client.ping().await })
                .map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                app.sync.webdav.status = match result {
                    Ok(()) => {
                        let stamp = format_unix_utc(now_secs());
                        app.sync.webdav.last_result =
                            Some(app.locale.webdav_options_stamp(&stamp).into());
                        SyncStatus::Success(app.locale.webdav_connection_ok().into())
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
            self.sync.webdav.status =
                SyncStatus::Failure(self.locale.s().err_unlock_before_sync.into());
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
                .block_on(async {
                    client
                        .sync_vault_snapshot(&snapshot, &key, &salt, params)
                        .await
                })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_sync_result(result, cx))
                .ok();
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
                    Some(self.locale.sync_items_stamp(entry_count, &stamp).into());
                self.sync.webdav.status = SyncStatus::Success(
                    self.locale
                        .webdav_synced_status(entry_count, outcome.conflict_retried)
                        .into(),
                );
                self.persist(cx);
                self.preload_brand_icons(cx);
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
        let s = self.locale.s();
        let raw_url = self
            .sync
            .bitwarden
            .server_url
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if raw_url.is_empty() {
            return Err(s.err_bw_url_required.to_owned());
        }
        let endpoints = if self.sync.bitwarden.allow_http_loopback {
            ServerEndpoints::from_base_allow_http_loopback(&raw_url)
        } else {
            ServerEndpoints::from_base(&raw_url)
        }
        .map_err(|err| err.to_string())?;

        let email = self.sync.bitwarden.email.read(cx).value().trim().to_owned();
        if email.is_empty() {
            return Err(s.err_bw_email_required.to_owned());
        }
        let password = self
            .sync
            .bitwarden
            .master_password
            .read(cx)
            .value()
            .to_string();
        if password.is_empty() {
            return Err(s.err_bw_pw_required.to_owned());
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
            let provider = provider_text
                .parse::<u32>()
                .map_err(|_| s.err_bw_2fa_numeric.to_owned())?;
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
                        app.sync.bitwarden.kdf_summary = Some(app.locale.kdf_summary(kdf).into());
                        app.sync.bitwarden.status =
                            SyncStatus::Success(app.locale.s().status_kdf_ok.into());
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
                SyncStatus::Failure(self.locale.s().err_unlock_before_bw.into());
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

        let locale = self.locale;
        let handle = cx.background_executor().spawn(async move {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| err.to_string())?;
            runtime.block_on(async move { run_bitwarden_sync(&client, inputs, locale).await })
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| app.on_bitwarden_sync(result, cx))
                .ok();
        })
        .detach();
    }

    fn on_bitwarden_sync(&mut self, result: Result<BitwardenSync, String>, cx: &mut Context<Self>) {
        match result {
            Ok(BitwardenSync::NeedsTwoFactor { providers }) => {
                let list = providers
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                self.sync.bitwarden.two_factor_prompt =
                    Some(self.locale.bw_2fa_prompt(&list).into());
                self.sync.bitwarden.status =
                    SyncStatus::Failure(self.locale.s().status_bw_2fa_required.into());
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
                    Some(self.locale.sync_items_stamp(count, &stamp).into());
                self.sync.bitwarden.status = SyncStatus::Success(
                    self.locale.bw_synced_status(count, folders, skipped).into(),
                );
                self.persist(cx);
                self.preload_brand_icons(cx);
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
        match self
            .session
            .as_ref()
            .and_then(|session| session.path.as_ref())
        {
            Some(path) => signals.push(path.display().to_string()),
            None => signals.push(String::from("demo-vault")),
        }
        let salt = self
            .session
            .as_ref()
            .map_or([0_u8; 32], |session| session.salt);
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
                CloudIdentityState::Disabled => self.locale.s().status_cloud_enabled.to_owned(),
                CloudIdentityState::Enabled {
                    account_uuid,
                    opt_in_device_digest_hex,
                } => self
                    .locale
                    .cloud_enabled_status(account_uuid, &truncate_digest(opt_in_device_digest_hex)),
            };
            self.status = Some(summary.into());
        } else {
            self.sync.cloud.identity = CloudIdentityState::Disabled;
            self.sync.cloud.status = SyncStatus::Idle;
            self.sync.cloud.plan_quote = None;
            self.sync.cloud.entitlement = None;
            self.sync.cloud.expiry_notice = None;
            self.sync.cloud.etag = None;
            self.status = Some(self.locale.s().status_cloud_disabled.into());
        }
        self.mark_activity();
        cx.notify();
    }

    fn cloud_client(&self, cx: &App) -> Result<CloudSyncClient, String> {
        let raw = self.sync.cloud.base_url.read(cx).value().trim().to_owned();
        if raw.is_empty() {
            return Err(self.locale.s().err_cloud_url_required.to_owned());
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
                .block_on(async {
                    client
                        .fetch_pricing_quote(&PricingQuoteRequest::default())
                        .await
                })
                .map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(quote) => {
                        let plans = if quote.plans.is_empty() {
                            app.locale.cloud_plans_none().to_owned()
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
                        app.sync.cloud.plan_quote =
                            Some(app.locale.cloud_quote_summary(&quote.tier, &plans).into());
                        app.sync.cloud.status =
                            SyncStatus::Success(app.locale.s().status_pricing_received.into());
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
        self.sync.cloud.status = SyncStatus::Failure(self.locale.s().err_enable_cloud_first.into());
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
        let referral = self
            .sync
            .cloud
            .invite_code
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let request = ActivateCloudRequest {
            opt_in_device_fp_hex: digest,
            account_uuid: match &identity {
                CloudIdentityState::Disabled => None,
                CloudIdentityState::Enabled { account_uuid, .. } => Some(account_uuid.clone()),
            },
            referral_code: if referral.is_empty() {
                None
            } else {
                Some(referral)
            },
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
                        let s = app.locale.s();
                        app.sync.cloud.entitlement = Some(
                            app.locale
                                .cloud_trial_summary(
                                    response.trial_granted_days,
                                    response.referral_bonus_days,
                                    &format_unix_utc(response.entitlement_until_unix),
                                    &response.referral_code,
                                )
                                .into(),
                        );
                        app.sync.cloud.expiry_notice = None;
                        app.sync.cloud.status = SyncStatus::Success(
                            if response.already_registered {
                                s.status_cloud_reattached
                            } else {
                                s.status_cloud_trial_activated
                            }
                            .into(),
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
                            app.locale
                                .cloud_status_summary(
                                    status.entitlement_active,
                                    &format_unix_utc(status.entitlement_until_unix),
                                    status.cloud_write_allowed,
                                    status.read_and_export_allowed,
                                )
                                .into(),
                        );
                        app.sync.cloud.status = SyncStatus::Success(
                            app.locale
                                .cloud_referral_status(&status.referral_code)
                                .into(),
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
        let code = self
            .sync
            .cloud
            .redeem_code
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if code.is_empty() {
            self.sync.cloud.status =
                SyncStatus::Failure(self.locale.s().err_redeem_required.into());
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
                            app.locale
                                .cloud_redeemed_summary(
                                    &redeemed.outcome,
                                    redeemed.added_days,
                                    &format_unix_utc(redeemed.paid_until_unix),
                                )
                                .into(),
                        );
                        app.sync.cloud.status =
                            SyncStatus::Success(app.locale.s().status_redeemed.into());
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
                SyncStatus::Failure(self.locale.s().err_unlock_before_pull.into());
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
                            app.locale
                                .cloud_pulled_status(remote_count, pulled.entitlement_active)
                                .into(),
                        );
                        app.persist(cx);
                        app.preload_brand_icons(cx);
                    }
                    Ok(None) => {
                        app.sync.cloud.status =
                            SyncStatus::Success(app.locale.s().status_no_cloud_vault.into());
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
                SyncStatus::Failure(self.locale.s().err_unlock_before_push.into());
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
                            app.locale
                                .cloud_pushed_status(pushed.version, pushed.merged_remote)
                                .into(),
                        );
                        app.sync.cloud.expiry_notice = None;
                        app.persist(cx);
                        app.preload_brand_icons(cx);
                    }
                    Err(CloudPushFailure::Expired) => {
                        app.sync.cloud.expiry_notice =
                            Some(app.locale.cloud_expired_notice().into());
                        app.sync.cloud.status =
                            SyncStatus::Failure(app.locale.s().err_cloud_write_expired.into());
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
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.import_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path = self
            .tools
            .import_json_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let inline = self.tools.import_json_text.read(cx).value().to_string();
        let source = match PayloadSource::from_inputs(&path, &inline, "Bitwarden JSON", locale) {
            Ok(source) => source,
            Err(err) => {
                self.tools.import_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.import_status = ImportStatus::Working(s.busy_bw_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read(locale)?;
            import_bitwarden_json(&text, now).map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.import_status =
                            ImportStatus::Success(app.locale.bw_import_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.import_status =
                            ImportStatus::Failure(app.locale.bw_import_err(err).into());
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
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.import_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path = self
            .tools
            .import_csv_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let inline = self.tools.import_csv_text.read(cx).value().to_string();
        let kind = if matches!(locale, Locale::ZhCn) {
            "浏览器 CSV"
        } else {
            "browser CSV"
        };
        let source = match PayloadSource::from_inputs(&path, &inline, kind, locale) {
            Ok(source) => source,
            Err(err) => {
                self.tools.import_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.import_status = ImportStatus::Working(s.busy_csv_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read(locale)?;
            import_browser_csv(&text, now).map_err(|err| err.to_string())
        });

        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.import_status =
                            ImportStatus::Success(app.locale.csv_import_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.import_status =
                            ImportStatus::Failure(app.locale.csv_import_err(err).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// LWW-merge freshly imported entries into the live session.
    fn merge_imported(&mut self, entries: Vec<VaultEntry>, cx: &mut Context<Self>) {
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
        self.preload_brand_icons(cx);
    }

    /// Export every active entry into standard Bitwarden JSON at the chosen path.
    pub fn export_bitwarden(&mut self, cx: &mut Context<Self>) {
        let s = self.locale.s();
        let Some(session) = self.session.as_ref() else {
            self.tools.export_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        };
        let destination = self.tools.export_path.read(cx).value().trim().to_owned();
        if destination.is_empty() {
            self.tools.export_status = ImportStatus::Failure(s.err_export_dest.into());
            cx.notify();
            return;
        }
        let snapshot = session.snapshot.clone();
        let active = session.active_entry_count();
        self.tools.export_status = ImportStatus::Working(s.busy_export.into());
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
                    Ok(()) => {
                        ImportStatus::Success(app.locale.export_ok(active, &destination).into())
                    }
                    Err(err) => ImportStatus::Failure(app.locale.export_err(err).into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Import KeePass 2 XML from a file path or pasted document.
    pub fn import_keepass_xml(&mut self, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.keepass_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path = self
            .tools
            .import_keepass_xml_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let inline = self
            .tools
            .import_keepass_xml_text
            .read(cx)
            .value()
            .to_string();
        let source = match PayloadSource::from_inputs(&path, &inline, "KeePass XML", locale) {
            Ok(source) => source,
            Err(err) => {
                self.tools.keepass_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.keepass_status = ImportStatus::Working(s.busy_keepass_xml_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read(locale)?;
            import_keepass_xml(&text, now).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.keepass_status =
                            ImportStatus::Success(app.locale.keepass_import_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.keepass_status =
                            ImportStatus::Failure(app.locale.keepass_import_err(err).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Export every active entry as KeePass 2 XML to the shared export path.
    pub fn export_keepass_xml(&mut self, cx: &mut Context<Self>) {
        let s = self.locale.s();
        let Some(session) = self.session.as_ref() else {
            self.tools.export_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        };
        let destination = self.tools.export_path.read(cx).value().trim().to_owned();
        if destination.is_empty() {
            self.tools.export_status = ImportStatus::Failure(s.err_export_dest_xml.into());
            cx.notify();
            return;
        }
        let snapshot = session.snapshot.clone();
        let active = session.active_entry_count();
        self.tools.export_status = ImportStatus::Working(s.busy_export.into());
        self.mark_activity();
        cx.notify();
        let target = destination.clone();

        let handle = cx.background_executor().spawn(async move {
            let xml = export_keepass_xml(&snapshot).map_err(|err| err.to_string())?;
            atomic_write_bytes(&PathBuf::from(&target), xml.as_bytes())
                .map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                app.tools.export_status = match result {
                    Ok(()) => {
                        ImportStatus::Success(app.locale.export_ok_xml(active, &destination).into())
                    }
                    Err(err) => ImportStatus::Failure(app.locale.export_err(err).into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Import an encrypted KeePass KDBX 3/4 database with its own password.
    pub fn import_keepass_kdbx(&mut self, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.keepass_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path_text = self
            .tools
            .import_kdbx_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if path_text.is_empty() {
            self.tools.keepass_status = ImportStatus::Failure(s.err_kdbx_path.into());
            cx.notify();
            return;
        }
        let password = Zeroizing::new(self.tools.import_kdbx_password.read(cx).value().to_string());
        if password.is_empty() {
            self.tools.keepass_status = ImportStatus::Failure(s.err_kdbx_password.into());
            cx.notify();
            return;
        }
        self.tools.keepass_status = ImportStatus::Working(s.busy_kdbx_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();
        let path = PathBuf::from(&path_text);

        let handle = cx.background_executor().spawn(async move {
            let bytes = fs::read(&path).map_err(|err| locale.read_file_err(&path_text, err))?;
            import_keepass_kdbx(&bytes, &password, now).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.keepass_status =
                            ImportStatus::Success(app.locale.kdbx_import_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.keepass_status =
                            ImportStatus::Failure(app.locale.kdbx_import_err(err).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Import a 1Password `.1pux` archive from disk.
    pub fn import_1password_1pux(&mut self, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.onepassword_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path_text = self
            .tools
            .import_1pux_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        if path_text.is_empty() {
            self.tools.onepassword_status =
                ImportStatus::Failure(locale.missing_payload("1Password 1PUX").into());
            cx.notify();
            return;
        }
        self.tools.onepassword_status = ImportStatus::Working(s.busy_1pux_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();
        let path = PathBuf::from(&path_text);

        let handle = cx.background_executor().spawn(async move {
            let bytes = fs::read(&path).map_err(|err| locale.read_file_err(&path_text, err))?;
            import_1password_1pux(&bytes, now).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.onepassword_status =
                            ImportStatus::Success(app.locale.onepassword_1pux_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.onepassword_status =
                            ImportStatus::Failure(app.locale.onepassword_import_err(err).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Import a 1Password CSV export from a file path or pasted text.
    pub fn import_1password_csv(&mut self, cx: &mut Context<Self>) {
        let locale = self.locale;
        let s = locale.s();
        if self.session.is_none() {
            self.tools.onepassword_status = ImportStatus::Failure(s.err_unlock_first.into());
            cx.notify();
            return;
        }
        let path = self
            .tools
            .import_1p_csv_path
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let inline = self.tools.import_1p_csv_text.read(cx).value().to_string();
        let source = match PayloadSource::from_inputs(&path, &inline, "1Password CSV", locale) {
            Ok(source) => source,
            Err(err) => {
                self.tools.onepassword_status = ImportStatus::Failure(err.into());
                cx.notify();
                return;
            }
        };
        self.tools.onepassword_status = ImportStatus::Working(s.busy_1p_csv_import.into());
        self.mark_activity();
        cx.notify();
        let now = now_ms();

        let handle = cx.background_executor().spawn(async move {
            let text = source.read(locale)?;
            import_1password_csv(&text, now).map_err(|err| err.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                match result {
                    Ok(entries) => {
                        let count = entries.len();
                        app.merge_imported(entries, cx);
                        app.tools.onepassword_status =
                            ImportStatus::Success(app.locale.onepassword_csv_ok(count).into());
                        app.persist(cx);
                    }
                    Err(err) => {
                        app.tools.onepassword_status =
                            ImportStatus::Failure(app.locale.onepassword_import_err(err).into());
                    }
                }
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
        if extension_id.trim().is_empty() {
            self.tools.manifest_status =
                ImportStatus::Failure(self.locale.enter_extension_id().into());
            self.mark_activity();
            cx.notify();
            return;
        }
        let host_path = self.tools.native_host_path.read(cx).value().to_string();
        match native_host_manifest_preview(target, &host_path, &extension_id) {
            Ok(manifest) => {
                cx.write_to_clipboard(ClipboardItem::new_string(manifest));
                self.tools.manifest_target = target;
                self.tools.manifest_status =
                    ImportStatus::Success(self.locale.manifest_copied(target).into());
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
        let s = self.locale.s();
        let current = self.tools.current_password.read(cx).value().to_string();
        let new = self.tools.new_password.read(cx).value().to_string();
        let confirm = self.tools.confirm_password.read(cx).value().to_string();

        if current.is_empty() || new.is_empty() {
            self.tools.rotate_status = ImportStatus::Failure(s.err_rotate_empty.into());
            cx.notify();
            return;
        }
        if new != confirm {
            self.tools.rotate_status = ImportStatus::Failure(s.err_rotate_mismatch.into());
            cx.notify();
            return;
        }
        if new.len() < 8 {
            self.tools.rotate_status = ImportStatus::Failure(s.err_rotate_short.into());
            cx.notify();
            return;
        }
        let Some(path) = self
            .session
            .as_ref()
            .and_then(|session| session.path.clone())
        else {
            self.tools.rotate_status = ImportStatus::Failure(s.err_rotate_demo.into());
            cx.notify();
            return;
        };

        let params = vault_kdf_params();
        let backup_dir = path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
            .join("backups");
        self.tools.rotate_status = ImportStatus::Working(s.busy_rotate.into());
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
                            app.locale
                                .rotate_ok_status(&backup_dir.display().to_string())
                                .into(),
                        );
                        app.status = Some(app.locale.s().status_rotate_plain.into());
                        // A rotated master password must never stay enrolled in
                        // Windows Hello: clear the stale DPAPI secret right away.
                        if let Some(path) = app
                            .session
                            .as_ref()
                            .and_then(|session| session.path.clone())
                        {
                            match crate::windows_hello::clear_hello_for_vault(&path) {
                                Ok(removed) => {
                                    if removed {
                                        app.hello_enrolled = false;
                                        app.hello_status = ImportStatus::Success(
                                            app.locale.s().status_hello_cleared_rotate.into(),
                                        );
                                    }
                                }
                                Err(err) => {
                                    app.hello_status = ImportStatus::Failure(err.into());
                                    app.hello_enrolled = false;
                                }
                            }
                        }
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
                            ImportStatus::Failure(app.locale.rotate_err(err).into());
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
        let handle = cx
            .background_executor()
            .spawn(async move { persist_vault(&path, &password, &salt, &snapshot, params) });
        cx.spawn(async move |this, cx| {
            let result = handle.await;
            this.update(cx, |app, cx| {
                if let Err(err) = result {
                    app.status = Some(app.locale.save_vault_err(err).into());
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
    fn from_inputs(path: &str, inline: &str, what: &str, locale: Locale) -> Result<Self, String> {
        let path = path.trim();
        if path.is_empty() {
            let inline = inline.trim();
            if inline.is_empty() {
                return Err(locale.missing_payload(what));
            }
            return Ok(Self::Inline(inline.to_owned()));
        }
        Ok(Self::File(PathBuf::from(path)))
    }

    fn read(&self, locale: Locale) -> Result<String, String> {
        match self {
            Self::Inline(text) => Ok(text.clone()),
            Self::File(path) => fs::read_to_string(path)
                .map_err(|err| locale.read_file_err(&path.display().to_string(), err)),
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
    NeedsTwoFactor {
        providers: Vec<u32>,
    },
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
    locale: Locale,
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

    let protected_key = session
        .protected_symmetric_key
        .clone()
        .ok_or_else(|| locale.s().err_bw_no_key.to_owned())?;
    let vault_key = unwrap_protected_symmetric_key(&stretched, &protected_key)
        .map_err(|err| err.to_string())?;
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
