//! Desktop localization (`en`, `zh-CN`, `ja`, `ko`, `es`, `fr`), extensible for future locales.

use std::fs;
use std::path::PathBuf;

use aropass_sync_bw::BitwardenKdf;
use aropass_view_logic::WeaknessReason;

use crate::app::View;
use crate::logic::{AutoLockTimeout, BrowserHostTarget, PasswordStrength, SyncTab, ThemeSeed};

mod en;
mod es;
mod fr;
mod ja;
mod ko;
mod zh_cn;

pub use en::EN;
pub use es::ES;
pub use fr::FR;
pub use ja::JA;
pub use ko::KO;
pub use zh_cn::ZH_CN;

/// Active UI locale used to resolve strings at render time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    ZhCn,
    Ja,
    Ko,
    Es,
    Fr,
}

impl Locale {
    /// Every locale the UI can render, in switcher order.
    ///
    /// Kept as the single source of truth for the locale parity tests and for
    /// wiring any future locale-aware UI, so it is intentionally unused at runtime.
    #[allow(dead_code)]
    pub const ALL: [Self; 6] = [Self::En, Self::ZhCn, Self::Ja, Self::Ko, Self::Es, Self::Fr];

    /// Resolve a locale from a BCP-47 / OS language tag (`zh-CN`, `zh_Hans`, `ja-JP`, `en-US`, etc.).
    #[must_use]
    pub fn from_tag(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("zh") {
            Self::ZhCn
        } else if lower.starts_with("ja") {
            Self::Ja
        } else if lower.starts_with("ko") {
            Self::Ko
        } else if lower.starts_with("es") {
            Self::Es
        } else if lower.starts_with("fr") {
            Self::Fr
        } else {
            Self::En
        }
    }

    /// Borrow the static string table for this locale.
    #[must_use]
    pub const fn s(self) -> &'static Strings {
        match self {
            Self::En => &EN,
            Self::ZhCn => &ZH_CN,
            Self::Ja => &JA,
            Self::Ko => &KO,
            Self::Es => &ES,
            Self::Fr => &FR,
        }
    }

    #[must_use]
    pub const fn view_label(self, view: View) -> &'static str {
        match (self, view) {
            (Self::En, View::Passwords) => "Passwords",
            (Self::En, View::Authenticator) => "Authenticator",
            (Self::En, View::Watchtower) => "Security",
            (Self::En, View::Sync) => "Sync",
            (Self::En, View::Settings) => "Settings",
            (Self::ZhCn, View::Passwords) => "密码",
            (Self::ZhCn, View::Authenticator) => "验证器",
            (Self::ZhCn, View::Watchtower) => "安全体检",
            (Self::ZhCn, View::Sync) => "同步",
            (Self::ZhCn, View::Settings) => "设置",
            (Self::Ja, View::Passwords) => "パスワード",
            (Self::Ja, View::Authenticator) => "認証コード",
            (Self::Ja, View::Watchtower) => "セキュリティ",
            (Self::Ja, View::Sync) => "同期",
            (Self::Ja, View::Settings) => "設定",
            (Self::Ko, View::Passwords) => "비밀번호",
            (Self::Ko, View::Authenticator) => "인증 코드",
            (Self::Ko, View::Watchtower) => "보안",
            (Self::Ko, View::Sync) => "동기화",
            (Self::Ko, View::Settings) => "설정",
            (Self::Es, View::Passwords) => "Contraseñas",
            (Self::Es, View::Authenticator) => "Autenticador",
            (Self::Es, View::Watchtower) => "Seguridad",
            (Self::Es, View::Sync) => "Sincronización",
            (Self::Es, View::Settings) => "Ajustes",
            (Self::Fr, View::Passwords) => "Mots de passe",
            (Self::Fr, View::Authenticator) => "Authentificateur",
            (Self::Fr, View::Watchtower) => "Sécurité",
            (Self::Fr, View::Sync) => "Synchronisation",
            (Self::Fr, View::Settings) => "Paramètres",
        }
    }

    #[must_use]
    pub const fn theme_seed_label(self, seed: ThemeSeed) -> &'static str {
        match (self, seed) {
            (Self::En, ThemeSeed::AropassViolet) => "Aropass Graphite",
            (Self::En, ThemeSeed::AropassBlue) => "Aropass Blue",
            (Self::En, ThemeSeed::Teal) => "Teal",
            (Self::En, ThemeSeed::Indigo) => "Indigo",
            (Self::En, ThemeSeed::Sage) => "Sage",
            (Self::En, ThemeSeed::Amber) => "Amber",
            (Self::ZhCn, ThemeSeed::AropassViolet) => "Aropass 石墨",
            (Self::ZhCn, ThemeSeed::AropassBlue) => "Aropass 蓝",
            (Self::ZhCn, ThemeSeed::Teal) => "青碧",
            (Self::ZhCn, ThemeSeed::Indigo) => "靛青",
            (Self::ZhCn, ThemeSeed::Sage) => "苔绿",
            (Self::ZhCn, ThemeSeed::Amber) => "琥珀",
            (Self::Ja, ThemeSeed::AropassViolet) => "Aropass グラファイト",
            (Self::Ja, ThemeSeed::AropassBlue) => "Aropass ブルー",
            (Self::Ja, ThemeSeed::Teal) => "ティール",
            (Self::Ja, ThemeSeed::Indigo) => "インディゴ",
            (Self::Ja, ThemeSeed::Sage) => "セージ",
            (Self::Ja, ThemeSeed::Amber) => "アンバー",
            (Self::Ko, ThemeSeed::AropassViolet) => "Aropass 그라파이트",
            (Self::Ko, ThemeSeed::AropassBlue) => "Aropass 블루",
            (Self::Ko, ThemeSeed::Teal) => "청록",
            (Self::Ko, ThemeSeed::Indigo) => "남색",
            (Self::Ko, ThemeSeed::Sage) => "세이지",
            (Self::Ko, ThemeSeed::Amber) => "앰버",
            (Self::Es, ThemeSeed::AropassViolet) => "Aropass Grafito",
            (Self::Es, ThemeSeed::AropassBlue) => "Aropass Azul",
            (Self::Es, ThemeSeed::Teal) => "Verde azulado",
            (Self::Es, ThemeSeed::Indigo) => "Índigo",
            (Self::Es, ThemeSeed::Sage) => "Salvia",
            (Self::Es, ThemeSeed::Amber) => "Ámbar",
            (Self::Fr, ThemeSeed::AropassViolet) => "Aropass Graphite",
            (Self::Fr, ThemeSeed::AropassBlue) => "Aropass Bleu",
            (Self::Fr, ThemeSeed::Teal) => "Turquoise",
            (Self::Fr, ThemeSeed::Indigo) => "Indigo",
            (Self::Fr, ThemeSeed::Sage) => "Sauge",
            (Self::Fr, ThemeSeed::Amber) => "Ambre",
        }
    }

    #[must_use]
    pub const fn sync_tab_label(self, tab: SyncTab) -> &'static str {
        match (self, tab) {
            (Self::En, SyncTab::WebDav) => "WebDAV",
            (Self::ZhCn, SyncTab::WebDav) => "WebDAV",
            (Self::Ja, SyncTab::WebDav) => "WebDAV",
            (Self::Ko, SyncTab::WebDav) => "WebDAV",
            (Self::Es, SyncTab::WebDav) => "WebDAV",
            (Self::Fr, SyncTab::WebDav) => "WebDAV",
            (Self::En, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::ZhCn, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::Ja, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::Ko, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::Es, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::Fr, SyncTab::Bitwarden) => "Bitwarden / Vaultwarden",
            (Self::En, SyncTab::Cloud) => "Aropass Cloud",
            (Self::ZhCn, SyncTab::Cloud) => "Aropass 云同步",
            (Self::Ja, SyncTab::Cloud) => "Aropass Cloud",
            (Self::Ko, SyncTab::Cloud) => "Aropass Cloud",
            (Self::Es, SyncTab::Cloud) => "Aropass Cloud",
            (Self::Fr, SyncTab::Cloud) => "Aropass Cloud",
        }
    }

    #[must_use]
    pub const fn sync_tab_blurb(self, tab: SyncTab) -> &'static str {
        match (self, tab) {
            (Self::En, SyncTab::WebDav) => {
                "Your vault is encrypted on this computer before it reaches a WebDAV server you own."
            }
            (Self::En, SyncTab::Bitwarden) => {
                "Sign in with your Bitwarden or Vaultwarden master password. Everything is decrypted on this computer."
            }
            (Self::En, SyncTab::Cloud) => {
                "Off by default. Turning it on creates an account ID and device digest before any request is made."
            }
            (Self::ZhCn, SyncTab::WebDav) => {
                "密码库先在这台电脑上加密，再存到你自己的 WebDAV 服务器。"
            }
            (Self::ZhCn, SyncTab::Bitwarden) => {
                "用 Bitwarden 或 Vaultwarden 的主密码登录，所有内容只在这台电脑上解密。"
            }
            (Self::ZhCn, SyncTab::Cloud) => {
                "默认关闭。打开后才会生成账号标识和设备摘要，之后才会联网。"
            }
            (Self::Ja, SyncTab::WebDav) => {
                "保管庫はこのパソコンで暗号化してから、ご自身の WebDAV サーバーに保存されます。"
            }
            (Self::Ja, SyncTab::Bitwarden) => {
                "Bitwarden または Vaultwarden のマスターパスワードでログインします。復号はすべてこのパソコンで行います。"
            }
            (Self::Ja, SyncTab::Cloud) => {
                "既定ではオフです。オンにすると、通信の前にアカウント ID と端末ダイジェストを作成します。"
            }
            (Self::Ko, SyncTab::WebDav) => {
                "보관함은 이 컴퓨터에서 암호화한 뒤 직접 운영하는 WebDAV 서버로 전송됩니다."
            }
            (Self::Ko, SyncTab::Bitwarden) => {
                "Bitwarden 또는 Vaultwarden 마스터 비밀번호로 로그인합니다. 모든 복호화는 이 컴퓨터에서 이루어집니다."
            }
            (Self::Ko, SyncTab::Cloud) => {
                "기본값은 꺼짐입니다. 켜면 요청을 보내기 전에 계정 ID와 기기 다이제스트를 만듭니다."
            }
            (Self::Es, SyncTab::WebDav) => {
                "Tu caja fuerte se cifra en este ordenador antes de llegar a un servidor WebDAV tuyo."
            }
            (Self::Es, SyncTab::Bitwarden) => {
                "Inicia sesión con tu contraseña maestra de Bitwarden o Vaultwarden. Todo se descifra en este ordenador."
            }
            (Self::Es, SyncTab::Cloud) => {
                "Desactivado por defecto. Al activarlo se crean un ID de cuenta y un resumen del dispositivo antes de cualquier petición."
            }
            (Self::Fr, SyncTab::WebDav) => {
                "Votre coffre est chiffré sur cet ordinateur avant d'atteindre votre propre serveur WebDAV."
            }
            (Self::Fr, SyncTab::Bitwarden) => {
                "Connectez-vous avec votre mot de passe principal Bitwarden ou Vaultwarden. Tout est déchiffré sur cet ordinateur."
            }
            (Self::Fr, SyncTab::Cloud) => {
                "Désactivé par défaut. L'activer crée un ID de compte et une empreinte d'appareil avant toute requête."
            }
        }
    }

    #[must_use]
    pub const fn auto_lock_label(self, timeout: AutoLockTimeout) -> &'static str {
        match (self, timeout) {
            (Self::En, AutoLockTimeout::Off) => "Off",
            (Self::En, AutoLockTimeout::FiveMinutes) => "5 min",
            (Self::En, AutoLockTimeout::FifteenMinutes) => "15 min",
            (Self::En, AutoLockTimeout::ThirtyMinutes) => "30 min",
            (Self::ZhCn, AutoLockTimeout::Off) => "关闭",
            (Self::ZhCn, AutoLockTimeout::FiveMinutes) => "5 分钟",
            (Self::ZhCn, AutoLockTimeout::FifteenMinutes) => "15 分钟",
            (Self::ZhCn, AutoLockTimeout::ThirtyMinutes) => "30 分钟",
            (Self::Ja, AutoLockTimeout::Off) => "オフ",
            (Self::Ja, AutoLockTimeout::FiveMinutes) => "5 分",
            (Self::Ja, AutoLockTimeout::FifteenMinutes) => "15 分",
            (Self::Ja, AutoLockTimeout::ThirtyMinutes) => "30 分",
            (Self::Ko, AutoLockTimeout::Off) => "끔",
            (Self::Ko, AutoLockTimeout::FiveMinutes) => "5분",
            (Self::Ko, AutoLockTimeout::FifteenMinutes) => "15분",
            (Self::Ko, AutoLockTimeout::ThirtyMinutes) => "30분",
            (Self::Es, AutoLockTimeout::Off) => "Desactivado",
            (Self::Es, AutoLockTimeout::FiveMinutes) => "5 min",
            (Self::Es, AutoLockTimeout::FifteenMinutes) => "15 min",
            (Self::Es, AutoLockTimeout::ThirtyMinutes) => "30 min",
            (Self::Fr, AutoLockTimeout::Off) => "Désactivé",
            (Self::Fr, AutoLockTimeout::FiveMinutes) => "5 min",
            (Self::Fr, AutoLockTimeout::FifteenMinutes) => "15 min",
            (Self::Fr, AutoLockTimeout::ThirtyMinutes) => "30 min",
        }
    }

    #[must_use]
    pub const fn auto_lock_caption(self, timeout: AutoLockTimeout) -> &'static str {
        match (self, timeout) {
            (Self::En, AutoLockTimeout::Off) => "Stays unlocked until you lock it.",
            (Self::En, AutoLockTimeout::FiveMinutes) => "Locks after 5 minutes without input.",
            (Self::En, AutoLockTimeout::FifteenMinutes) => "Locks after 15 minutes without input.",
            (Self::En, AutoLockTimeout::ThirtyMinutes) => "Locks after 30 minutes without input.",
            (Self::ZhCn, AutoLockTimeout::Off) => "不会自动锁定，直到你手动锁定。",
            (Self::ZhCn, AutoLockTimeout::FiveMinutes) => "5 分钟没有操作就锁定。",
            (Self::ZhCn, AutoLockTimeout::FifteenMinutes) => "15 分钟没有操作就锁定。",
            (Self::ZhCn, AutoLockTimeout::ThirtyMinutes) => "30 分钟没有操作就锁定。",
            (Self::Ja, AutoLockTimeout::Off) => "手動でロックするまで解除されたままです。",
            (Self::Ja, AutoLockTimeout::FiveMinutes) => "5 分間操作がないとロックします。",
            (Self::Ja, AutoLockTimeout::FifteenMinutes) => "15 分間操作がないとロックします。",
            (Self::Ja, AutoLockTimeout::ThirtyMinutes) => "30 分間操作がないとロックします。",
            (Self::Ko, AutoLockTimeout::Off) => "직접 잠글 때까지 잠금이 해제된 상태로 유지됩니다.",
            (Self::Ko, AutoLockTimeout::FiveMinutes) => "5분 동안 입력이 없으면 잠깁니다.",
            (Self::Ko, AutoLockTimeout::FifteenMinutes) => "15분 동안 입력이 없으면 잠깁니다.",
            (Self::Ko, AutoLockTimeout::ThirtyMinutes) => "30분 동안 입력이 없으면 잠깁니다.",
            (Self::Es, AutoLockTimeout::Off) => "Permanece desbloqueada hasta que la bloquees.",
            (Self::Es, AutoLockTimeout::FiveMinutes) => "Se bloquea tras 5 minutos sin actividad.",
            (Self::Es, AutoLockTimeout::FifteenMinutes) => {
                "Se bloquea tras 15 minutos sin actividad."
            }
            (Self::Es, AutoLockTimeout::ThirtyMinutes) => {
                "Se bloquea tras 30 minutos sin actividad."
            }
            (Self::Fr, AutoLockTimeout::Off) => {
                "Reste déverrouillé jusqu'à ce que vous le verrouilliez."
            }
            (Self::Fr, AutoLockTimeout::FiveMinutes) => {
                "Se verrouille après 5 minutes sans activité."
            }
            (Self::Fr, AutoLockTimeout::FifteenMinutes) => {
                "Se verrouille après 15 minutes sans activité."
            }
            (Self::Fr, AutoLockTimeout::ThirtyMinutes) => {
                "Se verrouille après 30 minutes sans activité."
            }
        }
    }

    #[must_use]
    pub const fn strength_label(self, strength: PasswordStrength) -> &'static str {
        match (self, strength) {
            (Self::En, PasswordStrength::Weak) => "Weak",
            (Self::En, PasswordStrength::Fair) => "Fair",
            (Self::En, PasswordStrength::Strong) => "Strong",
            (Self::En, PasswordStrength::VeryStrong) => "Very strong",
            (Self::ZhCn, PasswordStrength::Weak) => "弱",
            (Self::ZhCn, PasswordStrength::Fair) => "一般",
            (Self::ZhCn, PasswordStrength::Strong) => "强",
            (Self::ZhCn, PasswordStrength::VeryStrong) => "很强",
            (Self::Ja, PasswordStrength::Weak) => "弱い",
            (Self::Ja, PasswordStrength::Fair) => "ふつう",
            (Self::Ja, PasswordStrength::Strong) => "強い",
            (Self::Ja, PasswordStrength::VeryStrong) => "非常に強い",
            (Self::Ko, PasswordStrength::Weak) => "취약",
            (Self::Ko, PasswordStrength::Fair) => "보통",
            (Self::Ko, PasswordStrength::Strong) => "강함",
            (Self::Ko, PasswordStrength::VeryStrong) => "매우 강함",
            (Self::Es, PasswordStrength::Weak) => "Débil",
            (Self::Es, PasswordStrength::Fair) => "Aceptable",
            (Self::Es, PasswordStrength::Strong) => "Fuerte",
            (Self::Es, PasswordStrength::VeryStrong) => "Muy fuerte",
            (Self::Fr, PasswordStrength::Weak) => "Faible",
            (Self::Fr, PasswordStrength::Fair) => "Moyen",
            (Self::Fr, PasswordStrength::Strong) => "Fort",
            (Self::Fr, PasswordStrength::VeryStrong) => "Très fort",
        }
    }

    #[must_use]
    pub const fn weakness_label(self, reason: WeaknessReason) -> &'static str {
        match (self, reason) {
            (Self::En, WeaknessReason::TooShort) => "Too short",
            (Self::En, WeaknessReason::NoCharacterDiversity) => "Too few character types",
            (Self::En, WeaknessReason::RepeatedPattern) => "Repeating pattern",
            (Self::ZhCn, WeaknessReason::TooShort) => "太短",
            (Self::ZhCn, WeaknessReason::NoCharacterDiversity) => "字符类型太少",
            (Self::ZhCn, WeaknessReason::RepeatedPattern) => "有重复片段",
            (Self::Ja, WeaknessReason::TooShort) => "短すぎます",
            (Self::Ja, WeaknessReason::NoCharacterDiversity) => "文字種が少なすぎます",
            (Self::Ja, WeaknessReason::RepeatedPattern) => "繰り返しパターンがあります",
            (Self::Ko, WeaknessReason::TooShort) => "너무 짧음",
            (Self::Ko, WeaknessReason::NoCharacterDiversity) => "문자 종류가 너무 적음",
            (Self::Ko, WeaknessReason::RepeatedPattern) => "반복 패턴 있음",
            (Self::Es, WeaknessReason::TooShort) => "Demasiado corta",
            (Self::Es, WeaknessReason::NoCharacterDiversity) => "Muy pocos tipos de caracteres",
            (Self::Es, WeaknessReason::RepeatedPattern) => "Patrón repetido",
            (Self::Fr, WeaknessReason::TooShort) => "Trop court",
            (Self::Fr, WeaknessReason::NoCharacterDiversity) => "Trop peu de types de caractères",
            (Self::Fr, WeaknessReason::RepeatedPattern) => "Motif répétitif",
        }
    }

    #[must_use]
    pub const fn host_target_label(self, target: BrowserHostTarget) -> &'static str {
        match target {
            BrowserHostTarget::Chromium => "Chrome / Edge",
            BrowserHostTarget::Firefox => "Firefox",
        }
    }

    #[must_use]
    pub fn items_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} items"),
            Self::ZhCn => format!("{n} 项"),
            Self::Ja => format!("{n} 件"),
            Self::Ko => format!("{n}개 항목"),
            Self::Es => format!("{n} elementos"),
            Self::Fr => format!("{n} éléments"),
        }
    }

    #[must_use]
    pub fn entries_of_total(self, shown: usize, total: usize) -> String {
        match self {
            Self::En => format!("{shown} of {total}"),
            Self::ZhCn => format!("{shown} / {total} 条"),
            Self::Ja => format!("{total} 件中 {shown} 件"),
            Self::Ko => format!("{total}개 중 {shown}개"),
            Self::Es => format!("{shown} de {total}"),
            Self::Fr => format!("{shown} sur {total}"),
        }
    }

    #[must_use]
    pub fn codes_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} codes"),
            Self::ZhCn => format!("{n} 个验证码"),
            Self::Ja => format!("{n} 件のコード"),
            Self::Ko => format!("{n}개 코드"),
            Self::Es => format!("{n} códigos"),
            Self::Fr => format!("{n} codes"),
        }
    }

    #[must_use]
    pub fn entries_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} entries"),
            Self::ZhCn => format!("{n} 条"),
            Self::Ja => format!("{n} 件"),
            Self::Ko => format!("{n}개 항목"),
            Self::Es => format!("{n} entradas"),
            Self::Fr => format!("{n} entrées"),
        }
    }

    #[must_use]
    pub fn flagged_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} issues"),
            Self::ZhCn => format!("{n} 项风险"),
            Self::Ja => format!("{n} 件のリスク"),
            Self::Ko => format!("{n}개 문제"),
            Self::Es => format!("{n} problemas"),
            Self::Fr => format!("{n} problèmes"),
        }
    }

    #[must_use]
    pub fn strength_badge(self, strength: PasswordStrength, bits: f64) -> String {
        let label = self.strength_label(strength);
        match self {
            Self::En => format!("{label} · ~{bits:.0} bits"),
            Self::ZhCn => format!("{label} · 约 {bits:.0} 位"),
            Self::Ja => format!("{label} · 約 {bits:.0} ビット"),
            Self::Ko => format!("{label} · 약 {bits:.0}비트"),
            Self::Es => format!("{label} · ~{bits:.0} bits"),
            Self::Fr => format!("{label} · ~{bits:.0} bits"),
        }
    }

    #[must_use]
    pub fn seconds_remaining(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s left"),
            Self::ZhCn => format!("剩余 {left} 秒"),
            Self::Ja => format!("残り {left} 秒"),
            Self::Ko => format!("{left}초 남음"),
            Self::Es => format!("{left}s restantes"),
            Self::Fr => format!("{left}s restantes"),
        }
    }

    #[must_use]
    pub fn seconds_short(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s"),
            Self::ZhCn => format!("{left} 秒"),
            Self::Ja => format!("{left} 秒"),
            Self::Ko => format!("{left}초"),
            Self::Es => format!("{left}s"),
            Self::Fr => format!("{left}s"),
        }
    }

    #[must_use]
    pub fn previous_code(self, previous: Option<&str>) -> String {
        let code = previous.unwrap_or("—");
        match self {
            Self::En => format!("previous {code}"),
            Self::ZhCn => format!("上一组 {code}"),
            Self::Ja => format!("前 {code}"),
            Self::Ko => format!("이전 {code}"),
            Self::Es => format!("anterior {code}"),
            Self::Fr => format!("précédent {code}"),
        }
    }

    #[must_use]
    pub fn next_code(self, next: Option<&str>) -> String {
        let code = next.unwrap_or("—");
        match self {
            Self::En => format!("next {code}"),
            Self::ZhCn => format!("下一组 {code}"),
            Self::Ja => format!("次 {code}"),
            Self::Ko => format!("다음 {code}"),
            Self::Es => format!("siguiente {code}"),
            Self::Fr => format!("suivant {code}"),
        }
    }

    #[must_use]
    pub fn entry_footer(self, id: &str, ts_sec: u64) -> String {
        match self {
            Self::En => format!("ID {id} · updated {ts_sec}"),
            Self::ZhCn => format!("ID {id} · 更新于 {ts_sec}"),
            Self::Ja => format!("ID {id} · 更新 {ts_sec}"),
            Self::Ko => format!("ID {id} · 업데이트 {ts_sec}"),
            Self::Es => format!("ID {id} · actualizado {ts_sec}"),
            Self::Fr => format!("ID {id} · mis à jour {ts_sec}"),
        }
    }

    #[must_use]
    pub fn clipboard_clears_in(self, left: u64) -> String {
        match self {
            Self::En => format!("Clipboard clears in {left}s."),
            Self::ZhCn => format!("剪贴板 {left} 秒后清空。"),
            Self::Ja => format!("クリップボードは {left} 秒後に消去されます。"),
            Self::Ko => format!("클립보드는 {left}초 후에 지워집니다."),
            Self::Es => format!("El portapapeles se borra en {left}s."),
            Self::Fr => format!("Le presse-papiers sera vidé dans {left}s."),
        }
    }

    #[must_use]
    pub fn auto_locked(self, timeout: AutoLockTimeout) -> String {
        let budget = self.auto_lock_label(timeout);
        match self {
            Self::En => format!("Locked after {budget} of inactivity."),
            Self::ZhCn => format!("闲置 {budget} 后已自动锁定。"),
            Self::Ja => format!("無操作 {budget} でロックしました。"),
            Self::Ko => format!("{budget} 동안 입력이 없어 잠겼습니다."),
            Self::Es => format!("Bloqueada tras {budget} de inactividad."),
            Self::Fr => format!("Verrouillé après {budget} d'inactivité."),
        }
    }

    #[must_use]
    pub fn auto_lock_selected(self, timeout: AutoLockTimeout) -> String {
        let cap = self.auto_lock_caption(timeout);
        match self {
            Self::En => format!("Auto-lock: {cap}"),
            Self::ZhCn => format!("自动锁定：{cap}"),
            Self::Ja => format!("自動ロック：{cap}"),
            Self::Ko => format!("자동 잠금: {cap}"),
            Self::Es => format!("Bloqueo automático: {cap}"),
            Self::Fr => format!("Verrouillage auto : {cap}"),
        }
    }

    #[must_use]
    pub fn clipboard_armed_status(self, secs: u64) -> String {
        match self {
            Self::En => format!("Clipboard clears {secs}s after copying."),
            Self::ZhCn => format!("复制后 {secs} 秒自动清空剪贴板。"),
            Self::Ja => format!("コピー後 {secs} 秒でクリップボードを消去します。"),
            Self::Ko => format!("복사 후 {secs}초 뒤 클립보드를 지웁니다."),
            Self::Es => format!("El portapapeles se borra {secs}s después de copiar."),
            Self::Fr => format!("Le presse-papiers est vidé {secs}s après la copie."),
        }
    }

    #[must_use]
    pub fn nothing_to_copy(self, label: &str) -> String {
        match self {
            Self::En => format!("Nothing to copy for {label}."),
            Self::ZhCn => format!("{label}是空的，没有可复制的内容。"),
            Self::Ja => format!("{label} にコピーできる内容がありません。"),
            Self::Ko => format!("{label}에 복사할 내용이 없습니다."),
            Self::Es => format!("No hay nada que copiar de {label}."),
            Self::Fr => format!("Rien à copier pour {label}."),
        }
    }

    #[must_use]
    pub fn copied_status(self, label: &str, left: Option<u64>) -> String {
        match (self, left) {
            (Self::En, Some(l)) => format!("{label} copied · clears in {l}s"),
            (Self::En, None) => format!("{label} copied."),
            (Self::ZhCn, Some(l)) => format!("已复制{label} · {l} 秒后清空"),
            (Self::ZhCn, None) => format!("已复制{label}。"),
            (Self::Ja, Some(l)) => format!("{label} をコピーしました · {l} 秒後に消去"),
            (Self::Ja, None) => format!("{label} をコピーしました。"),
            (Self::Ko, Some(l)) => format!("{label} 복사됨 · {l}초 후 지워짐"),
            (Self::Ko, None) => format!("{label}을(를) 복사했습니다."),
            (Self::Es, Some(l)) => format!("{label} copiado · se borra en {l}s"),
            (Self::Es, None) => format!("{label} copiado."),
            (Self::Fr, Some(l)) => format!("{label} copié · effacement dans {l}s"),
            (Self::Fr, None) => format!("{label} copié."),
        }
    }

    #[must_use]
    pub fn vault_opened_status(self, created: bool, path: &str) -> String {
        match (self, created) {
            (Self::En, true) => format!("New vault created at {path}"),
            (Self::En, false) => format!("Vault unlocked: {path}"),
            (Self::ZhCn, true) => format!("已在 {path} 新建密码库"),
            (Self::ZhCn, false) => format!("已解锁密码库：{path}"),
            (Self::Ja, true) => format!("{path} に新しい保管庫を作成しました"),
            (Self::Ja, false) => format!("保管庫のロックを解除しました：{path}"),
            (Self::Ko, true) => format!("{path}에 새 보관함을 만들었습니다"),
            (Self::Ko, false) => format!("보관함 잠금 해제: {path}"),
            (Self::Es, true) => format!("Nueva caja fuerte creada en {path}"),
            (Self::Es, false) => format!("Caja fuerte desbloqueada: {path}"),
            (Self::Fr, true) => format!("Nouveau coffre créé dans {path}"),
            (Self::Fr, false) => format!("Coffre déverrouillé : {path}"),
        }
    }

    /// Status line after a template fills the editor's empty/auto-filled fields.
    #[must_use]
    pub fn template_applied_status(self, label: &str) -> String {
        match self {
            Self::En => format!("Template applied: {label}"),
            Self::ZhCn => format!("已应用模板：{label}"),
            Self::Ja => format!("テンプレートを適用しました：{label}"),
            Self::Ko => format!("템플릿을 적용했습니다: {label}"),
            Self::Es => format!("Plantilla aplicada: {label}"),
            Self::Fr => format!("Modèle appliqué : {label}"),
        }
    }

    /// Status line when a template left user-typed folder or notes untouched.
    #[must_use]
    pub const fn template_kept_status(self) -> &'static str {
        match self {
            Self::En => "Template applied; your own text was kept",
            Self::ZhCn => "已应用模板；你填写的内容保持不变",
            Self::Ja => "テンプレートを適用しました。入力済みの内容は保持されています",
            Self::Ko => "템플릿을 적용했습니다. 직접 입력한 내용은 그대로 유지됩니다",
            Self::Es => "Plantilla aplicada; tu texto se ha conservado",
            Self::Fr => "Modèle appliqué ; votre texte a été conservé",
        }
    }

    #[must_use]
    pub fn kdf_summary(self, kdf: BitwardenKdf) -> String {
        match (self, kdf) {
            (Self::En, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations} iterations")
            }
            (
                Self::En,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!(
                "Argon2id · {iterations} iterations · {memory_mib} MiB · {parallelism} lanes"
            ),
            (Self::ZhCn, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations} 次迭代")
            }
            (
                Self::ZhCn,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!("Argon2id · {iterations} 次迭代 · {memory_mib} MiB · {parallelism} 线程"),
            (Self::Ja, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations} 回")
            }
            (
                Self::Ja,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!("Argon2id · {iterations} 回 · {memory_mib} MiB · {parallelism} レーン"),
            (Self::Ko, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations}회")
            }
            (
                Self::Ko,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!("Argon2id · {iterations}회 · {memory_mib} MiB · {parallelism} 레인"),
            (Self::Es, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations} iteraciones")
            }
            (
                Self::Es,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!(
                "Argon2id · {iterations} iteraciones · {memory_mib} MiB · {parallelism} vías"
            ),
            (Self::Fr, BitwardenKdf::Pbkdf2Sha256 { iterations }) => {
                format!("PBKDF2-SHA256 · {iterations} itérations")
            }
            (
                Self::Fr,
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                },
            ) => format!(
                "Argon2id · {iterations} itérations · {memory_mib} MiB · {parallelism} voies"
            ),
        }
    }

    #[must_use]
    pub fn host_privacy_note(self, host_name: &str) -> String {
        match self {
            Self::En => format!(
                "Host {host_name} · Matches HTTPS and local HTTP only · No account ID, device ID, or vault secrets leave this device."
            ),
            Self::ZhCn => format!(
                "宿主 {host_name} · 仅匹配 HTTPS 和本机 HTTP · 账号 ID、设备 ID 及密码库内容均不会离开本机。"
            ),
            Self::Ja => format!(
                "ホスト {host_name} · 一致するのは HTTPS とローカル HTTP のみ · アカウント ID、端末 ID、保管庫の秘密は本機から出ません。"
            ),
            Self::Ko => format!(
                "호스트 {host_name} · HTTPS와 로컬 HTTP만 일치 · 계정 ID, 기기 ID, 보관함 비밀은 이 기기를 벗어나지 않습니다."
            ),
            Self::Es => format!(
                "Host {host_name} · Solo coincide con HTTPS y HTTP local · Ningún ID de cuenta, ID de dispositivo ni secreto de la caja fuerte sale de este dispositivo."
            ),
            Self::Fr => format!(
                "Hôte {host_name} · Correspond uniquement à HTTPS et au HTTP local · Aucun ID de compte, ID d'appareil ou secret du coffre ne quitte cet appareil."
            ),
        }
    }

    #[must_use]
    pub fn enter_extension_id(self) -> &'static str {
        match self {
            Self::En => "Enter an extension ID first.",
            Self::ZhCn => "请先填写扩展 ID。",
            Self::Ja => "先に拡張機能 ID を入力してください。",
            Self::Ko => "먼저 확장 프로그램 ID를 입력하세요.",
            Self::Es => "Introduce primero un ID de extensión.",
            Self::Fr => "Saisissez d'abord un ID d'extension.",
        }
    }

    #[must_use]
    pub fn manifest_copied(self, target: crate::logic::BrowserHostTarget) -> String {
        let label = target.label();
        match self {
            Self::En => format!("{label} connector config copied"),
            Self::ZhCn => format!("已复制 {label} 连接配置"),
            Self::Ja => format!("{label} の接続設定をコピーしました"),
            Self::Ko => format!("{label} 커넥터 설정을 복사했습니다"),
            Self::Es => format!("Configuración del conector {label} copiada"),
            Self::Fr => format!("Configuration du connecteur {label} copiée"),
        }
    }

    #[must_use]
    pub fn invalid_otpauth(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid otpauth link: {detail}"),
            Self::ZhCn => format!("otpauth 链接无效：{detail}"),
            Self::Ja => format!("otpauth リンクが無効です：{detail}"),
            Self::Ko => format!("otpauth 링크가 올바르지 않습니다: {detail}"),
            Self::Es => format!("Enlace otpauth no válido: {detail}"),
            Self::Fr => format!("Lien otpauth non valide : {detail}"),
        }
    }

    #[must_use]
    pub fn invalid_base32(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid Base32 key: {detail}"),
            Self::ZhCn => format!("Base32 密钥无效：{detail}"),
            Self::Ja => format!("Base32 キーが無効です：{detail}"),
            Self::Ko => format!("Base32 키가 올바르지 않습니다: {detail}"),
            Self::Es => format!("Clave Base32 no válida: {detail}"),
            Self::Fr => format!("Clé Base32 non valide : {detail}"),
        }
    }

    #[must_use]
    pub fn imported_authenticators(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} authenticator(s)."),
            Self::ZhCn => format!("已导入 {count} 个验证器。"),
            Self::Ja => format!("{count} 件の認証コードを取り込みました。"),
            Self::Ko => format!("{count}개 인증 코드를 가져왔습니다."),
            Self::Es => format!("Se importaron {count} autenticadores."),
            Self::Fr => format!("{count} authentificateurs importés."),
        }
    }

    #[must_use]
    pub fn import_failed(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Import failed: {detail}"),
            Self::ZhCn => format!("导入失败：{detail}"),
            Self::Ja => format!("取り込みに失敗しました：{detail}"),
            Self::Ko => format!("가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar: {detail}"),
            Self::Fr => format!("Échec de l'import : {detail}"),
        }
    }

    #[must_use]
    pub fn webdav_options_stamp(self, stamp: &str) -> String {
        match self {
            Self::En => format!("Connected · {stamp}"),
            Self::ZhCn => format!("已连接 · {stamp}"),
            Self::Ja => format!("接続済み · {stamp}"),
            Self::Ko => format!("연결됨 · {stamp}"),
            Self::Es => format!("Conectado · {stamp}"),
            Self::Fr => format!("Connecté · {stamp}"),
        }
    }

    #[must_use]
    pub fn webdav_connection_ok(self) -> &'static str {
        match self {
            Self::En => "Connected",
            Self::ZhCn => "连接正常",
            Self::Ja => "接続済み",
            Self::Ko => "연결됨",
            Self::Es => "Conectado",
            Self::Fr => "Connecté",
        }
    }

    #[must_use]
    pub fn sync_items_stamp(self, count: usize, stamp: &str) -> String {
        match self {
            Self::En => format!("{count} items · {stamp}"),
            Self::ZhCn => format!("{count} 个条目 · {stamp}"),
            Self::Ja => format!("{count} 件 · {stamp}"),
            Self::Ko => format!("{count}개 항목 · {stamp}"),
            Self::Es => format!("{count} elementos · {stamp}"),
            Self::Fr => format!("{count} éléments · {stamp}"),
        }
    }

    #[must_use]
    pub fn webdav_synced_status(self, count: usize, conflict_retried: bool) -> String {
        match (self, conflict_retried) {
            (Self::En, true) => format!("Synced {count} items after resolving a conflict."),
            (Self::En, false) => format!("Synced {count} items."),
            (Self::ZhCn, true) => format!("解决冲突后已同步 {count} 个条目。"),
            (Self::ZhCn, false) => format!("已同步 {count} 个条目。"),
            (Self::Ja, true) => format!("衝突を解消して {count} 件を同期しました。"),
            (Self::Ja, false) => format!("{count} 件を同期しました。"),
            (Self::Ko, true) => format!("충돌을 해결한 뒤 {count}개 항목을 동기화했습니다."),
            (Self::Ko, false) => format!("{count}개 항목을 동기화했습니다."),
            (Self::Es, true) => {
                format!("Se sincronizaron {count} elementos tras resolver un conflicto.")
            }
            (Self::Es, false) => format!("Se sincronizaron {count} elementos."),
            (Self::Fr, true) => {
                format!("{count} éléments synchronisés après résolution d'un conflit.")
            }
            (Self::Fr, false) => format!("{count} éléments synchronisés."),
        }
    }

    #[must_use]
    pub fn bw_2fa_prompt(self, providers_list: &str) -> String {
        match self {
            Self::En => format!(
                "This account needs two-factor. Supported methods: {providers_list} (0 = authenticator app, 1 = email, 3 = YubiKey). Enter the method and code, then sync again."
            ),
            Self::ZhCn => format!(
                "这个账号需要两步验证。可用方式：{providers_list}（0 = 验证器应用，1 = 邮箱，3 = YubiKey）。填好方式和验证码后再同步。"
            ),
            Self::Ja => format!(
                "このアカウントには 2 段階認証が必要です。利用できる方式：{providers_list}（0 = 認証アプリ、1 = メール、3 = YubiKey）。方式とコードを入力してから再度同期してください。"
            ),
            Self::Ko => format!(
                "이 계정에는 2단계 인증이 필요합니다. 사용 가능한 방식: {providers_list}(0 = 인증 앱, 1 = 이메일, 3 = YubiKey). 방식을 입력하고 코드를 넣은 뒤 다시 동기화하세요."
            ),
            Self::Es => format!(
                "Esta cuenta necesita verificación en dos pasos. Métodos admitidos: {providers_list} (0 = app de autenticación, 1 = correo, 3 = YubiKey). Introduce el método y el código, y vuelve a sincronizar."
            ),
            Self::Fr => format!(
                "Ce compte nécessite la validation en deux étapes. Méthodes prises en charge : {providers_list} (0 = application d'authentification, 1 = e-mail, 3 = YubiKey). Saisissez la méthode et le code, puis relancez la synchronisation."
            ),
        }
    }

    #[must_use]
    pub fn bw_synced_status(self, count: usize, folders: usize, skipped: usize) -> String {
        match self {
            Self::En => format!(
                "Merged {count} Bitwarden entries from {folders} folders; skipped {skipped} unsupported entries."
            ),
            Self::ZhCn => format!(
                "已合并 {folders} 个文件夹里的 {count} 条 Bitwarden 数据，跳过 {skipped} 条不支持的条目。"
            ),
            Self::Ja => format!(
                "{folders} 個のフォルダーから Bitwarden の {count} 件を統合し、対応していない {skipped} 件をスキップしました。"
            ),
            Self::Ko => format!(
                "{folders}개 폴더에서 Bitwarden 항목 {count}개를 병합하고, 지원하지 않는 {skipped}개는 건너뛰었습니다."
            ),
            Self::Es => format!(
                "Se combinaron {count} entradas de Bitwarden de {folders} carpetas; se omitieron {skipped} entradas no compatibles."
            ),
            Self::Fr => format!(
                "{count} entrées Bitwarden fusionnées depuis {folders} dossiers ; {skipped} entrées non prises en charge ignorées."
            ),
        }
    }

    #[must_use]
    pub fn cloud_enabled_status(self, account_uuid: &str, digest_short: &str) -> String {
        match self {
            Self::En => format!("Cloud on · account {account_uuid} · device {digest_short}"),
            Self::ZhCn => format!("云同步已开启 · 账号 {account_uuid} · 设备 {digest_short}"),
            Self::Ja => {
                format!("クラウド同期オン · アカウント {account_uuid} · 端末 {digest_short}")
            }
            Self::Ko => format!("클라우드 켜짐 · 계정 {account_uuid} · 기기 {digest_short}"),
            Self::Es => {
                format!("Nube activada · cuenta {account_uuid} · dispositivo {digest_short}")
            }
            Self::Fr => format!("Cloud activé · compte {account_uuid} · appareil {digest_short}"),
        }
    }

    #[must_use]
    pub fn cloud_plans_none(self) -> &'static str {
        match self {
            Self::En => "No plans yet",
            Self::ZhCn => "暂时没有套餐",
            Self::Ja => "プランはまだありません",
            Self::Ko => "아직 요금제가 없습니다",
            Self::Es => "Aún no hay planes",
            Self::Fr => "Aucune formule pour l'instant",
        }
    }

    #[must_use]
    pub fn cloud_quote_summary(self, tier: &str, plans: &str) -> String {
        match self {
            Self::En => format!("{tier} tier · {plans}"),
            Self::ZhCn => format!("{tier} 档 · {plans}"),
            Self::Ja => format!("{tier} プラン · {plans}"),
            Self::Ko => format!("{tier} 등급 · {plans}"),
            Self::Es => format!("Nivel {tier} · {plans}"),
            Self::Fr => format!("Formule {tier} · {plans}"),
        }
    }

    #[must_use]
    pub fn cloud_trial_summary(
        self,
        days: u32,
        bonus_days: u32,
        expires_at: &str,
        referral_code: &str,
    ) -> String {
        match self {
            Self::En => {
                format!(
                    "Trial {days}d (+{bonus_days}d referral) · ends {expires_at} · code {referral_code}"
                )
            }
            Self::ZhCn => {
                format!(
                    "试用 {days} 天（推荐加 {bonus_days} 天）· {expires_at} 到期 · 推荐码 {referral_code}"
                )
            }
            Self::Ja => {
                format!(
                    "体験 {days} 日（紹介 +{bonus_days} 日）· {expires_at} まで · コード {referral_code}"
                )
            }
            Self::Ko => {
                format!(
                    "체험 {days}일(추천 +{bonus_days}일) · {expires_at} 만료 · 코드 {referral_code}"
                )
            }
            Self::Es => {
                format!(
                    "Prueba de {days} días (+{bonus_days} días por referido) · termina el {expires_at} · código {referral_code}"
                )
            }
            Self::Fr => {
                format!(
                    "Essai de {days} j (+{bonus_days} j de parrainage) · fin le {expires_at} · code {referral_code}"
                )
            }
        }
    }

    #[must_use]
    pub fn cloud_status_summary(
        self,
        active: bool,
        until: &str,
        write_allowed: bool,
        read_allowed: bool,
    ) -> String {
        let (state, writes, reads) = match self {
            Self::En => (
                if active { "Active" } else { "Expired" },
                if write_allowed { "Allowed" } else { "Paused" },
                if read_allowed { "Open" } else { "Blocked" },
            ),
            Self::ZhCn => (
                if active { "生效中" } else { "已过期" },
                if write_allowed { "允许" } else { "暂停" },
                if read_allowed { "可用" } else { "受限" },
            ),
            Self::Ja => (
                if active { "有効" } else { "期限切れ" },
                if write_allowed { "許可" } else { "停止中" },
                if read_allowed { "可能" } else { "制限" },
            ),
            Self::Ko => (
                if active { "활성" } else { "만료" },
                if write_allowed { "허용" } else { "중지" },
                if read_allowed { "가능" } else { "차단" },
            ),
            Self::Es => (
                if active { "Activo" } else { "Caducado" },
                if write_allowed {
                    "permitida"
                } else {
                    "en pausa"
                },
                if read_allowed { "abierta" } else { "bloqueada" },
            ),
            Self::Fr => (
                if active { "Actif" } else { "Expiré" },
                if write_allowed {
                    "autorisée"
                } else {
                    "en pause"
                },
                if read_allowed { "ouverte" } else { "bloquée" },
            ),
        };
        match self {
            Self::En => format!("{state} · until {until} · writes {writes} · reads {reads}"),
            Self::ZhCn => format!("{state} · 有效期至 {until} · 写入{writes} · 读取{reads}"),
            Self::Ja => format!("{state} · {until} まで · 書き込み{writes} · 読み取り{reads}"),
            Self::Ko => format!("{state} · {until}까지 · 쓰기 {writes} · 읽기 {reads}"),
            Self::Es => format!("{state} · hasta {until} · escritura {writes} · lectura {reads}"),
            Self::Fr => format!("{state} · jusqu'au {until} · écriture {writes} · lecture {reads}"),
        }
    }

    #[must_use]
    pub fn cloud_referral_status(self, code: &str) -> String {
        match self {
            Self::En => format!("Referral code {code}."),
            Self::ZhCn => format!("推荐码：{code}。"),
            Self::Ja => format!("紹介コード {code}。"),
            Self::Ko => format!("추천 코드 {code}."),
            Self::Es => format!("Código de referido {code}."),
            Self::Fr => format!("Code de parrainage {code}."),
        }
    }

    #[must_use]
    pub fn cloud_redeemed_summary(
        self,
        outcome: &str,
        added_days: u32,
        paid_until: &str,
    ) -> String {
        match self {
            Self::En => format!("{outcome} · +{added_days} days · paid until {paid_until}"),
            Self::ZhCn => format!("{outcome} · 增加 {added_days} 天 · 付费至 {paid_until}"),
            Self::Ja => format!("{outcome} · +{added_days} 日 · {paid_until} まで有効"),
            Self::Ko => format!("{outcome} · +{added_days}일 · {paid_until}까지"),
            Self::Es => format!("{outcome} · +{added_days} días · pagado hasta {paid_until}"),
            Self::Fr => format!("{outcome} · +{added_days} jours · payé jusqu'au {paid_until}"),
        }
    }

    #[must_use]
    pub fn cloud_pulled_status(self, remote_count: usize, entitlement_active: bool) -> String {
        match (self, entitlement_active) {
            (Self::En, true) => format!("Merged {remote_count} cloud items · Plan active"),
            (Self::En, false) => format!(
                "Merged {remote_count} cloud items · Plan expired; downloads still available"
            ),
            (Self::ZhCn, true) => format!("已合并 {remote_count} 个云端条目 · 套餐生效中"),
            (Self::ZhCn, false) => {
                format!("已合并 {remote_count} 个云端条目 · 套餐已过期，仍可下载")
            }
            (Self::Ja, true) => {
                format!("クラウドの {remote_count} 件を統合しました · プラン有効")
            }
            (Self::Ja, false) => format!(
                "クラウドの {remote_count} 件を統合しました · プラン期限切れ、ダウンロードは可能"
            ),
            (Self::Ko, true) => {
                format!("클라우드 항목 {remote_count}개를 병합했습니다 · 요금제 활성")
            }
            (Self::Ko, false) => format!(
                "클라우드 항목 {remote_count}개를 병합했습니다 · 요금제 만료, 다운로드는 가능"
            ),
            (Self::Es, true) => {
                format!("Se combinaron {remote_count} elementos de la nube · Plan activo")
            }
            (Self::Es, false) => format!(
                "Se combinaron {remote_count} elementos de la nube · Plan caducado; las descargas siguen disponibles"
            ),
            (Self::Fr, true) => {
                format!("{remote_count} éléments cloud fusionnés · Formule active")
            }
            (Self::Fr, false) => format!(
                "{remote_count} éléments cloud fusionnés · Formule expirée ; les téléchargements restent possibles"
            ),
        }
    }

    #[must_use]
    pub fn cloud_pushed_status(self, version: u64, merged_remote: bool) -> String {
        match (self, merged_remote) {
            (Self::En, true) => format!("Uploaded version {version} after merging changes"),
            (Self::En, false) => format!("Uploaded version {version}"),
            (Self::ZhCn, true) => format!("已合并变更并上传版本 {version}"),
            (Self::ZhCn, false) => format!("已上传版本 {version}"),
            (Self::Ja, true) => {
                format!("変更を統合してバージョン {version} をアップロードしました")
            }
            (Self::Ja, false) => format!("バージョン {version} をアップロードしました"),
            (Self::Ko, true) => {
                format!("변경 사항을 병합한 뒤 버전 {version}을 업로드했습니다")
            }
            (Self::Ko, false) => format!("버전 {version}을 업로드했습니다"),
            (Self::Es, true) => format!("Versión {version} subida tras combinar los cambios"),
            (Self::Es, false) => format!("Versión {version} subida"),
            (Self::Fr, true) => format!("Version {version} envoyée après fusion des modifications"),
            (Self::Fr, false) => format!("Version {version} envoyée"),
        }
    }

    #[must_use]
    pub fn cloud_expired_notice(self) -> &'static str {
        match self {
            Self::En => {
                "Your subscription expired. Cloud writes are paused, but unlocking, exporting, and pulling still work. Nothing was deleted."
            }
            Self::ZhCn => "订阅已到期。云端写入暂停，但解锁、导出和拉取都还能用，数据没有删除。",
            Self::Ja => {
                "サブスクリプションの期限が切れました。クラウドへの書き込みは停止していますが、ロック解除・書き出し・取得は引き続き使えます。データは削除されていません。"
            }
            Self::Ko => {
                "구독이 만료되었습니다. 클라우드 쓰기는 중지되었지만 잠금 해제, 내보내기, 가져오기는 계속 사용할 수 있습니다. 삭제된 데이터는 없습니다."
            }
            Self::Es => {
                "Tu suscripción ha caducado. Las escrituras en la nube están en pausa, pero desbloquear, exportar y descargar siguen funcionando. No se ha eliminado nada."
            }
            Self::Fr => {
                "Votre abonnement a expiré. Les écritures cloud sont en pause, mais le déverrouillage, l'export et la récupération fonctionnent toujours. Rien n'a été supprimé."
            }
        }
    }

    #[must_use]
    pub fn bw_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} Bitwarden entries. Vault saved."),
            Self::ZhCn => format!("已导入 {count} 条 Bitwarden 数据，密码库已保存。"),
            Self::Ja => format!("Bitwarden の {count} 件を取り込み、保管庫を保存しました。"),
            Self::Ko => format!("Bitwarden 항목 {count}개를 가져오고 보관함을 저장했습니다."),
            Self::Es => {
                format!("Se importaron {count} entradas de Bitwarden. Caja fuerte guardada.")
            }
            Self::Fr => format!("{count} entrées Bitwarden importées. Coffre enregistré."),
        }
    }

    #[must_use]
    pub fn bw_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Bitwarden import failed: {detail}"),
            Self::ZhCn => format!("Bitwarden 导入失败：{detail}"),
            Self::Ja => format!("Bitwarden の取り込みに失敗しました：{detail}"),
            Self::Ko => format!("Bitwarden 가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar de Bitwarden: {detail}"),
            Self::Fr => format!("Échec de l'import Bitwarden : {detail}"),
        }
    }

    #[must_use]
    pub fn csv_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} browser logins. Vault saved."),
            Self::ZhCn => format!("已导入 {count} 条浏览器账号，密码库已保存。"),
            Self::Ja => {
                format!("ブラウザーのログイン情報を {count} 件取り込み、保管庫を保存しました。")
            }
            Self::Ko => format!("브라우저 로그인 정보 {count}개를 가져오고 보관함을 저장했습니다."),
            Self::Es => format!(
                "Se importaron {count} inicios de sesión del navegador. Caja fuerte guardada."
            ),
            Self::Fr => format!("{count} identifiants de navigateur importés. Coffre enregistré."),
        }
    }

    #[must_use]
    pub fn csv_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Browser CSV import failed: {detail}"),
            Self::ZhCn => format!("浏览器 CSV 导入失败：{detail}"),
            Self::Ja => format!("ブラウザー CSV の取り込みに失敗しました：{detail}"),
            Self::Ko => format!("브라우저 CSV 가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar el CSV del navegador: {detail}"),
            Self::Fr => format!("Échec de l'import du CSV du navigateur : {detail}"),
        }
    }

    #[must_use]
    pub fn export_ok(self, count: usize, path: &str) -> String {
        match self {
            Self::En => format!("Exported {count} entries to {path}."),
            Self::ZhCn => format!("已把 {count} 条导出到 {path}。"),
            Self::Ja => format!("{count} 件を {path} に書き出しました。"),
            Self::Ko => format!("{count}개 항목을 {path}에 내보냈습니다."),
            Self::Es => format!("Se exportaron {count} entradas a {path}."),
            Self::Fr => format!("{count} entrées exportées vers {path}."),
        }
    }

    #[must_use]
    pub fn export_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Export failed: {detail}"),
            Self::ZhCn => format!("导出失败：{detail}"),
            Self::Ja => format!("書き出しに失敗しました：{detail}"),
            Self::Ko => format!("내보내기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al exportar: {detail}"),
            Self::Fr => format!("Échec de l'export : {detail}"),
        }
    }

    #[must_use]
    pub fn rotate_ok_status(self, backup_dir: &str) -> String {
        match self {
            Self::En => format!("Master password changed. Backup kept in {backup_dir}."),
            Self::ZhCn => format!("主密码已修改，备份保存在 {backup_dir}。"),
            Self::Ja => format!(
                "マスターパスワードを変更しました。バックアップは {backup_dir} にあります。"
            ),
            Self::Ko => format!("마스터 비밀번호를 변경했습니다. 백업은 {backup_dir}에 있습니다."),
            Self::Es => format!("Contraseña maestra cambiada. Copia de seguridad en {backup_dir}."),
            Self::Fr => {
                format!("Mot de passe principal modifié. Sauvegarde conservée dans {backup_dir}.")
            }
        }
    }

    #[must_use]
    pub fn rotate_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't change the master password: {detail}"),
            Self::ZhCn => format!("主密码修改失败：{detail}"),
            Self::Ja => format!("マスターパスワードを変更できませんでした：{detail}"),
            Self::Ko => format!("마스터 비밀번호를 변경하지 못했습니다: {detail}"),
            Self::Es => format!("No se pudo cambiar la contraseña maestra: {detail}"),
            Self::Fr => format!("Impossible de modifier le mot de passe principal : {detail}"),
        }
    }

    #[must_use]
    pub fn save_vault_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't save the vault: {detail}"),
            Self::ZhCn => format!("密码库保存失败：{detail}"),
            Self::Ja => format!("保管庫を保存できませんでした：{detail}"),
            Self::Ko => format!("보관함을 저장하지 못했습니다: {detail}"),
            Self::Es => format!("No se pudo guardar la caja fuerte: {detail}"),
            Self::Fr => format!("Impossible d'enregistrer le coffre : {detail}"),
        }
    }

    #[must_use]
    pub fn missing_payload(self, kind: &str) -> String {
        match self {
            Self::En => format!("Enter a {kind} file path or paste the {kind} contents."),
            Self::ZhCn => format!("请填写 {kind} 文件路径，或粘贴 {kind} 内容。"),
            Self::Ja => {
                format!("{kind} のファイルパスを入力するか、{kind} の内容を貼り付けてください。")
            }
            Self::Ko => format!("{kind} 파일 경로를 입력하거나 {kind} 내용을 붙여 넣으세요."),
            Self::Es => format!("Introduce una ruta de archivo {kind} o pega el contenido {kind}."),
            Self::Fr => {
                format!("Saisissez un chemin de fichier {kind} ou collez le contenu {kind}.")
            }
        }
    }

    #[must_use]
    pub fn read_file_err(self, path: &str, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't read {path}: {detail}"),
            Self::ZhCn => format!("无法读取 {path}：{detail}"),
            Self::Ja => format!("{path} を読み取れませんでした：{detail}"),
            Self::Ko => format!("{path}을(를) 읽지 못했습니다: {detail}"),
            Self::Es => format!("No se pudo leer {path}: {detail}"),
            Self::Fr => format!("Impossible de lire {path} : {detail}"),
        }
    }

    #[must_use]
    pub fn keepass_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} entries from KeePass XML. Vault saved."),
            Self::ZhCn => format!("已从 KeePass XML 导入 {count} 条数据，密码库已保存。"),
            Self::Ja => format!("KeePass XML から {count} 件を取り込み、保管庫を保存しました。"),
            Self::Ko => format!("KeePass XML에서 항목 {count}개를 가져오고 보관함을 저장했습니다."),
            Self::Es => {
                format!("Se importaron {count} entradas de KeePass XML. Caja fuerte guardada.")
            }
            Self::Fr => format!("{count} entrées importées depuis KeePass XML. Coffre enregistré."),
        }
    }

    #[must_use]
    pub fn keepass_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("KeePass XML import failed: {detail}"),
            Self::ZhCn => format!("KeePass XML 导入失败：{detail}"),
            Self::Ja => format!("KeePass XML の取り込みに失敗しました：{detail}"),
            Self::Ko => format!("KeePass XML 가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar KeePass XML: {detail}"),
            Self::Fr => format!("Échec de l'import KeePass XML : {detail}"),
        }
    }

    #[must_use]
    pub fn kdbx_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} entries from KeePass KDBX. Vault saved."),
            Self::ZhCn => format!("已从 KeePass KDBX 导入 {count} 条数据，密码库已保存。"),
            Self::Ja => format!("KeePass KDBX から {count} 件を取り込み、保管庫を保存しました。"),
            Self::Ko => {
                format!("KeePass KDBX에서 항목 {count}개를 가져오고 보관함을 저장했습니다.")
            }
            Self::Es => {
                format!("Se importaron {count} entradas de KeePass KDBX. Caja fuerte guardada.")
            }
            Self::Fr => {
                format!("{count} entrées importées depuis KeePass KDBX. Coffre enregistré.")
            }
        }
    }

    #[must_use]
    pub fn kdbx_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("KeePass KDBX import failed: {detail}"),
            Self::ZhCn => format!("KeePass KDBX 导入失败：{detail}"),
            Self::Ja => format!("KeePass KDBX の取り込みに失敗しました：{detail}"),
            Self::Ko => format!("KeePass KDBX 가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar KeePass KDBX: {detail}"),
            Self::Fr => format!("Échec de l'import KeePass KDBX : {detail}"),
        }
    }

    #[must_use]
    pub fn onepassword_1pux_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} entries from 1Password 1PUX. Vault saved."),
            Self::ZhCn => format!("已从 1Password 1PUX 导入 {count} 条数据，密码库已保存。"),
            Self::Ja => format!("1Password 1PUX から {count} 件を取り込み、保管庫を保存しました。"),
            Self::Ko => {
                format!("1Password 1PUX에서 항목 {count}개를 가져오고 보관함을 저장했습니다.")
            }
            Self::Es => {
                format!("Se importaron {count} entradas de 1Password 1PUX. Caja fuerte guardada.")
            }
            Self::Fr => {
                format!("{count} entrées importées depuis 1Password 1PUX. Coffre enregistré.")
            }
        }
    }

    #[must_use]
    pub fn onepassword_csv_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} entries from 1Password CSV. Vault saved."),
            Self::ZhCn => format!("已从 1Password CSV 导入 {count} 条数据，密码库已保存。"),
            Self::Ja => format!("1Password CSV から {count} 件を取り込み、保管庫を保存しました。"),
            Self::Ko => {
                format!("1Password CSV에서 항목 {count}개를 가져오고 보관함을 저장했습니다.")
            }
            Self::Es => {
                format!("Se importaron {count} entradas de 1Password CSV. Caja fuerte guardada.")
            }
            Self::Fr => {
                format!("{count} entrées importées depuis 1Password CSV. Coffre enregistré.")
            }
        }
    }

    #[must_use]
    pub fn onepassword_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("1Password import failed: {detail}"),
            Self::ZhCn => format!("1Password 导入失败：{detail}"),
            Self::Ja => format!("1Password の取り込みに失敗しました：{detail}"),
            Self::Ko => format!("1Password 가져오기에 실패했습니다: {detail}"),
            Self::Es => format!("Error al importar de 1Password: {detail}"),
            Self::Fr => format!("Échec de l'import 1Password : {detail}"),
        }
    }

    #[must_use]
    pub fn export_ok_xml(self, count: usize, path: &str) -> String {
        match self {
            Self::En => format!("Exported {count} entries as KeePass XML to {path}."),
            Self::ZhCn => format!("已把 {count} 条记录导出为 KeePass XML 到 {path}。"),
            Self::Ja => format!("{count} 件を KeePass XML として {path} に書き出しました。"),
            Self::Ko => format!("{count}개 항목을 KeePass XML로 {path}에 내보냈습니다."),
            Self::Es => format!("Se exportaron {count} entradas como KeePass XML a {path}."),
            Self::Fr => format!("{count} entrées exportées en KeePass XML vers {path}."),
        }
    }

    #[must_use]
    pub fn tray_error(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("System tray unavailable: {detail}"),
            Self::ZhCn => format!("系统托盘不可用：{detail}"),
            Self::Ja => format!("システム トレイを利用できません：{detail}"),
            Self::Ko => format!("시스템 트레이를 사용할 수 없습니다: {detail}"),
            Self::Es => format!("Bandeja del sistema no disponible: {detail}"),
            Self::Fr => format!("Zone de notification indisponible : {detail}"),
        }
    }

    #[must_use]
    pub fn attachment_export_ok(self, path: &str) -> String {
        match self {
            Self::En => format!("Attachment saved to {path}"),
            Self::ZhCn => format!("附件已保存到 {path}"),
            Self::Ja => format!("添付ファイルを {path} に保存しました"),
            Self::Ko => format!("첨부 파일을 {path}에 저장했습니다"),
            Self::Es => format!("Adjunto guardado en {path}"),
            Self::Fr => format!("Pièce jointe enregistrée dans {path}"),
        }
    }

    #[must_use]
    pub fn attachment_export_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't export the attachment: {detail}"),
            Self::ZhCn => format!("导出附件失败：{detail}"),
            Self::Ja => format!("添付ファイルを書き出せませんでした：{detail}"),
            Self::Ko => format!("첨부 파일을 내보내지 못했습니다: {detail}"),
            Self::Es => format!("No se pudo exportar el adjunto: {detail}"),
            Self::Fr => format!("Impossible d'exporter la pièce jointe : {detail}"),
        }
    }

    #[must_use]
    pub fn attachment_add_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't attach the file: {detail}"),
            Self::ZhCn => format!("添加附件失败：{detail}"),
            Self::Ja => format!("ファイルを添付できませんでした：{detail}"),
            Self::Ko => format!("파일을 첨부하지 못했습니다: {detail}"),
            Self::Es => format!("No se pudo adjuntar el archivo: {detail}"),
            Self::Fr => format!("Impossible de joindre le fichier : {detail}"),
        }
    }
}

/// ASCII shark placement. `Solo` and `Ocean` stay English in every locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SharkMode {
    Off,
    Solo,
    #[default]
    Ocean,
}

impl SharkMode {
    pub const ALL: [Self; 3] = [Self::Off, Self::Solo, Self::Ocean];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Solo => "solo",
            Self::Ocean => "ocean",
        }
    }

    /// Accepts the current codes plus the legacy `single` / `school` spellings.
    #[must_use]
    pub fn from_code(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "solo" | "single" => Some(Self::Solo),
            "ocean" | "school" => Some(Self::Ocean),
            _ => None,
        }
    }

    /// Whether any canvas should be drawn for this placement.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// ASCII shark look. `Mono` and `Prism` stay English in every locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SharkStyle {
    Mono,
    #[default]
    Prism,
}

impl SharkStyle {
    pub const ALL: [Self; 2] = [Self::Mono, Self::Prism];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Mono => "mono",
            Self::Prism => "prism",
        }
    }

    #[must_use]
    pub fn from_code(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mono" | "monochrome" => Some(Self::Mono),
            "prism" | "color" | "colour" => Some(Self::Prism),
            _ => None,
        }
    }

    /// `Prism` is the only style that paints the subtle 1px cell grid.
    #[must_use]
    pub const fn show_grid(self) -> bool {
        matches!(self, Self::Prism)
    }

    /// `Mono` paints pure glyphs: no grid, no filled cell blocks, no accents.
    #[must_use]
    pub const fn fills_cells(self) -> bool {
        matches!(self, Self::Prism)
    }
}

/// User-selected language preference (saved locally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LanguagePreference {
    #[default]
    System,
    ZhCn,
    En,
    Ja,
    Ko,
    Es,
    Fr,
}

impl LanguagePreference {
    pub const ALL: [Self; 7] = [
        Self::System,
        Self::ZhCn,
        Self::En,
        Self::Ja,
        Self::Ko,
        Self::Es,
        Self::Fr,
    ];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::ZhCn => "zh-CN",
            Self::En => "en",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Es => "es",
            Self::Fr => "fr",
        }
    }

    #[must_use]
    pub fn from_code(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("zh") {
            Self::ZhCn
        } else if lower.starts_with("en") {
            Self::En
        } else if lower.starts_with("ja") {
            Self::Ja
        } else if lower.starts_with("ko") {
            Self::Ko
        } else if lower.starts_with("es") {
            Self::Es
        } else if lower.starts_with("fr") {
            Self::Fr
        } else {
            Self::System
        }
    }

    #[must_use]
    pub fn resolve(self, system_tag: Option<&str>) -> Locale {
        match self {
            Self::System => system_tag.map(Locale::from_tag).unwrap_or_default(),
            Self::ZhCn => Locale::ZhCn,
            Self::En => Locale::En,
            Self::Ja => Locale::Ja,
            Self::Ko => Locale::Ko,
            Self::Es => Locale::Es,
            Self::Fr => Locale::Fr,
        }
    }

    #[must_use]
    pub const fn label(self, active: Locale) -> &'static str {
        match (self, active) {
            (Self::System, Locale::En) => "System",
            (Self::System, Locale::ZhCn) => "跟随系统",
            (Self::System, Locale::Ja) => "システム",
            (Self::System, Locale::Ko) => "시스템",
            (Self::System, Locale::Es) => "Sistema",
            (Self::System, Locale::Fr) => "Système",
            (Self::ZhCn, _) => "简体中文",
            (Self::En, _) => "English",
            (Self::Ja, _) => "日本語",
            (Self::Ko, _) => "한국어",
            (Self::Es, _) => "Español",
            (Self::Fr, _) => "Français",
        }
    }
}

fn prefs_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("USERPROFILE"))?;
        Some(PathBuf::from(base).join("Aropass").join("ui_prefs.json"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("Aropass").join("ui_prefs.json"))
    }
}

/// Read persisted UI language preference from disk; defaults to [`LanguagePreference::System`].
#[must_use]
pub fn load_language_preference() -> LanguagePreference {
    let Some(path) = prefs_path() else {
        return LanguagePreference::System;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return LanguagePreference::System;
    };
    parse_language_pref_json(&raw)
}

/// Persist UI language preference (`system`, `zh-CN`, `en`, `ja`, `ko`, `es`, `fr`)
/// locally without storing secrets.
pub fn save_language_preference(pref: LanguagePreference) {
    let Some(path) = prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = format!("{{\"language\":\"{}\"}}\n", pref.code());
    let _ = fs::write(path, body);
}

#[must_use]
fn parse_language_pref_json(raw: &str) -> LanguagePreference {
    if let Some((_, rest)) = raw.split_once("\"language\"")
        && let Some((_, after_colon)) = rest.split_once(':')
    {
        let trimmed = after_colon.trim_start();
        if let Some(quoted) = trimmed.strip_prefix('"')
            && let Some((val, _)) = quoted.split_once('"')
        {
            return LanguagePreference::from_code(val);
        }
    }
    LanguagePreference::System
}

/// Primary ASCII-shark preference file, a sibling of `ui_prefs.json`.
fn shark_prefs_path() -> Option<PathBuf> {
    prefs_path().map(|path| path.with_file_name("shark_prefs.json"))
}

/// Legacy preview preference file, still read when the primary file is absent.
fn legacy_shark_prefs_path() -> Option<PathBuf> {
    prefs_path().map(|path| path.with_file_name("shark_preview_prefs.json"))
}

/// Read the persisted placement and style; falls back to the legacy preview file.
#[must_use]
pub fn load_shark_preferences() -> (SharkMode, SharkStyle) {
    if let Some(path) = shark_prefs_path()
        && let Ok(raw) = fs::read_to_string(path)
    {
        return parse_shark_preferences(&raw);
    }
    if let Some(path) = legacy_shark_prefs_path()
        && let Ok(raw) = fs::read_to_string(path)
    {
        return parse_shark_preferences(&raw);
    }
    (SharkMode::default(), SharkStyle::default())
}

/// Persist both dimensions locally without touching `ui_prefs.json`.
pub fn save_shark_preferences(mode: SharkMode, style: SharkStyle) {
    let Some(path) = shark_prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = format!(
        "{{\"mode\":\"{}\",\"style\":\"{}\"}}\n",
        mode.code(),
        style.code()
    );
    let _ = fs::write(path, body);
}

/// Extract the first scalar that follows `"key":` in a tiny flat JSON object.
#[must_use]
fn json_scalar<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = raw.split_once(&format!("\"{key}\""))?;
    let (_, after_colon) = rest.split_once(':')?;
    let value = after_colon.trim_start();
    if let Some(quoted) = value.strip_prefix('"') {
        quoted.split_once('"').map(|(inner, _)| inner)
    } else {
        Some(value)
    }
}

#[must_use]
fn parse_shark_mode(raw: &str) -> SharkMode {
    for key in ["mode", "shark_mode"] {
        if let Some(mode) = json_scalar(raw, key).and_then(SharkMode::from_code) {
            return mode;
        }
    }
    if let Some(value) = json_scalar(raw, "shark") {
        if let Some(mode) = SharkMode::from_code(value) {
            return mode;
        }
        if value.starts_with("false") {
            return SharkMode::Off;
        }
        if value.starts_with("true") {
            return SharkMode::Ocean;
        }
    }
    SharkMode::Ocean
}

#[must_use]
fn parse_shark_style(raw: &str) -> SharkStyle {
    for key in ["style", "shark_style"] {
        if let Some(style) = json_scalar(raw, key).and_then(SharkStyle::from_code) {
            return style;
        }
    }
    SharkStyle::Prism
}

/// Parse both persisted dimensions, tolerating legacy spellings and booleans.
#[must_use]
pub(crate) fn parse_shark_preferences(raw: &str) -> (SharkMode, SharkStyle) {
    (parse_shark_mode(raw), parse_shark_style(raw))
}

/// Typed static string catalog so every missing translation is caught at compile time.
#[allow(dead_code)]
pub struct Strings {
    pub app_name: &'static str,
    pub lang_label: &'static str,
    pub demo_vault_memory_only: &'static str,
    pub locked: &'static str,
    pub dark_mode: &'static str,
    pub lock_vault: &'static str,
    pub lock_vault_caption: &'static str,
    pub clear_now: &'static str,

    pub chip_local_only: &'static str,
    pub unlock_heading: &'static str,
    pub unlock_desc: &'static str,
    pub label_vault_file: &'static str,
    pub label_master_password: &'static str,
    pub ph_vault_file: &'static str,
    pub ph_master_password: &'static str,
    pub btn_unlock_or_create: &'static str,
    pub btn_create_vault: &'static str,
    pub star_toast: &'static str,
    pub err_vault_not_found: &'static str,
    pub err_vault_exists: &'static str,
    pub btn_open_demo: &'static str,
    pub unlock_path_caption: &'static str,
    pub unlock_envelope_caption: &'static str,

    pub no_username: &'static str,
    pub badge_2fa: &'static str,
    pub empty_list_title: &'static str,
    pub empty_list_hint: &'static str,
    pub btn_new_entry: &'static str,
    pub ph_search: &'static str,
    pub hero_protected: &'static str,
    pub hero_synced: &'static str,
    pub hero_sync_now: &'static str,

    pub select_entry_title: &'static str,
    pub select_entry_hint: &'static str,
    pub unfiled: &'static str,
    pub btn_edit: &'static str,
    pub btn_delete: &'static str,
    pub label_username: &'static str,
    pub label_password: &'static str,
    pub label_website: &'static str,
    pub label_notes: &'static str,
    pub btn_copy: &'static str,
    pub btn_show: &'static str,
    pub btn_hide: &'static str,
    pub field_name_username: &'static str,
    pub field_name_password: &'static str,
    pub field_name_website: &'static str,
    pub field_name_otp: &'static str,
    pub otp_steam: &'static str,
    pub otp_hotp: &'static str,
    pub otp_totp: &'static str,
    pub counter_based: &'static str,
    pub btn_copy_code: &'static str,
    pub label_two_factor: &'static str,
    pub no_authenticator_title: &'static str,
    pub no_authenticator_hint: &'static str,
    pub gen_heading: &'static str,
    pub gen_tab_password: &'static str,
    pub gen_tab_passphrase: &'static str,
    pub gen_length: &'static str,
    pub gen_words: &'static str,
    pub gen_symbols: &'static str,
    pub gen_exclude_ambiguous: &'static str,
    pub gen_capitalize: &'static str,
    pub gen_include_number: &'static str,
    pub btn_generate: &'static str,
    pub btn_use: &'static str,
    pub editor_new_title: &'static str,
    pub editor_edit_title: &'static str,
    pub label_title: &'static str,
    pub label_authenticator: &'static str,
    pub editor_otp_hint: &'static str,
    pub show_password: &'static str,
    pub hide_password: &'static str,
    pub favourite: &'static str,
    pub btn_save_entry: &'static str,
    pub btn_cancel: &'static str,
    pub ph_service_name: &'static str,
    pub ph_account_email: &'static str,
    pub ph_password: &'static str,
    pub ph_notes: &'static str,
    pub ph_otp_secret: &'static str,
    pub ph_otp_issuer: &'static str,

    pub otp_counter_label: &'static str,
    pub no_authenticators_title: &'static str,
    pub no_authenticators_hint: &'static str,
    pub import_auth_heading: &'static str,
    pub btn_import: &'static str,
    pub import_auth_caption: &'static str,
    pub ph_import_otp: &'static str,

    pub weak_passwords_heading: &'static str,
    pub reused_passwords_heading: &'static str,
    pub missing_2fa_heading: &'static str,
    pub open_arrow: &'static str,
    pub badge_no_2fa: &'static str,
    pub stat_weak: &'static str,
    pub stat_reused: &'static str,
    pub stat_missing_2fa: &'static str,
    pub stat_scanned: &'static str,
    pub all_clear_title: &'static str,
    pub all_clear_hint: &'static str,
    pub watchtower_offline_banner: &'static str,

    pub sync_chip_cloud_optin: &'static str,
    pub sync_chip_e2ee_local: &'static str,
    pub sync_testing: &'static str,
    pub sync_working: &'static str,
    pub label_server_url: &'static str,
    pub label_app_password: &'static str,
    pub label_app_folder: &'static str,
    pub switch_allow_http: &'static str,
    pub btn_test_connection: &'static str,
    pub btn_sync_now: &'static str,
    pub webdav_runtime_note: &'static str,
    pub webdav_plain_http_warning: &'static str,
    pub last_webdav_prefix: &'static str,
    pub privacy_heading: &'static str,
    pub cloud_identity_disabled_title: &'static str,
    pub cloud_identity_disabled_note: &'static str,
    pub label_email: &'static str,
    pub bw_url_note: &'static str,
    pub label_2fa_provider: &'static str,
    pub label_2fa_token: &'static str,
    pub switch_bw_loopback: &'static str,
    pub btn_check_kdf: &'static str,
    pub btn_sync_bitwarden: &'static str,
    pub bw_sync_note: &'static str,
    pub last_bw_prefix: &'static str,
    pub bw_safety_heading: &'static str,
    pub bw_safety_title: &'static str,
    pub bw_safety_note: &'static str,
    pub cloud_optin_heading: &'static str,
    pub chip_enabled: &'static str,
    pub chip_disabled: &'static str,
    pub switch_cloud_optin: &'static str,
    pub cloud_identity_disabled_short: &'static str,
    pub cloud_identity_disabled_desc: &'static str,
    pub cloud_uuid_prefix: &'static str,
    pub cloud_digest_prefix: &'static str,
    pub cloud_optin_note: &'static str,
    pub cloud_pricing_heading: &'static str,
    pub label_cloud_base_url: &'static str,
    pub btn_check_geo_pricing: &'static str,
    pub cloud_pricing_note: &'static str,
    pub cloud_entitlement_heading: &'static str,
    pub label_invite_code: &'static str,
    pub btn_activate_trial: &'static str,
    pub btn_check_status: &'static str,
    pub cloud_entitlement_note: &'static str,
    pub cloud_redeem_heading: &'static str,
    pub label_redeem_code: &'static str,
    pub btn_redeem_code: &'static str,
    pub cloud_redeem_note: &'static str,
    pub cloud_transfer_heading: &'static str,
    pub btn_pull_cloud: &'static str,
    pub btn_push_sync_now: &'static str,
    pub cloud_transfer_note: &'static str,
    pub last_etag_prefix: &'static str,
    pub ph_webdav_user: &'static str,
    pub ph_webdav_pass: &'static str,
    pub ph_bw_2fa_provider: &'static str,
    pub ph_bw_2fa_token: &'static str,
    pub ph_cloud_invite: &'static str,
    pub ph_cloud_redeem: &'static str,

    pub appearance_heading: &'static str,
    pub chip_active: &'static str,
    pub chip_select: &'static str,
    pub light_dark_mode: &'static str,
    pub switch_dark: &'static str,
    pub import_export_heading: &'static str,
    pub label_bw_json_file: &'static str,
    pub label_bw_json_inline: &'static str,
    pub btn_import_bw_json: &'static str,
    pub import_bw_note: &'static str,
    pub label_browser_csv_file: &'static str,
    pub label_browser_csv_inline: &'static str,
    pub btn_import_browser_csv: &'static str,
    pub import_csv_note: &'static str,
    pub label_export_dest: &'static str,
    pub btn_export_bw_json: &'static str,
    pub export_note: &'static str,
    pub rotate_heading: &'static str,
    pub chip_file_backed: &'static str,
    pub chip_demo_memory: &'static str,
    pub label_current_master_pw: &'static str,
    pub label_new_master_pw: &'static str,
    pub label_confirm_new_pw: &'static str,
    pub btn_rotate_pw: &'static str,
    pub session_sec_heading: &'static str,
    pub chip_clipboard_armed: &'static str,
    pub chip_clipboard_off: &'static str,
    pub autolock_heading: &'static str,
    pub switch_clipboard_clear: &'static str,
    pub browser_companion_heading: &'static str,
    pub chip_native_messaging: &'static str,
    pub label_ext_id: &'static str,
    pub label_native_host_bin: &'static str,
    pub live_preview_prefix: &'static str,
    pub preview_readonly_local: &'static str,
    pub btn_copy_chrome_manifest: &'static str,
    pub btn_copy_firefox_manifest: &'static str,
    pub ph_bw_json_inline: &'static str,
    pub ph_csv_inline: &'static str,
    pub ph_current_pw: &'static str,
    pub ph_new_pw: &'static str,
    pub ph_confirm_new_pw: &'static str,
    pub ph_ext_id: &'static str,

    pub err_enter_vault_path: &'static str,
    pub err_master_pw_required: &'static str,
    pub busy_unlocking: &'static str,
    pub busy_creating_vault: &'static str,
    pub status_demo_loaded: &'static str,
    pub status_vault_locked: &'static str,
    pub status_clipboard_cleared: &'static str,
    pub status_clipboard_auto_off: &'static str,
    pub status_clipboard_on_demand: &'static str,
    pub status_clipboard_cleared_plain: &'static str,
    pub status_finish_edit_first: &'static str,
    pub status_edit_cancelled: &'static str,
    pub status_entry_needs_title: &'static str,
    pub status_entry_saved: &'static str,
    pub status_entry_deleted: &'static str,
    pub status_generate_first: &'static str,
    pub status_secret_applied: &'static str,
    pub status_secret_copied: &'static str,
    pub err_paste_otp_payload: &'static str,
    pub err_no_otp_found: &'static str,
    pub status_cloud_enabled: &'static str,
    pub status_cloud_disabled: &'static str,
    pub err_cloud_url_required: &'static str,
    pub status_pricing_received: &'static str,
    pub err_enable_cloud_first: &'static str,
    pub status_cloud_reattached: &'static str,
    pub status_cloud_trial_activated: &'static str,
    pub err_redeem_required: &'static str,
    pub status_redeemed: &'static str,
    pub err_unlock_before_sync: &'static str,
    pub err_unlock_before_bw: &'static str,
    pub err_unlock_before_pull: &'static str,
    pub err_unlock_before_push: &'static str,
    pub err_unlock_first: &'static str,
    pub status_no_cloud_vault: &'static str,
    pub err_cloud_write_expired: &'static str,
    pub err_webdav_url_required: &'static str,
    pub err_bw_url_required: &'static str,
    pub err_bw_email_required: &'static str,
    pub err_bw_pw_required: &'static str,
    pub err_bw_2fa_numeric: &'static str,
    pub status_kdf_ok: &'static str,
    pub status_bw_2fa_required: &'static str,
    pub err_bw_no_key: &'static str,
    pub busy_bw_import: &'static str,
    pub busy_csv_import: &'static str,
    pub err_export_dest: &'static str,
    pub busy_export: &'static str,
    pub err_rotate_empty: &'static str,
    pub err_rotate_mismatch: &'static str,
    pub err_rotate_short: &'static str,
    pub err_rotate_demo: &'static str,
    pub busy_rotate: &'static str,
    pub status_rotate_plain: &'static str,

    pub help_shortcuts_title: &'static str,
    pub help_shortcuts_body: &'static str,
    pub help_webdav_body: &'static str,
    pub help_bitwarden_body: &'static str,
    pub help_cloud_body: &'static str,
    pub help_rotate_body: &'static str,
    pub help_session_body: &'static str,
    pub help_native_host_body: &'static str,

    pub shark_bg_label: &'static str,
    pub shark_mode_off: &'static str,
    pub shark_mode_solo: &'static str,
    pub shark_mode_ocean: &'static str,
    pub shark_style_label: &'static str,
    pub shark_style_mono: &'static str,
    pub shark_style_prism: &'static str,
    pub help_shark_title: &'static str,
    pub help_shark_body: &'static str,

    pub tray_heading: &'static str,
    pub switch_tray_enabled: &'static str,
    pub switch_minimize_to_tray: &'static str,
    pub btn_quick_lock: &'static str,
    pub status_tray_enabled: &'static str,
    pub status_tray_disabled: &'static str,

    pub hello_heading: &'static str,
    pub btn_unlock_hello: &'static str,
    pub btn_enroll_hello: &'static str,
    pub btn_disable_hello: &'static str,
    pub hello_status_enrolled: &'static str,
    pub hello_status_not_enrolled: &'static str,
    pub hello_available: &'static str,
    pub hello_not_configured: &'static str,
    pub hello_unavailable: &'static str,
    pub hello_checking: &'static str,
    pub busy_hello_unlocking: &'static str,
    pub busy_hello_enrolling: &'static str,
    pub status_hello_enrolled: &'static str,
    pub status_hello_disabled: &'static str,
    pub status_hello_cleared_rotate: &'static str,
    pub err_hello_demo: &'static str,
    pub err_hello_unavailable: &'static str,

    pub folder_all: &'static str,
    pub label_folder: &'static str,
    pub ph_folder: &'static str,
    pub btn_set_folder: &'static str,
    pub btn_clear_folder: &'static str,
    pub status_folder_updated: &'static str,

    pub attachments_heading: &'static str,
    pub attachments_empty: &'static str,
    pub btn_attach: &'static str,
    pub btn_export: &'static str,
    pub ph_attach_path: &'static str,
    pub ph_export_dir: &'static str,
    pub err_attach_path: &'static str,
    pub err_no_selected_entry: &'static str,
    pub err_attachment_missing: &'static str,
    pub status_attachment_added: &'static str,
    pub status_attachment_deleted: &'static str,

    pub passkeys_heading: &'static str,
    pub passkeys_empty: &'static str,
    pub label_relying_party: &'static str,
    pub btn_add_passkey: &'static str,
    pub ph_passkey_rp_id: &'static str,
    pub ph_passkey_user_name: &'static str,
    pub ph_passkey_cred_id: &'static str,
    pub label_sign_count: &'static str,
    pub err_passkey_rp_required: &'static str,
    pub err_passkey_cred_required: &'static str,
    pub err_passkey_missing: &'static str,
    pub status_passkey_added: &'static str,
    pub status_passkey_deleted: &'static str,

    pub label_keepass_xml_file: &'static str,
    pub label_keepass_xml_inline: &'static str,
    pub ph_keepass_xml_inline: &'static str,
    pub btn_import_keepass_xml: &'static str,
    pub btn_export_keepass_xml: &'static str,
    pub import_keepass_note: &'static str,
    pub label_kdbx_file: &'static str,
    pub label_kdbx_password: &'static str,
    pub ph_kdbx_password: &'static str,
    pub btn_import_kdbx: &'static str,
    pub import_kdbx_note: &'static str,
    pub label_1pux_file: &'static str,
    pub btn_import_1pux: &'static str,
    pub label_1p_csv_file: &'static str,
    pub label_1p_csv_inline: &'static str,
    pub ph_1p_csv_inline: &'static str,
    pub btn_import_1p_csv: &'static str,
    pub import_1password_note: &'static str,
    pub err_kdbx_path: &'static str,
    pub err_kdbx_password: &'static str,
    pub err_export_dest_xml: &'static str,
    pub busy_keepass_xml_import: &'static str,
    pub busy_kdbx_import: &'static str,
    pub busy_1pux_import: &'static str,
    pub busy_1p_csv_import: &'static str,
    pub busy_attach: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field of [`Strings`], so the completeness checks below cover the whole catalog.
    fn all_strings(s: &Strings) -> Vec<&'static str> {
        vec![
            s.app_name,
            s.lang_label,
            s.demo_vault_memory_only,
            s.locked,
            s.dark_mode,
            s.lock_vault,
            s.lock_vault_caption,
            s.clear_now,
            s.chip_local_only,
            s.unlock_heading,
            s.unlock_desc,
            s.label_vault_file,
            s.label_master_password,
            s.ph_vault_file,
            s.ph_master_password,
            s.btn_unlock_or_create,
            s.btn_open_demo,
            s.unlock_path_caption,
            s.unlock_envelope_caption,
            s.no_username,
            s.badge_2fa,
            s.empty_list_title,
            s.empty_list_hint,
            s.btn_new_entry,
            s.ph_search,
            s.hero_protected,
            s.hero_synced,
            s.hero_sync_now,
            s.select_entry_title,
            s.select_entry_hint,
            s.unfiled,
            s.btn_edit,
            s.btn_delete,
            s.label_username,
            s.label_password,
            s.label_website,
            s.label_notes,
            s.btn_copy,
            s.btn_show,
            s.btn_hide,
            s.field_name_username,
            s.field_name_password,
            s.field_name_website,
            s.field_name_otp,
            s.otp_steam,
            s.otp_hotp,
            s.otp_totp,
            s.counter_based,
            s.btn_copy_code,
            s.label_two_factor,
            s.no_authenticator_title,
            s.no_authenticator_hint,
            s.gen_heading,
            s.gen_tab_password,
            s.gen_tab_passphrase,
            s.gen_length,
            s.gen_words,
            s.gen_symbols,
            s.gen_exclude_ambiguous,
            s.gen_capitalize,
            s.gen_include_number,
            s.btn_generate,
            s.btn_use,
            s.editor_new_title,
            s.editor_edit_title,
            s.label_title,
            s.label_authenticator,
            s.editor_otp_hint,
            s.show_password,
            s.hide_password,
            s.favourite,
            s.btn_save_entry,
            s.btn_cancel,
            s.ph_service_name,
            s.ph_account_email,
            s.ph_password,
            s.ph_notes,
            s.ph_otp_secret,
            s.ph_otp_issuer,
            s.otp_counter_label,
            s.no_authenticators_title,
            s.no_authenticators_hint,
            s.import_auth_heading,
            s.btn_import,
            s.import_auth_caption,
            s.ph_import_otp,
            s.weak_passwords_heading,
            s.reused_passwords_heading,
            s.missing_2fa_heading,
            s.open_arrow,
            s.badge_no_2fa,
            s.stat_weak,
            s.stat_reused,
            s.stat_missing_2fa,
            s.stat_scanned,
            s.all_clear_title,
            s.all_clear_hint,
            s.watchtower_offline_banner,
            s.sync_chip_cloud_optin,
            s.sync_chip_e2ee_local,
            s.sync_testing,
            s.sync_working,
            s.label_server_url,
            s.label_app_password,
            s.label_app_folder,
            s.switch_allow_http,
            s.btn_test_connection,
            s.btn_sync_now,
            s.webdav_runtime_note,
            s.webdav_plain_http_warning,
            s.last_webdav_prefix,
            s.privacy_heading,
            s.cloud_identity_disabled_title,
            s.cloud_identity_disabled_note,
            s.label_email,
            s.bw_url_note,
            s.label_2fa_provider,
            s.label_2fa_token,
            s.switch_bw_loopback,
            s.btn_check_kdf,
            s.btn_sync_bitwarden,
            s.bw_sync_note,
            s.last_bw_prefix,
            s.bw_safety_heading,
            s.bw_safety_title,
            s.bw_safety_note,
            s.cloud_optin_heading,
            s.chip_enabled,
            s.chip_disabled,
            s.switch_cloud_optin,
            s.cloud_identity_disabled_short,
            s.cloud_identity_disabled_desc,
            s.cloud_uuid_prefix,
            s.cloud_digest_prefix,
            s.cloud_optin_note,
            s.cloud_pricing_heading,
            s.label_cloud_base_url,
            s.btn_check_geo_pricing,
            s.cloud_pricing_note,
            s.cloud_entitlement_heading,
            s.label_invite_code,
            s.btn_activate_trial,
            s.btn_check_status,
            s.cloud_entitlement_note,
            s.cloud_redeem_heading,
            s.label_redeem_code,
            s.btn_redeem_code,
            s.cloud_redeem_note,
            s.cloud_transfer_heading,
            s.btn_pull_cloud,
            s.btn_push_sync_now,
            s.cloud_transfer_note,
            s.last_etag_prefix,
            s.ph_webdav_user,
            s.ph_webdav_pass,
            s.ph_bw_2fa_provider,
            s.ph_bw_2fa_token,
            s.ph_cloud_invite,
            s.ph_cloud_redeem,
            s.appearance_heading,
            s.chip_active,
            s.chip_select,
            s.light_dark_mode,
            s.switch_dark,
            s.import_export_heading,
            s.label_bw_json_file,
            s.label_bw_json_inline,
            s.btn_import_bw_json,
            s.import_bw_note,
            s.label_browser_csv_file,
            s.label_browser_csv_inline,
            s.btn_import_browser_csv,
            s.import_csv_note,
            s.label_export_dest,
            s.btn_export_bw_json,
            s.export_note,
            s.rotate_heading,
            s.chip_file_backed,
            s.chip_demo_memory,
            s.label_current_master_pw,
            s.label_new_master_pw,
            s.label_confirm_new_pw,
            s.btn_rotate_pw,
            s.session_sec_heading,
            s.chip_clipboard_armed,
            s.chip_clipboard_off,
            s.autolock_heading,
            s.switch_clipboard_clear,
            s.browser_companion_heading,
            s.chip_native_messaging,
            s.label_ext_id,
            s.label_native_host_bin,
            s.live_preview_prefix,
            s.preview_readonly_local,
            s.btn_copy_chrome_manifest,
            s.btn_copy_firefox_manifest,
            s.ph_bw_json_inline,
            s.ph_csv_inline,
            s.ph_current_pw,
            s.ph_new_pw,
            s.ph_confirm_new_pw,
            s.ph_ext_id,
            s.err_enter_vault_path,
            s.err_master_pw_required,
            s.busy_unlocking,
            s.busy_creating_vault,
            s.status_demo_loaded,
            s.status_vault_locked,
            s.status_clipboard_cleared,
            s.status_clipboard_auto_off,
            s.status_clipboard_on_demand,
            s.status_clipboard_cleared_plain,
            s.status_finish_edit_first,
            s.status_edit_cancelled,
            s.status_entry_needs_title,
            s.status_entry_saved,
            s.status_entry_deleted,
            s.status_generate_first,
            s.status_secret_applied,
            s.status_secret_copied,
            s.err_paste_otp_payload,
            s.err_no_otp_found,
            s.status_cloud_enabled,
            s.status_cloud_disabled,
            s.err_cloud_url_required,
            s.status_pricing_received,
            s.err_enable_cloud_first,
            s.status_cloud_reattached,
            s.status_cloud_trial_activated,
            s.err_redeem_required,
            s.status_redeemed,
            s.err_unlock_before_sync,
            s.err_unlock_before_bw,
            s.err_unlock_before_pull,
            s.err_unlock_before_push,
            s.err_unlock_first,
            s.status_no_cloud_vault,
            s.err_cloud_write_expired,
            s.err_webdav_url_required,
            s.err_bw_url_required,
            s.err_bw_email_required,
            s.err_bw_pw_required,
            s.err_bw_2fa_numeric,
            s.status_kdf_ok,
            s.status_bw_2fa_required,
            s.err_bw_no_key,
            s.busy_bw_import,
            s.busy_csv_import,
            s.err_export_dest,
            s.busy_export,
            s.err_rotate_empty,
            s.err_rotate_mismatch,
            s.err_rotate_short,
            s.err_rotate_demo,
            s.busy_rotate,
            s.status_rotate_plain,
            s.help_shortcuts_title,
            s.help_shortcuts_body,
            s.help_webdav_body,
            s.help_bitwarden_body,
            s.help_cloud_body,
            s.help_rotate_body,
            s.help_session_body,
            s.help_native_host_body,
            s.shark_bg_label,
            s.shark_mode_off,
            s.shark_mode_solo,
            s.shark_mode_ocean,
            s.shark_style_label,
            s.shark_style_mono,
            s.shark_style_prism,
            s.help_shark_title,
            s.help_shark_body,
            s.tray_heading,
            s.switch_tray_enabled,
            s.switch_minimize_to_tray,
            s.btn_quick_lock,
            s.status_tray_enabled,
            s.status_tray_disabled,
            s.hello_heading,
            s.btn_unlock_hello,
            s.btn_enroll_hello,
            s.btn_disable_hello,
            s.hello_status_enrolled,
            s.hello_status_not_enrolled,
            s.hello_available,
            s.hello_not_configured,
            s.hello_unavailable,
            s.hello_checking,
            s.busy_hello_unlocking,
            s.busy_hello_enrolling,
            s.status_hello_enrolled,
            s.status_hello_disabled,
            s.status_hello_cleared_rotate,
            s.err_hello_demo,
            s.err_hello_unavailable,
            s.folder_all,
            s.label_folder,
            s.ph_folder,
            s.btn_set_folder,
            s.btn_clear_folder,
            s.status_folder_updated,
            s.attachments_heading,
            s.attachments_empty,
            s.btn_attach,
            s.btn_export,
            s.ph_attach_path,
            s.ph_export_dir,
            s.err_attach_path,
            s.err_no_selected_entry,
            s.err_attachment_missing,
            s.status_attachment_added,
            s.status_attachment_deleted,
            s.passkeys_heading,
            s.passkeys_empty,
            s.label_relying_party,
            s.btn_add_passkey,
            s.ph_passkey_rp_id,
            s.ph_passkey_user_name,
            s.ph_passkey_cred_id,
            s.label_sign_count,
            s.err_passkey_rp_required,
            s.err_passkey_cred_required,
            s.err_passkey_missing,
            s.status_passkey_added,
            s.status_passkey_deleted,
            s.label_keepass_xml_file,
            s.label_keepass_xml_inline,
            s.ph_keepass_xml_inline,
            s.btn_import_keepass_xml,
            s.btn_export_keepass_xml,
            s.import_keepass_note,
            s.label_kdbx_file,
            s.label_kdbx_password,
            s.ph_kdbx_password,
            s.btn_import_kdbx,
            s.import_kdbx_note,
            s.label_1pux_file,
            s.btn_import_1pux,
            s.label_1p_csv_file,
            s.label_1p_csv_inline,
            s.ph_1p_csv_inline,
            s.btn_import_1p_csv,
            s.import_1password_note,
            s.err_kdbx_path,
            s.err_kdbx_password,
            s.err_export_dest_xml,
            s.busy_keepass_xml_import,
            s.busy_kdbx_import,
            s.busy_1pux_import,
            s.busy_1p_csv_import,
            s.busy_attach,
        ]
    }

    fn distinct(values: &[&'static str]) -> usize {
        let mut seen: Vec<&'static str> = Vec::new();
        for value in values {
            if !seen.contains(value) {
                seen.push(value);
            }
        }
        seen.len()
    }

    #[test]
    fn locale_from_tag_covers_every_supported_family() {
        assert_eq!(Locale::from_tag("zh-CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh_Hans"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh_Hans_CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("ja"), Locale::Ja);
        assert_eq!(Locale::from_tag("ja-JP"), Locale::Ja);
        assert_eq!(Locale::from_tag("ko"), Locale::Ko);
        assert_eq!(Locale::from_tag("ko-KR"), Locale::Ko);
        assert_eq!(Locale::from_tag("es"), Locale::Es);
        assert_eq!(Locale::from_tag("es-419"), Locale::Es);
        assert_eq!(Locale::from_tag("fr"), Locale::Fr);
        assert_eq!(Locale::from_tag("fr-FR"), Locale::Fr);
        assert_eq!(Locale::from_tag("en-US"), Locale::En);
        assert_eq!(Locale::from_tag(""), Locale::En);
        assert_eq!(Locale::from_tag("  "), Locale::En);
        assert_eq!(Locale::from_tag("de-DE"), Locale::En);
        assert_eq!(Locale::from_tag("pt-BR"), Locale::En);
    }

    #[test]
    fn language_preference_codes_round_trip() {
        assert_eq!(LanguagePreference::ALL.len(), 7);
        let codes = ["system", "zh-CN", "en", "ja", "ko", "es", "fr"];
        for (pref, code) in LanguagePreference::ALL.iter().zip(codes) {
            assert_eq!(pref.code(), code);
            assert_eq!(LanguagePreference::from_code(code), *pref);
            let body = format!("{{\"language\":\"{code}\"}}");
            assert_eq!(parse_language_pref_json(&body), *pref);
        }
        assert_eq!(
            LanguagePreference::from_code("zh_CN"),
            LanguagePreference::ZhCn
        );
        assert_eq!(
            LanguagePreference::from_code("zh"),
            LanguagePreference::ZhCn
        );
        assert_eq!(
            LanguagePreference::from_code("ja-JP"),
            LanguagePreference::Ja
        );
        assert_eq!(
            LanguagePreference::from_code("ko_KR"),
            LanguagePreference::Ko
        );
        assert_eq!(
            LanguagePreference::from_code("es-MX"),
            LanguagePreference::Es
        );
        assert_eq!(
            LanguagePreference::from_code("fr-CA"),
            LanguagePreference::Fr
        );
        assert_eq!(
            LanguagePreference::from_code("de-DE"),
            LanguagePreference::System
        );
        assert_eq!(parse_language_pref_json("bad"), LanguagePreference::System);
        assert_eq!(parse_language_pref_json(""), LanguagePreference::System);
    }

    #[test]
    fn language_preference_resolves_to_locale() {
        assert_eq!(
            LanguagePreference::System.resolve(Some("zh-CN")),
            Locale::ZhCn
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("ja-JP")),
            Locale::Ja
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("ko-KR")),
            Locale::Ko
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("es-419")),
            Locale::Es
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("fr-FR")),
            Locale::Fr
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("en-GB")),
            Locale::En
        );
        assert_eq!(LanguagePreference::System.resolve(None), Locale::En);
        assert_eq!(LanguagePreference::En.resolve(Some("zh-CN")), Locale::En);
        assert_eq!(
            LanguagePreference::ZhCn.resolve(Some("en-US")),
            Locale::ZhCn
        );
        assert_eq!(LanguagePreference::Ja.resolve(Some("en-US")), Locale::Ja);
        assert_eq!(LanguagePreference::Ko.resolve(Some("en-US")), Locale::Ko);
        assert_eq!(LanguagePreference::Es.resolve(Some("en-US")), Locale::Es);
        assert_eq!(LanguagePreference::Fr.resolve(Some("en-US")), Locale::Fr);
    }

    #[test]
    fn system_label_follows_the_active_locale() {
        assert_eq!(LanguagePreference::System.label(Locale::En), "System");
        assert_eq!(LanguagePreference::System.label(Locale::ZhCn), "跟随系统");
        assert_eq!(LanguagePreference::System.label(Locale::Ja), "システム");
        assert_eq!(LanguagePreference::System.label(Locale::Ko), "시스템");
        assert_eq!(LanguagePreference::System.label(Locale::Es), "Sistema");
        assert_eq!(LanguagePreference::System.label(Locale::Fr), "Système");
        for active in Locale::ALL {
            assert_eq!(LanguagePreference::ZhCn.label(active), "简体中文");
            assert_eq!(LanguagePreference::En.label(active), "English");
            assert_eq!(LanguagePreference::Ja.label(active), "日本語");
            assert_eq!(LanguagePreference::Ko.label(active), "한국어");
            assert_eq!(LanguagePreference::Es.label(active), "Español");
            assert_eq!(LanguagePreference::Fr.label(active), "Français");
        }
    }

    #[test]
    fn every_locale_table_is_complete() {
        assert_eq!(Locale::ALL.len(), 6);
        for locale in Locale::ALL {
            let s = locale.s();
            for value in all_strings(s) {
                assert!(!value.trim().is_empty(), "{locale:?} has an empty string");
            }
            assert_eq!(s.shark_mode_solo, "Solo");
            assert_eq!(s.shark_mode_ocean, "Ocean");
            assert_eq!(s.shark_style_mono, "Mono");
            assert_eq!(s.shark_style_prism, "Prism");
        }
    }

    #[test]
    fn locale_specific_labels_stay_distinct() {
        let headings: Vec<&str> = Locale::ALL.iter().map(|l| l.s().unlock_heading).collect();
        assert_eq!(distinct(&headings), Locale::ALL.len());

        let views: Vec<&str> = Locale::ALL
            .iter()
            .map(|l| l.view_label(View::Passwords))
            .collect();
        assert_eq!(distinct(&views), Locale::ALL.len());

        let strengths: Vec<&str> = Locale::ALL
            .iter()
            .map(|l| l.strength_label(PasswordStrength::VeryStrong))
            .collect();
        assert_eq!(distinct(&strengths), Locale::ALL.len());

        let seeds: Vec<&str> = Locale::ALL
            .iter()
            .map(|l| l.theme_seed_label(ThemeSeed::Teal))
            .collect();
        assert_eq!(distinct(&seeds), Locale::ALL.len());

        assert_ne!(EN.unlock_heading, ZH_CN.unlock_heading);
        assert_ne!(EN.unlock_heading, JA.unlock_heading);
        assert_ne!(JA.unlock_heading, KO.unlock_heading);
        assert_ne!(ES.unlock_heading, FR.unlock_heading);
    }

    #[test]
    fn formatted_strings_keep_their_arguments() {
        for locale in Locale::ALL {
            assert!(locale.items_count(3).contains('3'));
            assert!(locale.seconds_remaining(30).contains("30"));
            assert!(locale.codes_count(2).contains('2'));
            assert!(locale.entries_of_total(1, 9).contains('9'));
            assert!(locale.copied_status("Password", Some(12)).contains("12"));
            assert!(locale.copied_status("Password", None).contains("Password"));
            assert!(
                locale
                    .vault_opened_status(true, "C:/vault.aropass")
                    .contains("C:/vault.aropass")
            );
            assert!(
                locale
                    .auto_lock_selected(AutoLockTimeout::Off)
                    .contains(':')
                    || locale
                        .auto_lock_selected(AutoLockTimeout::Off)
                        .contains('：')
            );
            assert!(locale.webdav_options_stamp("stamp").contains("stamp"));
            assert!(!locale.host_privacy_note("example.org").is_empty());
            assert!(
                !locale
                    .kdf_summary(BitwardenKdf::Pbkdf2Sha256 {
                        iterations: 600_000
                    })
                    .is_empty()
            );
            assert!(!locale.bw_synced_status(1, 2, 3).is_empty());
            assert!(
                !locale
                    .cloud_status_summary(true, "2026-01-01", true, true)
                    .is_empty()
            );
            assert!(!locale.cloud_expired_notice().is_empty());
        }
    }

    #[test]
    fn shark_preferences_keep_the_new_file_and_read_the_legacy_one() {
        if let Some(path) = shark_prefs_path() {
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("shark_prefs.json")
            );
        }
        if let Some(path) = legacy_shark_prefs_path() {
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("shark_preview_prefs.json")
            );
        }
        assert_eq!(
            parse_shark_preferences("{\"mode\":\"ocean\",\"style\":\"prism\"}"),
            (SharkMode::Ocean, SharkStyle::Prism)
        );
        assert_eq!(
            parse_shark_preferences("{\"shark\":false}"),
            (SharkMode::Off, SharkStyle::Prism)
        );
    }
}
