//! Desktop localization (`en` and `zh-CN`), extensible for future locales.

use std::fs;
use std::path::PathBuf;

use aropass_sync_bw::BitwardenKdf;
use aropass_view_logic::WeaknessReason;

use crate::app::View;
use crate::logic::{AutoLockTimeout, BrowserHostTarget, PasswordStrength, SyncTab, ThemeSeed};

/// Active UI locale used to resolve strings at render time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    ZhCn,
}

impl Locale {
    /// Resolve a locale from a BCP-47 / OS language tag (`zh-CN`, `zh_Hans`, `en-US`, etc.).
    #[must_use]
    pub fn from_tag(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("zh") {
            Self::ZhCn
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
        }
    }

    #[must_use]
    pub const fn view_label(self, view: View) -> &'static str {
        match (self, view) {
            (Self::En, View::Passwords) => "Passwords",
            (Self::En, View::Authenticator) => "Authenticator",
            (Self::En, View::Watchtower) => "Watchtower",
            (Self::En, View::Sync) => "Sync Center",
            (Self::En, View::Settings) => "Vault & Tools",
            (Self::ZhCn, View::Passwords) => "密码",
            (Self::ZhCn, View::Authenticator) => "验证器",
            (Self::ZhCn, View::Watchtower) => "安全体检",
            (Self::ZhCn, View::Sync) => "同步中心",
            (Self::ZhCn, View::Settings) => "工具与设置",
        }
    }

    #[must_use]
    pub const fn view_subtitle(self, view: View) -> &'static str {
        match (self, view) {
            (Self::En, View::Passwords) => "Local encrypted logins, notes, and one-time codes",
            (Self::En, View::Authenticator) => "Live 6-digit, 8-digit, and Steam Guard codes",
            (Self::En, View::Watchtower) => "Weak, reused, and single-factor credentials",
            (Self::En, View::Sync) => {
                "WebDAV, Bitwarden / Vaultwarden, and opt-in Aropass Cloud"
            }
            (Self::En, View::Settings) => {
                "Portability, master password rotation, and session hardening"
            }
            (Self::ZhCn, View::Passwords) => "本地加密的登录凭据、安全笔记与动态口令",
            (Self::ZhCn, View::Authenticator) => "实时 6 位、8 位 TOTP 与 Steam 令牌动态口令",
            (Self::ZhCn, View::Watchtower) => "弱密码、重复口令与未开启双因素验证的条目体检",
            (Self::ZhCn, View::Sync) => {
                "WebDAV、Bitwarden / Vaultwarden 与可选 Aropass 云同步"
            }
            (Self::ZhCn, View::Settings) => "数据导入导出、主密码轮换、界面外观与会话安全",
        }
    }

    #[must_use]
    pub const fn theme_seed_label(self, seed: ThemeSeed) -> &'static str {
        match (self, seed) {
            (Self::En, ThemeSeed::AropassBlue) => "Aropass Blue",
            (Self::En, ThemeSeed::Teal) => "Teal",
            (Self::En, ThemeSeed::Indigo) => "Indigo",
            (Self::En, ThemeSeed::Sage) => "Sage",
            (Self::En, ThemeSeed::Amber) => "Amber",
            (Self::ZhCn, ThemeSeed::AropassBlue) => "Aropass 蓝",
            (Self::ZhCn, ThemeSeed::Teal) => "青碧",
            (Self::ZhCn, ThemeSeed::Indigo) => "靛青",
            (Self::ZhCn, ThemeSeed::Sage) => "苔绿",
            (Self::ZhCn, ThemeSeed::Amber) => "琥珀",
        }
    }

    #[must_use]
    pub const fn sync_tab_label(self, tab: SyncTab) -> &'static str {
        match (self, tab) {
            (Self::En, SyncTab::WebDav) | (Self::ZhCn, SyncTab::WebDav) => "WebDAV",
            (Self::En, SyncTab::Bitwarden) | (Self::ZhCn, SyncTab::Bitwarden) => {
                "Bitwarden / Vaultwarden"
            }
            (Self::En, SyncTab::Cloud) => "Aropass Cloud",
            (Self::ZhCn, SyncTab::Cloud) => "Aropass 云同步",
        }
    }

    #[must_use]
    pub const fn sync_tab_blurb(self, tab: SyncTab) -> &'static str {
        match (self, tab) {
            (Self::En, SyncTab::WebDav) => {
                "Seal the vault with XChaCha20-Poly1305 and store only ciphertext on a WebDAV server you own."
            }
            (Self::En, SyncTab::Bitwarden) => {
                "Log in with the master password your Vaultwarden or Bitwarden account already uses; every cipher is decrypted on this machine."
            }
            (Self::En, SyncTab::Cloud) => {
                "Off by default. Opting in derives a local account UUID and a one-way device digest before any cloud request is allowed."
            }
            (Self::ZhCn, SyncTab::WebDav) => {
                "使用 XChaCha20-Poly1305 本地加密信封，仅向您自有的 WebDAV 服务器存储密文。"
            }
            (Self::ZhCn, SyncTab::Bitwarden) => {
                "使用现有 Bitwarden / Vaultwarden 账号与主密码登录拉取，全部条目仅在本机解密。"
            }
            (Self::ZhCn, SyncTab::Cloud) => {
                "默认关闭。仅当手动开启后才在本地派生账号 UUID 与单向设备摘要，否则不发起任何云端请求。"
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
        }
    }

    #[must_use]
    pub const fn auto_lock_caption(self, timeout: AutoLockTimeout) -> &'static str {
        match (self, timeout) {
            (Self::En, AutoLockTimeout::Off) => {
                "The vault stays unlocked until you press “Lock vault”."
            }
            (Self::En, AutoLockTimeout::FiveMinutes) => {
                "Locks itself after 5 minutes without input."
            }
            (Self::En, AutoLockTimeout::FifteenMinutes) => {
                "Locks itself after 15 minutes without input."
            }
            (Self::En, AutoLockTimeout::ThirtyMinutes) => {
                "Locks itself after 30 minutes without input."
            }
            (Self::ZhCn, AutoLockTimeout::Off) => "密码库将保持解锁状态，直到您手动点击“锁定密码库”。",
            (Self::ZhCn, AutoLockTimeout::FiveMinutes) => "无操作 5 分钟后自动锁定密码库。",
            (Self::ZhCn, AutoLockTimeout::FifteenMinutes) => "无操作 15 分钟后自动锁定密码库。",
            (Self::ZhCn, AutoLockTimeout::ThirtyMinutes) => "无操作 30 分钟后自动锁定密码库。",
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
            (Self::ZhCn, PasswordStrength::VeryStrong) => "极强",
        }
    }

    #[must_use]
    pub const fn weakness_label(self, reason: WeaknessReason) -> &'static str {
        match (self, reason) {
            (Self::En, WeaknessReason::TooShort) => "Too short",
            (Self::En, WeaknessReason::NoCharacterDiversity) => "Low character variety",
            (Self::En, WeaknessReason::RepeatedPattern) => "Repeated pattern",
            (Self::ZhCn, WeaknessReason::TooShort) => "长度过短",
            (Self::ZhCn, WeaknessReason::NoCharacterDiversity) => "字符类型单一",
            (Self::ZhCn, WeaknessReason::RepeatedPattern) => "包含重复片段",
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
        }
    }

    #[must_use]
    pub fn entries_of_total(self, shown: usize, total: usize) -> String {
        match self {
            Self::En => format!("{shown} of {total} entries"),
            Self::ZhCn => format!("共 {total} 条中的 {shown} 条"),
        }
    }

    #[must_use]
    pub fn codes_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} codes"),
            Self::ZhCn => format!("{n} 个口令"),
        }
    }

    #[must_use]
    pub fn entries_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} entries"),
            Self::ZhCn => format!("{n} 条"),
        }
    }

    #[must_use]
    pub fn flagged_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} flagged"),
            Self::ZhCn => format!("{n} 项风险"),
        }
    }

    #[must_use]
    pub fn strength_badge(self, strength: PasswordStrength, bits: f64) -> String {
        let label = self.strength_label(strength);
        match self {
            Self::En => format!("{label} · ~{bits:.0} bits"),
            Self::ZhCn => format!("{label} · 约 {bits:.0} 位熵"),
        }
    }

    #[must_use]
    pub fn seconds_remaining(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s remaining"),
            Self::ZhCn => format!("剩余 {left} 秒"),
        }
    }

    #[must_use]
    pub fn seconds_short(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s"),
            Self::ZhCn => format!("{left}秒"),
        }
    }

    #[must_use]
    pub fn next_code(self, next: Option<&str>) -> String {
        let code = next.unwrap_or("—");
        match self {
            Self::En => format!("next {code}"),
            Self::ZhCn => format!("下一周期 {code}"),
        }
    }

    #[must_use]
    pub fn entry_footer(self, id: &str, ts_sec: u64) -> String {
        match self {
            Self::En => format!("Entry id {id} · updated {ts_sec}"),
            Self::ZhCn => format!("条目 ID {id} · 更新时间戳 {ts_sec}"),
        }
    }

    #[must_use]
    pub fn clipboard_clears_in(self, left: u64) -> String {
        match self {
            Self::En => format!("Clipboard clears in {left}s."),
            Self::ZhCn => format!("剪贴板将在 {left} 秒后清空。"),
        }
    }

    #[must_use]
    pub fn auto_locked(self, timeout: AutoLockTimeout) -> String {
        let budget = self.auto_lock_label(timeout);
        match self {
            Self::En => format!("Vault auto-locked after {budget} without input."),
            Self::ZhCn => format!("无操作超过 {budget}，密码库已自动锁定。"),
        }
    }

    #[must_use]
    pub fn auto_lock_selected(self, timeout: AutoLockTimeout) -> String {
        let cap = self.auto_lock_caption(timeout);
        match self {
            Self::En => format!("Auto-lock: {cap}"),
            Self::ZhCn => format!("自动锁定：{cap}"),
        }
    }

    #[must_use]
    pub fn clipboard_armed_status(self, secs: u64) -> String {
        match self {
            Self::En => {
                format!("Clipboard auto-clear armed: copied secrets are wiped after {secs}s.")
            }
            Self::ZhCn => format!("已开启剪贴板自动清理：复制敏感内容 {secs} 秒后自动清空。"),
        }
    }

    #[must_use]
    pub fn clipboard_armed_note(self, total: u64, left: Option<u64>) -> String {
        match (self, left) {
            (Self::En, Some(l)) => {
                format!("Copied secrets are wiped after {total}s — this copy clears in {l}s.")
            }
            (Self::En, None) => {
                format!("Copied passwords and TOTP codes are overwritten with an empty string after {total}s.")
            }
            (Self::ZhCn, Some(l)) => {
                format!("复制的敏感内容会在 {total} 秒后清空——本次将在 {l} 秒后擦除。")
            }
            (Self::ZhCn, None) => {
                format!("复制密码或动态口令 {total} 秒后，系统剪贴板将被空字符串覆盖清空。")
            }
        }
    }

    #[must_use]
    pub fn nothing_to_copy(self, label: &str) -> String {
        match self {
            Self::En => format!("Nothing to copy for {label}."),
            Self::ZhCn => format!("{label}为空，无需复制。"),
        }
    }

    #[must_use]
    pub fn copied_status(self, label: &str, left: Option<u64>) -> String {
        match (self, left) {
            (Self::En, Some(l)) => format!("{label} copied — clipboard clears in {l}s."),
            (Self::En, None) => format!("{label} copied to clipboard."),
            (Self::ZhCn, Some(l)) => format!("已复制{label}——剪贴板将于 {l} 秒后清空。"),
            (Self::ZhCn, None) => format!("已复制{label}到剪贴板。"),
        }
    }

    #[must_use]
    pub fn vault_opened_status(self, created: bool, path: &str) -> String {
        match (self, created) {
            (Self::En, true) => format!("New vault created at {path}"),
            (Self::En, false) => format!("Vault unlocked: {path}"),
            (Self::ZhCn, true) => format!("已在 {path} 创建新加密密码库"),
            (Self::ZhCn, false) => format!("已解锁密码库：{path}"),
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
                "Argon2id · {iterations} iterations · {memory_mib} MiB memory · {parallelism} lanes"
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
            ) => format!("Argon2id · {iterations} 次迭代 · {memory_mib} MiB 内存 · {parallelism} 线程"),
        }
    }

    pub fn host_privacy_note(self, host_name: &str) -> String {
        match self {
            Self::En => format!(
                "Host name {host_name} · only https:// origins and loopback http:// localhost / 127.0.0.1 \
                 are matched · no cloud UUID, device digest, or vault secret ever leaves this machine."
            ),
            Self::ZhCn => format!(
                "宿主名称 {host_name} · 仅匹配 https:// 与本地环回 http://localhost / 127.0.0.1 来源 \
                 · 任何云端 UUID、设备摘要或密码库密文都不会离开本机。"
            ),
        }
    }

    pub fn enter_extension_id(self) -> &'static str {
        match self {
            Self::En => "Enter a Chromium extension ID or Firefox add-on ID first.",
            Self::ZhCn => "请先填写 Chromium 扩展 ID 或 Firefox 附加组件 ID。",
        }
    }

    pub fn manifest_copied(self, target: crate::logic::BrowserHostTarget) -> String {
        let label = target.label();
        match self {
            Self::En => format!("{label} native host manifest copied to clipboard."),
            Self::ZhCn => format!("已将 {label} 本地宿主清单复制到剪贴板。"),
        }
    }

    pub fn invalid_otpauth(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid otpauth URI: {detail}"),
            Self::ZhCn => format!("无效的 otpauth 链接：{detail}"),
        }
    }

    pub fn invalid_base32(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid Base32 authenticator secret: {detail}"),
            Self::ZhCn => format!("无效的 Base32 验证器密钥：{detail}"),
        }
    }

    pub fn imported_authenticators(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} authenticator(s) into the vault."),
            Self::ZhCn => format!("已导入 {count} 个验证器到密码库。"),
        }
    }

    pub fn import_failed(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Import failed: {detail}"),
            Self::ZhCn => format!("导入失败：{detail}"),
        }
    }

    pub fn webdav_options_stamp(self, stamp: &str) -> String {
        match self {
            Self::En => format!("OPTIONS / 200 at {stamp}"),
            Self::ZhCn => format!("OPTIONS / 200 · {stamp}"),
        }
    }

    pub fn webdav_connection_ok(self) -> &'static str {
        match self {
            Self::En => "Connection OK (OPTIONS 200/204).",
            Self::ZhCn => "WebDAV 连接正常（OPTIONS 200/204）。",
        }
    }

    pub fn sync_items_stamp(self, count: usize, stamp: &str) -> String {
        match self {
            Self::En => format!("{count} items · {stamp}"),
            Self::ZhCn => format!("{count} 个条目 · {stamp}"),
        }
    }

    pub fn webdav_synced_status(self, count: usize, conflict_retried: bool) -> String {
        match (self, conflict_retried) {
            (Self::En, true) => format!("Synced {count} items after a 412 retry."),
            (Self::En, false) => format!("Synced {count} items to the server."),
            (Self::ZhCn, true) => format!("经 412 冲突合并后已同步 {count} 个条目。"),
            (Self::ZhCn, false) => format!("已将 {count} 个条目同步至服务器。"),
        }
    }

    pub fn bw_2fa_prompt(self, providers_list: &str) -> String {
        match self {
            Self::En => format!(
                "This account needs a second factor. Supported provider ids: {providers_list} \
                 (0 = authenticator app, 1 = e-mail, 3 = YubiKey). Fill in the provider \
                 and token, then sync again."
            ),
            Self::ZhCn => format!(
                "此账号需要两步验证。支持的验证方式编号：{providers_list}\
                 （0 = 验证器应用，1 = 邮箱，3 = YubiKey）。请填写方式编号与动态口令后重新同步。"
            ),
        }
    }

    pub fn bw_synced_status(self, count: usize, folders: usize, skipped: usize) -> String {
        match self {
            Self::En => format!(
                "Merged {count} Bitwarden item(s) from {folders} folder(s); {skipped} unsupported cipher(s) skipped."
            ),
            Self::ZhCn => format!(
                "已从 {folders} 个文件夹合并 {count} 个 Bitwarden 条目，跳过 {skipped} 个不支持的密文条目。"
            ),
        }
    }

    pub fn cloud_enabled_status(self, account_uuid: &str, digest_short: &str) -> String {
        match self {
            Self::En => format!(
                "Aropass Cloud Sync enabled — Account {account_uuid} · opt-in digest {digest_short}"
            ),
            Self::ZhCn => {
                format!("已开启 Aropass 云同步——账号 {account_uuid} · 摘要 {digest_short}")
            }
        }
    }

    pub fn cloud_plans_none(self) -> &'static str {
        match self {
            Self::En => "no plans published",
            Self::ZhCn => "暂无已发布套餐",
        }
    }

    pub fn cloud_quote_summary(self, tier: &str, plans: &str) -> String {
        match self {
            Self::En => format!("{tier} tier · {plans}"),
            Self::ZhCn => format!("{tier} 档位 · {plans}"),
        }
    }

    pub fn cloud_trial_summary(
        self,
        days: u32,
        bonus_days: u32,
        expires_at: &str,
        referral_code: &str,
    ) -> String {
        match self {
            Self::En => {
                format!("Trial {days}d (+{bonus_days}d referral) · expires {expires_at} · referral {referral_code}")
            }
            Self::ZhCn => {
                format!("试用 {days} 天（推荐赠送 +{bonus_days} 天）· 到期 {expires_at} · 推荐码 {referral_code}")
            }
        }
    }

    pub fn cloud_status_summary(
        self,
        active: bool,
        until: &str,
        write_allowed: bool,
        read_allowed: bool,
    ) -> String {
        match self {
            Self::En => {
                let state = if active { "active" } else { "expired" };
                let writes = if write_allowed { "allowed" } else { "paused" };
                let reads = if read_allowed { "open" } else { "blocked" };
                format!("{state} · until {until} · writes {writes} · reads {reads}")
            }
            Self::ZhCn => {
                let state = if active { "生效中" } else { "已过期" };
                let writes = if write_allowed { "允许" } else { "暂停" };
                let reads = if read_allowed { "开放" } else { "受限" };
                format!("{state} · 有效期至 {until} · 写入{writes} · 读取{reads}")
            }
        }
    }

    pub fn cloud_referral_status(self, code: &str) -> String {
        match self {
            Self::En => format!("Referral code {code}."),
            Self::ZhCn => format!("推荐码：{code}。"),
        }
    }

    pub fn cloud_redeemed_summary(self, outcome: &str, added_days: u32, paid_until: &str) -> String {
        match self {
            Self::En => format!("{outcome} · +{added_days} days · paid until {paid_until}"),
            Self::ZhCn => format!("{outcome} · +{added_days} 天 · 付费有效期至 {paid_until}"),
        }
    }

    pub fn cloud_pulled_status(self, remote_count: usize, entitlement_active: bool) -> String {
        match (self, entitlement_active) {
            (Self::En, true) => {
                format!("Pulled and merged {remote_count} remote item(s); entitlement active.")
            }
            (Self::En, false) => format!(
                "Pulled and merged {remote_count} remote item(s); entitlement expired (reads stay open)."
            ),
            (Self::ZhCn, true) => {
                format!("已拉取并合并 {remote_count} 个云端条目；订阅状态：生效中。")
            }
            (Self::ZhCn, false) => format!(
                "已拉取并合并 {remote_count} 个云端条目；订阅状态：已过期（仍可读取）。"
            ),
        }
    }

    pub fn cloud_pushed_status(self, version: u64, merged_remote: bool) -> String {
        match (self, merged_remote) {
            (Self::En, true) => format!("Pushed version {version} (merged the remote state first)."),
            (Self::En, false) => format!("Pushed version {version} (no conflict)."),
            (Self::ZhCn, true) => format!("已推送版本 v{version}（已先合并远端变更）。"),
            (Self::ZhCn, false) => format!("已推送版本 v{version}（无冲突）。"),
        }
    }

    pub fn cloud_expired_notice(self) -> &'static str {
        match self {
            Self::En => "Subscription expired: cloud writes are paused, but local unlock, export, and cloud reads (Pull) stay 100% open. Nothing is deleted.",
            Self::ZhCn => "订阅已过期：云端写入已暂停，但本地解锁、数据导出与云端读取（拉取）保持 100% 开放，不会删除任何数据。",
        }
    }

    pub fn bw_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} Bitwarden item(s); encrypted vault saved."),
            Self::ZhCn => format!("已导入 {count} 个 Bitwarden 条目，并已保存加密密码库。"),
        }
    }

    pub fn bw_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Bitwarden import failed: {detail}"),
            Self::ZhCn => format!("Bitwarden 导入失败：{detail}"),
        }
    }

    pub fn csv_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} browser login(s); encrypted vault saved."),
            Self::ZhCn => format!("已导入 {count} 个浏览器登录凭据，并已保存加密密码库。"),
        }
    }

    pub fn csv_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("CSV import failed: {detail}"),
            Self::ZhCn => format!("浏览器 CSV 导入失败：{detail}"),
        }
    }

    pub fn export_ok(self, count: usize, path: &str) -> String {
        match self {
            Self::En => format!("Exported {count} active item(s) to {path}."),
            Self::ZhCn => format!("已将 {count} 个有效条目导出至 {path}。"),
        }
    }

    pub fn export_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Export failed: {detail}"),
            Self::ZhCn => format!("导出失败：{detail}"),
        }
    }

    pub fn rotate_ok_status(self, backup_dir: &str) -> String {
        match self {
            Self::En => format!("Master password rotated with a fresh salt; backup kept in {backup_dir}."),
            Self::ZhCn => format!("主密码已使用新盐值轮换完成，旧加密备份保留于 {backup_dir}。"),
        }
    }

    pub fn rotate_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Rotation failed: {detail}"),
            Self::ZhCn => format!("主密码轮换失败：{detail}"),
        }
    }

    pub fn save_vault_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Could not save vault: {detail}"),
            Self::ZhCn => format!("保存密码库失败：{detail}"),
        }
    }

    pub fn missing_payload(self, kind: &str) -> String {
        match self {
            Self::En => format!("Enter a {kind} file path or paste the {kind} contents."),
            Self::ZhCn => format!("请先填写 {kind} 文件路径或粘贴导入内容。"),
        }
    }

    pub fn read_file_err(self, path: &str, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Could not read {path}: {detail}"),
            Self::ZhCn => format!("无法读取文件 {path}：{detail}"),
        }
    }
}

/// User-selected language preference (saved locally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LanguagePreference {
    #[default]
    System,
    ZhCn,
    En,
}

impl LanguagePreference {
    pub const ALL: [Self; 3] = [Self::System, Self::ZhCn, Self::En];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }

    #[must_use]
    pub fn from_code(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zh-cn" | "zh_cn" | "zh" => Self::ZhCn,
            "en" => Self::En,
            _ => Self::System,
        }
    }

    #[must_use]
    pub fn resolve(self, system_tag: Option<&str>) -> Locale {
        match self {
            Self::System => system_tag.map(Locale::from_tag).unwrap_or_default(),
            Self::ZhCn => Locale::ZhCn,
            Self::En => Locale::En,
        }
    }

    #[must_use]
    pub const fn label(self, active: Locale) -> &'static str {
        match (self, active) {
            (Self::System, Locale::ZhCn) => "跟随系统",
            (Self::System, Locale::En) => "System",
            (Self::ZhCn, _) => "简体中文",
            (Self::En, _) => "English",
        }
    }
}

fn prefs_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))?;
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

/// Persist UI language preference (`system`, `zh-CN`, `en`) locally without storing secrets.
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

/// Typed static string catalog so every missing translation is caught at compile time.
pub struct Strings {
    pub app_name: &'static str,
    pub lang_label: &'static str,
    pub demo_vault_memory_only: &'static str,
    pub locked: &'static str,
    pub keyboard_heading: &'static str,
    pub shortcut_lock_search: &'static str,
    pub shortcut_new_views: &'static str,
    pub shortcut_esc: &'static str,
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
    pub btn_open_demo: &'static str,
    pub unlock_path_caption: &'static str,
    pub unlock_envelope_caption: &'static str,

    pub no_username: &'static str,
    pub badge_2fa: &'static str,
    pub empty_list_title: &'static str,
    pub empty_list_hint: &'static str,
    pub btn_new_entry: &'static str,
    pub ph_search: &'static str,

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
    pub gen_est_password: &'static str,
    pub gen_est_passphrase: &'static str,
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
    pub saved_encrypted_vault: &'static str,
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
    pub appearance_caption: &'static str,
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
    pub rotate_salt_note: &'static str,
    pub rotate_verify_note: &'static str,
    pub session_sec_heading: &'static str,
    pub chip_clipboard_armed: &'static str,
    pub chip_clipboard_off: &'static str,
    pub autolock_heading: &'static str,
    pub switch_clipboard_clear: &'static str,
    pub timers_note: &'static str,
    pub browser_companion_heading: &'static str,
    pub chip_native_messaging: &'static str,
    pub label_ext_id: &'static str,
    pub label_native_host_bin: &'static str,
    pub live_preview_prefix: &'static str,
    pub preview_readonly_local: &'static str,
    pub btn_copy_chrome_manifest: &'static str,
    pub btn_copy_firefox_manifest: &'static str,
    pub host_install_note: &'static str,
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
}

pub const EN: Strings = Strings {
    app_name: "Aropass",
    lang_label: "LANGUAGE",
    demo_vault_memory_only: "Demo vault · memory only",
    locked: "Locked",
    keyboard_heading: "KEYBOARD",
    shortcut_lock_search: "Ctrl+L lock · Ctrl+F search",
    shortcut_new_views: "Ctrl+N new · Ctrl+1–5 views",
    shortcut_esc: "Esc cancels an open editor",
    dark_mode: "Dark mode",
    lock_vault: "Lock vault",
    lock_vault_caption: "Locking wipes the decrypted snapshot and drops the master password.",
    clear_now: "Clear now",

    chip_local_only: "LOCAL ONLY",
    unlock_heading: "Unlock your vault",
    unlock_desc: "Argon2id derives the key on this machine. Nothing leaves the device unless you explicitly enable Sync.",
    label_vault_file: "VAULT FILE",
    label_master_password: "MASTER PASSWORD",
    ph_vault_file: "Path to your .aropass file",
    ph_master_password: "Master password",
    btn_unlock_or_create: "Unlock or create vault",
    btn_open_demo: "Open Demo Vault",
    unlock_path_caption: "A new path creates a fresh encrypted vault. An existing path is opened with the same password.",
    unlock_envelope_caption: "Envelope: AROP v1 · Argon2id → HKDF-SHA256 → XChaCha20-Poly1305 · AEAD header binding",

    no_username: "No username",
    badge_2fa: "2FA",
    empty_list_title: "No matching entries",
    empty_list_hint: "Try a different search, or create a new login.",
    btn_new_entry: "+ New Entry",
    ph_search: "Search title, user, URL, folder, issuer",

    select_entry_title: "Select an entry",
    select_entry_hint: "Pick a login from the list, or press “+ New Entry” to add one.",
    unfiled: "Unfiled",
    btn_edit: "Edit",
    btn_delete: "Delete",
    label_username: "USERNAME",
    label_password: "PASSWORD",
    label_website: "WEBSITE",
    label_notes: "NOTES",
    btn_copy: "Copy",
    btn_show: "Show",
    btn_hide: "Hide",
    field_name_username: "Username",
    field_name_password: "Password",
    field_name_website: "Website",
    field_name_otp: "One-time code",
    otp_steam: "STEAM GUARD",
    otp_hotp: "HOTP COUNTER",
    otp_totp: "ONE-TIME PASSWORD",
    counter_based: "counter based",
    btn_copy_code: "Copy code",
    label_two_factor: "TWO-FACTOR",
    no_authenticator_title: "No authenticator attached",
    no_authenticator_hint: "Add an otpauth:// URI or Base32 secret in the editor to enable live codes.",
    gen_heading: "GENERATOR",
    gen_tab_password: "Password",
    gen_tab_passphrase: "Passphrase",
    gen_est_password: "estimated from the current length and character sets",
    gen_est_passphrase: "estimated from the current word count and options",
    gen_length: "Length",
    gen_words: "Words",
    gen_symbols: "Symbols",
    gen_exclude_ambiguous: "Exclude look-alikes (O/0, I/l/1)",
    gen_capitalize: "Capitalize words",
    gen_include_number: "Append a two-digit number",
    btn_generate: "Generate",
    btn_use: "Use",
    editor_new_title: "New entry",
    editor_edit_title: "Edit entry",
    saved_encrypted_vault: "Saved into the encrypted vault",
    label_title: "TITLE",
    label_authenticator: "AUTHENTICATOR",
    editor_otp_hint: "Paste an otpauth:// URI or a Base32 secret (spaces allowed).",
    show_password: "Show password",
    hide_password: "Hide password",
    favourite: "Favourite",
    btn_save_entry: "Save entry",
    btn_cancel: "Cancel",
    ph_service_name: "Service name",
    ph_account_email: "Account or e-mail",
    ph_password: "Password",
    ph_notes: "Notes",
    ph_otp_secret: "otpauth:// URI or Base32 secret",
    ph_otp_issuer: "Issuer (optional)",

    otp_counter_label: "counter",
    no_authenticators_title: "No authenticators yet",
    no_authenticators_hint: "Import a Google Authenticator migration, an otpauth:// URI, or a Microsoft Authenticator CSV below.",
    import_auth_heading: "IMPORT AUTHENTICATORS",
    btn_import: "Import",
    import_auth_caption: "Supports otpauth://totp/…, otpauth-migration://offline?data=…, and Microsoft Authenticator CSV exports.",
    ph_import_otp: "otpauth://… or otpauth-migration://offline?data=… or Microsoft CSV",

    weak_passwords_heading: "WEAK PASSWORDS",
    reused_passwords_heading: "REUSED PASSWORDS",
    missing_2fa_heading: "MISSING TWO-FACTOR",
    open_arrow: "Open →",
    badge_no_2fa: "no 2FA",
    stat_weak: "weak passwords",
    stat_reused: "reused credentials",
    stat_missing_2fa: "missing 2FA",
    stat_scanned: "entries scanned",
    all_clear_title: "All clear",
    all_clear_hint: "Every entry uses a unique, long password and has a second factor attached.",
    watchtower_offline_banner: "Runs entirely offline against the decrypted snapshot. Click any row to open the entry.",

    sync_chip_cloud_optin: "CLOUD OPT-IN",
    sync_chip_e2ee_local: "E2EE · LOCAL",
    sync_testing: "Contacting the server…",
    sync_working: "Working on a background runtime…",
    label_server_url: "SERVER URL",
    label_app_password: "APP PASSWORD",
    label_app_folder: "APP FOLDER",
    switch_allow_http: "Allow plain HTTP (only for a LAN server you control)",
    btn_test_connection: "Test Connection",
    btn_sync_now: "Sync Now",
    webdav_runtime_note: "Runs on a dedicated Tokio runtime; the UI thread never blocks on I/O or Argon2id.",
    webdav_plain_http_warning: "Plain HTTP is enabled: the WebDAV password travels unencrypted on the wire.",
    last_webdav_prefix: "Last WebDAV result",
    privacy_heading: "PRIVACY",
    cloud_identity_disabled_title: "Cloud identity stays Disabled",
    cloud_identity_disabled_note: "No account UUID, no device fingerprint, and no hardware digest is generated for WebDAV sync. The envelope is sealed with XChaCha20-Poly1305 before it leaves this machine, so the server only ever stores ciphertext.",
    label_email: "EMAIL",
    bw_url_note: "Official cloud: https://vault.bitwarden.com or https://vault.bitwarden.eu. Self-hosted: https://bw.example.org with /identity and /api underneath.",
    label_2fa_provider: "2FA PROVIDER",
    label_2fa_token: "2FA TOKEN",
    switch_bw_loopback: "Allow plain HTTP on 127.0.0.1 / localhost (local Vaultwarden tests only)",
    btn_check_kdf: "Check KDF",
    btn_sync_bitwarden: "Sync Bitwarden",
    bw_sync_note: "Prelogin validates the server KDF floor, then login, key unwrap, and GET /api/sync all run off the UI thread. Nothing is written back to Bitwarden.",
    last_bw_prefix: "Last Bitwarden sync",
    bw_safety_heading: "WHAT THIS DOES",
    bw_safety_title: "Client-side decryption only",
    bw_safety_note: "The master password and the unwrapped vault key never leave this process; only the derived master password hash is sent to /identity/connect/token.",
    cloud_optin_heading: "OPT-IN",
    chip_enabled: "ENABLED",
    chip_disabled: "DISABLED",
    switch_cloud_optin: "Enable Aropass Cloud Sync (Opt-In)",
    cloud_identity_disabled_short: "Disabled — no UUID, no digest",
    cloud_identity_disabled_desc: "Until you flip the switch above, every cloud button refuses locally and no request is issued.",
    cloud_uuid_prefix: "Account UUID",
    cloud_digest_prefix: "Opt-in device digest",
    cloud_optin_note: "Opting in derives a deterministic account UUID plus a one-way BLAKE3 device digest. Switching it off drops both immediately.",
    cloud_pricing_heading: "PRICING",
    label_cloud_base_url: "CLOUD BASE URL",
    btn_check_geo_pricing: "Check Geo Pricing",
    cloud_pricing_note: "Public quote: zero PII, works before opting in ($1.99/mo or ¥5.99/mo equivalents).",
    cloud_entitlement_heading: "ENTITLEMENT",
    label_invite_code: "INVITATION / REFERRAL CODE",
    btn_activate_trial: "Activate Trial",
    btn_check_status: "Check Status",
    cloud_entitlement_note: "Activation needs the opt-in switch; the invitation code is attached only when you press Activate Trial.",
    cloud_redeem_heading: "REDEEM",
    label_redeem_code: "REDEMPTION / PROMO CODE",
    btn_redeem_code: "Redeem Code",
    cloud_redeem_note: "Crockford-base32 codes from Afdian and X promo codes both land here.",
    cloud_transfer_heading: "VAULT TRANSFER",
    btn_pull_cloud: "Pull Cloud",
    btn_push_sync_now: "Push Sync Now",
    cloud_transfer_note: "Pull decrypts the AROP envelope locally and LWW-merges it; Push seals locally, retries 412 with a remote merge, and keeps the local vault authoritative on conflicts.",
    last_etag_prefix: "Last known remote etag",
    ph_webdav_user: "WebDAV username",
    ph_webdav_pass: "WebDAV password",
    ph_bw_2fa_provider: "0 = authenticator",
    ph_bw_2fa_token: "6-digit token (optional)",
    ph_cloud_invite: "Invitation / referral code (optional)",
    ph_cloud_redeem: "Crockford or promo code",

    appearance_heading: "APPEARANCE",
    appearance_caption: "One curated ramp drives every surface, container, and accent. Pick a seed, then flip the mode.",
    chip_active: "ACTIVE",
    chip_select: "SELECT",
    light_dark_mode: "Light / dark mode",
    switch_dark: "Dark",
    import_export_heading: "IMPORT / EXPORT",
    label_bw_json_file: "BITWARDEN JSON — FILE PATH",
    label_bw_json_inline: "BITWARDEN JSON — INLINE",
    btn_import_bw_json: "Import Bitwarden JSON",
    import_bw_note: "LWW-merges into the open vault, then re-seals the file on disk.",
    label_browser_csv_file: "BROWSER CSV — FILE PATH",
    label_browser_csv_inline: "BROWSER CSV — INLINE",
    btn_import_browser_csv: "Import Browser CSV",
    import_csv_note: "Chrome, Edge, Brave, and Firefox password exports.",
    label_export_dest: "EXPORT DESTINATION",
    btn_export_bw_json: "Export Bitwarden JSON",
    export_note: "Writes every active entry atomically — portable, unencrypted, zero lock-in.",
    rotate_heading: "ROTATE MASTER PASSWORD",
    chip_file_backed: "FILE-BACKED",
    chip_demo_memory: "DEMO · MEMORY",
    label_current_master_pw: "CURRENT MASTER PASSWORD",
    label_new_master_pw: "NEW MASTER PASSWORD",
    label_confirm_new_pw: "CONFIRM NEW PASSWORD",
    btn_rotate_pw: "Rotate Master Password",
    rotate_salt_note: "Re-keys with a fresh 32-byte salt and keeps an encrypted pre-rekey backup.",
    rotate_verify_note: "The old password is verified against the envelope before anything is rewritten, so a typo never destroys a vault.",
    session_sec_heading: "SESSION SECURITY",
    chip_clipboard_armed: "CLIPBOARD ARMED",
    chip_clipboard_off: "CLIPBOARD OFF",
    autolock_heading: "AUTO-LOCK WHEN IDLE",
    switch_clipboard_clear: "Clear the clipboard after copying a secret",
    timers_note: "Both timers run inside the existing one-second ticker; locking wipes the decrypted snapshot and the master password.",
    browser_companion_heading: "BROWSER EXTENSION COMPANION",
    chip_native_messaging: "NATIVE MESSAGING",
    label_ext_id: "EXTENSION / ADD-ON ID",
    label_native_host_bin: "NATIVE HOST BINARY",
    live_preview_prefix: "LIVE PREVIEW",
    preview_readonly_local: "read-only · generated locally",
    btn_copy_chrome_manifest: "Copy Chrome / Edge Manifest",
    btn_copy_firefox_manifest: "Copy Firefox Manifest",
    host_install_note: "Drop the copied JSON into the browser's NativeMessagingHosts folder; the host binary lives next to aropass-desktop.exe.",
    ph_bw_json_inline: "…or paste the unencrypted Bitwarden JSON here",
    ph_csv_inline: "…or paste Chrome / Edge / Firefox CSV rows here",
    ph_current_pw: "Current master password",
    ph_new_pw: "New master password",
    ph_confirm_new_pw: "Confirm new master password",
    ph_ext_id: "aropass@example.org or a Chromium extension ID",

    err_enter_vault_path: "Enter the path to your vault file.",
    err_master_pw_required: "Master password is required.",
    busy_unlocking: "Deriving key and unlocking…",
    busy_creating_vault: "Creating a new encrypted vault…",
    status_demo_loaded: "Demo vault loaded in memory — nothing is written to disk.",
    status_vault_locked: "Vault locked. Decrypted secrets were wiped from memory.",
    status_clipboard_cleared: "Clipboard cleared automatically.",
    status_clipboard_auto_off: "Clipboard auto-clear disabled.",
    status_clipboard_on_demand: "Clipboard cleared on demand; countdown cancelled.",
    status_clipboard_cleared_plain: "Clipboard cleared.",
    status_finish_edit_first: "Finish or cancel the open entry before starting a new one.",
    status_edit_cancelled: "Editing cancelled — no changes saved.",
    status_entry_needs_title: "Entry needs a title.",
    status_entry_saved: "Entry saved.",
    status_entry_deleted: "Entry deleted (tombstone kept for sync).",
    status_generate_first: "Generate a secret first.",
    status_secret_applied: "Generated secret applied to the entry.",
    status_secret_copied: "Generated secret copied to clipboard.",
    err_paste_otp_payload: "Paste an import payload first.",
    err_no_otp_found: "No authenticators found.",
    status_cloud_enabled: "Aropass Cloud Sync enabled",
    status_cloud_disabled: "Aropass Cloud Sync disabled — UUID and device digest dropped, zero requests sent.",
    err_cloud_url_required: "Enter the Aropass Cloud base URL.",
    status_pricing_received: "Pricing quote received (no identity or device data sent).",
    err_enable_cloud_first: "Enable Aropass Cloud Sync (Opt-In) first.",
    status_cloud_reattached: "Cloud account re-attached to this device.",
    status_cloud_trial_activated: "Cloud account activated with the opt-in trial.",
    err_redeem_required: "Enter a redemption or promo code.",
    status_redeemed: "Redemption accepted.",
    err_unlock_before_sync: "Unlock a vault before syncing.",
    err_unlock_before_bw: "Unlock a vault before syncing Bitwarden.",
    err_unlock_before_pull: "Unlock a vault before pulling from the cloud.",
    err_unlock_before_push: "Unlock a vault before pushing to the cloud.",
    err_unlock_first: "Unlock a vault first.",
    status_no_cloud_vault: "No cloud vault stored for this account yet.",
    err_cloud_write_expired: "Cloud write paused — subscription expired. Pull still works.",
    err_webdav_url_required: "Enter the WebDAV server URL.",
    err_bw_url_required: "Enter https://vault.bitwarden.com, https://vault.bitwarden.eu, or your Vaultwarden URL.",
    err_bw_email_required: "Enter the account e-mail used for Bitwarden.",
    err_bw_pw_required: "Enter the Bitwarden master password.",
    err_bw_2fa_numeric: "Two-factor provider must be a number (0 = authenticator app).",
    status_kdf_ok: "KDF parameters validated against the safety floor.",
    status_bw_2fa_required: "Two-factor required — no vault data was downloaded.",
    err_bw_no_key: "This account returned no protected symmetric key, so the vault cannot be decrypted.",
    busy_bw_import: "Reading and parsing the Bitwarden export…",
    busy_csv_import: "Reading and parsing the browser CSV…",
    err_export_dest: "Enter a destination .json path.",
    busy_export: "Sealing the portable export…",
    err_rotate_empty: "Fill in the current and new master password.",
    err_rotate_mismatch: "New passwords do not match.",
    err_rotate_short: "Use at least 8 characters for the new password.",
    err_rotate_demo: "This vault has no file on disk (demo vault) — nothing to re-key.",
    busy_rotate: "Re-keying the vault with Argon2id…",
    status_rotate_plain: "Master password rotated. Re-derive WebDAV and cloud keys on next use.",
};

pub const ZH_CN: Strings = Strings {
    app_name: "Aropass",
    lang_label: "界面语言",
    demo_vault_memory_only: "演示密码库 · 仅内存",
    locked: "已锁定",
    keyboard_heading: "快捷键",
    shortcut_lock_search: "Ctrl+L 锁定 · Ctrl+F 搜索",
    shortcut_new_views: "Ctrl+N 新建 · Ctrl+1–5 切页",
    shortcut_esc: "Esc 取消当前条目编辑",
    dark_mode: "深色模式",
    lock_vault: "锁定密码库",
    lock_vault_caption: "锁定时会立即清除内存中的解密快照与主密码。",
    clear_now: "立即清空",

    chip_local_only: "纯本地优先",
    unlock_heading: "解锁密码库",
    unlock_desc: "Argon2id 密钥派生完全在本机完成；除非显式开启同步，否则数据不会离开此设备。",
    label_vault_file: "密码库文件",
    label_master_password: "主密码",
    ph_vault_file: ".aropass 密码库文件路径",
    ph_master_password: "请输入主密码",
    btn_unlock_or_create: "解锁或新建密码库",
    btn_open_demo: "体验演示库",
    unlock_path_caption: "输入不存在的路径将新建加密密码库；输入已有路径则用对应主密码解锁。",
    unlock_envelope_caption: "加密信封：AROP v1 · Argon2id → HKDF-SHA256 → XChaCha20-Poly1305 · AEAD 文件头绑定",

    no_username: "无用户名",
    badge_2fa: "2FA",
    empty_list_title: "没有匹配的条目",
    empty_list_hint: "请换个关键词搜索，或点击“+ 新建条目”添加。",
    btn_new_entry: "+ 新建条目",
    ph_search: "搜索标题、用户名、网址、分组或签发方",

    select_entry_title: "请选择一个条目",
    select_entry_hint: "从左侧列表选择凭据，或点击“+ 新建条目”添加新记录。",
    unfiled: "未分组",
    btn_edit: "编辑",
    btn_delete: "删除",
    label_username: "用户名",
    label_password: "密码",
    label_website: "网址",
    label_notes: "备注",
    btn_copy: "复制",
    btn_show: "显示",
    btn_hide: "隐藏",
    field_name_username: "用户名",
    field_name_password: "密码",
    field_name_website: "网址",
    field_name_otp: "动态口令",
    otp_steam: "STEAM 令牌",
    otp_hotp: "HOTP 计数器",
    otp_totp: "动态口令",
    counter_based: "基于计数器",
    btn_copy_code: "复制口令",
    label_two_factor: "双因素验证",
    no_authenticator_title: "未绑定验证器",
    no_authenticator_hint: "请在编辑器中填入 otpauth:// 链接或 Base32 密钥以启用实时动态口令。",
    gen_heading: "密码生成器",
    gen_tab_password: "随机密码",
    gen_tab_passphrase: "密码短语",
    gen_est_password: "根据当前长度与字符集估算熵值",
    gen_est_passphrase: "根据当前词数与选项估算熵值",
    gen_length: "长度",
    gen_words: "词数",
    gen_symbols: "特殊符号",
    gen_exclude_ambiguous: "排除易混淆字符（O/0, I/l/1）",
    gen_capitalize: "首字母大写",
    gen_include_number: "末尾附加两位数字",
    btn_generate: "生成",
    btn_use: "使用",
    editor_new_title: "新建条目",
    editor_edit_title: "编辑条目",
    saved_encrypted_vault: "将写入本机加密密码库",
    label_title: "标题",
    label_authenticator: "验证器密钥",
    editor_otp_hint: "粘贴 otpauth:// 链接或 Base32 密钥（支持含空格）。",
    show_password: "显示密码",
    hide_password: "隐藏密码",
    favourite: "收藏置顶",
    btn_save_entry: "保存条目",
    btn_cancel: "取消",
    ph_service_name: "服务名称",
    ph_account_email: "账号或邮箱",
    ph_password: "密码",
    ph_notes: "备注",
    ph_otp_secret: "otpauth:// 链接或 Base32 密钥",
    ph_otp_issuer: "签发方（可选）",

    otp_counter_label: "计数器",
    no_authenticators_title: "暂无验证器条目",
    no_authenticators_hint: "可在下方导入 Google 验证器迁移码、otpauth:// 链接或 Microsoft Authenticator CSV。",
    import_auth_heading: "导入验证器",
    btn_import: "导入",
    import_auth_caption: "支持 otpauth://totp/…、otpauth-migration://offline?data=… 以及 Microsoft Authenticator CSV。",
    ph_import_otp: "otpauth://…、otpauth-migration://offline?data=… 或微软 CSV",

    weak_passwords_heading: "弱密码条目",
    reused_passwords_heading: "重复使用同一密码",
    missing_2fa_heading: "未绑定双因素验证",
    open_arrow: "查看 →",
    badge_no_2fa: "未设 2FA",
    stat_weak: "弱密码",
    stat_reused: "重复使用",
    stat_missing_2fa: "缺少 2FA",
    stat_scanned: "已体检条目",
    all_clear_title: "状态良好",
    all_clear_hint: "所有条目均使用了足够高强度的独立密码，并已绑定双因素验证。",
    watchtower_offline_banner: "完全离线在解密快照中运行，点击任意行可直接跳转对应条目。",

    sync_chip_cloud_optin: "云同步已启用",
    sync_chip_e2ee_local: "端到端加密 · 本地优先",
    sync_testing: "正在连接服务器…",
    sync_working: "正在后台异步执行…",
    label_server_url: "服务器地址",
    label_app_password: "应用专用密码",
    label_app_folder: "同步目录",
    switch_allow_http: "允许明文 HTTP（仅限本人可控的局域网服务）",
    btn_test_connection: "测试连接",
    btn_sync_now: "立即同步",
    webdav_runtime_note: "在独立 Tokio 运行时执行；界面线程绝不因网络 I/O 或 Argon2id 卡顿。",
    webdav_plain_http_warning: "已开启明文 HTTP：WebDAV 凭据将在传输链路中明文发送。",
    last_webdav_prefix: "最近 WebDAV 同步",
    privacy_heading: "隐私边界",
    cloud_identity_disabled_title: "云端身份始终保持关闭",
    cloud_identity_disabled_note: "WebDAV 同步不生成账号 UUID、设备指纹或硬件摘要。加密信封在本机用 XChaCha20-Poly1305 封口后才上传，服务端只存密文。",
    label_email: "账号邮箱",
    bw_url_note: "官方服务：https://vault.bitwarden.com 或 https://vault.bitwarden.eu；自建 Vaultwarden 填基础域名即可。",
    label_2fa_provider: "2FA 方式编号",
    label_2fa_token: "2FA 验证码",
    switch_bw_loopback: "允许本机回环 HTTP（仅限 127.0.0.1 / localhost 测试 Vaultwarden）",
    btn_check_kdf: "校验 KDF",
    btn_sync_bitwarden: "拉取同步 Bitwarden",
    bw_sync_note: "Prelogin 会校验服务器 KDF 安全下限，登录、解包密钥与 GET /api/sync 均在后台运行，不会回写修改 Bitwarden 远端。",
    last_bw_prefix: "最近 Bitwarden 同步",
    bw_safety_heading: "本地安全机制",
    bw_safety_title: "仅在客户端本机解密",
    bw_safety_note: "主密码与解包后的密码库主密钥绝不离开本机进程；仅向 /identity/connect/token 发送派生的登录哈希。",
    cloud_optin_heading: "显式授权开启",
    chip_enabled: "已开启",
    chip_disabled: "已关闭",
    switch_cloud_optin: "启用 Aropass 云同步（可选）",
    cloud_identity_disabled_short: "已关闭——无 UUID、无设备摘要",
    cloud_identity_disabled_desc: "未打开上方开关前，所有云端操作都会在本地直接拒绝，绝不发出任何网络请求。",
    cloud_uuid_prefix: "账号 UUID",
    cloud_digest_prefix: "可选设备摘要",
    cloud_optin_note: "开启后会在本地派生确定性账号 UUID 与单向 BLAKE3 设备摘要；关闭后立即清除两者。",
    cloud_pricing_heading: "套餐定价",
    label_cloud_base_url: "云端服务地址",
    btn_check_geo_pricing: "查询地区定价",
    cloud_pricing_note: "公开报价查询无需登录、不传任何个人或设备标识（¥5.99/月或 $1.99/月等价档位）。",
    cloud_entitlement_heading: "会员权益与试用",
    label_invite_code: "邀请码 / 推荐码",
    btn_activate_trial: "激活试用",
    btn_check_status: "查询状态",
    cloud_entitlement_note: "需先打开云同步开关；仅当点击“激活试用”时才会随请求提交邀请码。",
    cloud_redeem_heading: "兑换码",
    label_redeem_code: "兑换码 / 优惠码",
    btn_redeem_code: "立即兑换",
    cloud_redeem_note: "支持爱发电生成的 Crockford-Base32 兑换码及官方活动码。",
    cloud_transfer_heading: "端到端密文同步",
    btn_pull_cloud: "拉取云端",
    btn_push_sync_now: "推送同步",
    cloud_transfer_note: "拉取会在本地解密 AROP 信封并按时间合并；推送先本地加密，遇 412 冲突先合并远端再重试，始终以本地密码库为主。",
    last_etag_prefix: "最近远端 ETag",
    ph_webdav_user: "WebDAV 用户名",
    ph_webdav_pass: "WebDAV 密码",
    ph_bw_2fa_provider: "0 = 验证器应用",
    ph_bw_2fa_token: "6 位验证码（可选）",
    ph_cloud_invite: "邀请码 / 推荐码（可选）",
    ph_cloud_redeem: "Crockford 兑换码或活动码",

    appearance_heading: "外观与语言",
    appearance_caption: "由单套精选 Material 3 色彩阶梯驱动全部表面与强调色；可先选主题色再切换深浅模式。",
    chip_active: "当前",
    chip_select: "选择",
    light_dark_mode: "深浅色模式",
    switch_dark: "深色",
    import_export_heading: "导入与导出",
    label_bw_json_file: "BITWARDEN JSON — 文件路径",
    label_bw_json_inline: "BITWARDEN JSON — 直接粘贴",
    btn_import_bw_json: "导入 Bitwarden JSON",
    import_bw_note: "按 LWW 时间合并进当前打开的密码库，随后原子写回磁盘。",
    label_browser_csv_file: "浏览器密码 CSV — 文件路径",
    label_browser_csv_inline: "浏览器密码 CSV — 直接粘贴",
    btn_import_browser_csv: "导入浏览器 CSV",
    import_csv_note: "兼容 Chrome、Edge、Brave 与 Firefox 导出的密码 CSV。",
    label_export_dest: "导出目标路径",
    btn_export_bw_json: "导出 Bitwarden JSON",
    export_note: "原子写出全部未删除条目——开源开放格式，零平台锁定。",
    rotate_heading: "轮换主密码",
    chip_file_backed: "磁盘文件库",
    chip_demo_memory: "演示 · 仅内存",
    label_current_master_pw: "当前主密码",
    label_new_master_pw: "新主密码",
    label_confirm_new_pw: "确认新主密码",
    btn_rotate_pw: "轮换主密码",
    rotate_salt_note: "将使用全新 32 字节盐值重新封装，并保留一份旧版加密备份。",
    rotate_verify_note: "重写任何文件前都会先验证当前主密码，避免输错密码损坏密码库。",
    session_sec_heading: "会话安全",
    chip_clipboard_armed: "剪贴板保护开启",
    chip_clipboard_off: "剪贴板保护关闭",
    autolock_heading: "空闲自动锁定",
    switch_clipboard_clear: "复制密码或口令后自动清空剪贴板",
    timers_note: "所有倒计时均在每秒主定时器内统一驱动；锁定即清空解密快照与主密码。",
    browser_companion_heading: "浏览器扩展伴侣",
    chip_native_messaging: "Native Messaging",
    label_ext_id: "扩展 / 附加组件 ID",
    label_native_host_bin: "Native Host 主机程序路径",
    live_preview_prefix: "实时清单预览",
    preview_readonly_local: "只读 · 本机即时生成",
    btn_copy_chrome_manifest: "复制 Chrome / Edge 清单",
    btn_copy_firefox_manifest: "复制 Firefox 清单",
    host_install_note: "将复制的 JSON 放入浏览器 NativeMessagingHosts 目录即可；主机程序与 aropass-desktop.exe 同目录。",
    ph_bw_json_inline: "…或在此直接粘贴未加密的 Bitwarden JSON 内容",
    ph_csv_inline: "…或在此直接粘贴 Chrome / Edge / Firefox CSV 内容",
    ph_current_pw: "请输入当前主密码",
    ph_new_pw: "请输入新主密码",
    ph_confirm_new_pw: "请再次输入新主密码",
    ph_ext_id: "aropass@example.org 或 Chromium 扩展 ID",

    err_enter_vault_path: "请输入密码库文件路径。",
    err_master_pw_required: "请输入主密码。",
    busy_unlocking: "正在派生密钥并解锁密码库…",
    busy_creating_vault: "正在创建新的加密密码库…",
    status_demo_loaded: "已加载内存演示库——不会向磁盘写入任何数据。",
    status_vault_locked: "密码库已锁定，内存中的解密数据已擦除。",
    status_clipboard_cleared: "已自动清空系统剪贴板。",
    status_clipboard_auto_off: "已关闭剪贴板自动清理。",
    status_clipboard_on_demand: "已按需立即清空剪贴板，倒计时已取消。",
    status_clipboard_cleared_plain: "已清空剪贴板。",
    status_finish_edit_first: "请先保存或取消当前打开的条目编辑。",
    status_edit_cancelled: "已取消编辑——未保存更改。",
    status_entry_needs_title: "请填写条目标题。",
    status_entry_saved: "条目已保存。",
    status_entry_deleted: "条目已删除（已保留同步墓碑标记）。",
    status_generate_first: "请先生成一个密码或短语。",
    status_secret_applied: "已将生成结果填入当前条目密码框。",
    status_secret_copied: "已将生成结果复制到剪贴板。",
    err_paste_otp_payload: "请先粘贴要导入的内容。",
    err_no_otp_found: "未识别出有效的验证器条目。",
    status_cloud_enabled: "已启用 Aropass 云同步",
    status_cloud_disabled: "已关闭 Aropass 云同步——账号 UUID 与设备摘要已丢弃，未发任何请求。",
    err_cloud_url_required: "请输入 Aropass 云端服务地址。",
    status_pricing_received: "已获取地区定价信息（未上传任何个人或设备信息）。",
    err_enable_cloud_first: "请先开启“启用 Aropass 云同步（可选）”开关。",
    status_cloud_reattached: "云端账号已重新绑定至本设备。",
    status_cloud_trial_activated: "已启用可选试用，云端账号已激活。",
    err_redeem_required: "请输入兑换码或活动码。",
    status_redeemed: "兑换成功。",
    err_unlock_before_sync: "请先解锁密码库后再执行同步。",
    err_unlock_before_bw: "请先解锁密码库后再同步 Bitwarden。",
    err_unlock_before_pull: "请先解锁密码库后再从云端拉取。",
    err_unlock_before_push: "请先解锁密码库后再推送到云端。",
    err_unlock_first: "请先解锁密码库。",
    status_no_cloud_vault: "该账号下暂未存储任何云端密码库。",
    err_cloud_write_expired: "云端写入已暂停——订阅已到期，仍可正常拉取与导出。",
    err_webdav_url_required: "请输入 WebDAV 服务器地址。",
    err_bw_url_required: "请输入 https://vault.bitwarden.com、https://vault.bitwarden.eu 或自建 Vaultwarden 地址。",
    err_bw_email_required: "请输入 Bitwarden 账号邮箱。",
    err_bw_pw_required: "请输入 Bitwarden 主密码。",
    err_bw_2fa_numeric: "2FA 方式编号必须为数字（0 = 验证器应用）。",
    status_kdf_ok: "KDF 参数已通过安全下限校验。",
    status_bw_2fa_required: "需要两步验证——未下载任何密码库数据。",
    err_bw_no_key: "该账号未返回受保护的对称密钥，无法在本机解密密码库。",
    busy_bw_import: "正在读取并解析 Bitwarden 导出文件…",
    busy_csv_import: "正在读取并解析浏览器 CSV…",
    err_export_dest: "请输入导出的 .json 文件路径。",
    busy_export: "正在生成便携导出文件…",
    err_rotate_empty: "请完整填写当前主密码与新主密码。",
    err_rotate_mismatch: "两次输入的新主密码不一致。",
    err_rotate_short: "新主密码长度请至少保留 8 个字符。",
    err_rotate_demo: "内存演示库无磁盘文件，无法轮换主密码。",
    busy_rotate: "正在通过 Argon2id 重新封装密码库…",
    status_rotate_plain: "主密码已轮换；下次使用 WebDAV 或云同步时请重新派生相关密钥。",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_and_preference_resolution() {
        assert_eq!(Locale::from_tag("zh-CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh_Hans_CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("en-US"), Locale::En);
        assert_eq!(Locale::from_tag(""), Locale::En);

        assert_eq!(LanguagePreference::System.resolve(Some("zh-CN")), Locale::ZhCn);
        assert_eq!(LanguagePreference::System.resolve(Some("en-GB")), Locale::En);
        assert_eq!(LanguagePreference::En.resolve(Some("zh-CN")), Locale::En);
        assert_eq!(LanguagePreference::ZhCn.resolve(Some("en-US")), Locale::ZhCn);
    }

    #[test]
    fn preference_json_roundtrip_and_localized_tables() {
        assert_eq!(
            parse_language_pref_json("{\"language\":\"zh-CN\"}"),
            LanguagePreference::ZhCn
        );
        assert_eq!(
            parse_language_pref_json("{\"language\":\"en\"}"),
            LanguagePreference::En
        );
        assert_eq!(
            parse_language_pref_json("{\"language\":\"system\"}"),
            LanguagePreference::System
        );
        assert_eq!(parse_language_pref_json("bad"), LanguagePreference::System);

        assert_ne!(EN.unlock_heading, ZH_CN.unlock_heading);
        assert!(!ZH_CN.unlock_heading.is_empty());
        assert_ne!(
            Locale::En.view_label(View::Passwords),
            Locale::ZhCn.view_label(View::Passwords)
        );
        assert_ne!(
            Locale::En.strength_label(PasswordStrength::VeryStrong),
            Locale::ZhCn.strength_label(PasswordStrength::VeryStrong)
        );
    }
}
