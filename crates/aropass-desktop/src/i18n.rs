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
            (Self::En, View::Watchtower) => "Security",
            (Self::En, View::Sync) => "Sync",
            (Self::En, View::Settings) => "Settings",
            (Self::ZhCn, View::Passwords) => "密码",
            (Self::ZhCn, View::Authenticator) => "验证器",
            (Self::ZhCn, View::Watchtower) => "安全体检",
            (Self::ZhCn, View::Sync) => "同步",
            (Self::ZhCn, View::Settings) => "设置",
        }
    }

    #[must_use]
    pub const fn theme_seed_label(self, seed: ThemeSeed) -> &'static str {
        match (self, seed) {
            (Self::En, ThemeSeed::AropassViolet) => "Aropass Violet",
            (Self::En, ThemeSeed::AropassBlue) => "Aropass Blue",
            (Self::En, ThemeSeed::Teal) => "Teal",
            (Self::En, ThemeSeed::Indigo) => "Indigo",
            (Self::En, ThemeSeed::Sage) => "Sage",
            (Self::En, ThemeSeed::Amber) => "Amber",
            (Self::ZhCn, ThemeSeed::AropassViolet) => "Aropass 紫罗兰",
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
            (Self::En, AutoLockTimeout::Off) => "Stays unlocked until you lock it.",
            (Self::En, AutoLockTimeout::FiveMinutes) => "Locks after 5 minutes without input.",
            (Self::En, AutoLockTimeout::FifteenMinutes) => "Locks after 15 minutes without input.",
            (Self::En, AutoLockTimeout::ThirtyMinutes) => "Locks after 30 minutes without input.",
            (Self::ZhCn, AutoLockTimeout::Off) => "不会自动锁定，直到你手动锁定。",
            (Self::ZhCn, AutoLockTimeout::FiveMinutes) => "5 分钟没有操作就锁定。",
            (Self::ZhCn, AutoLockTimeout::FifteenMinutes) => "15 分钟没有操作就锁定。",
            (Self::ZhCn, AutoLockTimeout::ThirtyMinutes) => "30 分钟没有操作就锁定。",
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
            Self::En => format!("{shown} of {total}"),
            Self::ZhCn => format!("{shown} / {total} 条"),
        }
    }

    #[must_use]
    pub fn codes_count(self, n: usize) -> String {
        match self {
            Self::En => format!("{n} codes"),
            Self::ZhCn => format!("{n} 个验证码"),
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
            Self::En => format!("{n} issues"),
            Self::ZhCn => format!("{n} 项风险"),
        }
    }

    #[must_use]
    pub fn strength_badge(self, strength: PasswordStrength, bits: f64) -> String {
        let label = self.strength_label(strength);
        match self {
            Self::En => format!("{label} · ~{bits:.0} bits"),
            Self::ZhCn => format!("{label} · 约 {bits:.0} 位"),
        }
    }

    #[must_use]
    pub fn seconds_remaining(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s left"),
            Self::ZhCn => format!("剩余 {left} 秒"),
        }
    }

    #[must_use]
    pub fn seconds_short(self, left: u64) -> String {
        match self {
            Self::En => format!("{left}s"),
            Self::ZhCn => format!("{left} 秒"),
        }
    }

    #[must_use]
    pub fn next_code(self, next: Option<&str>) -> String {
        let code = next.unwrap_or("—");
        match self {
            Self::En => format!("next {code}"),
            Self::ZhCn => format!("下一组 {code}"),
        }
    }

    #[must_use]
    pub fn entry_footer(self, id: &str, ts_sec: u64) -> String {
        match self {
            Self::En => format!("ID {id} · updated {ts_sec}"),
            Self::ZhCn => format!("ID {id} · 更新于 {ts_sec}"),
        }
    }

    #[must_use]
    pub fn clipboard_clears_in(self, left: u64) -> String {
        match self {
            Self::En => format!("Clipboard clears in {left}s."),
            Self::ZhCn => format!("剪贴板 {left} 秒后清空。"),
        }
    }

    #[must_use]
    pub fn auto_locked(self, timeout: AutoLockTimeout) -> String {
        let budget = self.auto_lock_label(timeout);
        match self {
            Self::En => format!("Locked after {budget} of inactivity."),
            Self::ZhCn => format!("闲置 {budget} 后已自动锁定。"),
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
                format!("Clipboard clears {secs}s after copying.")
            }
            Self::ZhCn => format!("复制后 {secs} 秒自动清空剪贴板。"),
        }
    }

    #[must_use]
    pub fn nothing_to_copy(self, label: &str) -> String {
        match self {
            Self::En => format!("Nothing to copy for {label}."),
            Self::ZhCn => format!("{label}是空的，没有可复制的内容。"),
        }
    }

    #[must_use]
    pub fn copied_status(self, label: &str, left: Option<u64>) -> String {
        match (self, left) {
            (Self::En, Some(l)) => format!("{label} copied · clears in {l}s"),
            (Self::En, None) => format!("{label} copied."),
            (Self::ZhCn, Some(l)) => format!("已复制{label} · {l} 秒后清空"),
            (Self::ZhCn, None) => format!("已复制{label}。"),
        }
    }

    #[must_use]
    pub fn vault_opened_status(self, created: bool, path: &str) -> String {
        match (self, created) {
            (Self::En, true) => format!("New vault created at {path}"),
            (Self::En, false) => format!("Vault unlocked: {path}"),
            (Self::ZhCn, true) => format!("已在 {path} 新建密码库"),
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
        }
    }

    pub fn host_privacy_note(self, host_name: &str) -> String {
        match self {
            Self::En => format!(
                "Host {host_name} · Matches HTTPS and local HTTP only · No account ID, device ID, or vault secrets leave this device."
            ),
            Self::ZhCn => format!(
                "宿主 {host_name} · 仅匹配 HTTPS 和本机 HTTP · 账号 ID、设备 ID 及密码库内容均不会离开本机。"
            ),
        }
    }

    pub fn enter_extension_id(self) -> &'static str {
        match self {
            Self::En => "Enter an extension ID first.",
            Self::ZhCn => "请先填写扩展 ID。",
        }
    }

    pub fn manifest_copied(self, target: crate::logic::BrowserHostTarget) -> String {
        let label = target.label();
        match self {
            Self::En => format!("{label} connector config copied"),
            Self::ZhCn => format!("已复制 {label} 连接配置"),
        }
    }

    pub fn invalid_otpauth(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid otpauth link: {detail}"),
            Self::ZhCn => format!("otpauth 链接无效：{detail}"),
        }
    }

    pub fn invalid_base32(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Invalid Base32 key: {detail}"),
            Self::ZhCn => format!("Base32 密钥无效：{detail}"),
        }
    }

    pub fn imported_authenticators(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} authenticator(s)."),
            Self::ZhCn => format!("已导入 {count} 个验证器。"),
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
            Self::En => format!("Connected · {stamp}"),
            Self::ZhCn => format!("已连接 · {stamp}"),
        }
    }

    pub fn webdav_connection_ok(self) -> &'static str {
        match self {
            Self::En => "Connected",
            Self::ZhCn => "连接正常",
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
            (Self::En, true) => format!("Synced {count} items after resolving a conflict."),
            (Self::En, false) => format!("Synced {count} items."),
            (Self::ZhCn, true) => format!("解决冲突后已同步 {count} 个条目。"),
            (Self::ZhCn, false) => format!("已同步 {count} 个条目。"),
        }
    }

    pub fn bw_2fa_prompt(self, providers_list: &str) -> String {
        match self {
            Self::En => format!(
                "This account needs two-factor. Supported methods: {providers_list} (0 = authenticator app, 1 = email, 3 = YubiKey). Enter the method and code, then sync again."
            ),
            Self::ZhCn => format!(
                "这个账号需要两步验证。可用方式：{providers_list}（0 = 验证器应用，1 = 邮箱，3 = YubiKey）。填好方式和验证码后再同步。"
            ),
        }
    }

    pub fn bw_synced_status(self, count: usize, folders: usize, skipped: usize) -> String {
        match self {
            Self::En => format!(
                "Merged {count} Bitwarden entries from {folders} folders; skipped {skipped} unsupported entries."
            ),
            Self::ZhCn => format!(
                "已合并 {folders} 个文件夹里的 {count} 条 Bitwarden 数据，跳过 {skipped} 条不支持的条目。"
            ),
        }
    }

    pub fn cloud_enabled_status(self, account_uuid: &str, digest_short: &str) -> String {
        match self {
            Self::En => format!("Cloud on · account {account_uuid} · device {digest_short}"),
            Self::ZhCn => {
                format!("云同步已开启 · 账号 {account_uuid} · 设备 {digest_short}")
            }
        }
    }

    pub fn cloud_plans_none(self) -> &'static str {
        match self {
            Self::En => "No plans yet",
            Self::ZhCn => "暂时没有套餐",
        }
    }

    pub fn cloud_quote_summary(self, tier: &str, plans: &str) -> String {
        match self {
            Self::En => format!("{tier} tier · {plans}"),
            Self::ZhCn => format!("{tier} 档 · {plans}"),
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
                format!(
                    "Trial {days}d (+{bonus_days}d referral) · ends {expires_at} · code {referral_code}"
                )
            }
            Self::ZhCn => {
                format!(
                    "试用 {days} 天（推荐加 {bonus_days} 天）· {expires_at} 到期 · 推荐码 {referral_code}"
                )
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
                let state = if active { "Active" } else { "Expired" };
                let writes = if write_allowed { "Allowed" } else { "Paused" };
                let reads = if read_allowed { "Open" } else { "Blocked" };
                format!("{state} · until {until} · writes {writes} · reads {reads}")
            }
            Self::ZhCn => {
                let state = if active { "生效中" } else { "已过期" };
                let writes = if write_allowed { "允许" } else { "暂停" };
                let reads = if read_allowed { "可用" } else { "受限" };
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

    pub fn cloud_redeemed_summary(
        self,
        outcome: &str,
        added_days: u32,
        paid_until: &str,
    ) -> String {
        match self {
            Self::En => format!("{outcome} · +{added_days} days · paid until {paid_until}"),
            Self::ZhCn => format!("{outcome} · 增加 {added_days} 天 · 付费至 {paid_until}"),
        }
    }

    pub fn cloud_pulled_status(self, remote_count: usize, entitlement_active: bool) -> String {
        match (self, entitlement_active) {
            (Self::En, true) => {
                format!("Merged {remote_count} cloud items · Plan active")
            }
            (Self::En, false) => format!(
                "Merged {remote_count} cloud items · Plan expired; downloads still available"
            ),
            (Self::ZhCn, true) => {
                format!("已合并 {remote_count} 个云端条目 · 套餐生效中")
            }
            (Self::ZhCn, false) => {
                format!("已合并 {remote_count} 个云端条目 · 套餐已过期，仍可下载")
            }
        }
    }

    pub fn cloud_pushed_status(self, version: u64, merged_remote: bool) -> String {
        match (self, merged_remote) {
            (Self::En, true) => format!("Uploaded version {version} after merging changes"),
            (Self::En, false) => format!("Uploaded version {version}"),
            (Self::ZhCn, true) => format!("已合并变更并上传版本 {version}"),
            (Self::ZhCn, false) => format!("已上传版本 {version}"),
        }
    }

    pub fn cloud_expired_notice(self) -> &'static str {
        match self {
            Self::En => {
                "Your subscription expired. Cloud writes are paused, but unlocking, exporting, and pulling still work. Nothing was deleted."
            }
            Self::ZhCn => "订阅已到期。云端写入暂停，但解锁、导出和拉取都还能用，数据没有删除。",
        }
    }

    pub fn bw_import_ok(self, count: usize) -> String {
        match self {
            Self::En => format!("Imported {count} Bitwarden entries. Vault saved."),
            Self::ZhCn => format!("已导入 {count} 条 Bitwarden 数据，密码库已保存。"),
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
            Self::En => format!("Imported {count} browser logins. Vault saved."),
            Self::ZhCn => format!("已导入 {count} 条浏览器账号，密码库已保存。"),
        }
    }

    pub fn csv_import_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Browser CSV import failed: {detail}"),
            Self::ZhCn => format!("浏览器 CSV 导入失败：{detail}"),
        }
    }

    pub fn export_ok(self, count: usize, path: &str) -> String {
        match self {
            Self::En => format!("Exported {count} entries to {path}."),
            Self::ZhCn => format!("已把 {count} 条导出到 {path}。"),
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
            Self::En => format!("Master password changed. Backup kept in {backup_dir}."),
            Self::ZhCn => format!("主密码已修改，备份保存在 {backup_dir}。"),
        }
    }

    pub fn rotate_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't change the master password: {detail}"),
            Self::ZhCn => format!("主密码修改失败：{detail}"),
        }
    }

    pub fn save_vault_err(self, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't save the vault: {detail}"),
            Self::ZhCn => format!("密码库保存失败：{detail}"),
        }
    }

    pub fn missing_payload(self, kind: &str) -> String {
        match self {
            Self::En => format!("Enter a {kind} file path or paste the {kind} contents."),
            Self::ZhCn => format!("请填写 {kind} 文件路径，或粘贴 {kind} 内容。"),
        }
    }

    pub fn read_file_err(self, path: &str, detail: impl std::fmt::Display) -> String {
        match self {
            Self::En => format!("Couldn't read {path}: {detail}"),
            Self::ZhCn => format!("无法读取 {path}：{detail}"),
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
}

pub const EN: Strings = Strings {
    app_name: "Aropass",
    lang_label: "Language",
    demo_vault_memory_only: "Demo · not saved",
    locked: "Locked",
    dark_mode: "Dark mode",
    lock_vault: "Lock vault",
    lock_vault_caption: "Locking clears the decrypted copy and your master password from memory.",
    clear_now: "Clear now",

    chip_local_only: "Local only",
    unlock_heading: "Unlock your vault",
    unlock_desc: "Your key is derived on this computer. Nothing leaves it unless you turn on sync.",
    label_vault_file: "Vault file",
    label_master_password: "Master password",
    ph_vault_file: "Path to your .aropass file",
    ph_master_password: "Master password",
    btn_unlock_or_create: "Unlock or create",
    btn_open_demo: "Try the demo",
    unlock_path_caption: "A new path creates a vault. An existing one opens with its password.",
    unlock_envelope_caption: "AROP v1 · Argon2id · XChaCha20-Poly1305",

    no_username: "No username",
    badge_2fa: "2FA",
    empty_list_title: "No matching entries",
    empty_list_hint: "Try another search, or add a new entry.",
    btn_new_entry: "+ New entry",
    ph_search: "Search vault",
    hero_protected: "Vault ready",
    hero_synced: "Verified",
    hero_sync_now: "Verify",

    select_entry_title: "Select an entry",
    select_entry_hint: "Pick a login from the list, or add a new one.",
    unfiled: "Unfiled",
    btn_edit: "Edit",
    btn_delete: "Delete",
    label_username: "Username",
    label_password: "Password",
    label_website: "Website",
    label_notes: "Notes",
    btn_copy: "Copy",
    btn_show: "Show",
    btn_hide: "Hide",
    field_name_username: "Username",
    field_name_password: "Password",
    field_name_website: "Website",
    field_name_otp: "One-time code",
    otp_steam: "Steam Guard",
    otp_hotp: "HOTP counter",
    otp_totp: "One-time code",
    counter_based: "counter-based",
    btn_copy_code: "Copy code",
    label_two_factor: "Two-factor",
    no_authenticator_title: "No authenticator yet",
    no_authenticator_hint: "Add an otpauth:// link or a Base32 key to see live codes.",
    gen_heading: "Generator",
    gen_tab_password: "Password",
    gen_tab_passphrase: "Passphrase",
    gen_length: "Length",
    gen_words: "Words",
    gen_symbols: "Symbols",
    gen_exclude_ambiguous: "Skip look-alikes (O/0, I/l/1)",
    gen_capitalize: "Capitalize words",
    gen_include_number: "Add a two-digit number",
    btn_generate: "Generate",
    btn_use: "Use",
    editor_new_title: "New entry",
    editor_edit_title: "Edit entry",
    label_title: "Title",
    label_authenticator: "Authenticator key",
    editor_otp_hint: "Paste an otpauth:// link or a Base32 key.",
    show_password: "Show password",
    hide_password: "Hide password",
    favourite: "Favorite",
    btn_save_entry: "Save",
    btn_cancel: "Cancel",
    ph_service_name: "Service name",
    ph_account_email: "Account or email",
    ph_password: "Password",
    ph_notes: "Notes",
    ph_otp_secret: "otpauth:// link or Base32 key",
    ph_otp_issuer: "Issuer (optional)",

    otp_counter_label: "Counter",
    no_authenticators_title: "No authenticators yet",
    no_authenticators_hint: "Import a Google Authenticator export, an otpauth:// link, or a Microsoft Authenticator CSV.",
    import_auth_heading: "Import authenticators",
    btn_import: "Import",
    import_auth_caption: "Supports otpauth:// links, Google Authenticator exports, and Microsoft Authenticator CSV.",
    ph_import_otp: "Paste an otpauth:// link or CSV",

    weak_passwords_heading: "Weak passwords",
    reused_passwords_heading: "Reused passwords",
    missing_2fa_heading: "Missing 2FA",
    open_arrow: "Open →",
    badge_no_2fa: "No 2FA",
    stat_weak: "Weak",
    stat_reused: "Reused",
    stat_missing_2fa: "No 2FA",
    stat_scanned: "Checked",
    all_clear_title: "All clear",
    all_clear_hint: "Every entry has its own strong password and two-factor turned on.",
    watchtower_offline_banner: "Checks run offline on the unlocked vault. Click a row to open the entry.",

    sync_chip_cloud_optin: "Cloud on",
    sync_chip_e2ee_local: "Encrypted · local",
    sync_testing: "Connecting…",
    sync_working: "Working…",
    label_server_url: "Server URL",
    label_app_password: "App password",
    label_app_folder: "Folder",
    switch_allow_http: "Allow HTTP on your LAN",
    btn_test_connection: "Test connection",
    btn_sync_now: "Sync now",
    webdav_runtime_note: "Sync runs in the background, so the window stays responsive.",
    webdav_plain_http_warning: "Plain HTTP is on. Your WebDAV password will be sent unencrypted.",
    last_webdav_prefix: "Last WebDAV sync",
    privacy_heading: "Privacy",
    cloud_identity_disabled_title: "Cloud identity stays off",
    cloud_identity_disabled_note: "WebDAV sync never creates an account ID, device fingerprint, or hardware digest. Your data is encrypted on this computer before it is uploaded, so the server only stores ciphertext.",
    label_email: "Email",
    bw_url_note: "Official: https://vault.bitwarden.com or https://vault.bitwarden.eu. Self-hosted Vaultwarden: just the base domain.",
    label_2fa_provider: "2FA method",
    label_2fa_token: "2FA code",
    switch_bw_loopback: "Allow local HTTP",
    btn_check_kdf: "Check security",
    btn_sync_bitwarden: "Sync Bitwarden",
    bw_sync_note: "Imports and decrypts your vault on this device. Nothing is written back to Bitwarden.",
    last_bw_prefix: "Last Bitwarden sync",
    bw_safety_heading: "How it works",
    bw_safety_title: "Decrypted only on this device",
    bw_safety_note: "Your master password and vault key stay on this device. Only the login hash is sent to Bitwarden.",
    cloud_optin_heading: "Opt-in",
    chip_enabled: "On",
    chip_disabled: "Off",
    switch_cloud_optin: "Enable Aropass Cloud",
    cloud_identity_disabled_short: "Off · no account or device ID",
    cloud_identity_disabled_desc: "Until you turn it on, every cloud action is refused locally and no request is sent.",
    cloud_uuid_prefix: "Account ID",
    cloud_digest_prefix: "Device ID",
    cloud_optin_note: "Turning it on creates an account ID and a one-way device digest. Turning it off removes both right away.",
    cloud_pricing_heading: "Pricing",
    label_cloud_base_url: "Cloud server",
    btn_check_geo_pricing: "Check prices",
    cloud_pricing_note: "Anyone can check prices. No sign-in, no personal or device data.",
    cloud_entitlement_heading: "Plan & trial",
    label_invite_code: "Invite code",
    btn_activate_trial: "Start trial",
    btn_check_status: "Check status",
    cloud_entitlement_note: "You need cloud sync turned on first. The invite code is sent only when you start the trial.",
    cloud_redeem_heading: "Redeem",
    label_redeem_code: "Redemption code",
    btn_redeem_code: "Redeem",
    cloud_redeem_note: "Afdian codes and promo codes both work here.",
    cloud_transfer_heading: "Cloud vault",
    btn_pull_cloud: "Pull",
    btn_push_sync_now: "Upload & sync",
    cloud_transfer_note: "Pull decrypts the cloud copy on this computer and merges it in. Push encrypts locally first and keeps your local vault when there's a conflict.",
    last_etag_prefix: "Remote version",
    ph_webdav_user: "WebDAV username",
    ph_webdav_pass: "WebDAV password",
    ph_bw_2fa_provider: "0 = authenticator app",
    ph_bw_2fa_token: "6-digit code (optional)",
    ph_cloud_invite: "Invite code (optional)",
    ph_cloud_redeem: "Redemption or promo code",

    appearance_heading: "Appearance",
    chip_active: "Active",
    chip_select: "Select",
    light_dark_mode: "Light / dark",
    switch_dark: "Dark",
    import_export_heading: "Import & export",
    label_bw_json_file: "Bitwarden JSON file",
    label_bw_json_inline: "Bitwarden JSON",
    btn_import_bw_json: "Import Bitwarden JSON",
    import_bw_note: "Merges into the open vault, then saves the file.",
    label_browser_csv_file: "Browser CSV file",
    label_browser_csv_inline: "Browser CSV",
    btn_import_browser_csv: "Import browser CSV",
    import_csv_note: "Works with password exports from Chrome, Edge, Brave, and Firefox.",
    label_export_dest: "Export to",
    btn_export_bw_json: "Export Bitwarden JSON",
    export_note: "Writes every active entry to a plain, portable JSON file. No lock-in.",
    rotate_heading: "Change master password",
    chip_file_backed: "Local vault",
    chip_demo_memory: "Demo · not saved",
    label_current_master_pw: "Current password",
    label_new_master_pw: "New password",
    label_confirm_new_pw: "Confirm new password",
    btn_rotate_pw: "Change password",
    session_sec_heading: "Session security",
    chip_clipboard_armed: "Auto-clear on",
    chip_clipboard_off: "Auto-clear off",
    autolock_heading: "Auto-lock",
    switch_clipboard_clear: "Clear the clipboard after copying",
    browser_companion_heading: "Browser extension",
    chip_native_messaging: "Local connection",
    label_ext_id: "Extension ID",
    label_native_host_bin: "Connector path",
    live_preview_prefix: "Live preview",
    preview_readonly_local: "Read-only · local",
    btn_copy_chrome_manifest: "Copy Chrome config",
    btn_copy_firefox_manifest: "Copy Firefox config",
    ph_bw_json_inline: "…or paste the Bitwarden JSON here",
    ph_csv_inline: "…or paste Chrome / Edge / Firefox CSV here",
    ph_current_pw: "Current master password",
    ph_new_pw: "New master password",
    ph_confirm_new_pw: "Confirm new master password",
    ph_ext_id: "aropass@example.org or a Chromium extension ID",

    err_enter_vault_path: "Enter the path to your vault file",
    err_master_pw_required: "Enter your master password",
    busy_unlocking: "Unlocking…",
    busy_creating_vault: "Creating your vault…",
    status_demo_loaded: "Demo vault loaded. Nothing is saved to disk.",
    status_vault_locked: "Vault locked. Decrypted data was cleared from memory.",
    status_clipboard_cleared: "Clipboard cleared",
    status_clipboard_auto_off: "Clipboard auto-clear is off",
    status_clipboard_on_demand: "Clipboard cleared. Countdown cancelled.",
    status_clipboard_cleared_plain: "Clipboard cleared",
    status_finish_edit_first: "Save or cancel the open entry first",
    status_edit_cancelled: "Editing cancelled. Nothing was saved.",
    status_entry_needs_title: "Give the entry a title",
    status_entry_saved: "Entry saved",
    status_entry_deleted: "Entry deleted",
    status_generate_first: "Generate a password first",
    status_secret_applied: "Added to the entry",
    status_secret_copied: "Copied to clipboard",
    err_paste_otp_payload: "Paste something to import first",
    err_no_otp_found: "No authenticators found",
    status_cloud_enabled: "Cloud sync is on",
    status_cloud_disabled: "Cloud sync is off. Account ID and device digest removed.",
    err_cloud_url_required: "Enter the cloud server address",
    status_pricing_received: "Prices loaded. No personal data was sent.",
    err_enable_cloud_first: "Turn on Aropass Cloud first",
    status_cloud_reattached: "Cloud account linked to this device",
    status_cloud_trial_activated: "Trial started",
    err_redeem_required: "Enter a redemption code",
    status_redeemed: "Code redeemed",
    err_unlock_before_sync: "Unlock your vault before syncing",
    err_unlock_before_bw: "Unlock your vault before syncing Bitwarden",
    err_unlock_before_pull: "Unlock your vault before pulling",
    err_unlock_before_push: "Unlock your vault before pushing",
    err_unlock_first: "Unlock your vault first",
    status_no_cloud_vault: "No cloud vault yet for this account",
    err_cloud_write_expired: "Cloud writes are paused because the subscription expired. Pulling still works.",
    err_webdav_url_required: "Enter the WebDAV server address",
    err_bw_url_required: "Enter https://vault.bitwarden.com, https://vault.bitwarden.eu, or your Vaultwarden address",
    err_bw_email_required: "Enter the email for your Bitwarden account",
    err_bw_pw_required: "Enter your Bitwarden master password",
    err_bw_2fa_numeric: "The 2FA method must be a number (0 = authenticator app)",
    status_kdf_ok: "Security settings verified",
    status_bw_2fa_required: "Two-factor needed. No vault data was downloaded.",
    err_bw_no_key: "This account returned no key, so the vault can't be decrypted here",
    busy_bw_import: "Reading the Bitwarden export…",
    busy_csv_import: "Reading the browser CSV…",
    err_export_dest: "Enter a .json path to export to",
    busy_export: "Writing the export…",
    err_rotate_empty: "Enter both the current and the new password",
    err_rotate_mismatch: "The new passwords don't match",
    err_rotate_short: "Use at least 8 characters",
    err_rotate_demo: "The demo vault has no file on disk, so its password can't be changed",
    busy_rotate: "Changing your master password…",
    status_rotate_plain: "Master password changed. Sync will use the new password next time",

    help_shortcuts_title: "Shortcuts",
    help_shortcuts_body: "Ctrl+L Lock · Ctrl+F Search · Ctrl+N New entry · Ctrl+1–5 Switch tabs · Esc Cancel",
    help_webdav_body: "Encrypts your vault on this computer before uploading it to a WebDAV server you own. No account ID or device fingerprint is created.",
    help_bitwarden_body: "Connects to Bitwarden or self-hosted Vaultwarden to pull your entries and decrypt them here. Nothing is written back.",
    help_cloud_body: "Off by default. Turning it on creates a local account ID and device digest for end-to-end encrypted sync. Reading and exporting still work if your subscription expires.",
    help_rotate_body: "Checks your current password first, then re-encrypts the vault with a new salt and keeps a copy of the old file.",
    help_session_body: "Clears copied passwords after a while and locks the vault when you're away.",
    help_native_host_body: "Put the generated manifest in your browser's NativeMessagingHosts folder so the extension can only talk to this app.",

    shark_bg_label: "ASCII shark",
    shark_mode_off: "Off",
    shark_mode_solo: "Solo",
    shark_mode_ocean: "Ocean",
    shark_style_label: "Style",
    shark_style_mono: "Mono",
    shark_style_prism: "Prism",
    help_shark_title: "ASCII shark",
    help_shark_body: "Solo swims in quiet panels; Ocean swims across the vault. Mono draws pure ASCII without a grid; Prism adds shaded cells and grid (MIT ascii-sharks).",
};

pub const ZH_CN: Strings = Strings {
    app_name: "Aropass",
    lang_label: "语言",
    demo_vault_memory_only: "演示库 · 不保存",
    locked: "已锁定",
    dark_mode: "深色模式",
    lock_vault: "锁定密码库",
    lock_vault_caption: "锁定会清掉内存里的解密内容和主密码。",
    clear_now: "立即清空",

    chip_local_only: "仅本地",
    unlock_heading: "解锁密码库",
    unlock_desc: "密钥在这台电脑上生成。不开同步，数据就不会离开这里。",
    label_vault_file: "密码库文件",
    label_master_password: "主密码",
    ph_vault_file: ".aropass 文件路径",
    ph_master_password: "主密码",
    btn_unlock_or_create: "解锁或新建",
    btn_open_demo: "试试演示库",
    unlock_path_caption: "填新路径会新建密码库，填已有路径则用它原本的主密码解锁。",
    unlock_envelope_caption: "AROP v1 · Argon2id · XChaCha20-Poly1305",

    no_username: "无用户名",
    badge_2fa: "2FA",
    empty_list_title: "没有匹配的条目",
    empty_list_hint: "换个关键词，或新建一条。",
    btn_new_entry: "+ 新建条目",
    ph_search: "搜索密码库",
    hero_protected: "密码库已就绪",
    hero_synced: "核验完成",
    hero_sync_now: "核验",

    select_entry_title: "选择一个条目",
    select_entry_hint: "从左边选一条，或点“新建条目”添加。",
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
    field_name_otp: "验证码",
    otp_steam: "Steam 令牌",
    otp_hotp: "HOTP 计数器",
    otp_totp: "验证码",
    counter_based: "按计数器",
    btn_copy_code: "复制验证码",
    label_two_factor: "双因素验证",
    no_authenticator_title: "还没有验证器",
    no_authenticator_hint: "填入 otpauth:// 链接或 Base32 密钥，就能看到实时验证码。",
    gen_heading: "密码生成器",
    gen_tab_password: "随机密码",
    gen_tab_passphrase: "密码短语",
    gen_length: "长度",
    gen_words: "词数",
    gen_symbols: "符号",
    gen_exclude_ambiguous: "排除易混字符（O/0、I/l/1）",
    gen_capitalize: "首字母大写",
    gen_include_number: "末尾加两位数字",
    btn_generate: "生成",
    btn_use: "使用",
    editor_new_title: "新建条目",
    editor_edit_title: "编辑条目",
    label_title: "标题",
    label_authenticator: "验证器密钥",
    editor_otp_hint: "粘贴 otpauth:// 链接或 Base32 密钥。",
    show_password: "显示密码",
    hide_password: "隐藏密码",
    favourite: "收藏",
    btn_save_entry: "保存",
    btn_cancel: "取消",
    ph_service_name: "服务名称",
    ph_account_email: "账号或邮箱",
    ph_password: "密码",
    ph_notes: "备注",
    ph_otp_secret: "otpauth:// 链接或 Base32 密钥",
    ph_otp_issuer: "签发方（可选）",

    otp_counter_label: "计数器",
    no_authenticators_title: "还没有验证器",
    no_authenticators_hint: "可以导入 Google Authenticator 迁移码、otpauth:// 链接或 Microsoft Authenticator CSV。",
    import_auth_heading: "导入验证器",
    btn_import: "导入",
    import_auth_caption: "支持 otpauth:// 链接、Google Authenticator 迁移码和 Microsoft Authenticator CSV。",
    ph_import_otp: "粘贴 otpauth:// 链接或 CSV",

    weak_passwords_heading: "弱密码",
    reused_passwords_heading: "重复密码",
    missing_2fa_heading: "未开启 2FA",
    open_arrow: "查看 →",
    badge_no_2fa: "缺 2FA",
    stat_weak: "弱密码",
    stat_reused: "重复",
    stat_missing_2fa: "缺 2FA",
    stat_scanned: "已检查",
    all_clear_title: "一切正常",
    all_clear_hint: "每条密码都足够强，也都开了双因素验证。",
    watchtower_offline_banner: "检查只在本机解锁后的密码库里进行，点任意一行就能打开对应条目。",

    sync_chip_cloud_optin: "云同步已开启",
    sync_chip_e2ee_local: "端到端加密 · 本地",
    sync_testing: "正在连接…",
    sync_working: "正在处理…",
    label_server_url: "服务器地址",
    label_app_password: "应用密码",
    label_app_folder: "同步目录",
    switch_allow_http: "允许局域网 HTTP",
    btn_test_connection: "测试连接",
    btn_sync_now: "立即同步",
    webdav_runtime_note: "同步在后台进行，界面不会卡住。",
    webdav_plain_http_warning: "已开启明文 HTTP，WebDAV 密码会不加密直接传输。",
    last_webdav_prefix: "最近 WebDAV 同步",
    privacy_heading: "隐私",
    cloud_identity_disabled_title: "云端身份保持关闭",
    cloud_identity_disabled_note: "WebDAV 同步不会生成账号标识、设备指纹或硬件摘要。数据在这台电脑上加密后才上传，服务器上只有密文。",
    label_email: "邮箱",
    bw_url_note: "官方服务填 https://vault.bitwarden.com 或 https://vault.bitwarden.eu；自建 Vaultwarden 填基础域名即可。",
    label_2fa_provider: "2FA 方式",
    label_2fa_token: "2FA 验证码",
    switch_bw_loopback: "允许本机 HTTP",
    btn_check_kdf: "检查安全参数",
    btn_sync_bitwarden: "同步 Bitwarden",
    bw_sync_note: "在本机导入并解密密码库，不会修改 Bitwarden 远端数据。",
    last_bw_prefix: "最近 Bitwarden 同步",
    bw_safety_heading: "工作方式",
    bw_safety_title: "只在本机解密",
    bw_safety_note: "主密码和密码库密钥不会离开本机，仅向 Bitwarden 发送登录哈希。",
    cloud_optin_heading: "按需开启",
    chip_enabled: "已开启",
    chip_disabled: "已关闭",
    switch_cloud_optin: "开启 Aropass 云同步",
    cloud_identity_disabled_short: "已关闭 · 无账号或设备标识",
    cloud_identity_disabled_desc: "打开之前，所有云端操作都会在本地直接拦下，不会发出任何请求。",
    cloud_uuid_prefix: "账号 ID",
    cloud_digest_prefix: "设备标识",
    cloud_optin_note: "打开后会生成账号标识和单向设备摘要，关掉就立即清除。",
    cloud_pricing_heading: "套餐与价格",
    label_cloud_base_url: "云端地址",
    btn_check_geo_pricing: "查看价格",
    cloud_pricing_note: "任何人都能查价格，不需要登录，也不会发送个人或设备信息。",
    cloud_entitlement_heading: "套餐与试用",
    label_invite_code: "邀请码",
    btn_activate_trial: "开始试用",
    btn_check_status: "查看状态",
    cloud_entitlement_note: "需要先打开云同步。只有点“开始试用”时才会提交邀请码。",
    cloud_redeem_heading: "兑换",
    label_redeem_code: "兑换码",
    btn_redeem_code: "兑换",
    cloud_redeem_note: "爱发电兑换码和活动码都可以在这里用。",
    cloud_transfer_heading: "云端密码库",
    btn_pull_cloud: "拉取云端",
    btn_push_sync_now: "上传并同步",
    cloud_transfer_note: "拉取会在本机解密云端副本并合并进来；推送先在本机加密，遇到冲突时以本地密码库为准。",
    last_etag_prefix: "云端版本",
    ph_webdav_user: "WebDAV 用户名",
    ph_webdav_pass: "WebDAV 密码",
    ph_bw_2fa_provider: "0 = 验证器应用",
    ph_bw_2fa_token: "6 位验证码（可选）",
    ph_cloud_invite: "邀请码（可选）",
    ph_cloud_redeem: "兑换码或活动码",

    appearance_heading: "外观与语言",
    chip_active: "当前",
    chip_select: "选择",
    light_dark_mode: "深浅色",
    switch_dark: "深色",
    import_export_heading: "导入与导出",
    label_bw_json_file: "Bitwarden JSON 文件",
    label_bw_json_inline: "Bitwarden JSON",
    btn_import_bw_json: "导入 Bitwarden JSON",
    import_bw_note: "会合并进当前密码库，然后保存文件。",
    label_browser_csv_file: "浏览器密码 CSV 文件",
    label_browser_csv_inline: "浏览器密码 CSV",
    btn_import_browser_csv: "导入浏览器 CSV",
    import_csv_note: "支持 Chrome、Edge、Brave 和 Firefox 导出的密码 CSV。",
    label_export_dest: "导出到",
    btn_export_bw_json: "导出 Bitwarden JSON",
    export_note: "把所有有效条目导出成通用的 JSON 文件，不加密，随时可以带走。",
    rotate_heading: "修改主密码",
    chip_file_backed: "本地密码库",
    chip_demo_memory: "演示 · 不保存",
    label_current_master_pw: "当前主密码",
    label_new_master_pw: "新主密码",
    label_confirm_new_pw: "确认新主密码",
    btn_rotate_pw: "确认修改",
    session_sec_heading: "会话安全",
    chip_clipboard_armed: "自动清空已开启",
    chip_clipboard_off: "自动清空已关闭",
    autolock_heading: "自动锁定",
    switch_clipboard_clear: "复制后自动清空剪贴板",
    browser_companion_heading: "浏览器扩展",
    chip_native_messaging: "本地连接",
    label_ext_id: "扩展 ID",
    label_native_host_bin: "连接程序路径",
    live_preview_prefix: "实时预览",
    preview_readonly_local: "只读 · 本机生成",
    btn_copy_chrome_manifest: "复制 Chrome 配置",
    btn_copy_firefox_manifest: "复制 Firefox 配置",
    ph_bw_json_inline: "…或把 Bitwarden JSON 粘贴到这里",
    ph_csv_inline: "…或把 Chrome / Edge / Firefox 的 CSV 粘贴到这里",
    ph_current_pw: "当前主密码",
    ph_new_pw: "新主密码",
    ph_confirm_new_pw: "再次输入新主密码",
    ph_ext_id: "aropass@example.org 或 Chromium 扩展 ID",

    err_enter_vault_path: "请填写密码库文件路径",
    err_master_pw_required: "请输入主密码",
    busy_unlocking: "正在解锁…",
    busy_creating_vault: "正在新建密码库…",
    status_demo_loaded: "已载入演示密码库，不会写入磁盘",
    status_vault_locked: "密码库已锁定，内存中的解密数据已清除",
    status_clipboard_cleared: "已清空剪贴板",
    status_clipboard_auto_off: "已关闭剪贴板自动清理",
    status_clipboard_on_demand: "已清空剪贴板，倒计时取消",
    status_clipboard_cleared_plain: "已清空剪贴板",
    status_finish_edit_first: "请先保存或取消正在编辑的条目",
    status_edit_cancelled: "已取消编辑，没有保存更改",
    status_entry_needs_title: "请给条目填一个标题",
    status_entry_saved: "条目已保存",
    status_entry_deleted: "条目已删除",
    status_generate_first: "请先生成一个密码",
    status_secret_applied: "已填入条目",
    status_secret_copied: "已复制到剪贴板",
    err_paste_otp_payload: "请先粘贴要导入的内容",
    err_no_otp_found: "没有找到可导入的验证器",
    status_cloud_enabled: "已开启云同步",
    status_cloud_disabled: "已关闭云同步，账号标识和设备摘要已删除",
    err_cloud_url_required: "请填写云端服务地址",
    status_pricing_received: "已获取价格，没有发送任何个人信息",
    err_enable_cloud_first: "请先开启云同步",
    status_cloud_reattached: "云端账号已重新关联到这台设备",
    status_cloud_trial_activated: "试用已开启",
    err_redeem_required: "请输入兑换码",
    status_redeemed: "兑换成功",
    err_unlock_before_sync: "请先解锁密码库再同步",
    err_unlock_before_bw: "请先解锁密码库再同步 Bitwarden",
    err_unlock_before_pull: "请先解锁密码库再拉取",
    err_unlock_before_push: "请先解锁密码库再推送",
    err_unlock_first: "请先解锁密码库",
    status_no_cloud_vault: "这个账号还没有云端密码库",
    err_cloud_write_expired: "订阅已到期，云端写入暂停，仍可以拉取",
    err_webdav_url_required: "请填写 WebDAV 服务器地址",
    err_bw_url_required: "请填写 https://vault.bitwarden.com、https://vault.bitwarden.eu 或你的 Vaultwarden 地址",
    err_bw_email_required: "请填写 Bitwarden 账号邮箱",
    err_bw_pw_required: "请输入 Bitwarden 主密码",
    err_bw_2fa_numeric: "2FA 方式必须是数字（0 = 验证器应用）",
    status_kdf_ok: "安全参数检查通过",
    status_bw_2fa_required: "需要两步验证，没有下载任何密码库数据",
    err_bw_no_key: "这个账号没有返回密钥，无法在本机解密密码库",
    busy_bw_import: "正在读取 Bitwarden 导出文件…",
    busy_csv_import: "正在读取浏览器 CSV…",
    err_export_dest: "请填写导出的 .json 路径",
    busy_export: "正在生成导出文件…",
    err_rotate_empty: "请填写当前主密码和新主密码",
    err_rotate_mismatch: "两次输入的新主密码不一致",
    err_rotate_short: "新主密码至少需要 8 个字符",
    err_rotate_demo: "演示密码库没有磁盘文件，无法修改主密码",
    busy_rotate: "正在修改主密码…",
    status_rotate_plain: "主密码已修改，下次同步将使用新密码",

    help_shortcuts_title: "快捷键",
    help_shortcuts_body: "Ctrl+L 锁定 · Ctrl+F 搜索 · Ctrl+N 新建 · Ctrl+1–5 切页 · Esc 取消编辑",
    help_webdav_body: "密码库先在这台电脑上加密，再上传到你自己的 WebDAV 服务器，不会生成账号标识或设备指纹。",
    help_bitwarden_body: "连接 Bitwarden 或自建 Vaultwarden，把条目拉下来在本机解密，不会改动远端数据。",
    help_cloud_body: "默认关闭。打开后才会生成用于端到端加密同步的本地账号标识和设备摘要。订阅到期后，读取和导出仍然可用。",
    help_rotate_body: "先核对当前密码，再用新的随机盐值重新加密，并保留一份旧文件。",
    help_session_body: "复制密码后过一会儿自动清空剪贴板，离开一段时间后自动锁定密码库。",
    help_native_host_body: "把生成的清单放进浏览器的 NativeMessagingHosts 文件夹，扩展就只能和这个应用通信。",

    shark_bg_label: "ASCII 鲨鱼",
    shark_mode_off: "关闭",
    shark_mode_solo: "Solo",
    shark_mode_ocean: "Ocean",
    shark_style_label: "风格",
    shark_style_mono: "Mono",
    shark_style_prism: "Prism",
    help_shark_title: "ASCII 鲨鱼",
    help_shark_body: "Solo 仅在空白区游动，Ocean 铺满密码库底层。Mono 为纯字符无网格，Prism 为带网格渐层色块（MIT ascii-sharks）。",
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

        assert_eq!(
            LanguagePreference::System.resolve(Some("zh-CN")),
            Locale::ZhCn
        );
        assert_eq!(
            LanguagePreference::System.resolve(Some("en-GB")),
            Locale::En
        );
        assert_eq!(LanguagePreference::En.resolve(Some("zh-CN")), Locale::En);
        assert_eq!(
            LanguagePreference::ZhCn.resolve(Some("en-US")),
            Locale::ZhCn
        );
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
