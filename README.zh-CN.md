<p align="center">
  <img src="assets/brand/aropass-icon.svg" width="84" height="84" alt="Aropass" />
</p>

<h1 align="center">Aropass</h1>

<p align="center">
  <strong>本地优先的密码、通行密钥与两步验证。加密在设备上完成，数据始终属于你。</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="#下载">下载</a> · <a href="#安全模型">安全模型</a> · <a href="#构建与验证">构建</a>
</p>

![Aropass 桌面端解锁页](docs/screenshots/desktop-unlock.png)

## 是什么

一个面向 **Windows**、**Android** 和 **Chrome / Edge / Firefox** 的零知识密码库。三端共用同一套 Rust 加密与同步核心。

| | |
| --- | --- |
| **默认离线** | 密码库就是一个加密文件。无需账号，无遥测，不依赖云。 |
| **一套核心，三端客户端** | Rust 核心 · GPUI 桌面端 · Jetpack Compose Android · Manifest V3 扩展 + 本地宿主。 |
| **同步方式自选** | WebDAV、Bitwarden / Vaultwarden，或主动开启的 Aropass 云同步。纯本地始终可用。 |

<table>
<tr>
<td width="50%"><img src="docs/screenshots/desktop-vault.png" alt="密码库列表" /></td>
<td width="50%"><img src="docs/screenshots/desktop-detail.png" alt="条目详情、验证码、附件、通行密钥与生成器" /></td>
</tr>
<tr>
<td align="center"><sub>密码库 · 文件夹 · 搜索 · 2FA 标记</sub></td>
<td align="center"><sub>条目详情 · 验证码 · 附件 · 通行密钥 · 生成器</sub></td>
</tr>
</table>

<table>
<tr>
<td width="25%"><img src="docs/screenshots/android-unlock.png" alt="Android 解锁" /></td>
<td width="25%"><img src="docs/screenshots/android-vault.png" alt="Android 密码库" /></td>
<td width="25%"><img src="docs/screenshots/android-detail.png" alt="Android 条目详情" /></td>
<td width="25%"><img src="docs/screenshots/android-2fa.png" alt="Android 验证器" /></td>
</tr>
<tr>
<td align="center"><sub>解锁</sub></td>
<td align="center"><sub>密码库</sub></td>
<td align="center"><sub>条目</sub></td>
<td align="center"><sub>验证器</sub></td>
</tr>
</table>

## 功能

- **密码库** — 文件夹、收藏、实时搜索、历史、附件、通行密钥、主密码轮换。
- **验证器** — TOTP、HOTP、Steam Guard，支持 `otpauth://`、Google Authenticator 迁移导入，Android 支持扫码。
- **密码生成器** — 随机密码与密码短语，使用系统 CSPRNG。
- **安全体检** — 弱密码、重复密码、未开启 2FA，一键跳转到对应条目。
- **同步** — WebDAV（Digest / Basic、ETag 与 `412` 合并）、Bitwarden / Vaultwarden、可选端到端加密云同步。
- **迁移** — Bitwarden JSON、浏览器 CSV、KeePass XML / KDBX、1Password 1PUX / CSV 导入导出。
- **浏览器扩展** — 适配 Shadow DOM 的验证码填充、包裹式验证码框、通行密钥展示，以及通过本地宿主保存/填充已解锁库中的凭据；Chrome / Edge 已做真实扩展端到端验证。
- **Android 自动填充保存** — 在同一站点与同一用户名下更新已有条目，否则新建；仅在密码库解锁时写入本地库。
- **Android 16 实时通知** — 标准 Live Updates 路径（需系统版本与通知权限支持）；厂商胶囊依赖各自白名单与策略，未声称已在具体机型验证。
- **浏览器迁移** — 支持导入 Chrome / Edge 密码 CSV。Chrome / Edge 没有开放内置密码库的第三方实时读写接口，因此不提供与浏览器内置密码库的直接双向同步。
- **六种语言** — English、简体中文、日本語、한국어、Español、Français。

## 下载

当前版本为 **[v1.0.0](https://github.com/BlanCatOra/aropass/releases/tag/v1.0.0)**。所有文件都附在 Release 中，校验值见 `SHA256SUMS.txt`。

| 平台 | 文件 | 直接下载 |
| --- | --- | --- |
| Windows x64 | 桌面程序 | [下载 `.exe`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-desktop-windows-x86_64-v1.0.0.exe) |
| Windows x64 | 便携压缩包 | [下载 `.zip`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-desktop-windows-x86_64-v1.0.0.zip) |
| Android | GitHub 版（含全部可选功能） | [下载 `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-github-v1.0.0.apk) |
| Android | F-Droid 版（纯 FOSS） | [下载 `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-fdroid-v1.0.0.apk) |
| Android | Play 版 | [下载 `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-play-v1.0.0.apk) |
| 浏览器 | Chrome / Edge / Firefox 扩展 | [下载 `.zip`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-browser-extension-v1.0.0.zip) |
| 校验 | SHA-256 清单 | [下载 `SHA256SUMS.txt`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/SHA256SUMS.txt) |

安装前校验：

```sh
sha256sum -c SHA256SUMS.txt
```

> 新版本的 Tag 与发布步骤见 [docs/releasing.md](docs/releasing.md)。

## 安全模型

| 层 | 选择 |
| --- | --- |
| 密钥派生 | Argon2id |
| 子密钥 | HKDF-SHA256 |
| 密码库封装 | XChaCha20-Poly1305，AAD 绑定的 `AROP` v1 头部 |
| 完整性 | BLAKE3 / HMAC-SHA256（按协议需要） |
| 本地存储 | 原子替换 + 轮换备份；支持主密码轮换 |
| 云端身份 | 默认 `Disabled`，仅在用户明确开启后启用 |
| 内存清理 | 敏感数据 `zeroize`；剪贴板自动清空倒计时 |

Aropass 不会把主密码或明文密码库发送到服务器。漏洞披露见 [SECURITY.md](SECURITY.md)，数据处理见 [PRIVACY.md](PRIVACY.md)。

### 同步方式

| 模式 | 费用 | 加密 | 身份 |
| --- | --- | --- | --- |
| 离线本地密码库 | 免费 | `AROP` v1 | 无 |
| WebDAV | 免费 | `AROP` v1 + HKDF 信封密钥 | 无 |
| Bitwarden / Vaultwarden | 免费 | Bitwarden KDF + AES-256-CBC + HMAC-SHA256 | 无 |
| Aropass 云同步 | 可选付费 | `AROP` v1 端到端 | 仅主动开启 |

### Android 版本

所有版本共用 `io.github.blancatora.aropass`。自动填充与保存全版本内置；通知验证码与无障碍验证码为可选功能，Play 版不包含。

| 版本 | 自动填充 / 保存 | 通知验证码 | 无障碍验证码 |
| --- | --- | --- | --- |
| `play` | 内置 | — | — |
| `fdroid` | 内置 | 可选 | — |
| `github` | 内置 | 可选 | 可选 |

## 构建与验证

需要 Rust 1.85+、Node 20+、JDK 17、Android SDK 35，以及用于 Android FFI 的 NDK。

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p aropass-desktop -p aropass-native-host
```

Android（构建符合 16 KB 页大小对齐的 `arm64-v8a` / `x86_64` `libaropass_ffi.so`，并复制到 `android/app/src/main/jniLibs/`）：

```sh
pwsh ./scripts/build_android_ffi.ps1
cd android
./gradlew :app:testPlayDebugUnitTest :app:testFdroidDebugUnitTest :app:testGithubDebugUnitTest
./gradlew :app:assemblePlayDebug :app:assembleFdroidDebug :app:assembleGithubDebug
```

桌面端产物：`target/release/aropass-desktop.exe`。本地宿主：`target/release/aropass-native-host.exe`。

## 仓库结构

```text
crates/
  aropass-crypto/       Argon2id、HKDF-SHA256、XChaCha20-Poly1305、BLAKE3、zeroize
  aropass-otp/          HOTP、TOTP、Steam Guard、otpauth 与迁移解析
  aropass-core/         密码库模型、导入导出、条目级 LWW 合并
  aropass-storage/      AROP v1 封装、原子写入、主密码轮换、备份
  aropass-sync-webdav/  加固的 WebDAV 客户端
  aropass-sync-bw/      Bitwarden / Vaultwarden 客户端
  aropass-sync-cloud/   可选的端到端加密云同步客户端
  aropass-view-logic/   搜索、安全体检、密码生成
  aropass-desktop/      Windows GPUI 客户端
  aropass-native-host/  Native Messaging 宿主
  aropass-ffi/          Android 的 UniFFI 边界
browser-extension/      Manifest V3 扩展
android/                Kotlin + Jetpack Compose 客户端
docs/                   截图、发布指南、设计记录
```

## 贡献

欢迎提交 Issue 和 Pull Request。提交前请先跑完上面的构建与测试命令。安全问题不要公开提 Issue，请按 [SECURITY.md](SECURITY.md) 私下报告。

## 许可证

[AGPL-3.0-or-later](LICENSE)。第三方声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
