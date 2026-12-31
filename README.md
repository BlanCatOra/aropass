<p align="center">
  <img src="assets/brand/aropass-icon.svg" width="84" height="84" alt="Aropass" />
</p>

<h1 align="center">Aropass</h1>

<p align="center">
  <strong>Local-first passwords, passkeys and 2FA. Encrypted on your device. Yours to keep.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-D8A657?style=flat-square" /></a>
  <a href="https://www.rust-lang.org/"><img alt="Rust" src="https://img.shields.io/badge/core-Rust-1E1C19?style=flat-square&logo=rust" /></a>
  <a href="https://github.com/BlanCatOra/aropass/releases"><img alt="Release" src="https://img.shields.io/github/v/release/BlanCatOra/aropass?style=flat-square&label=release" /></a>
  <a href="SECURITY.md"><img alt="Security" src="https://img.shields.io/badge/security-disclosure%20policy-2F6B4F?style=flat-square" /></a>
  <a href="README.zh-CN.md"><img alt="Languages" src="https://img.shields.io/badge/languages-6-4A3820?style=flat-square" /></a>
</p>

<p align="center">
  <a href="README.zh-CN.md">简体中文</a> · <a href="#download">Download</a> · <a href="#security-model">Security</a> · <a href="#build--verify">Build</a>
</p>

![Aropass desktop unlock screen](docs/screenshots/desktop-unlock.png)

## What it is

A zero-knowledge vault for **Windows**, **Android**, and **Chrome / Edge / Firefox** — one Rust cryptography and sync core behind all three clients.

| | |
| --- | --- |
| **Offline by default** | Your vault is a single encrypted file. No account, no telemetry, no cloud dependency. |
| **One core, three clients** | Rust core · GPUI desktop · Jetpack Compose Android · Manifest V3 extension + native host. |
| **Sync on your terms** | WebDAV, Bitwarden / Vaultwarden, or opt-in Aropass Cloud. Local-only always works. |

<table>
<tr>
<td width="50%"><img src="docs/screenshots/desktop-vault.png" alt="Vault list" /></td>
<td width="50%"><img src="docs/screenshots/desktop-detail.png" alt="Entry detail, TOTP, attachments, passkeys and generator" /></td>
</tr>
<tr>
<td align="center"><sub>Vault · folders · search · 2FA badges</sub></td>
<td align="center"><sub>Entry detail · TOTP · attachments · passkeys · generator</sub></td>
</tr>
</table>

<table>
<tr>
<td width="25%"><img src="docs/screenshots/android-unlock.png" alt="Android unlock" /></td>
<td width="25%"><img src="docs/screenshots/android-vault.png" alt="Android vault" /></td>
<td width="25%"><img src="docs/screenshots/android-detail.png" alt="Android entry detail" /></td>
<td width="25%"><img src="docs/screenshots/android-2fa.png" alt="Android authenticator" /></td>
</tr>
<tr>
<td align="center"><sub>Unlock</sub></td>
<td align="center"><sub>Vault</sub></td>
<td align="center"><sub>Entry</sub></td>
<td align="center"><sub>2FA</sub></td>
</tr>
</table>

## Features

- **Vault** — folders, favourites, live search, entry history, attachments, passkeys, password rotation.
- **Authenticator** — TOTP, HOTP, Steam Guard, `otpauth://` and Google Authenticator `otpauth-migration://` import, QR scanning on Android.
- **Password generator** — random passwords and passphrases from the OS CSPRNG.
- **Security check** — weak, reused and missing-2FA findings, with one-click jumps to the affected entry.
- **Sync** — WebDAV (Digest / Basic, ETag + `412` merge), Bitwarden / Vaultwarden, opt-in E2EE Aropass Cloud.
- **Portability** — Bitwarden JSON, browser CSV, KeePass XML / KDBX, 1Password 1PUX / CSV import and export.
- **Browser companion** — Shadow DOM-aware OTP filling, wrapped OTP fields, passkey display, and opt-in credential save (requires the registered native host).
- **Android autofill save** — updates an existing entry for the same site and username, otherwise creates one; writes only into an unlocked local vault.
- **Android 16 Live Updates** — standard promoted-ongoing notification path where the platform allows it; vendor capsules depend on OEM allow-lists and are not claimed as device-verified.
- **Browser migration** — import Chrome / Edge password CSV into Aropass. Direct real-time sync with the browser's built-in password store is not exposed by Chrome/Edge.
- **Six languages** — English, 简体中文, 日本語, 한국어, Español, Français.

## Download

The current release is **[v1.0.0](https://github.com/BlanCatOra/aropass/releases/tag/v1.0.0)**. Every asset is attached to the release; checksums are in `SHA256SUMS.txt`.

| Platform | Asset | One-click |
| --- | --- | --- |
| Windows x64 | Desktop executable | [Download `.exe`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-desktop-windows-x86_64-v1.0.0.exe) |
| Windows x64 | Portable archive | [Download `.zip`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-desktop-windows-x86_64-v1.0.0.zip) |
| Android | GitHub build (all opt-in features) | [Download `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-github-v1.0.0.apk) |
| Android | F-Droid build (FOSS only) | [Download `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-fdroid-v1.0.0.apk) |
| Android | Play build | [Download `.apk`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-android-play-v1.0.0.apk) |
| Browser | Chrome / Edge / Firefox extension | [Download `.zip`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/aropass-browser-extension-v1.0.0.zip) |
| Checksums | SHA-256 manifest | [Download `SHA256SUMS.txt`](https://github.com/BlanCatOra/aropass/releases/download/v1.0.0/SHA256SUMS.txt) |

Verify before installing:

```sh
sha256sum -c SHA256SUMS.txt
```

> Release assets are versioned. See [docs/releasing.md](docs/releasing.md) for the tag and release checklist used for new versions.

## Security model

| Layer | Choice |
| --- | --- |
| Key derivation | Argon2id |
| Subkeys | HKDF-SHA256 |
| Vault envelope | XChaCha20-Poly1305, AAD-bound `AROP` v1 header |
| Integrity | BLAKE3 / HMAC-SHA256 where the protocol requires it |
| Local storage | Atomic replace + rotated backups; master password rotation |
| Cloud identity | `Disabled` unless the user explicitly opts in |
| Memory hygiene | `zeroize` on secrets; clipboard auto-clear countdown |

Aropass never sends the master password or plaintext vault contents to a server. Read [SECURITY.md](SECURITY.md) for the disclosure policy and [PRIVACY.md](PRIVACY.md) for data handling.

### Sync modes

| Mode | Cost | Encryption | Identity |
| --- | --- | --- | --- |
| Offline local vault | Free | `AROP` v1 | None |
| WebDAV | Free | `AROP` v1 + HKDF envelope key | None |
| Bitwarden / Vaultwarden | Free | Bitwarden KDF + AES-256-CBC + HMAC-SHA256 | None |
| Aropass Cloud | Optional paid | `AROP` v1 end-to-end | Explicit opt-in only |

### Android builds

All editions share `io.github.blancatora.aropass`. Autofill is included in every edition; notification OTP and accessibility OTP are opt-in and excluded from Play.

| Edition | Autofill | Notification OTP | Accessibility OTP |
| --- | --- | --- | --- |
| `play` | Included | — | — |
| `fdroid` | Included | Opt-in | — |
| `github` | Included | Opt-in | Opt-in |

## Build & verify

Requirements: Rust 1.85+, Node 20+, JDK 17, Android SDK 35, NDK for the Android FFI target.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p aropass-desktop -p aropass-native-host
```

Android (builds 16 KB page-size-aligned `libaropass_ffi.so` for `arm64-v8a` / `x86_64` and copies it into `android/app/src/main/jniLibs/`):

```sh
pwsh ./scripts/build_android_ffi.ps1
cd android
./gradlew :app:testPlayDebugUnitTest :app:testFdroidDebugUnitTest :app:testGithubDebugUnitTest
./gradlew :app:assemblePlayDebug :app:assembleFdroidDebug :app:assembleGithubDebug
```

Desktop release binary: `target/release/aropass-desktop.exe`. Native host: `target/release/aropass-native-host.exe`.

## Repository map

```text
crates/
  aropass-crypto/       Argon2id, HKDF-SHA256, XChaCha20-Poly1305, BLAKE3, zeroize
  aropass-otp/          HOTP, TOTP, Steam Guard, otpauth & migration parsers
  aropass-core/         vault model, import/export, item-level LWW merge
  aropass-storage/      AROP v1 envelopes, atomic writes, rotation, backups
  aropass-sync-webdav/  hardened WebDAV client
  aropass-sync-bw/      Bitwarden / Vaultwarden client
  aropass-sync-cloud/   opt-in E2EE cloud client
  aropass-view-logic/   search, Watchtower, generator
  aropass-desktop/      Windows GPUI client
  aropass-native-host/  Native Messaging host
  aropass-ffi/          UniFFI boundary for Android
browser-extension/      Manifest V3 companion
android/                Kotlin + Jetpack Compose client
docs/                   screenshots, release guide, design notes
```

## Contributing

Issues and pull requests are welcome. Run the build and test commands above before opening a PR. For security issues, do not open a public issue — follow [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0-or-later](LICENSE). Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
