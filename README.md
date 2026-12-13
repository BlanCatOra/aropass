# Aropass

<p align="center">
  <img src="assets/brand/aropass-icon.svg" width="72" height="72" alt="Aropass" />
</p>

A zero-knowledge **Password Manager & 2FA Authenticator** built on a shared **Rust** cryptography and sync core, with a native **Windows GPUI** desktop client, **Android Jetpack Compose** mobile app, and **Manifest V3** browser companion.

License: **AGPL-3.0-or-later**

## Storage & Sync Modes
| Mode | Cost | Encryption | Identity / Device Binding | Notes |
| --- | --- | --- | --- | --- |
| **Offline Local Vault** | Free Forever | `Argon2id` + `HKDF-SHA256` + `XChaCha20-Poly1305` (`AROP` v1) | **Disabled (None)** | Atomic file replacement and rotated local backups |
| **WebDAV Sync** | Free Forever | `AROP` v1 + `HKDF(WebDavEnvelopeKey)` | **Disabled (None)** | Digest/Basic auth, same-origin redirect isolation, `ETag`/`412` LWW merge |
| **Bitwarden / Vaultwarden** | Free Forever | `PBKDF2`/`Argon2id` (safety-floored) + `HKDF` + `AES-256-CBC` + `HMAC-SHA256` | **Disabled (None)** | Compatible with official Bitwarden and self-hosted Vaultwarden |
| **Aropass Cloud Sync (Opt-In)** | Optional Paid | `AROP` v1 End-to-End Encrypted | **Enabled only on explicit opt-in** | Read and export remain open if expired |

## Android Distribution Editions
All Android editions share `io.github.blancatora.aropass` and use pure open-source **ZXing** for offline QR scanning (`otpauth://` and `otpauth-migration://`):

| Edition | Target Channel | Autofill (`TOTP` + Inline) | Local RAM-Only Notification OTP | Optional Accessibility OTP Fallback |
| --- | --- | --- | --- | --- |
| `play` | Google Play | Included | Excluded | Excluded |
| `fdroid` | F-Droid (100% FOSS) | Included | Opt-In (default OFF) | Excluded |
| `github` | GitHub Releases | Included | Opt-In (default OFF) | Opt-In (default OFF) |

## Workspace Layout
- `crates/aropass-crypto`: `Argon2id`, `HKDF-SHA256`, `XChaCha20-Poly1305`, `BLAKE3`, and `zeroize` (`#![forbid(unsafe_code)]`).
- `crates/aropass-otp`: `RFC 4226` HOTP, `RFC 6238` TOTP, Steam Guard, `otpauth://`, Google Authenticator `otpauth-migration://`, and Microsoft Authenticator CSV.
- `crates/aropass-core`: Vault domain model, privacy-by-default `CloudIdentityState::Disabled`, Bitwarden JSON / browser CSV import/export, and item-level LWW + tombstone merge.
- `crates/aropass-storage`: `AROP` v1 AEAD envelopes (50-byte AAD-bound header), atomic writes, master password rotation, and rotated backups.
- `crates/aropass-sync-webdav`: Hardened WebDAV client with same-origin redirect enforcement, Digest/Basic auth, `206` range checks, and `412` conflict merge.
- `crates/aropass-sync-bw`: Bitwarden / Vaultwarden client with KDF floor validation, OAuth2 + 2FA, and constant-time HMAC verification before decryption.
- `crates/aropass-sync-cloud`: Opt-in E2EE cloud sync client enforcing `CloudIdentityState::is_enabled()` locally.
- `crates/aropass-view-logic`: Shared search, authenticator projections, Watchtower audit, and OS-CSPRNG password/passphrase generator.
- `crates/aropass-desktop`: Native Windows GPUI desktop app with Material 3 tonal themes, keyboard shortcuts, sync center, and Native Messaging manifest helper.
- `crates/aropass-native-host`: Local Native Messaging host (`io.github.blancatora.aropass`) for Chrome, Edge, and Firefox.
- `crates/aropass-ffi`: UniFFI Rust-to-Kotlin boundary (`aropass_ffi`).
- `browser-extension/`: Manifest V3 browser companion supporting TOTP and single/multi-box OTP form filling.
- `android/`: Kotlin + Jetpack Compose Material 3 app with Keystore biometric unlock, CameraX + ZXing QR scanner, and multi-flavor Autofill/OTP support.

## Build & Verify
```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p aropass-desktop -p aropass-ffi -p aropass-native-host
```

For Android builds (`play`, `fdroid`, `github`) after building `libaropass_ffi.so` for `aarch64-linux-android` into `android/app/src/main/jniLibs/arm64-v8a/`:
```sh
cd android
./gradlew :app:testPlayDebugUnitTest :app:testFdroidDebugUnitTest :app:testGithubDebugUnitTest
./gradlew :app:assemblePlayDebug :app:assembleFdroidDebug :app:assembleGithubDebug
```
