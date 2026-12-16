# Privacy Policy (Aropass Open-Source Client)

Aropass is built on **Zero-Knowledge** and **Privacy-by-Default** principles.

## Default Mode (Offline / WebDAV / Third-Party Bitwarden or Vaultwarden)
When you use Aropass locally, with your own WebDAV storage, or with a third-party/self-hosted Bitwarden/Vaultwarden server:
- **Zero Telemetry**: No analytics, crash trackers, or behavioral logging.
- **No Identity UUID**: No Aropass account UUID is created, requested, or stored (`CloudIdentityState::Disabled` is enforced in code).
- **No Device Fingerprinting**: Hardware identifiers are never read, hashed, or transmitted.
- **Zero Background Requests**: Aropass only connects to endpoints explicitly configured by you.

## Mobile & Desktop Privacy Protections
- **Android Screen Protection**: `MainActivity` enables `WindowManager.LayoutParams.FLAG_SECURE` by default to prevent screenshots and OS task-switcher thumbnails from exposing unlocked secrets.
- **Android Cloud Backup & Cleartext Disabled**: `android:allowBackup="false"` and `android:usesCleartextTraffic="false"` are enforced in the manifest.
- **Pure-FOSS Offline QR Scanner**: Android QR scanning (`otpauth://` and `otpauth-migration://`) uses local ZXing decoding with zero network calls or proprietary vision SDKs.
- **Opt-In Local Notification OTP (`fdroid` & `github` editions only)**: Disabled by default and omitted entirely from the `play` edition. When explicitly enabled, incoming codes are parsed locally in memory only (120-second TTL), never logged or written to disk, and wiped immediately on vault lock or consumption.
- **Opt-In Accessibility OTP Fallback (`github` edition only)**: Disabled by default and omitted from `play` and `fdroid`. When explicitly enabled, it acts only when an unconsumed in-memory OTP code is active and a verification input receives focus, clearing the buffered code immediately after filling.
- **Autofill Save & Live Password Notification**: when an autofill save or password copy happens, a local ongoing notification may show the entry's password in its body and a masked preview in the compact chip. It uses `VISIBILITY_SECRET`, so it stays off the lock screen, auto-cancels, and never leaves the device.
- **In-Memory Scrubbing**: Unlocked passwords, master keys, derived HKDF subkeys, and OTP secrets use `zeroize` and clear on lock or session drop.
- **Browser Extension & Native Messaging**: `aropass-native-host` (`io.github.blancatora.aropass`) communicates strictly locally over stdio Native Messaging with `CloudIdentityState::Disabled`, performs zero network requests and zero background page scraping, matches credentials only for explicitly queried origins, and zeroizes unlocked entries on `Lock` or process exit.

## Optional Opt-In Mode (Aropass Cloud Sync)
Device binding and account identity are **disabled by default** and activate **only** when you explicitly enable **Aropass Cloud Sync**:
- Vault contents remain encrypted end-to-end locally (`Argon2id` + `XChaCha20-Poly1305` `AROP` v1) before upload; servers cannot read your passwords, TOTP secrets, or notes.
- Only upon explicit opt-in, a **one-way cryptographic `BLAKE3` digest** derived locally from coarse non-PII signals is transmitted.
- **No Lock-In**: If a Cloud Sync trial or subscription expires, your local vault and read/download access (`GET /v1/sync/vault`) remain available so you can export or switch to WebDAV/Bitwarden at any time.
