# Aropass v1.0.0

First stable release of the shared Rust vault core, with native Windows, Android, and browser clients.

## Highlights

- **Android** — Material 3 redesign with folders, entry details, attachments, passkeys, portability tools, and three isolated distribution flavors.
- **Android autofill save** — captured credentials are saved into the unlocked vault; an existing entry is updated for the same site and username instead of duplicated.
- **Android 16 Live Updates** — standard promoted-ongoing notification path with a masked compact chip; OEM capsule rendering still depends on each vendor's allow-list and was not verified on physical vendor devices.
- **Desktop** — graphite / brass palette, responsive workspace (wide two-column detail, narrow icon rail, compact single-pane), and a redesigned unlock screen with a bottom-left language menu.
- **Browser** — Shadow DOM-aware OTP filling, wrapped OTP fields, passkey display, and opt-in credential save through the local native host. Fixed Chrome/Edge launching the native host with an extension origin and a separate parent-window argument; verified end-to-end in real Chrome and Edge profiles.
- **Sync** — hardened WebDAV and Bitwarden / Vaultwarden clients with retry, ETag normalization, folder CRUD, and 500-entry tests.
- **Portability** — Bitwarden JSON, browser CSV, KeePass XML / KDBX, and 1Password 1PUX / CSV.
- **UI review** — multiple desktop/Android/extension review passes, refreshed redacted screenshots, and calmer single-primary-action detail screens.

## Downloads

| Platform | File |
| --- | --- |
| Windows x64 executable | `aropass-desktop-windows-x86_64-v1.0.0.exe` |
| Windows x64 portable | `aropass-desktop-windows-x86_64-v1.0.0.zip` |
| Android (GitHub) | `aropass-android-github-v1.0.0.apk` |
| Android (F-Droid) | `aropass-android-fdroid-v1.0.0.apk` |
| Android (Play) | `aropass-android-play-v1.0.0.apk` |
| Browser extension | `aropass-browser-extension-v1.0.0.zip` |
| Checksums | `SHA256SUMS.txt` |

## Verify

Download `SHA256SUMS.txt` and run `sha256sum -c SHA256SUMS.txt`.

## Notes

- Android release APKs are signed with the Aropass release key and use the v2 signature scheme.
- `armeabi-v7a` is not supported by the current release build; use `arm64-v8a` or `x86_64`.
- The Windows `.exe` is the standalone desktop executable; the `.zip` contains that executable, the native host and the browser extension. No Inno Setup installer is included in this release.
- Passkey entries are stored and displayed; Aropass is not a system WebAuthn authenticator provider.
- Chrome / Edge do not expose a public real-time API for third-party access to their built-in password stores; migration remains CSV import/export plus the local extension companion.
- Browser autofill requires an explicit **Fill** action in the extension popup; it is not a fully background automatic login provider.
- Android vendor status-bar capsules are best-effort: the standard Android Live Updates path is implemented, but HyperOS/ColorOS/Honor/Huawei rendering requires each vendor's own allow-list and was not device-verified.
