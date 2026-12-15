# Aropass v1.0.0

First stable release of the shared Rust vault core, with native Windows, Android, and browser clients.

## Highlights

- **Android** — Material 3 redesign with folders, entry details, attachments, passkeys, portability tools, and three isolated distribution flavors.
- **Desktop** — graphite / brass palette, responsive workspace (wide two-column detail, narrow icon rail, compact single-pane), and a redesigned unlock screen with a bottom-left language menu.
- **Browser** — Shadow DOM-aware OTP filling, wrapped OTP fields, passkey display, and opt-in credential save.
- **Sync** — hardened WebDAV and Bitwarden / Vaultwarden clients with retry, ETag normalization, folder CRUD, and 500-entry tests.
- **Portability** — Bitwarden JSON, browser CSV, KeePass XML / KDBX, and 1Password 1PUX / CSV.

## Downloads

| Platform | File |
| --- | --- |
| Windows x64 | `aropass-desktop-windows-x86_64-v1.0.0.exe` |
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
