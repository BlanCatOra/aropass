# Security Policy

## Reporting a Vulnerability
Please **do not** open public GitHub issues for security vulnerabilities affecting cryptography, authentication, memory safety, or sync protocols.

Report privately via GitHub Security Advisories (Private Vulnerability Reporting) or the project maintainer's security contact. Include:
- Affected component and version
- Reproduction steps or proof of concept
- Expected vs. observed security impact

## Cryptographic & Memory Hardening Standards
- Core cryptography, OTP, domain, storage, and sync crates forbid `unsafe` (`unsafe_code = "forbid"` in workspace lints); FFI scaffolding isolates all handwritten vault logic inside `#![forbid(unsafe_code)]`.
- Workspace lints strictly deny `.unwrap()` and `.expect()` in production code (`clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`).
- **Vault Envelope (`AROP` v1)**: 50-byte header (`magic`, `version`, `KdfParams`, 32-byte random salt) bound verbatim as `XChaCha20-Poly1305` AEAD associated data (`AAD`) with HKDF subkey domain separation. Untrusted envelope KDF parameters are validated in both `EnvelopeHeader::parse` and `derive_master_key_argon2id` via `KdfParams::validate()` (`64..=1_048_576` KiB memory, `1..=64` iterations, `1..=64` lanes, `memory_kib >= 8 * parallelism`) to prevent integer overflow and memory-exhaustion DoS.
- **Bitwarden / Vaultwarden Compatibility**: Server KDF parameters are strictly bounds-checked against downgrade attacks (`PBKDF2 >= 100,000`, `Argon2id >= 2 iters / 16 MiB`); `CipherString` (`2.<iv>|<ct>|<mac>`) enforces constant-time `HMAC-SHA256` verification via `subtle::ConstantTimeEq` **before** AES-256-CBC decryption.
- **Transport Isolation**: HTTPS is enforced by default on sync endpoints (loopback HTTP allowed only via explicit test helpers), and HTTP clients disable cross-origin redirect following (`Policy::none()`) so `Authorization` / account headers never leak across redirects.
- **Browser Native Messaging**: `aropass-native-host` (`io.github.blancatora.aropass`) enforces 4-byte little-endian framing capped at `1_048_576` bytes (`MAX_FRAME_BYTES`) and restricts credential matching to `https://` or loopback (`http://localhost` / `http://127.0.0.1`) origins on exact host or subdomain boundaries.
- **Android Distribution Boundary & OTP Hardening**: Flavor isolation compiles out notification-listener and accessibility components from the `play` edition (and accessibility from `fdroid`). Opt-in notification OTP extraction keeps codes strictly in RAM with a 120-second TTL, marks auto-copied clipboard entries with `ClipDescription.EXTRA_IS_SENSITIVE` on Android 13+, and detects Android 15+ system redaction cleanly without bypassing OS controls.
- **Adversarial Parser & Envelope Testing**: Dedicated regression suites (`adversarial_envelope`, `adversarial_otp`, and `adversarial_import`) verify that truncated or tampered envelopes, hostile KDF header parameters, malformed `otpauth://` / Google migration / Microsoft CSV inputs, and corrupt imports fail cleanly without panicking.
