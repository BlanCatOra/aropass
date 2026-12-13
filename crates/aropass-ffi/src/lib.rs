#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]
//! UniFFI cross-language boundary crate for Android Kotlin/Compose bindings.

mod controller;

use std::sync::Arc;

use aropass_core::CloudIdentityState;
use aropass_otp::parse_otpauth_uri;
use thiserror::Error;

use crate::controller::VaultController;

uniffi::setup_scaffolding!();

/// Error variants propagated cleanly across the UniFFI boundary to Kotlin/Compose.
#[derive(Debug, Error, uniffi::Error)]
pub enum FfiError {
    #[error("vault is locked")]
    VaultLocked,
    #[error("vault entry not found: {0}")]
    EntryNotFound(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("OTP error: {0}")]
    Otp(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("internal lock state unavailable")]
    LockPoisoned,
}

/// Decrypted vault item surfaced to Kotlin UI lists and editors.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: String,
    pub has_otp: bool,
    pub otpauth_uri: Option<String>,
    pub folder: Option<String>,
    pub favorite: bool,
    pub updated_at_ms: u64,
}

/// Input payload when creating or updating a vault item from Android Compose.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultEntryInput {
    pub id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: String,
    pub otpauth_uri: Option<String>,
    pub folder: Option<String>,
    pub favorite: bool,
}

/// Live OTP authenticator card projected for Kotlin Compose rendering.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiOtpCodeView {
    pub entry_id: String,
    pub issuer: String,
    pub account_name: String,
    pub code: String,
    pub next_code: Option<String>,
    pub remaining_seconds: u64,
    pub period_seconds: u64,
    pub digits: u8,
    pub is_steam: bool,
}

/// Autofill candidate surfaced to Android `AutofillService`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAutofillCandidate {
    pub entry_id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub current_totp: Option<String>,
}

/// Explicit opt-in status for Aropass Cloud Sync UUID + device digest binding.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCloudIdentityStatus {
    pub enabled: bool,
    pub account_uuid: Option<String>,
    pub opt_in_device_digest_hex: Option<String>,
}

/// Weak password finding from local Watchtower security audit.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiWeakPasswordFinding {
    pub entry_id: String,
    pub title: String,
    pub reasons: Vec<String>,
}

/// Reused password group across multiple vault entries.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReusedPasswordGroup {
    pub entry_ids: Vec<String>,
    pub titles: Vec<String>,
}

/// Credential entry lacking two-factor authentication.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMissingTwoFactorFinding {
    pub entry_id: String,
    pub title: String,
}

/// Full offline Watchtower security audit report surfaced to Android Compose.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiWatchtowerReport {
    pub scanned_entries: u32,
    pub weak_passwords: Vec<FfiWeakPasswordFinding>,
    pub reused_passwords: Vec<FfiReusedPasswordGroup>,
    pub missing_two_factor: Vec<FfiMissingTwoFactorFinding>,
    pub flagged_entry_count: u32,
}

/// Options for generating a cryptographically random password.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasswordGenOptions {
    pub length: u32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

/// Options for generating a cryptographically random passphrase.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPassphraseOptions {
    pub word_count: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

/// Generated password or passphrase paired with estimated entropy in bits.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiGeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
}

/// Stateful, thread-safe UniFFI vault session object managed by Android ViewModel.
#[derive(uniffi::Object)]
pub struct AropassVaultHandle {
    controller: VaultController,
}

#[uniffi::export]
impl AropassVaultHandle {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            controller: VaultController::new(),
        })
    }

    pub fn is_unlocked(&self) -> Result<bool, FfiError> {
        self.controller.is_unlocked()
    }

    pub fn lock(&self) -> Result<(), FfiError> {
        self.controller.lock()
    }

    pub fn create_new_vault(&self, path: String, master_password: String) -> Result<(), FfiError> {
        self.controller.create_new_vault(&path, &master_password)
    }

    pub fn unlock(&self, path: String, master_password: String) -> Result<(), FfiError> {
        self.controller.unlock(&path, &master_password)
    }

    pub fn list_entries(&self, query: String) -> Result<Vec<FfiVaultEntry>, FfiError> {
        self.controller.list_entries(&query)
    }

    pub fn upsert_entry(&self, input: FfiVaultEntryInput) -> Result<FfiVaultEntry, FfiError> {
        self.controller.upsert_entry(input)
    }

    pub fn delete_entry(&self, entry_id: String) -> Result<(), FfiError> {
        self.controller.delete_entry(&entry_id)
    }

    pub fn authenticator_cards(
        &self,
        unix_timestamp: u64,
        query: String,
    ) -> Result<Vec<FfiOtpCodeView>, FfiError> {
        self.controller.authenticator_cards(unix_timestamp, &query)
    }

    pub fn match_autofill_candidates(
        &self,
        domain_or_package: String,
    ) -> Result<Vec<FfiAutofillCandidate>, FfiError> {
        self.controller.match_autofill_candidates(&domain_or_package)
    }

    pub fn import_google_migration_uri(&self, uri: String) -> Result<u32, FfiError> {
        self.controller.import_google_migration_uri(&uri)
    }

    pub fn export_google_migration_uri(&self, batch_id: i32) -> Result<String, FfiError> {
        self.controller.export_google_migration_uri(batch_id)
    }

    pub fn import_microsoft_csv(&self, csv_text: String) -> Result<u32, FfiError> {
        self.controller.import_microsoft_csv(&csv_text)
    }

    pub fn import_bitwarden_json(&self, json_text: String) -> Result<u32, FfiError> {
        self.controller.import_bitwarden_json(&json_text)
    }

    pub fn export_bitwarden_json(&self) -> Result<String, FfiError> {
        self.controller.export_bitwarden_json()
    }

    pub fn import_browser_csv(&self, csv_text: String) -> Result<u32, FfiError> {
        self.controller.import_browser_csv(&csv_text)
    }

    pub fn rotate_master_password(
        &self,
        old_password: String,
        new_password: String,
    ) -> Result<(), FfiError> {
        self.controller
            .rotate_master_password(&old_password, &new_password)
    }

    pub fn cloud_identity_status(&self) -> Result<FfiCloudIdentityStatus, FfiError> {
        self.controller.cloud_identity_status()
    }

    pub fn opt_in_cloud_identity(
        &self,
        account_uuid: String,
        device_signals: Vec<String>,
    ) -> Result<FfiCloudIdentityStatus, FfiError> {
        self.controller
            .opt_in_cloud_identity(&account_uuid, device_signals)
    }

    pub fn disable_cloud_identity(&self) -> Result<FfiCloudIdentityStatus, FfiError> {
        self.controller.disable_cloud_identity()
    }

    pub fn run_watchtower(&self) -> Result<FfiWatchtowerReport, FfiError> {
        self.controller.run_watchtower()
    }
}

/// Generates a random password using the OS CSPRNG without blocking on vault state.
#[uniffi::export]
pub fn generate_strong_password(
    options: FfiPasswordGenOptions,
) -> Result<FfiGeneratedSecret, FfiError> {
    controller::generate_strong_password(options)
}

/// Generates a random passphrase using the OS CSPRNG without blocking on vault state.
#[uniffi::export]
pub fn generate_strong_passphrase(
    options: FfiPassphraseOptions,
) -> Result<FfiGeneratedSecret, FfiError> {
    controller::generate_strong_passphrase(options)
}

/// Validates an `otpauth://` QR payload across the FFI boundary.
#[uniffi::export]
#[must_use]
pub fn validate_otpauth_uri(uri: String) -> bool {
    parse_otpauth_uri(&uri).is_ok()
}

/// Parses and renders an instant OTP preview directly from an `otpauth://` QR payload.
#[uniffi::export]
pub fn parse_otpauth_preview(uri: String, unix_timestamp: u64) -> Result<FfiOtpCodeView, FfiError> {
    controller::parse_otpauth_preview(&uri, unix_timestamp)
}

/// Returns whether Aropass Cloud Sync identity binding is active.
/// Always `false` until the user explicitly opts in.
#[must_use]
pub fn is_cloud_identity_enabled(state: &CloudIdentityState) -> bool {
    state.is_enabled()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use aropass_crypto::KdfParams;
    use rand_core::{OsRng, RngCore};

    use super::*;

    fn temp_vault_path(name: &str) -> (PathBuf, PathBuf) {
        let mut n = [0_u8; 6];
        OsRng.fill_bytes(&mut n);
        let dir = std::env::temp_dir().join(format!(
            "aropass_ffi_test_{}_{:02x}{:02x}{:02x}",
            name, n[0], n[1], n[2]
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("vault.aropass");
        (dir, file)
    }

    #[test]
    fn full_ffi_vault_lifecycle_authenticator_autofill_migrations_and_privacy_default() {
        let (dir, file) = temp_vault_path("lifecycle");
        let path_str = file.to_string_lossy().into_owned();

        let handle = AropassVaultHandle::new();
        assert!(!handle.is_unlocked().unwrap());
        assert!(matches!(handle.list_entries(String::new()), Err(FfiError::VaultLocked)));

        // Use light Argon2id params in unit test for fast execution while verifying AROP format
        handle
            .controller
            .create_new_vault_with_kdf(
                &path_str,
                "master-pass-2026!",
                KdfParams {
                    memory_kib: 1024,
                    iterations: 1,
                    parallelism: 1,
                },
            )
            .unwrap();
        assert!(handle.is_unlocked().unwrap());

        // Privacy invariant: Cloud Identity is strictly DISABLED by default
        let st_default = handle.cloud_identity_status().unwrap();
        assert!(!st_default.enabled);
        assert!(st_default.account_uuid.is_none());
        assert!(st_default.opt_in_device_digest_hex.is_none());

        // Upsert GitHub login with TOTP
        let created = handle
            .upsert_entry(FfiVaultEntryInput {
                id: None,
                title: "GitHub".to_owned(),
                username: "octocat".to_owned(),
                password: "Strong!GitHubPassword".to_owned(),
                url: Some("https://github.com/login".to_owned()),
                notes: "Work account".to_owned(),
                otpauth_uri: Some(
                    "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"
                        .to_owned(),
                ),
                folder: Some("Dev".to_owned()),
                favorite: true,
            })
            .unwrap();
        assert!(created.has_otp);

        // Lock -> wrong password rejected -> unlock succeeds and persists data
        handle.lock().unwrap();
        assert!(!handle.is_unlocked().unwrap());
        assert!(handle.unlock(path_str.clone(), "wrong-password".to_owned()).is_err());
        handle.unlock(path_str, "master-pass-2026!".to_owned()).unwrap();

        let entries = handle.list_entries("github".to_owned()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].username, "octocat");

        let cards = handle.authenticator_cards(59, String::new()).unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].code, "287082");
        assert_eq!(cards[0].remaining_seconds, 1);

        let autofill = handle
            .match_autofill_candidates("https://gist.github.com/auth".to_owned())
            .unwrap();
        assert_eq!(autofill.len(), 1);
        assert_eq!(autofill[0].username, "octocat");
        assert!(
            autofill[0]
                .current_totp
                .as_deref()
                .is_some_and(|code| code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()))
        );

        // Google Migration export -> re-import round-trip & Microsoft CSV import
        let exported_mig = handle.export_google_migration_uri(7).unwrap();
        assert!(exported_mig.starts_with("otpauth-migration://offline?data="));
        assert_eq!(handle.import_google_migration_uri(exported_mig).unwrap(), 1);

        let csv = "name,username,secret\nProton,alice@pm.me,JBSWY3DPEHPK3PXP\n";
        assert_eq!(handle.import_microsoft_csv(csv.to_owned()).unwrap(), 1);
        assert_eq!(handle.authenticator_cards(59, String::new()).unwrap().len(), 3);

        // Soft delete removes the original item while leaving the Google-imported copy
        handle.delete_entry(created.id.clone()).unwrap();
        let after_first_del = handle.list_entries("github".to_owned()).unwrap();
        assert_eq!(after_first_del.len(), 1);
        assert_ne!(after_first_del[0].id, created.id);
        handle.delete_entry(after_first_del[0].id.clone()).unwrap();
        assert!(handle.list_entries("github".to_owned()).unwrap().is_empty());

        // Browser CSV + Bitwarden JSON portability round-trip + Master Password rotation
        let browser_csv = "name,url,username,password,note\nCloudflare,https://dash.cloudflare.com,ops@example.com,CfPass99!,\n";
        assert_eq!(handle.import_browser_csv(browser_csv.to_owned()).unwrap(), 1);
        let bw_export = handle.export_bitwarden_json().unwrap();
        assert!(bw_export.contains("Cloudflare"));
        assert_eq!(handle.import_bitwarden_json(bw_export).unwrap(), 2);

        handle
            .rotate_master_password("master-pass-2026!".to_owned(), "rotated-master-2026!".to_owned())
            .unwrap();
        handle.lock().unwrap();
        assert!(
            handle
                .unlock(file.to_string_lossy().into_owned(), "master-pass-2026!".to_owned())
                .is_err()
        );
        handle
            .unlock(file.to_string_lossy().into_owned(), "rotated-master-2026!".to_owned())
            .unwrap();
        assert!(!handle.list_entries("Cloudflare".to_owned()).unwrap().is_empty());

        // Explicit opt-in & disable
        let st_opt = handle
            .opt_in_cloud_identity(
                "uuid-123".to_owned(),
                vec!["android-id-hash".to_owned(), "model-pixel".to_owned()],
            )
            .unwrap();
        assert!(st_opt.enabled);
        assert_eq!(st_opt.account_uuid.as_deref(), Some("uuid-123"));
        assert_eq!(
            st_opt.opt_in_device_digest_hex.as_ref().map(String::len),
            Some(64)
        );
        let st_off = handle.disable_cloud_identity().unwrap();
        assert!(!st_off.enabled);

        assert!(validate_otpauth_uri(
            "otpauth://totp/Demo:alice?secret=JBSWY3DPEHPK3PXP&issuer=Demo".to_owned()
        ));
        let preview = parse_otpauth_preview(
            "otpauth://totp/Demo:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Demo"
                .to_owned(),
            59,
        )
        .unwrap();
        assert_eq!(preview.code, "287082");

        // Watchtower audit across weak, reused, and missing-2FA entries
        handle
            .upsert_entry(FfiVaultEntryInput {
                id: None,
                title: "WeakReusedA".to_owned(),
                username: "a@example.com".to_owned(),
                password: "short".to_owned(),
                url: None,
                notes: String::new(),
                otpauth_uri: None,
                folder: None,
                favorite: false,
            })
            .unwrap();
        handle
            .upsert_entry(FfiVaultEntryInput {
                id: None,
                title: "WeakReusedB".to_owned(),
                username: "b@example.com".to_owned(),
                password: "short".to_owned(),
                url: None,
                notes: String::new(),
                otpauth_uri: None,
                folder: None,
                favorite: false,
            })
            .unwrap();
        let report = handle.run_watchtower().unwrap();
        assert!(report.scanned_entries >= 4);
        assert!(report.weak_passwords.iter().any(|w| w.title == "WeakReusedA"));
        assert_eq!(report.reused_passwords.len(), 1);
        assert!(
            report
                .missing_two_factor
                .iter()
                .any(|m| m.title == "WeakReusedB")
        );
        assert!(report.flagged_entry_count >= 2);

        // Strong password & passphrase generators
        let pw = generate_strong_password(FfiPasswordGenOptions {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        })
        .unwrap();
        assert_eq!(pw.value.chars().count(), 20);
        assert!(pw.entropy_bits > 100.0);

        let phrase = generate_strong_passphrase(FfiPassphraseOptions {
            word_count: 5,
            separator: "-".to_owned(),
            capitalize: true,
            include_number: true,
        })
        .unwrap();
        assert_eq!(phrase.value.split('-').count(), 6);
        assert!(phrase.entropy_bits > 40.0);

        assert!(matches!(
            generate_strong_password(FfiPasswordGenOptions {
                length: 12,
                uppercase: false,
                lowercase: false,
                digits: false,
                symbols: false,
                exclude_ambiguous: false,
            }),
            Err(FfiError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
