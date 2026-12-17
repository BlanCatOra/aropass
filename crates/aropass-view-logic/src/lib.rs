//! Framework-agnostic view state, search filtering, authenticator
//! presentation models, security auditing, and credential generators shared
//! by Windows GPUI and Android Compose.

use aropass_core::{VaultEntry, VaultSnapshot};

pub mod generator;
pub mod watchtower;

pub use generator::{
    MAX_PASSWORD_LEN, MAX_WORD_COUNT, PASSPHRASE_WORDLIST, PassphraseOptions, PasswordGenOptions,
    GeneratorError, generate_passphrase, generate_password, passphrase_entropy_bits,
    password_entropy_bits,
};
pub use watchtower::{
    MIN_SECURE_LENGTH, MissingTwoFactorFinding, ReusedPasswordGroup, WatchtowerReport,
    WeakPasswordFinding, WeaknessReason, analyze_watchtower, evaluate_password, is_weak_password,
    watchtower_summary,
};

/// Summary card for the standalone Authenticator tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorCard {
    pub entry_id: String,
    pub issuer: String,
    pub account_name: String,
    pub current_code: String,
    pub previous_code: Option<String>,
    pub next_code: Option<String>,
    pub remaining_seconds: Option<u64>,
}

/// Filter active (non-deleted) vault entries by case-insensitive substring query
/// across title, username, URL, folder, and OTP issuer.
#[must_use]
pub fn filter_active_entries<'a>(snapshot: &'a VaultSnapshot, query: &str) -> Vec<&'a VaultEntry> {
    let q = query.trim().to_ascii_lowercase();
    let mut items: Vec<&VaultEntry> = snapshot
        .entries
        .values()
        .filter(|e| !e.is_deleted())
        .filter(|e| {
            if q.is_empty() {
                return true;
            }
            e.title.to_ascii_lowercase().contains(&q)
                || e.username.to_ascii_lowercase().contains(&q)
                || e.url
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains(&q))
                || e.folder
                    .as_deref()
                    .is_some_and(|f| f.to_ascii_lowercase().contains(&q))
                || e.otp
                    .as_ref()
                    .is_some_and(|o| o.issuer.to_ascii_lowercase().contains(&q))
        })
        .collect();

    items.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.title.to_ascii_lowercase().cmp(&b.title.to_ascii_lowercase()))
    });
    items
}

/// Build live Authenticator view cards for every active entry that carries an OTP secret.
#[must_use]
pub fn build_authenticator_cards(
    snapshot: &VaultSnapshot,
    unix_timestamp: u64,
    query: &str,
) -> Vec<AuthenticatorCard> {
    filter_active_entries(snapshot, query)
        .into_iter()
        .filter_map(|entry| {
            let otp = entry.otp.as_ref()?;
            let current_code = otp.generate_at(unix_timestamp).ok()?;
            let previous_code = otp.previous_code_at(unix_timestamp).ok().flatten();
            let next_code = otp.next_code_at(unix_timestamp).ok().flatten();
            let remaining_seconds = otp.remaining_seconds(unix_timestamp);
            Some(AuthenticatorCard {
                entry_id: entry.id.clone(),
                issuer: if otp.issuer.is_empty() {
                    entry.title.clone()
                } else {
                    otp.issuer.clone()
                },
                account_name: if otp.account_name.is_empty() {
                    entry.username.clone()
                } else {
                    otp.account_name.clone()
                },
                current_code,
                previous_code,
                next_code,
                remaining_seconds,
            })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};

    #[test]
    fn builds_authenticator_cards_and_excludes_deleted() {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "1".into(),
            VaultEntry {
                id: "1".into(),
                title: "GitHub".into(),
                username: "octocat".into(),
                password: "pw".into(),
                url: Some("https://github.com".into()),
                notes: String::new(),
                otp: Some(OtpAccount {
                    issuer: "GitHub".into(),
                    account_name: "octocat".into(),
                    secret: b"12345678901234567890".to_vec(),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                    kind: OtpKind::Totp { period: 30 },
                }),
                folder: None,
                favorite: true,
                updated_at_ms: 100,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap.entries.insert(
            "2".into(),
            VaultEntry {
                id: "2".into(),
                title: "Deleted".into(),
                username: "old".into(),
                password: "pw".into(),
                url: None,
                notes: String::new(),
                otp: Some(OtpAccount {
                    issuer: "Old".into(),
                    account_name: "old".into(),
                    secret: b"12345678901234567890".to_vec(),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: 6,
                    kind: OtpKind::Totp { period: 30 },
                }),
                folder: None,
                favorite: false,
                updated_at_ms: 100,
                deleted_at_ms: Some(200),
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );

        let cards = build_authenticator_cards(&snap, 59, "git");
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].current_code, "287082");
        assert_eq!(cards[0].remaining_seconds, Some(1));
        assert_eq!(cards[0].previous_code.as_deref(), Some("755224"));
        assert_eq!(cards[0].next_code.as_deref(), Some("359152"));
        // Dot-clock rollover keeps the same bracket around the new code.
        let next_window = build_authenticator_cards(&snap, 60, "git");
        assert_eq!(next_window[0].previous_code.as_deref(), Some("287082"));
        assert_eq!(next_window[0].current_code, "359152");
    }
}
