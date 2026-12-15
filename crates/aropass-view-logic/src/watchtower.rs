//! Watchtower security audit: weak passwords, reused passwords, and entries
//! missing two-factor authentication.
//!
//! The audit is entirely local and side-effect free: it never leaves the
//! process, never touches the network, and never mutates the vault.

use std::collections::BTreeMap;

use aropass_core::{VaultEntry, VaultSnapshot};

/// Minimum length a password must reach before length is no longer the finding.
pub const MIN_SECURE_LENGTH: usize = 10;

/// Why an individual password was flagged as weak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WeaknessReason {
    /// Password is empty or shorter than [`MIN_SECURE_LENGTH`].
    TooShort,
    /// Password draws on fewer than two character classes.
    NoCharacterDiversity,
    /// Password is a repetition of a shorter block.
    RepeatedPattern,
}

impl WeaknessReason {
    /// Short human-readable label suitable for a UI badge.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TooShort => "Too short",
            Self::NoCharacterDiversity => "Low character variety",
            Self::RepeatedPattern => "Repeated pattern",
        }
    }
}

/// A weak password finding bound to the owning entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeakPasswordFinding {
    /// Id of the affected vault entry.
    pub entry_id: String,
    /// Entry title for display.
    pub title: String,
    /// All reasons that apply, in a stable order.
    pub reasons: Vec<WeaknessReason>,
}

/// A group of entries sharing the exact same non-empty password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusedPasswordGroup {
    /// Entry ids sharing this password, sorted lexicographically.
    pub entry_ids: Vec<String>,
    /// Titles aligned with `entry_ids`.
    pub titles: Vec<String>,
}

impl ReusedPasswordGroup {
    /// Number of entries in this reuse group.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entry_ids.len()
    }

    /// A group always holds at least two entries, so this is always `false`;
    /// provided to satisfy conventional lint expectations.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_ids.is_empty()
    }
}

/// An entry that stores login credentials but has no TOTP/Steam secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingTwoFactorFinding {
    /// Id of the affected vault entry.
    pub entry_id: String,
    /// Entry title for display.
    pub title: String,
}

/// Aggregated audit result for one vault snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchtowerReport {
    /// Weak passwords, ordered by entry id.
    pub weak_passwords: Vec<WeakPasswordFinding>,
    /// Reuse groups ordered by descending group size then entry id.
    pub reused_passwords: Vec<ReusedPasswordGroup>,
    /// Active credential entries without a second factor, ordered by entry id.
    pub missing_two_factor: Vec<MissingTwoFactorFinding>,
    /// Number of active (non-deleted) entries scanned.
    pub scanned_entries: usize,
}

impl WatchtowerReport {
    /// Number of entries with a weak password.
    #[must_use]
    pub fn weak_count(&self) -> usize {
        self.weak_passwords.len()
    }

    /// Number of entries involved in at least one reuse group.
    #[must_use]
    pub fn reused_entry_count(&self) -> usize {
        self.reused_passwords.iter().map(ReusedPasswordGroup::len).sum()
    }

    /// Number of entries missing a second factor.
    #[must_use]
    pub fn missing_two_factor_count(&self) -> usize {
        self.missing_two_factor.len()
    }

    /// Count of distinct entries flagged by any rule.
    #[must_use]
    pub fn flagged_entry_count(&self) -> usize {
        self.flagged_entry_ids().len()
    }

    /// True when the vault has no findings at all.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.weak_passwords.is_empty()
            && self.reused_passwords.is_empty()
            && self.missing_two_factor.is_empty()
    }

    /// Distinct entry ids flagged by any rule, useful for list badges.
    #[must_use]
    pub fn flagged_entry_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        ids.extend(self.weak_passwords.iter().map(|w| w.entry_id.clone()));
        for group in &self.reused_passwords {
            ids.extend(group.entry_ids.iter().cloned());
        }
        ids.extend(self.missing_two_factor.iter().map(|m| m.entry_id.clone()));
        ids.sort();
        ids.dedup();
        ids
    }

    /// Whether a given entry id is flagged by any rule.
    #[must_use]
    pub fn is_entry_flagged(&self, entry_id: &str) -> bool {
        self.weak_passwords.iter().any(|w| w.entry_id == entry_id)
            || self
                .reused_passwords
                .iter()
                .any(|g| g.entry_ids.iter().any(|id| id == entry_id))
            || self.missing_two_factor.iter().any(|m| m.entry_id == entry_id)
    }
}

fn character_class_count(password: &str) -> usize {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for c in password.chars() {
        if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }
    usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit) + usize::from(has_symbol)
}

/// Detect a password that is a whole-number repetition of a shorter block,
/// e.g. `aaaa`, `abcabcabc`, or `123123123`.
fn is_repeated_pattern(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    let len = chars.len();
    if len < 2 {
        return len == 1;
    }
    for period in 1..=len / 2 {
        if !len.is_multiple_of(period) {
            continue;
        }
        if (0..len).all(|i| chars.get(i) == chars.get(i % period)) {
            return true;
        }
    }
    false
}

/// Evaluate a single password and collect every weakness reason that applies.
#[must_use]
pub fn evaluate_password(password: &str) -> Vec<WeaknessReason> {
    let mut reasons = Vec::new();
    let chars: usize = password.chars().count();
    if chars < MIN_SECURE_LENGTH {
        reasons.push(WeaknessReason::TooShort);
    }
    if character_class_count(password) < 2 {
        reasons.push(WeaknessReason::NoCharacterDiversity);
    }
    if is_repeated_pattern(password) {
        reasons.push(WeaknessReason::RepeatedPattern);
    }
    reasons
}

/// True when the password would be flagged by the audit.
#[must_use]
pub fn is_weak_password(password: &str) -> bool {
    !evaluate_password(password).is_empty()
}

/// Run the full Watchtower audit over a vault snapshot.
///
/// Soft-deleted entries are ignored entirely so tombstones never surface as
/// findings, and empty passwords are reported as weak rather than reused.
#[must_use]
pub fn analyze_watchtower(snapshot: &VaultSnapshot) -> WatchtowerReport {
    let active: Vec<&VaultEntry> = snapshot
        .entries
        .values()
        .filter(|entry| !entry.is_deleted())
        .collect();

    let mut report = WatchtowerReport {
        scanned_entries: active.len(),
        ..WatchtowerReport::default()
    };

    let mut reuse_map: BTreeMap<&str, Vec<&VaultEntry>> = BTreeMap::new();

    for entry in active {
        let reasons = evaluate_password(&entry.password);
        if !reasons.is_empty() {
            report.weak_passwords.push(WeakPasswordFinding {
                entry_id: entry.id.clone(),
                title: entry.title.clone(),
                reasons,
            });
        }

        if !entry.password.is_empty() {
            reuse_map.entry(entry.password.as_str()).or_default().push(entry);
        }

        if entry.otp.is_none() {
            report.missing_two_factor.push(MissingTwoFactorFinding {
                entry_id: entry.id.clone(),
                title: entry.title.clone(),
            });
        }
    }

    report
        .weak_passwords
        .sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    report
        .missing_two_factor
        .sort_by(|a, b| a.entry_id.cmp(&b.entry_id));

    for (_password, entries) in reuse_map {
        if entries.len() < 2 {
            continue;
        }
        let mut pairs: Vec<(String, String)> = entries
            .iter()
            .map(|e| (e.id.clone(), e.title.clone()))
            .collect();
        pairs.sort();
        let entry_ids: Vec<String> = pairs.iter().map(|(id, _)| id.clone()).collect();
        let titles: Vec<String> = pairs.into_iter().map(|(_, title)| title).collect();
        report.reused_passwords.push(ReusedPasswordGroup { entry_ids, titles });
    }

    report.reused_passwords.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.entry_ids.first().cmp(&b.entry_ids.first()))
    });

    report
}

/// Convenience summary tuple used by compact dashboard tiles.
#[must_use]
pub fn watchtower_summary(report: &WatchtowerReport) -> (usize, usize, usize) {
    (
        report.weak_count(),
        report.reused_entry_count(),
        report.missing_two_factor_count(),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};

    fn entry(
        id: &str,
        title: &str,
        password: &str,
        with_otp: bool,
        deleted: bool,
    ) -> VaultEntry {
        VaultEntry {
            id: id.to_owned(),
            title: title.to_owned(),
            username: format!("{id}@example.com"),
            password: password.to_owned(),
            url: None,
            notes: String::new(),
            otp: with_otp.then(|| OtpAccount {
                issuer: title.to_owned(),
                account_name: format!("{id}@example.com"),
                secret: b"12345678901234567890".to_vec(),
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
                kind: OtpKind::Totp { period: 30 },
            }),
            folder: None,
            favorite: false,
            updated_at_ms: 1_700_000_000_000,
            deleted_at_ms: deleted.then_some(1_700_000_100_000),
            attachments: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    fn snapshot(entries: Vec<VaultEntry>) -> VaultSnapshot {
        let mut snap = VaultSnapshot::default();
        for e in entries {
            snap.entries.insert(e.id.clone(), e);
        }
        snap
    }

    #[test]
    fn short_passwords_are_flagged_weak() {
        assert!(evaluate_password("").contains(&WeaknessReason::TooShort));
        assert!(evaluate_password("Ab1!xY9").contains(&WeaknessReason::TooShort));
        assert!(evaluate_password("ab").contains(&WeaknessReason::TooShort));
    }

    #[test]
    fn low_diversity_passwords_are_flagged() {
        let reasons = evaluate_password("aaaaaaaaaaaaaaa");
        assert!(reasons.contains(&WeaknessReason::NoCharacterDiversity));
        assert!(reasons.contains(&WeaknessReason::RepeatedPattern));

        assert!(
            evaluate_password("correcthorsebattery")
                .contains(&WeaknessReason::NoCharacterDiversity)
        );
    }

    #[test]
    fn repeated_blocks_are_flagged() {
        assert!(is_repeated_pattern("abcabcabcabc"));
        assert!(is_repeated_pattern("123123123123"));
        assert!(is_repeated_pattern("xxxxxxxxxx"));
        assert!(!is_repeated_pattern("abcdefghijkl"));
        assert!(!is_repeated_pattern("Tr0ub4dor&3xy"));
    }

    #[test]
    fn strong_passwords_pass_the_audit() {
        assert!(evaluate_password("Tr0ub4dor&3xyZ").is_empty());
        assert!(!is_weak_password("V7!qLm2#Rs9@Bn"));
        assert!(!is_weak_password("correct horse battery staple"));
        assert!(!is_weak_password("correct-horse-Battery-9"));
    }

    #[test]
    fn analyze_detects_weak_reused_and_missing_two_factor() {
        let snap = snapshot(vec![
            entry("id-1", "GitHub", "Tr0ub4dor&3xyZ", true, false),
            entry("id-2", "GitLab", "sharedsecretpass", false, false),
            entry("id-3", "Bitbucket", "sharedsecretpass", false, false),
            entry("id-4", "Old Forum", "abc", false, false),
            entry("id-5", "Deleted", "abc", false, true),
            entry("id-6", "Proton", "Unique!Passw0rd", true, false),
        ]);

        let report = analyze_watchtower(&snap);
        assert_eq!(report.scanned_entries, 5);

        // id-2, id-3 ("shared-secret-pw": 16 chars, two classes -> weak) and id-4 ("abc").
        let weak_ids: Vec<&str> = report
            .weak_passwords
            .iter()
            .map(|w| w.entry_id.as_str())
            .collect();
        assert_eq!(weak_ids, vec!["id-2", "id-3", "id-4"]);

        assert_eq!(report.reused_passwords.len(), 1);
        let group = &report.reused_passwords[0];
        assert_eq!(group.entry_ids, vec!["id-2".to_owned(), "id-3".to_owned()]);
        assert_eq!(group.titles, vec!["GitLab".to_owned(), "Bitbucket".to_owned()]);
        assert_eq!(group.len(), 2);
        assert_eq!(report.reused_entry_count(), 2);

        // id-2, id-3 and id-4 lack OTP; id-1 and id-6 have one.
        assert_eq!(report.missing_two_factor_count(), 3);
        assert_eq!(
            report.missing_two_factor[0].entry_id,
            "id-2".to_owned()
        );

        assert_eq!(report.flagged_entry_count(), 3);
        assert!(report.is_entry_flagged("id-2"));
        assert!(!report.is_entry_flagged("id-1"));
        assert!(!report.is_entry_flagged("id-5"));
        assert!(!report.is_clean());
        assert_eq!(watchtower_summary(&report), (3, 2, 3));
    }

    #[test]
    fn deleted_entries_never_surface() {
        let snap = snapshot(vec![
            entry("gone-1", "Gone One", "short", true, true),
            entry("gone-2", "Gone Two", "short", true, true),
            entry("ok-1", "Fine", "Tr0ub4dor&3xyZ", true, false),
        ]);
        let report = analyze_watchtower(&snap);
        assert_eq!(report.scanned_entries, 1);
        assert!(report.weak_passwords.is_empty());
        assert!(report.reused_passwords.is_empty());
        assert!(report.missing_two_factor.is_empty());
        assert!(report.is_clean());
        assert_eq!(report.flagged_entry_count(), 0);
    }

    #[test]
    fn empty_passwords_are_weak_but_never_reused() {
        let snap = snapshot(vec![
            entry("a", "A", "", false, false),
            entry("b", "B", "", false, false),
        ]);
        let report = analyze_watchtower(&snap);
        assert_eq!(report.weak_passwords.len(), 2);
        assert!(report.reused_passwords.is_empty());
    }

    #[test]
    fn reuse_groups_are_ordered_by_size_then_id() {
        let snap = snapshot(vec![
            entry("a", "A", "Tr0ub4dor&3xyZ", true, false),
            entry("b", "B", "Tr0ub4dor&3xyZ", true, false),
            entry("c", "C", "Tr0ub4dor&3xyZ", true, false),
            entry("d", "D", "Anoth3r#SecretZ", true, false),
            entry("e", "E", "Anoth3r#SecretZ", true, false),
        ]);
        let report = analyze_watchtower(&snap);
        assert!(report.weak_passwords.is_empty());
        assert_eq!(report.reused_passwords.len(), 2);
        assert_eq!(report.reused_passwords[0].entry_ids.len(), 3);
        assert_eq!(report.reused_passwords[1].entry_ids.len(), 2);
        assert_eq!(report.reused_entry_count(), 5);
        assert_eq!(report.missing_two_factor_count(), 0);
    }

    #[test]
    fn clean_vault_reports_nothing() {
        let snap = snapshot(vec![entry("id-1", "One", "Tr0ub4dor&3xyZ", true, false)]);
        let report = analyze_watchtower(&snap);
        assert!(report.is_clean());
        assert_eq!(watchtower_summary(&report), (0, 0, 0));
        assert_eq!(report.scanned_entries, 1);
    }

    #[test]
    fn empty_snapshot_is_clean() {
        let report = analyze_watchtower(&VaultSnapshot::default());
        assert_eq!(report.scanned_entries, 0);
        assert!(report.is_clean());
        assert!(report.flagged_entry_ids().is_empty());
    }
}

