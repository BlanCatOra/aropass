//! Core domain models, privacy-by-default cloud identity policy,
//! portability codecs, and item-level LWW + tombstone conflict merging for Aropass.

pub mod import_export;

use std::collections::BTreeMap;

use aropass_otp::OtpAccount;
pub use import_export::{
    ImportExportError, export_bitwarden_json, import_bitwarden_json, import_browser_csv,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Active vault synchronization backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SyncBackend {
    /// Local encrypted storage only (zero network activity).
    #[default]
    OfflineOnly,
    /// User-managed WebDAV E2EE synchronization.
    WebDav,
    /// Bitwarden or self-hosted Vaultwarden protocol.
    Bitwarden,
    /// Optional Aropass Cloud Sync (opt-in only).
    AropassCloud,
}

/// Cloud identity and device binding state.
///
/// Privacy invariant: defaults to [`CloudIdentityState::Disabled`], ensuring no
/// UUID or hardware digest is generated unless the user explicitly opts into
/// Aropass Cloud Sync.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CloudIdentityState {
    #[default]
    Disabled,
    Enabled {
        account_uuid: String,
        opt_in_device_digest_hex: String,
    },
}

impl CloudIdentityState {
    /// Returns `true` only when cloud identity binding is explicitly active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }
}

/// Vault item storing login credentials and/or an OTP authenticator entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    #[zeroize(skip)]
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: String,
    pub otp: Option<OtpAccount>,
    #[zeroize(skip)]
    pub folder: Option<String>,
    #[zeroize(skip)]
    pub favorite: bool,
    #[zeroize(skip)]
    pub updated_at_ms: u64,
    #[zeroize(skip)]
    pub deleted_at_ms: Option<u64>,
}

impl VaultEntry {
    /// Effective modification timestamp considering both edits and tombstones.
    #[must_use]
    pub fn effective_timestamp_ms(&self) -> u64 {
        self.deleted_at_ms
            .map_or(self.updated_at_ms, |del| del.max(self.updated_at_ms))
    }

    /// Returns `true` if the entry represents a soft-delete tombstone.
    #[must_use]
    pub const fn is_deleted(&self) -> bool {
        self.deleted_at_ms.is_some()
    }
}

/// Serializable vault snapshot used for encrypted local storage and WebDAV sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSnapshot {
    pub schema_version: u32,
    pub entries: BTreeMap<String, VaultEntry>,
}

impl Default for VaultSnapshot {
    fn default() -> Self {
        Self {
            schema_version: 1,
            entries: BTreeMap::new(),
        }
    }
}

/// Deterministically merge two vault snapshots per item using Last-Write-Wins
/// with tombstone preservation so concurrent multi-device edits never clobber
/// unrelated items.
#[must_use]
pub fn merge_snapshots(local: &VaultSnapshot, remote: &VaultSnapshot) -> VaultSnapshot {
    let mut merged = BTreeMap::new();

    for (id, entry) in &local.entries {
        merged.insert(id.clone(), entry.clone());
    }

    for (id, r_entry) in &remote.entries {
        match merged.get(id) {
            None => {
                merged.insert(id.clone(), r_entry.clone());
            }
            Some(l_entry) => {
                let l_ts = l_entry.effective_timestamp_ms();
                let r_ts = r_entry.effective_timestamp_ms();
                if r_ts > l_ts || (r_ts == l_ts && r_entry.is_deleted() && !l_entry.is_deleted()) {
                    merged.insert(id.clone(), r_entry.clone());
                }
            }
        }
    }

    VaultSnapshot {
        schema_version: local.schema_version.max(remote.schema_version),
        entries: merged,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_entry(id: &str, title: &str, updated_at_ms: u64, deleted_at_ms: Option<u64>) -> VaultEntry {
        VaultEntry {
            id: id.to_owned(),
            title: title.to_owned(),
            username: "user".to_owned(),
            password: "pw".to_owned(),
            url: None,
            notes: String::new(),
            otp: None,
            folder: None,
            favorite: false,
            updated_at_ms,
            deleted_at_ms,
        }
    }

    #[test]
    fn cloud_identity_defaults_disabled() {
        let state = CloudIdentityState::default();
        assert!(!state.is_enabled());
        assert_eq!(SyncBackend::default(), SyncBackend::OfflineOnly);
    }

    #[test]
    fn lww_merge_preserves_independent_items_and_resolves_conflicts() {
        let mut local = VaultSnapshot::default();
        local.entries.insert("a".into(), sample_entry("a", "GitHub v1", 100, None));
        local.entries.insert("b".into(), sample_entry("b", "Local Only", 200, None));
        local.entries.insert("c".into(), sample_entry("c", "Old Entry", 150, None));

        let mut remote = VaultSnapshot::default();
        remote.entries.insert("a".into(), sample_entry("a", "GitHub v2", 300, None));
        remote.entries.insert("c".into(), sample_entry("c", "Old Entry", 150, Some(350)));
        remote.entries.insert("d".into(), sample_entry("d", "Remote Only", 250, None));

        let merged = merge_snapshots(&local, &remote);
        assert_eq!(merged.entries.len(), 4);
        assert_eq!(merged.entries["a"].title, "GitHub v2");
        assert_eq!(merged.entries["b"].title, "Local Only");
        assert!(merged.entries["c"].is_deleted());
        assert_eq!(merged.entries["d"].title, "Remote Only");
    }
}
