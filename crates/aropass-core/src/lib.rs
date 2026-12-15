//! Core domain models, privacy-by-default cloud identity policy,
//! portability codecs, and item-level LWW + tombstone conflict merging for Aropass.

pub mod import_export;

use std::collections::{BTreeMap, BTreeSet};

use aropass_otp::OtpAccount;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
pub use import_export::{
    ImportExportError, export_bitwarden_json, export_keepass_xml, import_1password_1pux,
    import_1password_csv, import_bitwarden_json, import_browser_csv, import_keepass_kdbx,
    import_keepass_xml,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Hard upper bound for a single vault attachment payload (10 MiB).
///
/// Enforced on creation, on decode, and on every import codec so that a
/// malicious archive/XML file can never inflate process memory unboundedly.
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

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

/// A single file attachment stored inside an encrypted vault entry.
///
/// The payload is held as standard (padded) Base64 so that the item stays
/// JSON/UniFFI-serializable and never leaks raw plaintext into an unencrypted
/// portability export by accident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultAttachment {
    #[zeroize(skip)]
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    #[zeroize(skip)]
    pub size_bytes: u64,
    pub data_base64: String,
    #[zeroize(skip)]
    pub updated_at_ms: u64,
}

impl VaultAttachment {
    /// Builds an attachment from raw bytes, enforcing [`MAX_ATTACHMENT_BYTES`].
    pub fn from_bytes(
        id: String,
        filename: String,
        mime_type: String,
        bytes: &[u8],
        updated_at_ms: u64,
    ) -> Result<Self, ImportExportError> {
        if filename.trim().is_empty() {
            return Err(ImportExportError::InvalidData(
                "attachment filename must not be empty".to_owned(),
            ));
        }
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(ImportExportError::AttachmentTooLarge {
                size: bytes.len(),
                max: MAX_ATTACHMENT_BYTES,
            });
        }
        Ok(Self {
            id,
            filename,
            mime_type,
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            data_base64: BASE64_STANDARD.encode(bytes),
            updated_at_ms,
        })
    }

    /// Builds an attachment from an already Base64-encoded payload, enforcing
    /// [`MAX_ATTACHMENT_BYTES`] on the decoded size.
    pub fn from_base64(
        id: String,
        filename: String,
        mime_type: String,
        data_base64: String,
        updated_at_ms: u64,
    ) -> Result<Self, ImportExportError> {
        let raw = BASE64_STANDARD
            .decode(data_base64.trim())
            .map_err(|e| ImportExportError::InvalidData(format!("invalid base64 attachment: {e}")))?;
        Self::from_bytes(id, filename, mime_type, &raw, updated_at_ms)
    }

    /// Decodes the Base64 payload back into raw bytes.
    pub fn decode_bytes(&self) -> Result<Vec<u8>, ImportExportError> {
        let raw = BASE64_STANDARD
            .decode(self.data_base64.trim())
            .map_err(|e| {
                ImportExportError::InvalidData(format!("invalid base64 attachment payload: {e}"))
            })?;
        if raw.len() > MAX_ATTACHMENT_BYTES {
            return Err(ImportExportError::AttachmentTooLarge {
                size: raw.len(),
                max: MAX_ATTACHMENT_BYTES,
            });
        }
        Ok(raw)
    }
}

/// A stored WebAuthn / FIDO2 passkey credential bound to a relying party.
///
/// Only the public metadata is exposed to UI layers; the private key material
/// stays inside the encrypted snapshot and is zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasskeyCredential {
    #[zeroize(skip)]
    pub id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64: String,
    pub user_name: String,
    pub credential_id_b64: String,
    pub private_key_pkcs8_b64: String,
    #[zeroize(skip)]
    pub sign_count: u32,
    #[zeroize(skip)]
    pub created_at_ms: u64,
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
    /// File attachments. `#[serde(default)]` keeps v0.8 JSON files loadable.
    #[serde(default)]
    pub attachments: Vec<VaultAttachment>,
    /// Stored passkeys. `#[serde(default)]` keeps v0.8 JSON files loadable.
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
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

impl VaultSnapshot {
    /// Sorted, deduplicated list of non-empty trimmed folder names across all
    /// non-deleted entries.
    #[must_use]
    pub fn list_folders(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for entry in self.entries.values() {
            if entry.is_deleted() {
                continue;
            }
            if let Some(folder) = entry.folder.as_deref() {
                let trimmed = folder.trim();
                if !trimmed.is_empty() {
                    names.insert(trimmed.to_owned());
                }
            }
        }
        names.into_iter().collect()
    }

    /// Renames a folder across every non-deleted entry matching `old_name`.
    ///
    /// An empty/whitespace `new_name` clears the folder (unfiled). Returns the
    /// number of entries that were updated.
    pub fn rename_folder(&mut self, old_name: &str, new_name: &str, now_ms: u64) -> usize {
        let old_trimmed = old_name.trim();
        if old_trimmed.is_empty() {
            return 0;
        }
        let replacement = {
            let trimmed = new_name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };

        let mut updated = 0_usize;
        for entry in self.entries.values_mut() {
            if entry.is_deleted() {
                continue;
            }
            let matches = entry
                .folder
                .as_deref()
                .map(str::trim)
                .is_some_and(|current| current == old_trimmed);
            if matches {
                entry.folder = replacement.clone();
                entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
                updated += 1;
            }
        }
        updated
    }

    /// Moves every non-deleted entry out of `folder_name` (back to unfiled).
    ///
    /// Returns the number of entries that were updated. Deleted tombstones are
    /// never touched so cross-device merges keep their conflict metadata.
    pub fn delete_folder(&mut self, folder_name: &str, now_ms: u64) -> usize {
        let target = folder_name.trim();
        if target.is_empty() {
            return 0;
        }
        let mut updated = 0_usize;
        for entry in self.entries.values_mut() {
            if entry.is_deleted() {
                continue;
            }
            let matches = entry
                .folder
                .as_deref()
                .map(str::trim)
                .is_some_and(|current| current == target);
            if matches {
                entry.folder = None;
                entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
                updated += 1;
            }
        }
        updated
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

    fn sample_entry(
        id: &str,
        title: &str,
        updated_at_ms: u64,
        deleted_at_ms: Option<u64>,
    ) -> VaultEntry {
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
            attachments: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    fn foldered_entry(
        id: &str,
        folder: Option<&str>,
        updated_at_ms: u64,
        deleted_at_ms: Option<u64>,
    ) -> VaultEntry {
        let mut entry = sample_entry(id, id, updated_at_ms, deleted_at_ms);
        entry.folder = folder.map(ToOwned::to_owned);
        entry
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
        local
            .entries
            .insert("a".into(), sample_entry("a", "GitHub v1", 100, None));
        local
            .entries
            .insert("b".into(), sample_entry("b", "Local Only", 200, None));
        local
            .entries
            .insert("c".into(), sample_entry("c", "Old Entry", 150, None));

        let mut remote = VaultSnapshot::default();
        remote
            .entries
            .insert("a".into(), sample_entry("a", "GitHub v2", 300, None));
        remote
            .entries
            .insert("c".into(), sample_entry("c", "Old Entry", 150, Some(350)));
        remote
            .entries
            .insert("d".into(), sample_entry("d", "Remote Only", 250, None));

        let merged = merge_snapshots(&local, &remote);
        assert_eq!(merged.entries.len(), 4);
        assert_eq!(merged.entries["a"].title, "GitHub v2");
        assert_eq!(merged.entries["b"].title, "Local Only");
        assert!(merged.entries["c"].is_deleted());
        assert_eq!(merged.entries["d"].title, "Remote Only");
    }

    #[test]
    fn legacy_v08_json_without_attachments_or_passkeys_deserializes() {
        let legacy = r#"{
            "id": "legacy-1",
            "title": "Legacy",
            "username": "old",
            "password": "pw",
            "url": null,
            "notes": "",
            "otp": null,
            "folder": "Old Folder",
            "favorite": false,
            "updated_at_ms": 42,
            "deleted_at_ms": null
        }"#;
        let entry: VaultEntry = serde_json::from_str(legacy).unwrap();
        assert!(entry.attachments.is_empty());
        assert!(entry.passkeys.is_empty());
        assert_eq!(entry.id, "legacy-1");
        assert_eq!(entry.folder.as_deref(), Some("Old Folder"));

        // And the whole snapshot document form used by v0.8 storage envelopes.
        let legacy_snapshot = r#"{
            "schema_version": 1,
            "entries": {
                "legacy-1": {
                    "id": "legacy-1",
                    "title": "Legacy",
                    "username": "old",
                    "password": "pw",
                    "url": "https://example.org",
                    "notes": "n",
                    "otp": null,
                    "folder": null,
                    "favorite": true,
                    "updated_at_ms": 7,
                    "deleted_at_ms": null
                }
            }
        }"#;
        let snapshot: VaultSnapshot = serde_json::from_str(legacy_snapshot).unwrap();
        let restored = snapshot.entries.get("legacy-1").unwrap();
        assert!(restored.attachments.is_empty());
        assert!(restored.passkeys.is_empty());

        // Round-trip of the extended shape keeps the new vectors intact.
        let mut extended = restored.clone();
        extended.attachments.push(
            VaultAttachment::from_bytes(
                "att-1".to_owned(),
                "notes.txt".to_owned(),
                "text/plain".to_owned(),
                b"hello",
                9,
            )
            .unwrap(),
        );
        extended.passkeys.push(PasskeyCredential {
            id: "pk-1".to_owned(),
            rp_id: "github.com".to_owned(),
            rp_name: "GitHub".to_owned(),
            user_handle_b64: "dXNlcg==".to_owned(),
            user_name: "octocat".to_owned(),
            credential_id_b64: "Y3JlZA==".to_owned(),
            private_key_pkcs8_b64: "a2V5".to_owned(),
            sign_count: 3,
            created_at_ms: 11,
        });
        let json = serde_json::to_string(&extended).unwrap();
        let again: VaultEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(again, extended);
        assert_eq!(again.attachments[0].decode_bytes().unwrap(), b"hello");
    }

    #[test]
    fn attachment_guards_enforce_size_and_filename() {
        assert!(matches!(
            VaultAttachment::from_bytes(
                "a".to_owned(),
                "   ".to_owned(),
                "text/plain".to_owned(),
                b"x",
                0
            ),
            Err(ImportExportError::InvalidData(_))
        ));

        let oversized = vec![0_u8; MAX_ATTACHMENT_BYTES + 1];
        assert!(matches!(
            VaultAttachment::from_bytes(
                "a".to_owned(),
                "big.bin".to_owned(),
                "application/octet-stream".to_owned(),
                &oversized,
                0
            ),
            Err(ImportExportError::AttachmentTooLarge { .. })
        ));

        let ok = VaultAttachment::from_bytes(
            "a".to_owned(),
            "small.bin".to_owned(),
            "application/octet-stream".to_owned(),
            &[1, 2, 3, 4],
            5,
        )
        .unwrap();
        assert_eq!(ok.size_bytes, 4);
        assert_eq!(ok.decode_bytes().unwrap(), vec![1, 2, 3, 4]);

        let mut broken = ok.clone();
        broken.data_base64 = "!!!!not base64!!!!".to_owned();
        assert!(matches!(
            broken.decode_bytes(),
            Err(ImportExportError::InvalidData(_))
        ));
    }

    #[test]
    fn list_rename_and_delete_folders_ignore_tombstones() {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "1".to_owned(),
            foldered_entry("1", Some("  Work  "), 100, None),
        );
        snap.entries
            .insert("2".to_owned(), foldered_entry("2", Some("Work"), 100, None));
        snap.entries
            .insert("3".to_owned(), foldered_entry("3", Some(""), 100, None));
        snap.entries
            .insert("4".to_owned(), foldered_entry("4", None, 100, None));
        snap.entries
            .insert("5".to_owned(), foldered_entry("5", Some("Personal"), 100, None));
        snap.entries.insert(
            "6".to_owned(),
            foldered_entry("6", Some("Work"), 100, Some(500)),
        );

        assert_eq!(
            snap.list_folders(),
            vec!["Personal".to_owned(), "Work".to_owned()]
        );

        // Renaming touches only the two live "Work" entries, not the tombstone.
        let renamed = snap.rename_folder(" Work ", "  Office  ", 900);
        assert_eq!(renamed, 2);
        assert_eq!(snap.entries["1"].folder.as_deref(), Some("Office"));
        assert_eq!(snap.entries["2"].folder.as_deref(), Some("Office"));
        assert_eq!(snap.entries["1"].updated_at_ms, 900);
        assert_eq!(snap.entries["6"].folder.as_deref(), Some("Work"));
        assert_eq!(snap.entries["6"].updated_at_ms, 100);
        assert_eq!(
            snap.list_folders(),
            vec!["Office".to_owned(), "Personal".to_owned()]
        );

        // Renaming to blank moves the entries back to unfiled.
        assert_eq!(snap.rename_folder("Office", "   ", 1_000), 2);
        assert!(snap.entries["1"].folder.is_none());
        assert!(snap.entries["2"].folder.is_none());
        assert_eq!(snap.list_folders(), vec!["Personal".to_owned()]);

        // Deleting an unknown/blank folder is a clean no-op.
        assert_eq!(snap.delete_folder("Nope", 1_100), 0);
        assert_eq!(snap.delete_folder("   ", 1_100), 0);

        assert_eq!(snap.delete_folder("Personal", 1_200), 1);
        assert!(snap.entries["5"].folder.is_none());
        assert_eq!(snap.entries["5"].updated_at_ms, 1_200);
        assert!(snap.list_folders().is_empty());

        // Tombstone metadata is never resurrected or mutated by folder ops.
        assert_eq!(snap.entries["6"].updated_at_ms, 100);
        assert_eq!(snap.entries["6"].deleted_at_ms, Some(500));
    }
}
