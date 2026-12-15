//! Standardized unencrypted vault portability: Bitwarden/Vaultwarden JSON
//! import & zero-lock-in export, RFC 4180 Chrome/Edge/Brave/Firefox CSV import,
//! KeePass `KeePass XML` / KDBX 3.1 / KDBX 4.x and 1Password 1PUX / CSV codecs.
//!
//! Every codec is pure safe Rust, fully offline, allocation-bounded, and must
//! never panic on adversarial input (see `tests/adversarial_import.rs`).

use std::collections::{BTreeMap, BTreeSet};

use aropass_otp::{
    OtpAccount, OtpAlgorithm, OtpKind, decode_base32_secret, parse_otpauth_uri, to_otpauth_uri,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url_host_fallback::extract_host_or_url;

use crate::{VaultEntry, VaultSnapshot};

pub mod kdbx;
pub mod keepass_xml;
pub mod onepassword;
mod zip_reader;

pub use kdbx::import_keepass_kdbx;
pub use keepass_xml::{export_keepass_xml, import_keepass_xml};
pub use onepassword::{import_1password_1pux, import_1password_csv};

/// Errors returned during vault JSON, CSV, XML, KDBX or 1PUX import/export.
#[derive(Debug, Error)]
pub enum ImportExportError {
    /// Invalid or encrypted JSON export payload.
    #[error("invalid Bitwarden JSON export: {0}")]
    InvalidJson(String),
    /// Invalid RFC 4180 CSV or missing required columns.
    #[error("invalid CSV line {line}: {reason}")]
    InvalidCsv { line: usize, reason: String },
    /// Invalid TOTP secret or URI within an imported item.
    #[error("invalid OTP configuration: {0}")]
    InvalidOtp(String),
    /// Malformed, unclosed or unsupported KeePass XML document.
    #[error("invalid KeePass XML: {0}")]
    InvalidXml(String),
    /// Malformed, corrupt, wrong-password or unsupported KDBX database.
    #[error("invalid KDBX database: {0}")]
    InvalidKdbx(String),
    /// Malformed or unsupported ZIP archive (e.g. a broken `.1pux`).
    #[error("invalid archive: {0}")]
    InvalidArchive(String),
    /// Attachment larger than `crate::MAX_ATTACHMENT_BYTES`.
    #[error("attachment of {size} bytes exceeds the {max}-byte limit")]
    AttachmentTooLarge { size: usize, max: usize },
    /// Structurally valid but unusable data (bad Base64, empty required field).
    #[error("invalid data: {0}")]
    InvalidData(String),
}

mod url_host_fallback {
    pub fn extract_host_or_url(raw: &str) -> String {
        let trimmed = raw.trim();
        let no_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        no_scheme
            .split('/')
            .next()
            .unwrap_or(trimmed)
            .trim_start_matches("www.")
            .to_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BwFolder {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BwUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BwLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BwSecureNote {
    #[serde(rename = "type")]
    note_type: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    secure_note: Option<BwSecureNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwExportDoc {
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

fn decode_bw_totp(
    totp: Option<&str>,
    title: &str,
    username: &str,
) -> Result<Option<OtpAccount>, ImportExportError> {
    let Some(raw) = totp.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed =
            parse_otpauth_uri(raw).map_err(|e| ImportExportError::InvalidOtp(e.to_string()))?;
        return Ok(Some(parsed));
    }
    let secret =
        decode_base32_secret(raw).map_err(|e| ImportExportError::InvalidOtp(e.to_string()))?;
    Ok(Some(OtpAccount {
        issuer: title.to_owned(),
        account_name: username.to_owned(),
        secret,
        algorithm: OtpAlgorithm::Sha1,
        digits: 6,
        kind: OtpKind::Totp { period: 30 },
    }))
}

/// Imports entries from an unencrypted Bitwarden / Vaultwarden JSON export.
pub fn import_bitwarden_json(
    json_text: &str,
    now_ms: u64,
) -> Result<Vec<VaultEntry>, ImportExportError> {
    let doc: BwExportDoc = serde_json::from_str(json_text.trim())
        .map_err(|e| ImportExportError::InvalidJson(e.to_string()))?;
    if doc.encrypted == Some(true) {
        return Err(ImportExportError::InvalidJson(
            "encrypted Bitwarden JSON exports are not unlocked".to_owned(),
        ));
    }

    let folder_names: BTreeMap<String, String> = doc
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut entries = Vec::new();
    for (idx, item) in doc.items.into_iter().enumerate() {
        if item.item_type != 1 && item.item_type != 2 {
            continue;
        }
        let id = item
            .id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("bw-import-{idx}-{now_ms}"));
        let title = item.name.unwrap_or_default();
        let notes = item.notes.unwrap_or_default();
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_names.get(fid).cloned());

        let (username, password, url, otp) = if let Some(login) = item.login {
            let username = login.username.unwrap_or_default();
            let password = login.password.unwrap_or_default();
            let url = login
                .uris
                .into_iter()
                .find_map(|u| u.uri)
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty());
            let otp = decode_bw_totp(login.totp.as_deref(), &title, &username)?;
            (username, password, url, otp)
        } else {
            (String::new(), String::new(), None, None)
        };

        entries.push(VaultEntry {
            id,
            title,
            username,
            password,
            url,
            notes,
            otp,
            folder,
            favorite: item.favorite,
            updated_at_ms: now_ms,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        });
    }

    Ok(entries)
}

/// Exports active (non-deleted) vault entries into standard Bitwarden JSON format.
///
/// Zero vendor lock-in: preserves folders, logins, secure notes, and 2FA `otpauth://` URIs.
pub fn export_bitwarden_json(snapshot: &VaultSnapshot) -> Result<String, ImportExportError> {
    let mut folder_set = BTreeSet::new();
    let active_entries: Vec<&VaultEntry> = snapshot
        .entries
        .values()
        .filter(|e| !e.is_deleted())
        .collect();

    for entry in &active_entries {
        if let Some(ref f) = entry.folder
            && !f.trim().is_empty()
        {
            folder_set.insert(f.trim().to_owned());
        }
    }

    let mut folders = Vec::with_capacity(folder_set.len());
    let mut folder_ids = BTreeMap::new();
    for (idx, name) in folder_set.into_iter().enumerate() {
        let fid = format!("folder-{}", idx + 1);
        folder_ids.insert(name.clone(), fid.clone());
        folders.push(BwFolder { id: fid, name });
    }

    let mut items = Vec::with_capacity(active_entries.len());
    for entry in active_entries {
        let folder_id = entry
            .folder
            .as_deref()
            .and_then(|name| folder_ids.get(name.trim()).cloned());

        let is_note = entry.username.is_empty()
            && entry.password.is_empty()
            && entry.url.is_none()
            && entry.otp.is_none();

        if is_note {
            items.push(BwItem {
                id: Some(entry.id.clone()),
                item_type: 2,
                name: Some(entry.title.clone()),
                notes: if entry.notes.is_empty() {
                    None
                } else {
                    Some(entry.notes.clone())
                },
                folder_id,
                favorite: entry.favorite,
                login: None,
                secure_note: Some(BwSecureNote { note_type: 0 }),
            });
        } else {
            let totp = match &entry.otp {
                Some(otp) => Some(
                    to_otpauth_uri(otp).map_err(|e| ImportExportError::InvalidOtp(e.to_string()))?,
                ),
                None => None,
            };
            let uris = entry
                .url
                .as_deref()
                .filter(|u| !u.trim().is_empty())
                .map(|u| {
                    vec![BwUri {
                        uri: Some(u.to_owned()),
                    }]
                })
                .unwrap_or_default();

            items.push(BwItem {
                id: Some(entry.id.clone()),
                item_type: 1,
                name: Some(entry.title.clone()),
                notes: if entry.notes.is_empty() {
                    None
                } else {
                    Some(entry.notes.clone())
                },
                folder_id,
                favorite: entry.favorite,
                login: Some(BwLogin {
                    username: if entry.username.is_empty() {
                        None
                    } else {
                        Some(entry.username.clone())
                    },
                    password: if entry.password.is_empty() {
                        None
                    } else {
                        Some(entry.password.clone())
                    },
                    totp,
                    uris,
                }),
                secure_note: None,
            });
        }
    }

    let doc = BwExportDoc {
        encrypted: Some(false),
        folders,
        items,
    };
    serde_json::to_string_pretty(&doc).map_err(|e| ImportExportError::InvalidJson(e.to_string()))
}

/// Parses RFC 4180 CSV supporting quoted embedded commas, newlines, and `""` escapes.
fn parse_rfc4180_rows(input: &str) -> Result<Vec<(usize, Vec<String>)>, ImportExportError> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut row_start_line = 1_usize;
    let mut cur_line = 1_usize;

    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        field.push('"');
                        let _ = chars.next();
                    } else {
                        in_quotes = false;
                    }
                }
                '\n' => {
                    cur_line += 1;
                    field.push('\n');
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                        cur_line += 1;
                        field.push('\n');
                    } else {
                        field.push('\r');
                    }
                }
                other => field.push(other),
            }
            continue;
        }

        match ch {
            '"' if !field_started && field.is_empty() => {
                in_quotes = true;
                field_started = true;
            }
            ',' => {
                current_row.push(core::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                current_row.push(core::mem::take(&mut field));
                if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
                    rows.push((row_start_line, core::mem::take(&mut current_row)));
                } else {
                    current_row.clear();
                }
                cur_line += 1;
                row_start_line = cur_line;
                field_started = false;
            }
            '\n' => {
                current_row.push(core::mem::take(&mut field));
                if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
                    rows.push((row_start_line, core::mem::take(&mut current_row)));
                } else {
                    current_row.clear();
                }
                cur_line += 1;
                row_start_line = cur_line;
                field_started = false;
            }
            other => {
                field.push(other);
                field_started = true;
            }
        }
    }

    if in_quotes {
        return Err(ImportExportError::InvalidCsv {
            line: row_start_line,
            reason: "unterminated quoted CSV field".to_owned(),
        });
    }

    if field_started || !current_row.is_empty() {
        current_row.push(field);
        if !(current_row.len() == 1 && current_row[0].trim().is_empty()) {
            rows.push((row_start_line, current_row));
        }
    }

    Ok(rows)
}

/// Imports browser password CSV exports (Chrome, Edge, Brave, Firefox).
pub fn import_browser_csv(
    csv_text: &str,
    now_ms: u64,
) -> Result<Vec<VaultEntry>, ImportExportError> {
    let rows = parse_rfc4180_rows(csv_text)?;
    let mut iter = rows.into_iter();
    let Some((header_line, raw_headers)) = iter.next() else {
        return Ok(Vec::new());
    };

    let headers: Vec<String> = raw_headers
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let name_idx = headers.iter().position(|h| h == "name" || h == "title");
    let url_idx = headers
        .iter()
        .position(|h| h == "url" || h == "origin_url" || h == "origin" || h == "hostname");
    let user_idx = headers
        .iter()
        .position(|h| h == "username" || h == "user" || h == "email");
    let pass_idx = headers.iter().position(|h| h == "password" || h == "pass");
    let note_idx = headers
        .iter()
        .position(|h| h == "note" || h == "notes" || h == "extra");

    if pass_idx.is_none() || (url_idx.is_none() && user_idx.is_none()) {
        return Err(ImportExportError::InvalidCsv {
            line: header_line,
            reason: "expected browser CSV columns such as url, username, password".to_owned(),
        });
    }

    let get_col = |cols: &[String], idx: Option<usize>| -> String {
        idx.and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };

    let mut entries = Vec::new();
    for (idx, (_line_no, cols)) in iter.enumerate() {
        let raw_name = get_col(&cols, name_idx);
        let url_val = get_col(&cols, url_idx);
        let username = get_col(&cols, user_idx);
        let password = get_col(&cols, pass_idx);
        let notes = get_col(&cols, note_idx);

        if raw_name.is_empty() && url_val.is_empty() && username.is_empty() && password.is_empty() {
            continue;
        }

        let title = if !raw_name.is_empty() {
            raw_name
        } else if !url_val.is_empty() {
            extract_host_or_url(&url_val)
        } else {
            username.clone()
        };

        entries.push(VaultEntry {
            id: format!("csv-import-{idx}-{now_ms}"),
            title,
            username,
            password,
            url: if url_val.is_empty() {
                None
            } else {
                Some(url_val)
            },
            notes,
            otp: None,
            folder: Some("Browser Import".to_owned()),
            favorite: false,
            updated_at_ms: now_ms,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        });
    }

    Ok(entries)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn imports_chrome_edge_csv_with_quotes_commas_and_multiline_notes() {
        let csv = "\u{FEFF}name,url,username,password,note\r\n\"GitHub, Inc.\",https://github.com,octocat,\"p@ss\"\"word,1\",\"line 1\nline 2\"\r\n,https://portal.example.com/login,alice,pw2,\r\n";
        let entries = import_browser_csv(csv, 123_456).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].title, "GitHub, Inc.");
        assert_eq!(entries[0].password, "p@ss\"word,1");
        assert_eq!(entries[0].notes, "line 1\nline 2");
        assert_eq!(entries[1].title, "portal.example.com");
        assert_eq!(entries[1].username, "alice");
    }

    #[test]
    fn imports_and_roundtrips_bitwarden_json_excluding_deleted() {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "active-login".to_owned(),
            VaultEntry {
                id: "active-login".to_owned(),
                title: "Proton".to_owned(),
                username: "alice@pm.me".to_owned(),
                password: "Strong!ProtonPassword99".to_owned(),
                url: Some("https://account.proton.me".to_owned()),
                notes: "Recovery note".to_owned(),
                otp: Some(OtpAccount {
                    issuer: "Proton".to_owned(),
                    account_name: "alice@pm.me".to_owned(),
                    secret: b"12345678901234567890".to_vec(),
                    algorithm: OtpAlgorithm::Sha256,
                    digits: 8,
                    kind: OtpKind::Totp { period: 60 },
                }),
                folder: Some("Mail".to_owned()),
                favorite: true,
                updated_at_ms: 1_000,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap.entries.insert(
            "deleted-entry".to_owned(),
            VaultEntry {
                id: "deleted-entry".to_owned(),
                title: "ShouldNotExport".to_owned(),
                username: "dead".to_owned(),
                password: "dead".to_owned(),
                url: None,
                notes: String::new(),
                otp: None,
                folder: None,
                favorite: false,
                updated_at_ms: 1_000,
                deleted_at_ms: Some(2_000),
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );

        let exported = export_bitwarden_json(&snap).unwrap();
        assert!(!exported.contains("ShouldNotExport"));

        let imported = import_bitwarden_json(&exported, 9_000).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].id, "active-login");
        assert_eq!(imported[0].folder.as_deref(), Some("Mail"));
        assert!(imported[0].favorite);
        let otp = imported[0].otp.as_ref().unwrap();
        assert_eq!(otp.digits, 8);
        assert_eq!(otp.kind, OtpKind::Totp { period: 60 });

        // Also accepts bare Base32 totp + SecureNote inside external Bitwarden export
        let ext = r#"{
            "encrypted": false,
            "folders": [{"id": "f1", "name": "Ops"}],
            "items": [
                {"id": "x1", "type": 1, "name": "SSH", "folderId": "f1", "login": {"username": "root", "password": "pw", "totp": "JBSWY3DPEHPK3PXP", "uris": [{"uri": "https://ssh.local"}]}},
                {"id": "x2", "type": 2, "name": "WiFi Key", "notes": "psk=1234", "secureNote": {"type": 0}}
            ]
        }"#;
        let parsed = import_bitwarden_json(ext, 500).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed[0].otp.is_some());
        assert_eq!(parsed[0].folder.as_deref(), Some("Ops"));
        assert_eq!(parsed[1].notes, "psk=1234");
    }

    #[test]
    fn rejects_encrypted_bitwarden_export_and_malformed_csv() {
        assert!(import_bitwarden_json(r#"{"encrypted":true,"items":[]}"#, 0).is_err());
        assert!(import_browser_csv("col1,col2\na,b\n", 0).is_err());
    }
}
