//! 1Password portability codecs: `.1pux` archive import and RFC 4180 CSV import.

use aropass_otp::OtpAccount;
use serde::Deserialize;

use super::{ImportExportError, decode_bw_totp, parse_rfc4180_rows, zip_reader};
use crate::VaultEntry;

/// Maximum number of 1PUX items converted in a single import (DoS guard).
const MAX_1PUX_ITEMS: usize = 20_000;

#[derive(Debug, Default, Deserialize)]
struct PuxDoc {
    #[serde(default)]
    accounts: Vec<PuxAccount>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxAccount {
    #[serde(default)]
    vaults: Vec<PuxVault>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxVault {
    #[serde(default)]
    attrs: PuxVaultAttrs,
    #[serde(default)]
    items: Vec<PuxItem>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxVaultAttrs {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct PuxItem {
    #[serde(default)]
    uuid: String,
    #[serde(default, rename = "favIndex")]
    fav_index: u32,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(default)]
    archived: Option<bool>,
    #[serde(default)]
    overview: PuxOverview,
    #[serde(default)]
    details: PuxDetails,
}

#[derive(Debug, Default, Deserialize)]
struct PuxOverview {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Vec<PuxUrl>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxUrl {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxDetails {
    #[serde(default, rename = "notesPlain")]
    notes_plain: Option<String>,
    #[serde(default, rename = "loginFields")]
    login_fields: Vec<PuxLoginField>,
    #[serde(default)]
    sections: Vec<PuxSection>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxLoginField {
    #[serde(default)]
    designation: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default, rename = "type")]
    field_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxSection {
    #[serde(default)]
    fields: Vec<PuxSectionField>,
}

#[derive(Debug, Default, Deserialize)]
struct PuxSectionField {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default, rename = "fieldType")]
    field_type: Option<String>,
}

fn trimmed_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn looks_like_otp_value(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("otpauth://") || lower.starts_with("otpauth-migration://")
}

fn looks_like_otp_label(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("one-time password")
        || lower == "otp"
        || lower == "totp"
        || lower == "otpauth"
        || lower.contains("authenticator key")
}

fn is_trashed_or_archived(item: &PuxItem) -> bool {
    if item.trashed == Some(true) || item.archived == Some(true) {
        return true;
    }
    match item.state.as_deref().map(str::trim) {
        Some(state) => {
            state.eq_ignore_ascii_case("trashed")
                || state.eq_ignore_ascii_case("archived")
                || state.eq_ignore_ascii_case("deleted")
        }
        None => false,
    }
}

fn collect_pux_item(item: &PuxItem, folder: Option<String>, now_ms: u64) -> Option<VaultEntry> {
    let mut url = trimmed_opt(item.overview.url.as_deref());
    if url.is_none() {
        url = item
            .overview
            .urls
            .iter()
            .find_map(|u| trimmed_opt(u.url.as_deref()));
    }

    let mut username = String::new();
    let mut password = String::new();
    let mut otp_source: Option<String> = None;

    for field in &item.details.login_fields {
        let designation = field.designation.as_deref().unwrap_or("").trim();
        let name = field.name.as_deref().unwrap_or("").trim();
        let kind = field.field_type.as_deref().unwrap_or("").trim();
        let value = field.value.as_deref().unwrap_or("").to_owned();
        let is_otp = designation.eq_ignore_ascii_case("totp")
            || kind.eq_ignore_ascii_case("totp")
            || looks_like_otp_label(designation)
            || looks_like_otp_label(name);
        if is_otp || looks_like_otp_value(&value) {
            if otp_source.is_none() && !value.trim().is_empty() {
                otp_source = Some(value);
            }
            continue;
        }
        if designation.eq_ignore_ascii_case("username") || name.eq_ignore_ascii_case("username") {
            username = value;
        } else if designation.eq_ignore_ascii_case("password")
            || name.eq_ignore_ascii_case("password")
        {
            password = value;
        }
    }

    for section in &item.details.sections {
        for field in &section.fields {
            let title = field.title.as_deref().unwrap_or("").trim();
            let kind = field.field_type.as_deref().unwrap_or("").trim();
            let value = field.value.as_deref().unwrap_or("").to_owned();
            let otp_hit = looks_like_otp_value(&value)
                || kind.eq_ignore_ascii_case("totp")
                || looks_like_otp_label(title);
            if otp_hit && otp_source.is_none() && !value.trim().is_empty() {
                otp_source = Some(value);
            }
        }
    }

    let otp: Option<OtpAccount> = decode_bw_totp(otp_source.as_deref(), &item.overview.title, &username)
        .ok()
        .flatten();

    let title = if item.overview.title.trim().is_empty() {
        url.clone().unwrap_or_else(|| "1Password item".to_owned())
    } else {
        item.overview.title.clone()
    };

    let id = {
        let uuid = item.uuid.trim();
        if uuid.is_empty() {
            format!("1pux-import-{now_ms}")
        } else {
            uuid.to_owned()
        }
    };

    Some(VaultEntry {
        id,
        title,
        username,
        password,
        url,
        notes: item.details.notes_plain.clone().unwrap_or_default(),
        otp,
        folder,
        favorite: item.fav_index == 1,
        updated_at_ms: now_ms,
        deleted_at_ms: None,
        attachments: Vec::new(),
        passkeys: Vec::new(),
    })
}

fn flatten_accounts(accounts: &[PuxAccount], now_ms: u64) -> Vec<VaultEntry> {
    let mut entries = Vec::new();
    for account in accounts {
        for vault in &account.vaults {
            let folder = trimmed_opt(Some(vault.attrs.name.as_str()));
            for item in &vault.items {
                if entries.len() >= MAX_1PUX_ITEMS {
                    return entries;
                }
                if is_trashed_or_archived(item) {
                    continue;
                }
                if let Some(entry) = collect_pux_item(item, folder.clone(), now_ms) {
                    entries.push(entry);
                }
            }
        }
    }
    entries
}

/// Imports a 1Password `.1pux` export (ZIP + `export.data` JSON).
///
/// Handles both the single-document shape (`{"accounts":[…]}` or a bare array)
/// and the JSON-Lines shape used by recent 1Password releases. Trashed and
/// archived items are skipped, `vaults[].attrs.name` becomes the folder, and
/// `details.loginFields` / `details.sections[].fields` supply username,
/// password, notes and `otpauth://` TOTP material.
pub fn import_1password_1pux(bytes: &[u8], now_ms: u64) -> Result<Vec<VaultEntry>, ImportExportError> {
    let members = zip_reader::read_zip_entries(bytes)?;
    let export_data = members
        .iter()
        .find(|member| {
            member
                .name
                .rsplit('/')
                .next()
                .is_some_and(|leaf| leaf.eq_ignore_ascii_case("export.data"))
        })
        .ok_or_else(|| {
            ImportExportError::InvalidArchive(
                "1PUX archive does not contain an export.data member".to_owned(),
            )
        })?;

    let text = std::str::from_utf8(&export_data.data).map_err(|e| {
        ImportExportError::InvalidData(format!("export.data is not valid UTF-8: {e}"))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ImportExportError::InvalidJson(
            "1PUX export.data is empty".to_owned(),
        ));
    }

    // Shape 1: a single JSON document holding an "accounts" array.
    if let Ok(doc) = serde_json::from_str::<PuxDoc>(trimmed)
        && !doc.accounts.is_empty()
    {
        return Ok(flatten_accounts(&doc.accounts, now_ms));
    }

    // Shape 2: a bare JSON array of accounts.
    if let Ok(accounts) = serde_json::from_str::<Vec<PuxAccount>>(trimmed)
        && !accounts.is_empty()
    {
        return Ok(flatten_accounts(&accounts, now_ms));
    }

    // Shape 3: JSON Lines, one account object per line.
    let mut accounts: Vec<PuxAccount> = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(account) = serde_json::from_str::<PuxAccount>(line) {
            accounts.push(account);
        }
    }
    if accounts.is_empty() {
        return Err(ImportExportError::InvalidJson(
            "1PUX export.data does not contain any recognizable account object".to_owned(),
        ));
    }
    Ok(flatten_accounts(&accounts, now_ms))
}

/// Imports a 1Password CSV export (RFC 4180, case-insensitive headers).
pub fn import_1password_csv(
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
        .map(|header| header.trim().to_ascii_lowercase().replace('_', " "))
        .collect();

    let find = |candidates: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|header| candidates.contains(&header.as_str()))
    };

    let title_idx = find(&["title", "name"]);
    let url_idx = find(&["url", "website", "urls", "login url"]);
    let user_idx = find(&["username", "user", "login"]);
    let pass_idx = find(&["password", "pass"]);
    let otp_idx = find(&[
        "otpauth",
        "otp",
        "totp",
        "one-time password",
        "one time password",
        "one-time password (otp)",
    ]);
    let notes_idx = find(&["notes", "note"]);
    let folder_idx = find(&["vault", "folder"]);
    let type_idx = find(&["type", "category"]);
    let favorite_idx = find(&["favorite"]);

    if pass_idx.is_none() && user_idx.is_none() && title_idx.is_none() {
        return Err(ImportExportError::InvalidCsv {
            line: header_line,
            reason: "expected 1Password CSV columns such as Title, Url, Username, Password"
                .to_owned(),
        });
    }

    let get_col = |cols: &[String], idx: Option<usize>| -> String {
        idx.and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };

    let mut entries = Vec::new();
    for (idx, (_line_no, cols)) in iter.enumerate() {
        let title = get_col(&cols, title_idx);
        let url_val = get_col(&cols, url_idx);
        let username = get_col(&cols, user_idx);
        let password = get_col(&cols, pass_idx);
        let notes = get_col(&cols, notes_idx);
        let otp_raw = get_col(&cols, otp_idx);

        if title.is_empty() && url_val.is_empty() && username.is_empty() && password.is_empty() {
            continue;
        }

        let folder = {
            let explicit = get_col(&cols, folder_idx);
            if explicit.is_empty() {
                let kind = get_col(&cols, type_idx);
                if kind.is_empty() {
                    None
                } else {
                    Some(kind)
                }
            } else {
                Some(explicit)
            }
        };

        let otp = if otp_raw.is_empty() {
            None
        } else {
            decode_bw_totp(Some(otp_raw.as_str()), &title, &username)?
        };

        let favorite_raw = get_col(&cols, favorite_idx).to_ascii_lowercase();
        let favorite = matches!(favorite_raw.as_str(), "1" | "true" | "yes");

        entries.push(VaultEntry {
            id: format!("1password-csv-{idx}-{now_ms}"),
            title: if title.is_empty() {
                if url_val.is_empty() {
                    username.clone()
                } else {
                    url_val.clone()
                }
            } else {
                title
            },
            username,
            password,
            url: if url_val.is_empty() {
                None
            } else {
                Some(url_val)
            },
            notes,
            otp,
            folder,
            favorite,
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
    use std::io::Write;

    use aropass_otp::OtpKind;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    use super::*;

    /// Wraps a payload in a single-member Deflate ZIP container.
    pub(super) fn deflate_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let body = encoder.finish().unwrap();

        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&8_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&body);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&8_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let cd_size = out.len() as u32 - cd_offset;

        out.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    const SAMPLE_EXPORT_DATA: &str = r#"{"accounts":[{"attrs":{"name":"Alice"},"vaults":[
      {"attrs":{"name":"Private","type":"USER_CREATED"},"items":[
        {"uuid":"item-1","favIndex":1,"state":"active","overview":{"title":"GitHub","urls":[{"label":"website","url":"https://github.com/login"}]},
         "details":{"notesPlain":"work account","loginFields":[
            {"designation":"username","name":"username","type":"T","value":"octocat"},
            {"designation":"password","name":"password","type":"P","value":"s3cret"},
            {"designation":"","name":"one-time password","type":"T","value":"otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"}],
          "sections":[{"title":"Extra","fields":[{"id":"x","title":"one-time password","value":"otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub","fieldType":"totp"}]}]}},
        {"uuid":"item-2","favIndex":0,"state":"trashed","overview":{"title":"TrashedThing"},"details":{"loginFields":[{"designation":"password","value":"dead"}]}},
        {"uuid":"item-3","favIndex":0,"overview":{"title":"ArchivedThing"},"state":"archived","details":{"loginFields":[{"designation":"password","value":"dead"}]}},
        {"uuid":"item-4","favIndex":0,"overview":{"title":"NoUrl","url":"https://example.org"},"details":{"loginFields":[{"designation":"username","value":"bob"},{"designation":"password","value":"pw"}]}}
      ]}]}]}"#;

    #[test]
    fn imports_1pux_deflate_archive_and_skips_trashed_and_archived() {
        let archive = deflate_zip("export.data", SAMPLE_EXPORT_DATA.as_bytes());
        let entries = import_1password_1pux(&archive, 1_234).unwrap();
        assert_eq!(entries.len(), 2, "trashed + archived items must be skipped");

        let github = entries.iter().find(|e| e.id == "item-1").unwrap();
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.username, "octocat");
        assert_eq!(github.password, "s3cret");
        assert_eq!(github.url.as_deref(), Some("https://github.com/login"));
        assert_eq!(github.notes, "work account");
        assert_eq!(github.folder.as_deref(), Some("Private"));
        assert!(github.favorite);
        let otp = github.otp.as_ref().unwrap();
        assert_eq!(otp.kind, OtpKind::Totp { period: 30 });
        assert_eq!(otp.generate_at(59).unwrap(), "287082");

        let plain = entries.iter().find(|e| e.id == "item-4").unwrap();
        assert_eq!(plain.url.as_deref(), Some("https://example.org"));
        assert!(!plain.favorite);
        assert!(plain.otp.is_none());
    }

    #[test]
    fn supports_json_lines_1pux_and_rejects_broken_archives() {
        let json_lines = concat!(
            "{\"attrs\":{\"name\":\"A\"},\"vaults\":[{\"attrs\":{\"name\":\"V1\"},\"items\":[",
            "{\"uuid\":\"l-1\",\"overview\":{\"title\":\"LineOne\"},\"details\":{\"loginFields\":[{\"designation\":\"password\",\"value\":\"p1\"}]}}",
            "]}]}\n",
            "{\"attrs\":{\"name\":\"B\"},\"vaults\":[]}\n"
        );
        let archive = deflate_zip("export.data", json_lines.as_bytes());
        let entries = import_1password_1pux(&archive, 5).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "l-1");
        assert_eq!(entries[0].folder.as_deref(), Some("V1"));

        // Missing export.data member.
        let wrong_member = deflate_zip("other.json", b"{}");
        assert!(matches!(
            import_1password_1pux(&wrong_member, 5),
            Err(ImportExportError::InvalidArchive(_))
        ));

        // Not an archive at all / truncated payloads.
        assert!(import_1password_1pux(b"", 5).is_err());
        assert!(import_1password_1pux(b"PK\x03\x04garbage", 5).is_err());

        // Valid archive holding unparseable JSON.
        let bad_json = deflate_zip("export.data", b"this is not json");
        assert!(import_1password_1pux(&bad_json, 5).is_err());
    }

    #[test]
    fn imports_one_password_csv_with_case_insensitive_headers() {
        let csv = "Title,Url,Username,Password,OTPAuth,Notes,Vault,Type,Favorite\n\
GitHub,https://github.com/login,octocat,s3cret,GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,work,Private,Login,1\n\
,https://example.org,bob,pw2,,,,Login,0\n";
        let entries = import_1password_csv(csv, 900).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].title, "GitHub");
        assert_eq!(entries[0].folder.as_deref(), Some("Private"));
        assert_eq!(entries[0].notes, "work");
        assert!(entries[0].favorite);
        assert_eq!(entries[0].otp.as_ref().unwrap().digits, 6);
        assert_eq!(entries[1].folder.as_deref(), Some("Login"));
        assert_eq!(entries[1].username, "bob");
        assert!(!entries[1].favorite);
    }
}
