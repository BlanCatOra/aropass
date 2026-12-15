//! Bidirectional mapping between Bitwarden / Vaultwarden cipher DTOs and
//! Aropass [`VaultEntry`] / [`VaultSnapshot`] domain models.

use std::collections::BTreeMap;

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind, decode_base32_secret, parse_otpauth_uri};
use serde::{Deserialize, Serialize};

use crate::BitwardenError;
use crate::crypto::{SymmetricKey, decrypt_opt_str, encrypt_aes256_cbc_hmac, encrypt_opt_str};

pub const CIPHER_TYPE_LOGIN: u8 = 1;
pub const CIPHER_TYPE_SECURE_NOTE: u8 = 2;

/// Encrypted folder object returned by `/api/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenFolderDto {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub revision_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenLoginUriDto {
    pub uri: Option<String>,
    #[serde(default, rename = "match")]
    pub match_type: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenLoginDto {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default)]
    pub uris: Vec<BitwardenLoginUriDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenSecureNoteDto {
    #[serde(rename = "type")]
    pub note_type: u8,
}

/// Encrypted cipher item returned by `/api/sync` or `/api/ciphers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenCipherDto {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub login: Option<BitwardenLoginDto>,
    #[serde(default)]
    pub secure_note: Option<BitwardenSecureNoteDto>,
    #[serde(default)]
    pub revision_date: Option<String>,
    #[serde(default)]
    pub deleted_date: Option<String>,
}

/// Request payload sent to `POST /api/ciphers` and `PUT /api/ciphers/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenCipherUpsertDto {
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub favorite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<BitwardenLoginDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_note: Option<BitwardenSecureNoteDto>,
}

/// Parses RFC 3339 timestamps with `Z`/`z` or numeric `±HH:MM` offsets and
/// `1..=9` fractional second digits into epoch milliseconds.
///
/// Sub-millisecond fractional digits after the third digit are truncated.
#[must_use]
pub fn parse_rfc3339_utc_ms(ts: &str) -> Option<u64> {
    let s = ts.trim();
    if s.is_empty() {
        return None;
    }
    let (date_part, rest) = s.split_once('T').or_else(|| s.split_once('t'))?;

    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (time_part, offset_secs): (&str, i64) =
        if let Some(stripped) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            (stripped, 0)
        } else {
            let sign_idx = rest.rfind('+').or_else(|| rest.rfind('-'))?;
            let (time_slice, offset_part) = rest.split_at(sign_idx);
            let offset_bytes = offset_part.as_bytes();
            if offset_bytes.len() != 6
                || offset_bytes[3] != b':'
                || !offset_bytes[1..3].iter().all(u8::is_ascii_digit)
                || !offset_bytes[4..6].iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let sign: i64 = if offset_bytes[0] == b'+' { 1 } else { -1 };
            let off_hour = i64::from(offset_bytes[1] - b'0') * 10
                + i64::from(offset_bytes[2] - b'0');
            let off_minute = i64::from(offset_bytes[4] - b'0') * 10
                + i64::from(offset_bytes[5] - b'0');
            if off_hour > 23 || off_minute > 59 {
                return None;
            }
            (
                time_slice,
                sign.checked_mul(off_hour.checked_mul(3600)?.checked_add(off_minute.checked_mul(60)?)?)?,
            )
        };

    let (hms, frac) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    let mut t_parts = hms.split(':');
    let hour: u64 = t_parts.next()?.parse().ok()?;
    let minute: u64 = t_parts.next()?.parse().ok()?;
    let second: u64 = t_parts.next()?.parse().ok()?;
    if t_parts.next().is_some() || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }

    let millis: u64 = if let Some(f) = frac {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let first: String = f.chars().take(3).collect();
        let val: u64 = first.parse().ok()?;
        match first.len() {
            1 => val * 100,
            2 => val * 10,
            _ => val,
        }
    } else {
        0
    };

    let days_since_epoch = days_from_civil(year, month, day)?;
    let hms_secs = hour
        .checked_mul(3600)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let hms_secs = i64::try_from(hms_secs).ok()?;
    let local_secs = days_since_epoch.checked_mul(86_400)?.checked_add(hms_secs)?;
    let utc_secs = local_secs.checked_sub(offset_secs)?;
    if utc_secs < 0 {
        return None;
    }
    let total_secs = u64::try_from(utc_secs).ok()?;
    total_secs.checked_mul(1000)?.checked_add(millis)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn encode_otp_to_bitwarden_totp(otp: &OtpAccount) -> String {
    match otp.kind {
        OtpKind::Steam { period } => {
            format!(
                "otpauth://totp/{}:{}?secret={}&issuer={}&period={period}&digits=5&encoder=steam",
                otp.issuer,
                otp.account_name,
                otp.secret_base32(),
                otp.issuer
            )
        }
        OtpKind::Totp { period } => {
            if period == 30 && otp.digits == 6 && otp.algorithm == OtpAlgorithm::Sha1 {
                otp.secret_base32()
            } else {
                let alg = match otp.algorithm {
                    OtpAlgorithm::Sha1 => "SHA1",
                    OtpAlgorithm::Sha256 => "SHA256",
                    OtpAlgorithm::Sha512 => "SHA512",
                };
                format!(
                    "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={alg}&digits={}&period={period}",
                    otp.issuer,
                    otp.account_name,
                    otp.secret_base32(),
                    otp.issuer,
                    otp.digits
                )
            }
        }
        OtpKind::Hotp { counter } => {
            let alg = match otp.algorithm {
                OtpAlgorithm::Sha1 => "SHA1",
                OtpAlgorithm::Sha256 => "SHA256",
                OtpAlgorithm::Sha512 => "SHA512",
            };
            format!(
                "otpauth://hotp/{}:{}?secret={}&issuer={}&algorithm={alg}&digits={}&counter={counter}",
                otp.issuer,
                otp.account_name,
                otp.secret_base32(),
                otp.issuer,
                otp.digits
            )
        }
    }
}

fn decode_bitwarden_totp(
    totp_str: Option<&str>,
    title: &str,
    username: &str,
) -> Result<Option<OtpAccount>, BitwardenError> {
    let Some(raw) = totp_str.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.to_ascii_lowercase().starts_with("otpauth://") {
        let acct = parse_otpauth_uri(raw)
            .map_err(|e| BitwardenError::InvalidCipherString(format!("invalid otpauth: {e}")))?;
        return Ok(Some(acct));
    }
    let secret = decode_base32_secret(raw)
        .map_err(|e| BitwardenError::InvalidCipherString(format!("invalid totp secret: {e}")))?;
    Ok(Some(OtpAccount {
        issuer: title.to_owned(),
        account_name: username.to_owned(),
        secret,
        algorithm: OtpAlgorithm::Sha1,
        digits: 6,
        kind: OtpKind::Totp { period: 30 },
    }))
}

/// Decrypts encrypted folder DTOs into a map of `folder_id -> folder_name`.
pub fn decrypt_folders(
    key: &SymmetricKey,
    folders: &[BitwardenFolderDto],
) -> Result<BTreeMap<String, String>, BitwardenError> {
    let mut out = BTreeMap::new();
    for folder in folders {
        if let Some(name) = decrypt_opt_str(key, Some(&folder.name))? {
            out.insert(folder.id.clone(), name);
        }
    }
    Ok(out)
}

/// Decrypts a remote Bitwarden/Vaultwarden cipher DTO into a normalized [`VaultEntry`].
pub fn cipher_to_vault_entry(
    key: &SymmetricKey,
    cipher: &BitwardenCipherDto,
    folders: &BTreeMap<String, String>,
) -> Result<Option<VaultEntry>, BitwardenError> {
    if cipher.cipher_type != CIPHER_TYPE_LOGIN && cipher.cipher_type != CIPHER_TYPE_SECURE_NOTE {
        return Ok(None);
    }

    let title = decrypt_opt_str(key, Some(&cipher.name))?.unwrap_or_default();
    let notes = decrypt_opt_str(key, cipher.notes.as_deref())?.unwrap_or_default();
    let folder = cipher
        .folder_id
        .as_ref()
        .and_then(|id| folders.get(id).cloned());

    let (username, password, url, otp) = if let Some(ref login) = cipher.login {
        let username = decrypt_opt_str(key, login.username.as_deref())?.unwrap_or_default();
        let password = decrypt_opt_str(key, login.password.as_deref())?.unwrap_or_default();
        let uri_enc = login.uris.iter().find_map(|u| u.uri.as_deref());
        let url = decrypt_opt_str(key, uri_enc)?;
        let totp_plain = decrypt_opt_str(key, login.totp.as_deref())?;
        let otp = decode_bitwarden_totp(totp_plain.as_deref(), &title, &username)?;
        (username, password, url, otp)
    } else {
        (String::new(), String::new(), None, None)
    };

    let updated_at_ms = cipher
        .revision_date
        .as_deref()
        .and_then(parse_rfc3339_utc_ms)
        .unwrap_or(0);
    let deleted_at_ms = cipher
        .deleted_date
        .as_deref()
        .and_then(parse_rfc3339_utc_ms);

    Ok(Some(VaultEntry {
        id: cipher.id.clone(),
        title,
        username,
        password,
        url,
        notes,
        otp,
        folder,
        favorite: cipher.favorite,
        updated_at_ms,
        deleted_at_ms,
        attachments: Vec::new(),
        passkeys: Vec::new(),
    }))
}

/// Encrypts an Aropass [`VaultEntry`] into a Bitwarden/Vaultwarden API cipher create/update payload.
pub fn vault_entry_to_cipher_request(
    key: &SymmetricKey,
    entry: &VaultEntry,
    folder_id: Option<String>,
) -> Result<BitwardenCipherUpsertDto, BitwardenError> {
    let enc_name = encrypt_aes256_cbc_hmac(key, entry.title.as_bytes())?;
    let enc_notes = encrypt_opt_str(
        key,
        if entry.notes.is_empty() {
            None
        } else {
            Some(entry.notes.as_str())
        },
    )?;

    let is_note = entry.username.is_empty()
        && entry.password.is_empty()
        && entry.url.is_none()
        && entry.otp.is_none();

    if is_note {
        return Ok(BitwardenCipherUpsertDto {
            cipher_type: CIPHER_TYPE_SECURE_NOTE,
            name: enc_name,
            notes: enc_notes,
            folder_id,
            favorite: entry.favorite,
            login: None,
            secure_note: Some(BitwardenSecureNoteDto { note_type: 0 }),
        });
    }

    let enc_username = encrypt_opt_str(
        key,
        if entry.username.is_empty() {
            None
        } else {
            Some(entry.username.as_str())
        },
    )?;
    let enc_password = encrypt_opt_str(
        key,
        if entry.password.is_empty() {
            None
        } else {
            Some(entry.password.as_str())
        },
    )?;
    let totp_plain = entry.otp.as_ref().map(encode_otp_to_bitwarden_totp);
    let enc_totp = encrypt_opt_str(key, totp_plain.as_deref())?;
    let uris = match entry.url.as_deref().filter(|u| !u.is_empty()) {
        Some(url_str) => vec![BitwardenLoginUriDto {
            uri: Some(encrypt_aes256_cbc_hmac(key, url_str.as_bytes())?),
            match_type: Some(0),
        }],
        None => Vec::new(),
    };

    Ok(BitwardenCipherUpsertDto {
        cipher_type: CIPHER_TYPE_LOGIN,
        name: enc_name,
        notes: enc_notes,
        folder_id,
        favorite: entry.favorite,
        login: Some(BitwardenLoginDto {
            username: enc_username,
            password: enc_password,
            totp: enc_totp,
            uris,
        }),
        secure_note: None,
    })
}

/// Merges decrypted Bitwarden/Vaultwarden entries into an Aropass [`VaultSnapshot`] via LWW + tombstones.
///
/// When a non-deleted remote entry wins by timestamp, local Aropass-only
/// metadata (`attachments` and `passkeys`) is carried forward if the remote
/// entry has no metadata of its own. Tombstones still overwrite per LWW rules.
#[must_use]
pub fn merge_bitwarden_into_snapshot(
    local: &VaultSnapshot,
    remote_entries: &[VaultEntry],
) -> VaultSnapshot {
    let mut merged_entries = BTreeMap::new();
    let mut remote_snap = VaultSnapshot {
        schema_version: local.schema_version,
        entries: BTreeMap::new(),
    };

    for entry in remote_entries {
        remote_snap.entries.insert(entry.id.clone(), entry.clone());
    }

    // Start with local entries so local-only items and metadata survive.
    for (id, entry) in &local.entries {
        merged_entries.insert(id.clone(), entry.clone());
    }

    for (id, r_entry) in &remote_snap.entries {
        match merged_entries.get(id) {
            None => {
                merged_entries.insert(id.clone(), r_entry.clone());
            }
            Some(l_entry) => {
                let l_ts = l_entry.effective_timestamp_ms();
                let r_ts = r_entry.effective_timestamp_ms();
                let remote_wins =
                    r_ts > l_ts || (r_ts == l_ts && r_entry.is_deleted() && !l_entry.is_deleted());
                if !remote_wins {
                    continue;
                }
                if r_entry.is_deleted() {
                    merged_entries.insert(id.clone(), r_entry.clone());
                    continue;
                }
                let mut winner = r_entry.clone();
                if winner.attachments.is_empty() {
                    winner.attachments = l_entry.attachments.clone();
                }
                if winner.passkeys.is_empty() {
                    winner.passkeys = l_entry.passkeys.clone();
                }
                merged_entries.insert(id.clone(), winner);
            }
        }
    }

    VaultSnapshot {
        schema_version: local.schema_version.max(remote_snap.schema_version),
        entries: merged_entries,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aropass_core::{PasskeyCredential, VaultAttachment};

    #[test]
    fn parses_rfc3339_offsets_lowercase_z_and_fractional_digits() {
        let utc = parse_rfc3339_utc_ms("2026-12-09T10:00:00Z").unwrap();
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T12:00:00+02:00"),
            Some(utc)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T05:00:00-05:00"),
            Some(utc)
        );
        assert_eq!(parse_rfc3339_utc_ms("2026-12-09T10:00:00z"), Some(utc));
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T10:00:00.1234567Z"),
            Some(utc + 123)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T10:00:00.1Z"),
            Some(utc + 100)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T10:00:00.12Z"),
            Some(utc + 120)
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T10:00:00.123999999Z"),
            Some(utc + 123)
        );
        assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_ms("1970-01-01T02:00:00+02:00"),
            Some(0)
        );
        assert_eq!(parse_rfc3339_utc_ms("2026-12-09T10:00:00.1234567890Z"), None);
        assert_eq!(parse_rfc3339_utc_ms("2026-12-09T10:00:00.Z"), None);
        assert_eq!(parse_rfc3339_utc_ms("2026-12-09T10:00:00+24:00"), None);
        assert_eq!(parse_rfc3339_utc_ms("2026-12-09T10:00:00+02"), None);
        assert_eq!(parse_rfc3339_utc_ms("not-a-timestamp"), None);
        assert_eq!(parse_rfc3339_utc_ms("1969-12-31T23:59:59Z"), None);
        assert_eq!(
            parse_rfc3339_utc_ms("2026-12-09T10:00:00-05:00"),
            Some(utc + 5 * 3600 * 1000)
        );
    }

    fn map_entry(id: &str, title: &str, ts: u64) -> VaultEntry {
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
            updated_at_ms: ts,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    #[test]
    fn merge_preserves_local_attachments_and_passkeys_when_remote_wins() {
        let mut local = VaultSnapshot::default();
        let mut local_entry = map_entry("same", "Local Old", 100);
        local_entry.attachments.push(
            VaultAttachment::from_bytes(
                "att-1".to_owned(),
                "secret.txt".to_owned(),
                "text/plain".to_owned(),
                b"payload",
                100,
            )
            .unwrap(),
        );
        local_entry.passkeys.push(PasskeyCredential {
            id: "pk-1".to_owned(),
            rp_id: "example.test".to_owned(),
            rp_name: "Example".to_owned(),
            user_handle_b64: "dXNlcg==".to_owned(),
            user_name: "alice".to_owned(),
            credential_id_b64: "Y3JlZA==".to_owned(),
            private_key_pkcs8_b64: "a2V5".to_owned(),
            sign_count: 1,
            created_at_ms: 100,
        });
        local.entries.insert("same".to_owned(), local_entry);
        let mut deleted_local = map_entry("tomb", "Local Tomb", 100);
        deleted_local.deleted_at_ms = Some(100);
        local.entries.insert("tomb".to_owned(), deleted_local);

        let mut remote_winner = map_entry("same", "Remote New", 200);
        remote_winner.password = "rotated".to_owned();
        let mut remote_tomb = map_entry("same2", "Remote Tomb", 50);
        remote_tomb.deleted_at_ms = Some(300);
        let mut local_same2 = map_entry("same2", "Local", 100);
        local_same2.attachments.push(
            VaultAttachment::from_bytes(
                "att-2".to_owned(),
                "file.bin".to_owned(),
                "application/octet-stream".to_owned(),
                b"abc",
                100,
            )
            .unwrap(),
        );

        let merged = merge_bitwarden_into_snapshot(
            &local,
            &[remote_winner, map_entry("tomb", "Remote Live", 50)],
        );
        let winner = merged.entries.get("same").unwrap();
        assert_eq!(winner.title, "Remote New");
        assert_eq!(winner.password, "rotated");
        assert_eq!(winner.attachments.len(), 1);
        assert_eq!(winner.passkeys.len(), 1);
        assert_eq!(winner.attachments[0].decode_bytes().unwrap(), b"payload");
        assert_eq!(winner.passkeys[0].rp_id, "example.test");
        // Remote live entry with older timestamp does not resurrect tombstone.
        assert!(merged.entries["tomb"].is_deleted());

        let mut local2 = local.clone();
        local2.entries.insert("same2".to_owned(), local_same2);
        let merged2 = merge_bitwarden_into_snapshot(&local2, &[remote_tomb]);
        assert!(merged2.entries["same2"].is_deleted());
        assert!(merged2.entries["same2"].attachments.is_empty());
        assert!(merged2.entries["same2"].passkeys.is_empty());
    }
}
