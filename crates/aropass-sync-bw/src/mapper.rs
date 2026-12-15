//! Bidirectional mapping between Bitwarden / Vaultwarden cipher DTOs and
//! Aropass [`VaultEntry`] / [`VaultSnapshot`] domain models.

use std::collections::BTreeMap;

use aropass_core::{VaultEntry, VaultSnapshot, merge_snapshots};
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

/// Parses standard RFC 3339 UTC strings (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`) to epoch milliseconds.
#[must_use]
pub fn parse_rfc3339_utc_ms(ts: &str) -> Option<u64> {
    let s = ts.trim();
    let core = s.strip_suffix('Z')?;
    let (date_part, time_part) = core.split_once('T')?;
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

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
        let digits: String = f.chars().take(3).collect();
        let val: u64 = digits.parse().ok()?;
        match digits.len() {
            1 => val * 100,
            2 => val * 10,
            _ => val,
        }
    } else {
        0
    };

    let days_since_epoch = days_from_civil(year, month, day)?;
    if days_since_epoch < 0 {
        return None;
    }
    let total_secs = (days_since_epoch as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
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
#[must_use]
pub fn merge_bitwarden_into_snapshot(
    local: &VaultSnapshot,
    remote_entries: &[VaultEntry],
) -> VaultSnapshot {
    let mut remote_snap = VaultSnapshot {
        schema_version: local.schema_version,
        entries: BTreeMap::new(),
    };
    for entry in remote_entries {
        remote_snap.entries.insert(entry.id.clone(), entry.clone());
    }
    merge_snapshots(local, &remote_snap)
}
