//! OTP authenticator engine with RFC 4226/6238, Steam Guard,
//! `otpauth://` URIs, Google Authenticator `otpauth-migration://` protobuf
//! import/export, and Microsoft Authenticator CSV import.

use core::fmt;

use base64::{Engine as _, engine::general_purpose};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

/// Errors returned by OTP generation, URI parsing, or migration codecs.
#[derive(Debug, Error)]
pub enum OtpError {
    /// Invalid Base32 secret.
    #[error("invalid base32 secret: {0}")]
    InvalidSecret(String),
    /// Invalid digit length.
    #[error("digits must be between 5 and 10 (got {0})")]
    InvalidDigits(u8),
    /// Invalid TOTP period.
    #[error("period must be greater than zero")]
    InvalidPeriod,
    /// Invalid URI format or scheme.
    #[error("invalid otpauth URI: {0}")]
    InvalidUri(String),
    /// Malformed protobuf migration payload.
    #[error("invalid Google Authenticator migration payload: {0}")]
    InvalidMigrationPayload(String),
    /// Unsupported algorithm or parameter.
    #[error("unsupported OTP algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// Malformed CSV export.
    #[error("invalid CSV line {line}: {reason}")]
    InvalidCsv { line: usize, reason: String },
}

/// Supported HMAC hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// Supported OTP token types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpKind {
    /// Time-based One-Time Password (default period: 30s).
    Totp { period: u64 },
    /// HMAC-based One-Time Password.
    Hotp { counter: u64 },
    /// Steam Guard 5-character code (30s period, SHA1).
    Steam { period: u64 },
}

/// Authenticator account stored in Aropass.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpAccount {
    /// Service / issuer name (e.g. "GitHub").
    pub issuer: String,
    /// Account label / username (e.g. "alice@example.com").
    pub account_name: String,
    /// Raw secret bytes (kept zeroized on drop).
    pub secret: Vec<u8>,
    /// HMAC algorithm.
    #[zeroize(skip)]
    pub algorithm: OtpAlgorithm,
    /// Number of output digits (typically 6 or 8; 5 for Steam).
    #[zeroize(skip)]
    pub digits: u8,
    /// OTP type and parameters.
    #[zeroize(skip)]
    pub kind: OtpKind,
}

impl fmt::Debug for OtpAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAccount")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("kind", &self.kind)
            .finish()
    }
}

impl OtpAccount {
    /// Encode secret as unpadded uppercase Base32 for display or `otpauth://` export.
    #[must_use]
    pub fn secret_base32(&self) -> String {
        BASE32_NOPAD.encode(&self.secret)
    }

    /// Generate the current OTP code at `unix_timestamp` (seconds).
    pub fn generate_at(&self, unix_timestamp: u64) -> Result<String, OtpError> {
        match self.kind {
            OtpKind::Totp { period } => {
                generate_totp(&self.secret, unix_timestamp, period, self.digits, self.algorithm)
            }
            OtpKind::Hotp { counter } => {
                generate_hotp(&self.secret, counter, self.digits, self.algorithm)
            }
            OtpKind::Steam { period } => generate_steam_guard(&self.secret, unix_timestamp, period),
        }
    }

    /// Remaining validity seconds for TOTP/Steam accounts.
    #[must_use]
    pub fn remaining_seconds(&self, unix_timestamp: u64) -> Option<u64> {
        match self.kind {
            OtpKind::Totp { period } | OtpKind::Steam { period } if period > 0 => {
                Some(period - (unix_timestamp % period))
            }
            _ => None,
        }
    }

    /// Generate the next period's OTP code for TOTP/Steam preview.
    pub fn next_code_at(&self, unix_timestamp: u64) -> Result<Option<String>, OtpError> {
        match self.kind {
            OtpKind::Totp { period } => {
                if period == 0 {
                    return Err(OtpError::InvalidPeriod);
                }
                let next_ts = unix_timestamp.saturating_add(period);
                generate_totp(&self.secret, next_ts, period, self.digits, self.algorithm).map(Some)
            }
            OtpKind::Steam { period } => {
                if period == 0 {
                    return Err(OtpError::InvalidPeriod);
                }
                let next_ts = unix_timestamp.saturating_add(period);
                generate_steam_guard(&self.secret, next_ts, period).map(Some)
            }
            OtpKind::Hotp { .. } => Ok(None),
        }
    }

    /// Generate the previous period's OTP code for TOTP/Steam reference.
    ///
    /// Returns `Ok(None)` for counter-based accounts and at the start of the
    /// epoch where no earlier period exists.
    pub fn previous_code_at(&self, unix_timestamp: u64) -> Result<Option<String>, OtpError> {
        match self.kind {
            OtpKind::Totp { period } => {
                if period == 0 {
                    return Err(OtpError::InvalidPeriod);
                }
                if unix_timestamp < period {
                    return Ok(None);
                }
                generate_totp(
                    &self.secret,
                    unix_timestamp - period,
                    period,
                    self.digits,
                    self.algorithm,
                )
                .map(Some)
            }
            OtpKind::Steam { period } => {
                if period == 0 {
                    return Err(OtpError::InvalidPeriod);
                }
                if unix_timestamp < period {
                    return Ok(None);
                }
                generate_steam_guard(&self.secret, unix_timestamp - period, period).map(Some)
            }
            OtpKind::Hotp { .. } => Ok(None),
        }
    }
}

/// Decode a Base32 string tolerating spaces, hyphens, lowercase, and padding.
pub fn decode_base32_secret(input: &str) -> Result<Vec<u8>, OtpError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(OtpError::InvalidSecret("empty secret".to_owned()));
    }
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| OtpError::InvalidSecret(e.to_string()))
}

fn hmac_digest(algorithm: OtpAlgorithm, secret: &[u8], counter_be: &[u8; 8]) -> Result<Vec<u8>, OtpError> {
    match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret)
                .map_err(|e| OtpError::InvalidSecret(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|e| OtpError::InvalidSecret(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|e| OtpError::InvalidSecret(e.to_string()))?;
            mac.update(counter_be);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

fn dynamic_truncate(digest: &[u8]) -> Result<u32, OtpError> {
    let last = *digest
        .last()
        .ok_or_else(|| OtpError::InvalidSecret("empty HMAC digest".to_owned()))?;
    let offset = usize::from(last & 0x0f);
    let slice = digest
        .get(offset..offset + 4)
        .ok_or_else(|| OtpError::InvalidSecret("HMAC digest too short".to_owned()))?;
    let raw = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    Ok(raw & 0x7fff_ffff)
}

/// Generate an RFC 4226 HOTP code.
pub fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u8,
    algorithm: OtpAlgorithm,
) -> Result<String, OtpError> {
    if !(6..=10).contains(&digits) {
        return Err(OtpError::InvalidDigits(digits));
    }
    let digest = hmac_digest(algorithm, secret, &counter.to_be_bytes())?;
    let binary = u64::from(dynamic_truncate(&digest)?);
    let modulus = 10u64.pow(u32::from(digits));
    let code = binary % modulus;
    Ok(format!("{code:0width$}", width = usize::from(digits)))
}

/// Generate an RFC 6238 TOTP code.
pub fn generate_totp(
    secret: &[u8],
    unix_timestamp: u64,
    period: u64,
    digits: u8,
    algorithm: OtpAlgorithm,
) -> Result<String, OtpError> {
    if period == 0 {
        return Err(OtpError::InvalidPeriod);
    }
    let counter = unix_timestamp / period;
    generate_hotp(secret, counter, digits, algorithm)
}

/// Generate a 5-character Steam Guard code.
pub fn generate_steam_guard(
    secret: &[u8],
    unix_timestamp: u64,
    period: u64,
) -> Result<String, OtpError> {
    if period == 0 {
        return Err(OtpError::InvalidPeriod);
    }
    let counter = unix_timestamp / period;
    let digest = hmac_digest(OtpAlgorithm::Sha1, secret, &counter.to_be_bytes())?;
    let mut full_code = dynamic_truncate(&digest)?;
    let mut out = String::with_capacity(5);
    for _ in 0..5 {
        let idx = (full_code % 26) as usize;
        out.push(char::from(STEAM_ALPHABET[idx]));
        full_code /= 26;
    }
    Ok(out)
}

/// Parse a standard `otpauth://totp/...` or `otpauth://hotp/...` URI.
pub fn parse_otpauth_uri(uri_str: &str) -> Result<OtpAccount, OtpError> {
    let url = Url::parse(uri_str.trim()).map_err(|e| OtpError::InvalidUri(e.to_string()))?;
    if url.scheme() != "otpauth" {
        return Err(OtpError::InvalidUri("scheme must be otpauth".to_owned()));
    }

    let kind_str = url
        .host_str()
        .ok_or_else(|| OtpError::InvalidUri("missing OTP type host".to_owned()))?;

    let raw_label = url.path().trim_start_matches('/');
    let decoded_label = url::form_urlencoded::parse(format!("l={raw_label}").as_bytes())
        .find(|(k, _)| k == "l")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw_label.to_owned());

    let (label_issuer, account_name) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_owned(), acc.trim().to_owned()),
        None => (String::new(), decoded_label.trim().to_owned()),
    };

    let mut secret_b32: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u64 = 30;
    let mut counter: u64 = 0;
    let mut encoder: Option<String> = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "secret" => secret_b32 = Some(v.into_owned()),
            "issuer" => query_issuer = Some(v.into_owned()),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => OtpAlgorithm::Sha1,
                    "SHA256" => OtpAlgorithm::Sha256,
                    "SHA512" => OtpAlgorithm::Sha512,
                    other => return Err(OtpError::UnsupportedAlgorithm(other.to_owned())),
                };
            }
            "digits" => {
                digits = v
                    .parse::<u8>()
                    .map_err(|_| OtpError::InvalidUri("invalid digits".to_owned()))?;
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| OtpError::InvalidUri("invalid period".to_owned()))?;
            }
            "counter" => {
                counter = v
                    .parse::<u64>()
                    .map_err(|_| OtpError::InvalidUri("invalid counter".to_owned()))?;
            }
            "encoder" => encoder = Some(v.to_ascii_lowercase()),
            _ => {}
        }
    }

    let secret = decode_base32_secret(
        secret_b32
            .as_deref()
            .ok_or_else(|| OtpError::InvalidUri("missing secret parameter".to_owned()))?,
    )?;

    let issuer = query_issuer
        .filter(|s| !s.is_empty())
        .unwrap_or(label_issuer);

    let kind = if encoder.as_deref() == Some("steam")
        || issuer.eq_ignore_ascii_case("steam")
    {
        digits = 5;
        OtpKind::Steam { period }
    } else {
        match kind_str {
            "totp" => {
                if period == 0 {
                    return Err(OtpError::InvalidPeriod);
                }
                if !(6..=10).contains(&digits) {
                    return Err(OtpError::InvalidDigits(digits));
                }
                OtpKind::Totp { period }
            }
            "hotp" => {
                if !(6..=10).contains(&digits) {
                    return Err(OtpError::InvalidDigits(digits));
                }
                OtpKind::Hotp { counter }
            }
            other => return Err(OtpError::InvalidUri(format!("unsupported type {other}"))),
        }
    };

    Ok(OtpAccount {
        issuer,
        account_name,
        secret,
        algorithm,
        digits,
        kind,
    })
}

/// Format an `OtpAccount` into a standard `otpauth://` URI.
pub fn to_otpauth_uri(acc: &OtpAccount) -> Result<String, OtpError> {
    let host = match acc.kind {
        OtpKind::Totp { .. } | OtpKind::Steam { .. } => "totp",
        OtpKind::Hotp { .. } => "hotp",
    };

    let label = if acc.issuer.is_empty() {
        acc.account_name.clone()
    } else {
        format!("{}:{}", acc.issuer, acc.account_name)
    };

    let mut url = Url::parse(&format!("otpauth://{host}/"))
        .map_err(|e| OtpError::InvalidUri(e.to_string()))?;
    url.set_path(&label);

    let algo_str = match acc.algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };

    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("secret", &acc.secret_base32());
        if !acc.issuer.is_empty() {
            qp.append_pair("issuer", &acc.issuer);
        }
        qp.append_pair("algorithm", algo_str);
        qp.append_pair("digits", &acc.digits.to_string());
        match acc.kind {
            OtpKind::Totp { period } => {
                qp.append_pair("period", &period.to_string());
            }
            OtpKind::Hotp { counter } => {
                qp.append_pair("counter", &counter.to_string());
            }
            OtpKind::Steam { period } => {
                qp.append_pair("period", &period.to_string());
                qp.append_pair("encoder", "steam");
            }
        }
    }

    Ok(url.into())
}

// --- Google Authenticator `otpauth-migration://offline?data=...` Protobuf Codec ---

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, OtpError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *buf
            .get(*pos)
            .ok_or_else(|| OtpError::InvalidMigrationPayload("unexpected EOF in varint".to_owned()))?;
        *pos += 1;
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(OtpError::InvalidMigrationPayload("varint overflow".to_owned()))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], OtpError> {
    let len = usize::try_from(read_varint(buf, pos)?)
        .map_err(|_| OtpError::InvalidMigrationPayload("length overflow".to_owned()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| OtpError::InvalidMigrationPayload("length overflow".to_owned()))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| OtpError::InvalidMigrationPayload("truncated length-delimited field".to_owned()))?;
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), OtpError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|p| *p <= buf.len())
                .ok_or_else(|| OtpError::InvalidMigrationPayload("truncated 64-bit field".to_owned()))?;
        }
        2 => {
            let _ = read_bytes(buf, pos)?;
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|p| *p <= buf.len())
                .ok_or_else(|| OtpError::InvalidMigrationPayload("truncated 32-bit field".to_owned()))?;
        }
        other => {
            return Err(OtpError::InvalidMigrationPayload(format!(
                "unsupported protobuf wire type {other}"
            )));
        }
    }
    Ok(())
}

fn decode_otp_parameters(buf: &[u8]) -> Result<OtpAccount, OtpError> {
    let mut pos = 0usize;
    let mut secret: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algo_num = 1u64;
    let mut digits_num = 1u64;
    let mut type_num = 2u64;
    let mut counter = 0u64;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => secret = read_bytes(buf, &mut pos)?.to_vec(),
            (2, 2) => {
                let raw = read_bytes(buf, &mut pos)?;
                name = String::from_utf8(raw.to_vec())
                    .map_err(|e| OtpError::InvalidMigrationPayload(e.to_string()))?;
            }
            (3, 2) => {
                let raw = read_bytes(buf, &mut pos)?;
                issuer = String::from_utf8(raw.to_vec())
                    .map_err(|e| OtpError::InvalidMigrationPayload(e.to_string()))?;
            }
            (4, 0) => algo_num = read_varint(buf, &mut pos)?,
            (5, 0) => digits_num = read_varint(buf, &mut pos)?,
            (6, 0) => type_num = read_varint(buf, &mut pos)?,
            (7, 0) => counter = read_varint(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    if secret.is_empty() {
        return Err(OtpError::InvalidMigrationPayload("empty secret in item".to_owned()));
    }

    let algorithm = match algo_num {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        other => {
            return Err(OtpError::UnsupportedAlgorithm(format!(
                "Google migration algorithm id {other}"
            )));
        }
    };

    let digits = match digits_num {
        0 | 1 => 6,
        2 => 8,
        other => {
            return Err(OtpError::InvalidMigrationPayload(format!(
                "unsupported digit count enum {other}"
            )));
        }
    };

    let kind = match type_num {
        0 | 2 => OtpKind::Totp { period: 30 },
        1 => OtpKind::Hotp { counter },
        other => {
            return Err(OtpError::InvalidMigrationPayload(format!(
                "unsupported OTP type enum {other}"
            )));
        }
    };

    let (parsed_issuer, parsed_account) = match name.split_once(':') {
        Some((iss, acc)) if issuer.is_empty() => (iss.trim().to_owned(), acc.trim().to_owned()),
        Some((iss, acc)) if iss.trim().eq_ignore_ascii_case(issuer.trim()) => {
            (issuer, acc.trim().to_owned())
        }
        _ => (issuer, name),
    };

    Ok(OtpAccount {
        issuer: parsed_issuer,
        account_name: parsed_account,
        secret,
        algorithm,
        digits,
        kind,
    })
}

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_len_field(out: &mut Vec<u8>, field_num: u64, bytes: &[u8]) {
    write_varint(out, (field_num << 3) | 2);
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn write_varint_field(out: &mut Vec<u8>, field_num: u64, val: u64) {
    write_varint(out, field_num << 3);
    write_varint(out, val);
}

/// Decode a Google Authenticator `otpauth-migration://offline?data=...` URI.
pub fn decode_google_migration_uri(uri_str: &str) -> Result<Vec<OtpAccount>, OtpError> {
    let url = Url::parse(uri_str.trim())
        .map_err(|e| OtpError::InvalidMigrationPayload(e.to_string()))?;
    if url.scheme() != "otpauth-migration" {
        return Err(OtpError::InvalidMigrationPayload(
            "scheme must be otpauth-migration".to_owned(),
        ));
    }

    let data_b64 = url
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| OtpError::InvalidMigrationPayload("missing data parameter".to_owned()))?;

    let normalized = data_b64.replace(' ', "+");
    let raw = general_purpose::STANDARD
        .decode(normalized.as_bytes())
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(normalized.as_bytes()))
        .or_else(|_| general_purpose::URL_SAFE.decode(normalized.as_bytes()))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(normalized.as_bytes()))
        .map_err(|e| OtpError::InvalidMigrationPayload(e.to_string()))?;

    let mut pos = 0usize;
    let mut accounts = Vec::new();
    while pos < raw.len() {
        let tag = read_varint(&raw, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let item_bytes = read_bytes(&raw, &mut pos)?;
                accounts.push(decode_otp_parameters(item_bytes)?);
            }
            _ => skip_field(&raw, &mut pos, wire)?,
        }
    }
    Ok(accounts)
}

/// Encode accounts into a Google Authenticator compatible `otpauth-migration://offline?data=...` URI.
pub fn encode_google_migration_uri(
    accounts: &[OtpAccount],
    batch_id: i32,
) -> Result<String, OtpError> {
    let mut payload = Vec::new();
    for acc in accounts {
        let mut item = Vec::new();
        write_len_field(&mut item, 1, &acc.secret);
        let name = if acc.issuer.is_empty() {
            acc.account_name.clone()
        } else {
            format!("{}:{}", acc.issuer, acc.account_name)
        };
        write_len_field(&mut item, 2, name.as_bytes());
        if !acc.issuer.is_empty() {
            write_len_field(&mut item, 3, acc.issuer.as_bytes());
        }
        let algo = match acc.algorithm {
            OtpAlgorithm::Sha1 => 1,
            OtpAlgorithm::Sha256 => 2,
            OtpAlgorithm::Sha512 => 3,
        };
        write_varint_field(&mut item, 4, algo);
        let digits = match acc.digits {
            8 => 2,
            _ => 1,
        };
        write_varint_field(&mut item, 5, digits);
        match acc.kind {
            OtpKind::Totp { .. } | OtpKind::Steam { .. } => {
                write_varint_field(&mut item, 6, 2);
            }
            OtpKind::Hotp { counter } => {
                write_varint_field(&mut item, 6, 1);
                write_varint_field(&mut item, 7, counter);
            }
        }
        write_len_field(&mut payload, 1, &item);
    }

    // version = 1, batch_size = 1, batch_index = 0, batch_id
    write_varint_field(&mut payload, 2, 1);
    write_varint_field(&mut payload, 3, 1);
    write_varint_field(&mut payload, 4, 0);
    write_varint_field(&mut payload, 5, u64::from(batch_id.unsigned_abs()));

    let encoded = general_purpose::STANDARD.encode(payload);
    let mut url = Url::parse("otpauth-migration://offline")
        .map_err(|e| OtpError::InvalidMigrationPayload(e.to_string()))?;
    url.query_pairs_mut().append_pair("data", &encoded);
    Ok(url.into())
}

// --- Microsoft Authenticator CSV Importer ---

fn split_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    fields.push(cur.trim().to_owned());
    fields
}

/// Import accounts from a Microsoft Authenticator / standard OTP CSV export.
/// Supports headers containing `name`/`issuer`, `username`/`account`, `secret`/`totp`, or `uri`.
pub fn parse_ms_authenticator_csv(csv_text: &str) -> Result<Vec<OtpAccount>, OtpError> {
    let mut lines = csv_text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty());

    let Some((header_line, header_raw)) = lines.next() else {
        return Ok(Vec::new());
    };
    let headers: Vec<String> = split_csv_row(header_raw)
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();

    let uri_idx = headers.iter().position(|h| h == "uri" || h == "otpauth");
    let secret_idx = headers
        .iter()
        .position(|h| h == "secret" || h == "totp" || h == "totp_secret");
    let issuer_idx = headers
        .iter()
        .position(|h| h == "issuer" || h == "name" || h == "service");
    let account_idx = headers
        .iter()
        .position(|h| h == "username" || h == "account" || h == "email");

    if uri_idx.is_none() && secret_idx.is_none() {
        return Err(OtpError::InvalidCsv {
            line: header_line,
            reason: "missing 'uri' or 'secret' column".to_owned(),
        });
    }

    let mut out = Vec::new();
    for (line_no, raw) in lines {
        let cols = split_csv_row(raw);
        if let Some(idx) = uri_idx
            && let Some(uri_val) = cols.get(idx)
            && !uri_val.is_empty()
        {
            out.push(parse_otpauth_uri(uri_val)?);
            continue;
        }
        let sec_str = secret_idx
            .and_then(|idx| cols.get(idx))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OtpError::InvalidCsv {
                line: line_no,
                reason: "empty secret column".to_owned(),
            })?;
        let secret = decode_base32_secret(sec_str)?;
        let issuer = issuer_idx
            .and_then(|idx| cols.get(idx))
            .cloned()
            .unwrap_or_default();
        let account_name = account_idx
            .and_then(|idx| cols.get(idx))
            .cloned()
            .unwrap_or_default();
        out.push(OtpAccount {
            issuer,
            account_name,
            secret,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            kind: OtpKind::Totp { period: 30 },
        });
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_hotp_vectors() {
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ];
        for (counter, exp) in expected.iter().enumerate() {
            let code = generate_hotp(secret, counter as u64, 6, OtpAlgorithm::Sha1).unwrap();
            assert_eq!(&code, exp, "counter {counter}");
        }
    }

    #[test]
    fn rfc6238_totp_vectors() {
        let sha1_secret = b"12345678901234567890";
        let sha256_secret = b"12345678901234567890123456789012";
        let sha512_secret = b"1234567890123456789012345678901234567890123456789012345678901234";

        let cases = [
            (59u64, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
        ];

        for (ts, exp1, exp256, exp512) in cases {
            assert_eq!(
                generate_totp(sha1_secret, ts, 30, 8, OtpAlgorithm::Sha1).unwrap(),
                exp1
            );
            assert_eq!(
                generate_totp(sha256_secret, ts, 30, 8, OtpAlgorithm::Sha256).unwrap(),
                exp256
            );
            assert_eq!(
                generate_totp(sha512_secret, ts, 30, 8, OtpAlgorithm::Sha512).unwrap(),
                exp512
            );
        }
    }

    #[test]
    fn previous_and_next_codes_bracket_the_current_period() {
        let totp = OtpAccount {
            issuer: "GitHub".to_owned(),
            account_name: "octocat".to_owned(),
            secret: b"12345678901234567890".to_vec(),
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            kind: OtpKind::Totp { period: 30 },
        };
        assert_eq!(totp.generate_at(59).unwrap(), "287082");
        assert_eq!(totp.previous_code_at(59).unwrap().as_deref(), Some("755224"));
        // At the end of the window the next code is the following period.
        assert_eq!(totp.next_code_at(59).unwrap().as_deref(), Some("359152"));
        // Bracketing the period at its boundary keeps both neighbours valid.
        assert_eq!(totp.previous_code_at(30).unwrap().as_deref(), Some("755224"));
        assert_eq!(totp.next_code_at(30).unwrap().as_deref(), Some("359152"));
        // Before the first period there is no previous code.
        assert_eq!(totp.previous_code_at(29).unwrap(), None);

        let steam = OtpAccount {
            issuer: "Steam".to_owned(),
            account_name: "player".to_owned(),
            secret: decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap(),
            algorithm: OtpAlgorithm::Sha1,
            digits: 5,
            kind: OtpKind::Steam { period: 30 },
        };
        let prev = steam.previous_code_at(1_700_000_000).unwrap().unwrap();
        let next = steam.next_code_at(1_700_000_000).unwrap().unwrap();
        assert_eq!(prev.len(), 5);
        assert_eq!(next.len(), 5);
        assert_ne!(prev, next);

        let hotp = OtpAccount {
            issuer: String::new(),
            account_name: String::new(),
            secret: b"12345678901234567890".to_vec(),
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            kind: OtpKind::Hotp { counter: 1 },
        };
        assert_eq!(hotp.previous_code_at(1_700_000_000).unwrap(), None);
        assert_eq!(hotp.next_code_at(1_700_000_000).unwrap(), None);

        let zero_period = OtpAccount {
            issuer: totp.issuer.clone(),
            account_name: totp.account_name.clone(),
            secret: totp.secret.clone(),
            algorithm: totp.algorithm,
            digits: totp.digits,
            kind: OtpKind::Totp { period: 0 },
        };
        assert!(zero_period.previous_code_at(59).is_err());
    }

    #[test]
    fn steam_guard_generates_five_valid_chars() {
        let secret = decode_base32_secret("JBSWY3DPEHPK3PXP").unwrap();
        let code = generate_steam_guard(&secret, 1_700_000_000, 30).unwrap();
        assert_eq!(code.len(), 5);
        assert!(code.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
    }

    #[test]
    fn otpauth_uri_round_trip() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let acc = parse_otpauth_uri(uri).unwrap();
        assert_eq!(acc.issuer, "GitHub");
        assert_eq!(acc.account_name, "alice@example.com");
        assert_eq!(acc.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(acc.digits, 6);
        assert_eq!(acc.kind, OtpKind::Totp { period: 30 });

        let formatted = to_otpauth_uri(&acc).unwrap();
        let reparsed = parse_otpauth_uri(&formatted).unwrap();
        assert_eq!(acc, reparsed);
    }

    #[test]
    fn google_migration_protobuf_round_trip() {
        let accounts = vec![
            OtpAccount {
                issuer: "GitHub".to_owned(),
                account_name: "dev@aropass.dev".to_owned(),
                secret: b"12345678901234567890".to_vec(),
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
                kind: OtpKind::Totp { period: 30 },
            },
            OtpAccount {
                issuer: "Cloudflare".to_owned(),
                account_name: "ops@aropass.dev".to_owned(),
                secret: b"abcdef1234567890".to_vec(),
                algorithm: OtpAlgorithm::Sha256,
                digits: 8,
                kind: OtpKind::Hotp { counter: 42 },
            },
        ];

        let migration_uri = encode_google_migration_uri(&accounts, 99).unwrap();
        assert!(migration_uri.starts_with("otpauth-migration://offline?data="));
        let decoded = decode_google_migration_uri(&migration_uri).unwrap();
        assert_eq!(decoded, accounts);
    }

    #[test]
    fn ms_authenticator_csv_import() {
        let csv = "\
name,username,secret
GitHub,alice@example.com,JBSWY3DPEHPK3PXP
Microsoft,\"bob,jr@outlook.com\",GEZDGNBVGY3TQOJQ
";
        let parsed = parse_ms_authenticator_csv(csv).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].issuer, "GitHub");
        assert_eq!(parsed[1].account_name, "bob,jr@outlook.com");
    }
}
