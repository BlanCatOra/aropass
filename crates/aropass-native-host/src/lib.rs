//! Chrome, Edge, and Firefox Native Messaging host for the Aropass MV3 extension.
//!
//! Security & privacy invariants:
//! - Enforces 4-byte little-endian Native Messaging framing capped at [`MAX_FRAME_BYTES`].
//! - Unlocks `.aropass` files strictly locally using `AROP` v1 AEAD verification;
//!   `cloud_identity_enabled` always remains `false` here (no network, no UUID/device binding).
//! - Matches credentials only against `https://` origins or loopback `http://localhost` /
//!   `http://127.0.0.1` on exact host or subdomain boundaries.
//! - [`NativeRequest::MatchPasskeys`] applies the same strict origin rules to stored
//!   passkey relying-party ids.
//! - [`NativeRequest::SaveCredential`] re-seals the updated snapshot to the same
//!   `vault_path` with [`seal_vault_with_password`] + [`atomic_write_bytes`], so a
//!   saved credential is durable without ever touching the network.
//! - Zeroizes the master password and every unlocked snapshot entry on
//!   [`NativeRequest::Lock`] and on drop.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_crypto::KdfParams;
use aropass_storage::{
    EnvelopeHeader, atomic_write_bytes, open_vault_with_password, seal_vault_with_password,
};
use aropass_view_logic::{PasswordGenOptions, generate_password, password_entropy_bits};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

/// Native Messaging host identifier registered in browser manifests.
pub const NATIVE_HOST_NAME: &str = "io.github.blancatora.aropass";

/// Maximum accepted Native Messaging frame size (1 MiB Chromium limit).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Framing and protocol errors emitted by the Native Messaging host.
#[derive(Debug, Error)]
pub enum NativeHostError {
    /// I/O error on stdin/stdout or vault file read.
    #[error("native messaging I/O error: {0}")]
    Io(#[from] io::Error),
    /// Frame exceeded `MAX_FRAME_BYTES` or truncated mid-frame.
    #[error("malformed native messaging frame: {0}")]
    InvalidFrame(String),
    /// JSON payload could not be parsed or serialized.
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    /// Re-sealing the updated vault to disk failed.
    #[error("vault storage error: {0}")]
    Storage(String),
}

/// Incoming RPC message from the MV3 browser extension.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeRequest {
    Ping,
    Status,
    Unlock {
        vault_path: String,
        master_password: String,
    },
    Lock,
    MatchCredentials {
        origin: String,
        #[serde(default)]
        unix_timestamp: Option<u64>,
    },
    MatchPasskeys {
        origin: String,
    },
    SaveCredential {
        origin: String,
        title: String,
        #[serde(default)]
        username: String,
        password: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        folder: Option<String>,
    },
    GeneratePassword {
        #[serde(default = "default_pw_len")]
        length: usize,
        #[serde(default = "default_true")]
        uppercase: bool,
        #[serde(default = "default_true")]
        lowercase: bool,
        #[serde(default = "default_true")]
        digits: bool,
        #[serde(default = "default_true")]
        symbols: bool,
        #[serde(default)]
        exclude_ambiguous: bool,
    },
}

const fn default_pw_len() -> usize {
    20
}

const fn default_true() -> bool {
    true
}

/// Matched credential summary returned to the browser popup before explicit autofill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedCredential {
    pub entry_id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub totp_code: Option<String>,
    pub remaining_seconds: Option<u64>,
}

/// Matching passkey summary returned to the browser popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedPasskey {
    pub entry_id: String,
    pub title: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub credential_id_b64: String,
    pub sign_count: u32,
}

/// Outgoing RPC response written to the browser extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeResponse {
    Pong {
        protocol_version: u32,
        unlocked: bool,
        cloud_identity_enabled: bool,
    },
    Status {
        unlocked: bool,
        active_entries: usize,
        cloud_identity_enabled: bool,
    },
    Unlocked {
        active_entries: usize,
    },
    Locked,
    Matches {
        origin: String,
        credentials: Vec<MatchedCredential>,
    },
    PasskeyMatches {
        origin: String,
        passkeys: Vec<MatchedPasskey>,
    },
    CredentialSaved {
        entry_id: String,
        active_entries: usize,
    },
    GeneratedPassword {
        value: String,
        entropy_bits: f64,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Unlocked vault state, including everything needed to re-seal it to disk.
struct UnlockedSession {
    vault_path: PathBuf,
    /// Zeroizing master password so `SaveCredential` can re-seal atomically.
    master_password: Zeroizing<String>,
    /// Argon2id parameters read from the envelope header on unlock.
    kdf_params: KdfParams,
    snapshot: VaultSnapshot,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.master_password.zeroize();
        // `VaultEntry` is `ZeroizeOnDrop`, so clearing wipes the entry secrets.
        self.snapshot.entries.clear();
    }
}

impl UnlockedSession {
    /// Re-seals the in-memory snapshot to `vault_path` with a fresh salt.
    fn persist(&self) -> Result<(), NativeHostError> {
        let sealed = seal_vault_with_password(
            &self.snapshot,
            self.master_password.as_bytes(),
            self.kdf_params,
        )
        .map_err(|e| NativeHostError::Storage(e.to_string()))?;
        atomic_write_bytes(&self.vault_path, &sealed)
            .map_err(|e| NativeHostError::Storage(e.to_string()))
    }

    fn active_entries(&self) -> usize {
        count_active_entries(&self.snapshot)
    }
}

/// Stateful in-memory Native Messaging host session.
#[derive(Default)]
pub struct NativeHostSession {
    unlocked: Option<UnlockedSession>,
}

impl NativeHostSession {
    /// Construct a fresh locked session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when a vault has been unlocked in memory.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Process a single [`NativeRequest`] and return the [`NativeResponse`].
    pub fn handle_request(&mut self, request: NativeRequest) -> NativeResponse {
        match request {
            NativeRequest::Ping => NativeResponse::Pong {
                protocol_version: 1,
                unlocked: self.is_unlocked(),
                cloud_identity_enabled: false,
            },
            NativeRequest::Status => NativeResponse::Status {
                unlocked: self.is_unlocked(),
                active_entries: self
                    .unlocked
                    .as_ref()
                    .map_or(0, |s| count_active_entries(&s.snapshot)),
                cloud_identity_enabled: false,
            },
            NativeRequest::Unlock {
                vault_path,
                master_password,
            } => {
                let pw = Zeroizing::new(master_password);
                if vault_path.trim().is_empty() {
                    return NativeResponse::Error {
                        code: "invalid_input".to_owned(),
                        message: "vault_path is required".to_owned(),
                    };
                }
                if pw.is_empty() {
                    return NativeResponse::Error {
                        code: "invalid_input".to_owned(),
                        message: "master_password is required".to_owned(),
                    };
                }
                let path = PathBuf::from(vault_path.trim());
                let bytes = match fs::read(&path) {
                    Ok(b) => b,
                    Err(e) => {
                        return NativeResponse::Error {
                            code: "io_error".to_owned(),
                            message: format!("failed to read vault file: {e}"),
                        };
                    }
                };
                let Ok((_, envelope, _)) = EnvelopeHeader::parse(&bytes) else {
                    return NativeResponse::Error {
                        code: "unlock_failed".to_owned(),
                        message: "not a valid .aropass envelope (bad AROP header)".to_owned(),
                    };
                };
                match open_vault_with_password(&bytes, pw.as_bytes()) {
                    Ok(snapshot) => {
                        let active_entries = count_active_entries(&snapshot);
                        let kdf_params = envelope.kdf_params;
                        let master_password = Zeroizing::new(pw.to_string());
                        self.unlocked = Some(UnlockedSession {
                            vault_path: path,
                            master_password,
                            kdf_params,
                            snapshot,
                        });
                        NativeResponse::Unlocked { active_entries }
                    }
                    Err(e) => NativeResponse::Error {
                        code: "unlock_failed".to_owned(),
                        message: e.to_string(),
                    },
                }
            }
            NativeRequest::Lock => {
                if let Some(mut session) = self.unlocked.take() {
                    session.master_password.zeroize();
                    session.snapshot.entries.clear();
                }
                NativeResponse::Locked
            }
            NativeRequest::MatchCredentials {
                origin,
                unix_timestamp,
            } => {
                let Some(session) = self.unlocked.as_ref() else {
                    return NativeResponse::Error {
                        code: "vault_locked".to_owned(),
                        message: "Vault is locked; unlock before matching credentials.".to_owned(),
                    };
                };
                let now_sec = unix_timestamp.unwrap_or_else(current_unix_seconds);
                let mut credentials: Vec<MatchedCredential> = session
                    .snapshot
                    .entries
                    .values()
                    .filter(|entry| !entry.is_deleted())
                    .filter(|entry| {
                        entry
                            .url
                            .as_deref()
                            .is_some_and(|u| origin_matches_entry(&origin, u))
                    })
                    .map(|entry| to_matched_credential(entry, now_sec))
                    .collect();
                credentials.sort_by(|a, b| {
                    a.title
                        .to_ascii_lowercase()
                        .cmp(&b.title.to_ascii_lowercase())
                });
                NativeResponse::Matches {
                    origin,
                    credentials,
                }
            }
            NativeRequest::MatchPasskeys { origin } => {
                let Some(session) = self.unlocked.as_ref() else {
                    return NativeResponse::Error {
                        code: "vault_locked".to_owned(),
                        message: "Vault is locked; unlock before matching passkeys.".to_owned(),
                    };
                };
                NativeResponse::PasskeyMatches {
                    passkeys: match_passkeys(&session.snapshot, &origin),
                    origin,
                }
            }
            NativeRequest::SaveCredential {
                origin,
                title,
                username,
                password,
                url,
                folder,
            } => {
                if self.unlocked.is_none() {
                    return NativeResponse::Error {
                        code: "vault_locked".to_owned(),
                        message: "Vault is locked; unlock before saving credentials.".to_owned(),
                    };
                }
                let Some(parsed) = secure_origin_url(&origin) else {
                    return NativeResponse::Error {
                        code: "invalid_origin".to_owned(),
                        message: "origin must be https:// or a loopback http:// URL".to_owned(),
                    };
                };
                if password.is_empty() {
                    return NativeResponse::Error {
                        code: "invalid_input".to_owned(),
                        message: "password must not be empty".to_owned(),
                    };
                }
                let Some(session) = self.unlocked.as_mut() else {
                    return NativeResponse::Error {
                        code: "vault_locked".to_owned(),
                        message: "Vault is locked; unlock before saving credentials.".to_owned(),
                    };
                };

                let now_ms = current_unix_millis();
                let target_host = parsed
                    .host_str()
                    .map(|h| h.to_ascii_lowercase().trim_start_matches("www.").to_owned())
                    .unwrap_or_default();
                let username_trimmed = username.trim();

                let existing_id = session
                    .snapshot
                    .entries
                    .iter()
                    .find(|(_, entry)| {
                        !entry.is_deleted()
                            && entry.username.eq_ignore_ascii_case(username_trimmed)
                            && entry
                                .url
                                .as_deref()
                                .and_then(normalized_host)
                                .is_some_and(|host| host == target_host)
                    })
                    .map(|(id, _)| id.clone());

                let entry_id = if let Some(existing_id) = existing_id {
                    let Some(entry) = session.snapshot.entries.get_mut(&existing_id) else {
                        return NativeResponse::Error {
                            code: "internal_error".to_owned(),
                            message: "matched entry vanished".to_owned(),
                        };
                    };
                    entry.password = password;
                    entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
                    if entry.url.is_none() {
                        entry.url = url.or_else(|| Some(origin.clone()));
                    }
                    existing_id
                } else {
                    let id = generate_entry_id_hex();
                    let resolved_title = {
                        let trimmed = title.trim();
                        if trimmed.is_empty() {
                            target_host.clone()
                        } else {
                            trimmed.to_owned()
                        }
                    };
                    session.snapshot.entries.insert(
                        id.clone(),
                        VaultEntry {
                            id: id.clone(),
                            title: resolved_title,
                            username: username_trimmed.to_owned(),
                            password,
                            url: url
                                .filter(|u| !u.trim().is_empty())
                                .or_else(|| Some(origin.clone())),
                            notes: String::new(),
                            otp: None,
                            folder: folder.filter(|f| !f.trim().is_empty()),
                            favorite: false,
                            updated_at_ms: now_ms,
                            deleted_at_ms: None,
                            attachments: Vec::new(),
                            passkeys: Vec::new(),
                        },
                    );
                    id
                };

                match session.persist() {
                    Ok(()) => NativeResponse::CredentialSaved {
                        entry_id,
                        active_entries: session.active_entries(),
                    },
                    Err(e) => NativeResponse::Error {
                        code: "io_error".to_owned(),
                        message: e.to_string(),
                    },
                }
            }
            NativeRequest::GeneratePassword {
                length,
                uppercase,
                lowercase,
                digits,
                symbols,
                exclude_ambiguous,
            } => {
                let opts = PasswordGenOptions {
                    length,
                    uppercase,
                    lowercase,
                    digits,
                    symbols,
                    exclude_ambiguous,
                };
                match generate_password(&opts) {
                    Ok(value) => NativeResponse::GeneratedPassword {
                        value,
                        entropy_bits: password_entropy_bits(&opts),
                    },
                    Err(e) => NativeResponse::Error {
                        code: "invalid_input".to_owned(),
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    /// Run the blocking Native Messaging stdio loop until clean EOF.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), NativeHostError> {
        while let Some(raw) = read_frame(reader)? {
            let response = match serde_json::from_slice::<NativeRequest>(&raw) {
                Ok(req) => self.handle_request(req),
                Err(e) => NativeResponse::Error {
                    code: "bad_request".to_owned(),
                    message: format!("invalid request JSON: {e}"),
                },
            };
            let encoded = serde_json::to_vec(&response)?;
            write_frame(writer, &encoded)?;
            writer.flush()?;
        }
        Ok(())
    }
}

fn count_active_entries(snapshot: &VaultSnapshot) -> usize {
    snapshot
        .entries
        .values()
        .filter(|entry| !entry.is_deleted())
        .count()
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_unix_millis() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Generates a 16-byte random entry id rendered as 32 lowercase hex characters.
fn generate_entry_id_hex() -> String {
    let mut bytes = [0_u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
    }
    out
}

/// Returns the parsed origin only when it is `https://` or loopback `http://`.
fn secure_origin_url(origin: &str) -> Option<Url> {
    let parsed = Url::parse(origin.trim()).ok()?;
    let secure = parsed.scheme() == "https"
        || (parsed.scheme() == "http" && is_loopback_host(&parsed));
    if secure { Some(parsed) } else { None }
}

/// Passkeys whose relying-party id (or owning entry URL) covers `origin`.
fn match_passkeys(snapshot: &VaultSnapshot, origin: &str) -> Vec<MatchedPasskey> {
    let Some(parsed) = secure_origin_url(origin) else {
        return Vec::new();
    };
    let Some(host) = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase().trim_start_matches("www.").to_owned())
        .filter(|h| !h.is_empty())
    else {
        return Vec::new();
    };

    let mut out: Vec<MatchedPasskey> = Vec::new();
    for entry in snapshot.entries.values().filter(|e| !e.is_deleted()) {
        let url_hit = entry
            .url
            .as_deref()
            .is_some_and(|u| origin_matches_entry(origin, u));
        for passkey in &entry.passkeys {
            let rp_id = passkey.rp_id.trim().to_ascii_lowercase();
            let rp_hit = !rp_id.is_empty()
                && (rp_id == host
                    || host.ends_with(&format!(".{rp_id}"))
                    || rp_id.ends_with(&format!(".{host}")));
            if rp_hit || url_hit {
                out.push(MatchedPasskey {
                    entry_id: entry.id.clone(),
                    title: entry.title.clone(),
                    rp_id: passkey.rp_id.clone(),
                    rp_name: passkey.rp_name.clone(),
                    user_name: passkey.user_name.clone(),
                    credential_id_b64: passkey.credential_id_b64.clone(),
                    sign_count: passkey.sign_count,
                });
            }
        }
    }

    out.sort_by(|a, b| {
        a.title
            .to_ascii_lowercase()
            .cmp(&b.title.to_ascii_lowercase())
            .then_with(|| a.user_name.cmp(&b.user_name))
    });
    out
}

fn to_matched_credential(entry: &VaultEntry, unix_timestamp: u64) -> MatchedCredential {
    let (totp_code, remaining_seconds) = match entry.otp.as_ref() {
        Some(otp) => (
            otp.generate_at(unix_timestamp).ok(),
            otp.remaining_seconds(unix_timestamp),
        ),
        None => (None, None),
    };
    MatchedCredential {
        entry_id: entry.id.clone(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        password: entry.password.clone(),
        url: entry.url.clone(),
        totp_code,
        remaining_seconds,
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn normalized_host(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.trim_start_matches("www.").to_owned();
    if host.is_empty() { None } else { Some(host) }
}

/// Validates whether a browser tab origin is eligible to receive credentials for `entry_url`.
///
/// Only accepts `https://` tab origins or loopback `http://` (`localhost` / `127.0.0.1` / `::1`)
/// and requires exact host match or a strict dot-delimited subdomain relationship.
#[must_use]
pub fn origin_matches_entry(tab_origin: &str, entry_url: &str) -> bool {
    let Some(parsed_tab) = secure_origin_url(tab_origin) else {
        return false;
    };

    let Some(tab_host) = parsed_tab
        .host_str()
        .map(|h| h.to_ascii_lowercase().trim_start_matches("www.").to_owned())
        .filter(|h| !h.is_empty())
    else {
        return false;
    };

    let Some(entry_host) = normalized_host(entry_url).or_else(|| {
        let candidate = format!("https://{}", entry_url.trim());
        normalized_host(&candidate)
    }) else {
        return false;
    };

    tab_host == entry_host
        || tab_host.ends_with(&format!(".{entry_host}"))
        || entry_host.ends_with(&format!(".{tab_host}"))
}

/// Reads a single 4-byte little-endian length-prefixed Native Messaging frame.
///
/// Returns `Ok(None)` cleanly on immediate EOF.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, NativeHostError> {
    let mut len_buf = [0_u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NativeHostError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(NativeHostError::InvalidFrame(
            "empty 0-byte frame is not valid JSON".to_owned(),
        ));
    }
    if len > MAX_FRAME_BYTES {
        return Err(NativeHostError::InvalidFrame(format!(
            "frame length {len} exceeds maximum {MAX_FRAME_BYTES}"
        )));
    }
    let mut payload = vec![0_u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| NativeHostError::InvalidFrame(format!("truncated frame payload: {e}")))?;
    Ok(Some(payload))
}

/// Writes a 4-byte little-endian length-prefixed Native Messaging frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), NativeHostError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NativeHostError::InvalidFrame(format!(
            "outgoing frame length {} exceeds maximum {MAX_FRAME_BYTES}",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| NativeHostError::InvalidFrame("frame length overflow".to_owned()))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

/// Build the Chromium / Edge Native Messaging host manifest JSON.
pub fn chrome_host_manifest(binary_path: &str, extension_id: &str) -> Result<String, NativeHostError> {
    let manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Aropass local encrypted vault native messaging bridge",
        "path": binary_path,
        "type": "stdio",
        "allowed_origins": [
            format!("chrome-extension://{}/", extension_id.trim())
        ]
    });
    Ok(serde_json::to_string_pretty(&manifest)?)
}

/// Build the Firefox WebExtension Native Messaging host manifest JSON.
pub fn firefox_host_manifest(binary_path: &str, addon_id: &str) -> Result<String, NativeHostError> {
    let manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Aropass local encrypted vault native messaging bridge",
        "path": binary_path,
        "type": "stdio",
        "allowed_extensions": [addon_id.trim()]
    });
    Ok(serde_json::to_string_pretty(&manifest)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use aropass_crypto::KdfParams;
    use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};
    use aropass_storage::{atomic_write_bytes, seal_vault_with_password};

    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn github_passkey() -> aropass_core::PasskeyCredential {
        aropass_core::PasskeyCredential {
            id: "pk-github".to_owned(),
            rp_id: "github.com".to_owned(),
            rp_name: "GitHub".to_owned(),
            user_handle_b64: "dXNlci1oYW5kbGU=".to_owned(),
            user_name: "octocat".to_owned(),
            credential_id_b64: "Y3JlZGVudGlhbC1pZA==".to_owned(),
            private_key_pkcs8_b64: "cGtjczg=".to_owned(),
            sign_count: 3,
            created_at_ms: 10,
        }
    }

    fn example_passkey() -> aropass_core::PasskeyCredential {
        aropass_core::PasskeyCredential {
            id: "pk-example".to_owned(),
            rp_id: "example.org".to_owned(),
            rp_name: "Example".to_owned(),
            user_handle_b64: "dXNlcg==".to_owned(),
            user_name: "bob".to_owned(),
            credential_id_b64: "ZXhhbXBsZQ==".to_owned(),
            private_key_pkcs8_b64: "cGtjczg=".to_owned(),
            sign_count: 0,
            created_at_ms: 11,
        }
    }

    fn unique_dir(name: &str) -> PathBuf {
        let mut nonce = [0_u8; 6];
        OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "aropass-native-host-{name}-{}-{:02x}{:02x}{:02x}",
            std::process::id(),
            nonce[0],
            nonce[1],
            nonce[2]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_sample_vault(dir: &std::path::Path) -> PathBuf {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "1".to_owned(),
            VaultEntry {
                id: "1".to_owned(),
                title: "GitHub".to_owned(),
                username: "octocat".to_owned(),
                password: "gh-secret-password".to_owned(),
                url: Some("https://github.com/login".to_owned()),
                notes: String::new(),
                otp: Some(OtpAccount {
                    issuer: "GitHub".to_owned(),
                    account_name: "octocat".to_owned(),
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
                passkeys: vec![github_passkey()],
            },
        );
        snap.entries.insert(
            "2".to_owned(),
            VaultEntry {
                id: "2".to_owned(),
                title: "Deleted GitHub".to_owned(),
                username: "old".to_owned(),
                password: "old".to_owned(),
                url: Some("https://github.com".to_owned()),
                notes: String::new(),
                otp: None,
                folder: None,
                favorite: false,
                updated_at_ms: 100,
                deleted_at_ms: Some(200),
                attachments: Vec::new(),
                passkeys: vec![github_passkey()],
            },
        );
        snap.entries.insert(
            "3".to_owned(),
            VaultEntry {
                id: "3".to_owned(),
                title: "Example Org".to_owned(),
                username: "bob".to_owned(),
                password: "example-secret".to_owned(),
                url: Some("https://example.org".to_owned()),
                notes: String::new(),
                otp: None,
                folder: None,
                favorite: false,
                updated_at_ms: 100,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: vec![example_passkey()],
            },
        );
        let bytes = seal_vault_with_password(&snap, b"vault-pass-99", test_kdf()).unwrap();
        let file = dir.join("test.aropass");
        atomic_write_bytes(&file, &bytes).unwrap();
        file
    }

    #[test]
    fn framing_roundtrip_and_limits() {
        let mut buf = Vec::new();
        let msg = br#"{"type":"ping"}"#;
        write_frame(&mut buf, msg).unwrap();

        let mut reader = Cursor::new(buf);
        let decoded = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_frame(&mut reader).unwrap().is_none());

        let too_large = (MAX_FRAME_BYTES as u32 + 1).to_le_bytes();
        let err = read_frame(&mut Cursor::new(too_large)).unwrap_err();
        assert!(matches!(err, NativeHostError::InvalidFrame(_)));
    }

    #[test]
    fn origin_matching_enforces_https_or_loopback_and_host_boundaries() {
        assert!(origin_matches_entry(
            "https://gist.github.com",
            "https://github.com/login"
        ));
        assert!(origin_matches_entry(
            "http://127.0.0.1:8080",
            "http://127.0.0.1"
        ));
        assert!(!origin_matches_entry(
            "https://evil-github.com",
            "https://github.com"
        ));
        assert!(!origin_matches_entry(
            "http://github.com",
            "https://github.com"
        ));
        assert!(!origin_matches_entry(
            "javascript:alert(1)",
            "https://github.com"
        ));
        assert!(!origin_matches_entry(
            "file:///tmp/phish.html",
            "https://github.com"
        ));
    }

    #[test]
    fn stdio_session_unlocks_matches_generates_and_locks_cleanly() {
        let dir = std::env::temp_dir().join("aropass_native_host_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vault_file = build_sample_vault(&dir);

        let requests = vec![
            NativeRequest::Ping,
            NativeRequest::MatchCredentials {
                origin: "https://github.com".to_owned(),
                unix_timestamp: Some(59),
            },
            NativeRequest::Unlock {
                vault_path: vault_file.to_string_lossy().into_owned(),
                master_password: "vault-pass-99".to_owned(),
            },
            NativeRequest::MatchCredentials {
                origin: "https://gist.github.com".to_owned(),
                unix_timestamp: Some(59),
            },
            NativeRequest::GeneratePassword {
                length: 24,
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: true,
            },
            NativeRequest::Lock,
            NativeRequest::Status,
        ];

        let mut in_bytes = Vec::new();
        for req in requests {
            let json = serde_json::to_vec(&req).unwrap();
            write_frame(&mut in_bytes, &json).unwrap();
        }

        let mut host = NativeHostSession::new();
        let mut reader = io::BufReader::new(Cursor::new(in_bytes));
        let mut out_bytes = Vec::new();
        host.serve_stdio(&mut reader, &mut out_bytes).unwrap();
        assert!(!host.is_unlocked());

        let mut out_reader = Cursor::new(out_bytes);
        let mut responses = Vec::new();
        while let Some(frame) = read_frame(&mut out_reader).unwrap() {
            responses.push(serde_json::from_slice::<NativeResponse>(&frame).unwrap());
        }
        assert_eq!(responses.len(), 7);
        assert!(matches!(
            responses[0],
            NativeResponse::Pong {
                unlocked: false,
                cloud_identity_enabled: false,
                ..
            }
        ));
        assert!(matches!(responses[1], NativeResponse::Error { .. }));
        assert!(matches!(
            responses[2],
            NativeResponse::Unlocked { active_entries: 2 }
        ));
        if let NativeResponse::Matches { credentials, .. } = &responses[3] {
            assert_eq!(credentials.len(), 1);
            assert_eq!(credentials[0].username, "octocat");
            assert_eq!(credentials[0].totp_code.as_deref(), Some("287082"));
            assert_eq!(credentials[0].remaining_seconds, Some(1));
        } else {
            panic!("expected Matches response");
        }
        if let NativeResponse::GeneratedPassword { value, entropy_bits } = &responses[4] {
            assert_eq!(value.chars().count(), 24);
            assert!(*entropy_bits > 120.0);
        } else {
            panic!("expected GeneratedPassword response");
        }
        assert!(matches!(responses[5], NativeResponse::Locked));
        assert!(matches!(
            responses[6],
            NativeResponse::Status {
                unlocked: false,
                active_entries: 0,
                cloud_identity_enabled: false
            }
        ));

        let chrome_json = chrome_host_manifest("C:\\aropass\\aropass-native-host.exe", "ext123").unwrap();
        assert!(chrome_json.contains("chrome-extension://ext123/"));
        let firefox_json = firefox_host_manifest("/usr/bin/aropass-native-host", "aropass@example.org").unwrap();
        assert!(firefox_json.contains("aropass@example.org"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_passkeys_enforces_strict_origin_and_rp_id_boundaries() {
        let dir = unique_dir("passkeys");
        let vault_file = build_sample_vault(&dir);

        let mut host = NativeHostSession::new();
        // Locked vault reports vault_locked.
        assert!(matches!(
            host.handle_request(NativeRequest::MatchPasskeys {
                origin: "https://github.com".to_owned(),
            }),
            NativeResponse::Error { ref code, .. } if code == "vault_locked"
        ));

        assert!(matches!(
            host.handle_request(NativeRequest::Unlock {
                vault_path: vault_file.to_string_lossy().into_owned(),
                master_password: "vault-pass-99".to_owned(),
            }),
            NativeResponse::Unlocked { active_entries: 2 }
        ));

        // Exact host match.
        match host.handle_request(NativeRequest::MatchPasskeys {
            origin: "https://github.com".to_owned(),
        }) {
            NativeResponse::PasskeyMatches { origin, passkeys } => {
                assert_eq!(origin, "https://github.com");
                assert_eq!(passkeys.len(), 1);
                assert_eq!(passkeys[0].entry_id, "1");
                assert_eq!(passkeys[0].rp_id, "github.com");
                assert_eq!(passkeys[0].user_name, "octocat");
                assert_eq!(passkeys[0].sign_count, 3);
            }
            other => panic!("expected PasskeyMatches, got {other:?}"),
        }

        // Sub-domain boundary match.
        match host.handle_request(NativeRequest::MatchPasskeys {
            origin: "https://gist.github.com".to_owned(),
        }) {
            NativeResponse::PasskeyMatches { passkeys, .. } => assert_eq!(passkeys.len(), 1),
            other => panic!("expected PasskeyMatches, got {other:?}"),
        }

        // Spoofed suffix host must not match, and the deleted tombstone is skipped.
        match host.handle_request(NativeRequest::MatchPasskeys {
            origin: "https://evil-github.com".to_owned(),
        }) {
            NativeResponse::PasskeyMatches { passkeys, .. } => {
                assert!(passkeys.is_empty(), "spoofed suffix origin must not match");
            }
            other => panic!("expected PasskeyMatches, got {other:?}"),
        }

        // Unrelated relying party is not leaked to a github origin.
        match host.handle_request(NativeRequest::MatchPasskeys {
            origin: "https://example.org".to_owned(),
        }) {
            NativeResponse::PasskeyMatches { passkeys, .. } => {
                assert_eq!(passkeys.len(), 1);
                assert_eq!(passkeys[0].rp_id, "example.org");
            }
            other => panic!("expected PasskeyMatches, got {other:?}"),
        }

        // Non-HTTPS / non-loopback origins never receive passkeys.
        for origin in [
            "http://github.com",
            "javascript:alert(1)",
            "file:///tmp/phish.html",
            "not a url at all",
        ] {
            match host.handle_request(NativeRequest::MatchPasskeys {
                origin: origin.to_owned(),
            }) {
                NativeResponse::PasskeyMatches { passkeys, .. } => {
                    assert!(passkeys.is_empty(), "{origin} must not match");
                }
                other => panic!("expected PasskeyMatches, got {other:?}"),
            }
        }

        // Loopback http origin is allowed and matches nothing here (no passkeys).
        match host.handle_request(NativeRequest::MatchPasskeys {
            origin: "http://127.0.0.1:8080".to_owned(),
        }) {
            NativeResponse::PasskeyMatches { passkeys, .. } => assert!(passkeys.is_empty()),
            other => panic!("expected PasskeyMatches, got {other:?}"),
        }

        let locked = host.handle_request(NativeRequest::Lock);
        assert!(matches!(locked, NativeResponse::Locked));
        assert!(!host.is_unlocked());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_credential_validates_origin_and_persists_an_encrypted_vault() {
        let dir = unique_dir("savecred");
        let vault_file = build_sample_vault(&dir);
        let vault_path = vault_file.to_string_lossy().into_owned();

        let mut host = NativeHostSession::new();
        // Locked vault is rejected before anything else.
        assert!(matches!(
            host.handle_request(NativeRequest::SaveCredential {
                origin: "https://mail.proton.me".to_owned(),
                title: "Proton".to_owned(),
                username: "alice@pm.me".to_owned(),
                password: "pw".to_owned(),
                url: None,
                folder: None,
            }),
            NativeResponse::Error { ref code, .. } if code == "vault_locked"
        ));

        assert!(matches!(
            host.handle_request(NativeRequest::Unlock {
                vault_path: vault_path.clone(),
                master_password: "vault-pass-99".to_owned(),
            }),
            NativeResponse::Unlocked { active_entries: 2 }
        ));

        // Invalid origin and empty password are rejected.
        for origin in ["http://mail.proton.me", "chrome://settings", "ftp://x.test"] {
            assert!(matches!(
                host.handle_request(NativeRequest::SaveCredential {
                    origin: origin.to_owned(),
                    title: "Proton".to_owned(),
                    username: "alice@pm.me".to_owned(),
                    password: "pw".to_owned(),
                    url: None,
                    folder: None,
                }),
                NativeResponse::Error { ref code, .. } if code == "invalid_origin"
            ));
        }
        assert!(matches!(
            host.handle_request(NativeRequest::SaveCredential {
                origin: "https://mail.proton.me".to_owned(),
                title: "Proton".to_owned(),
                username: "alice@pm.me".to_owned(),
                password: String::new(),
                url: None,
                folder: None,
            }),
            NativeResponse::Error { ref code, .. } if code == "invalid_input"
        ));

        // Fresh credential is inserted with a random 32-hex-character id.
        let first_id = match host.handle_request(NativeRequest::SaveCredential {
            origin: "https://mail.proton.me".to_owned(),
            title: "Proton Mail".to_owned(),
            username: "alice@pm.me".to_owned(),
            password: "Strong!Proton99".to_owned(),
            url: None,
            folder: Some("Mail".to_owned()),
        }) {
            NativeResponse::CredentialSaved {
                entry_id,
                active_entries,
            } => {
                assert_eq!(active_entries, 3);
                assert_eq!(entry_id.len(), 32);
                assert!(entry_id.bytes().all(|b| b.is_ascii_hexdigit()));
                entry_id
            }
            other => panic!("expected CredentialSaved, got {other:?}"),
        };

        // Saving again for the same normalized host + username updates in place.
        let second_id = match host.handle_request(NativeRequest::SaveCredential {
            origin: "https://mail.proton.me".to_owned(),
            title: "Proton Mail".to_owned(),
            username: "alice@pm.me".to_owned(),
            password: "Rotated!Proton2026".to_owned(),
            url: Some("https://mail.proton.me/login".to_owned()),
            folder: None,
        }) {
            NativeResponse::CredentialSaved {
                entry_id,
                active_entries,
            } => {
                assert_eq!(active_entries, 3, "an update must not add a new entry");
                entry_id
            }
            other => panic!("expected CredentialSaved, got {other:?}"),
        };
        assert_eq!(first_id, second_id);

        // The file on disk is a real AROP envelope holding the new secret.
        let on_disk = fs::read(&vault_file).unwrap();
        assert_eq!(&on_disk[0..4], b"AROP");
        assert!(
            !on_disk
                .windows(9)
                .any(|w| w == b"Rotated!P"),
            "the updated password must never appear in cleartext"
        );

        // Re-lock, then unlock from a brand-new session: the credential is there.
        assert!(matches!(
            host.handle_request(NativeRequest::Lock),
            NativeResponse::Locked
        ));
        drop(host);

        let mut fresh = NativeHostSession::new();
        assert!(matches!(
            fresh.handle_request(NativeRequest::Unlock {
                vault_path: vault_path.clone(),
                master_password: "vault-pass-99".to_owned(),
            }),
            NativeResponse::Unlocked { active_entries: 3 }
        ));
        match fresh.handle_request(NativeRequest::MatchCredentials {
            origin: "https://mail.proton.me".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        }) {
            NativeResponse::Matches { credentials, .. } => {
                assert_eq!(credentials.len(), 1);
                assert_eq!(credentials[0].username, "alice@pm.me");
                assert_eq!(credentials[0].password, "Rotated!Proton2026");
                assert_eq!(credentials[0].title, "Proton Mail");
                assert_eq!(
                    credentials[0].url.as_deref(),
                    Some("https://mail.proton.me")
                );
            }
            other => panic!("expected Matches, got {other:?}"),
        }

        // The original vault still opens with the original master password and
        // an unrelated origin still returns nothing.
        match fresh.handle_request(NativeRequest::MatchCredentials {
            origin: "https://unrelated.example".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        }) {
            NativeResponse::Matches { credentials, .. } => assert!(credentials.is_empty()),
            other => panic!("expected Matches, got {other:?}"),
        }

        let mut other_pw = NativeHostSession::new();
        assert!(matches!(
            other_pw.handle_request(NativeRequest::Unlock {
                vault_path: vault_path.clone(),
                master_password: "wrong-password".to_owned(),
            }),
            NativeResponse::Error { ref code, .. } if code == "unlock_failed"
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
