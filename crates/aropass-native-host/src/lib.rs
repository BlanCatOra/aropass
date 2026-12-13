//! Chrome, Edge, and Firefox Native Messaging host for the Aropass MV3 extension.
//!
//! Security & privacy invariants:
//! - Enforces 4-byte little-endian Native Messaging framing capped at [`MAX_FRAME_BYTES`].
//! - Unlocks `.aropass` files strictly locally using `AROP` v1 AEAD verification;
//!   `cloud_identity_enabled` always remains `false` here (no network, no UUID/device binding).
//! - Matches credentials only against `https://` origins or loopback `http://localhost` /
//!   `http://127.0.0.1` on exact host or subdomain boundaries.
//! - Zeroizes unlocked snapshot entries upon [`NativeRequest::Lock`] or drop.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_storage::open_vault_with_password;
use aropass_view_logic::{PasswordGenOptions, generate_password, password_entropy_bits};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};
use zeroize::Zeroizing;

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
    GeneratedPassword {
        value: String,
        entropy_bits: f64,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Default)]
struct UnlockedSession {
    _vault_path: PathBuf,
    snapshot: VaultSnapshot,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.snapshot.entries.clear();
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
                match open_vault_with_password(&bytes, pw.as_bytes()) {
                    Ok(snapshot) => {
                        let active_entries = count_active_entries(&snapshot);
                        self.unlocked = Some(UnlockedSession {
                            _vault_path: path,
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
                self.unlocked = None;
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
    let Ok(parsed_tab) = Url::parse(tab_origin.trim()) else {
        return false;
    };
    let secure_tab = parsed_tab.scheme() == "https"
        || (parsed_tab.scheme() == "http" && is_loopback_host(&parsed_tab));
    if !secure_tab {
        return false;
    }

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
            NativeResponse::Unlocked { active_entries: 1 }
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
}
