//! FlClash-aligned WebDAV protocol and async E2EE vault sync client:
//! - Explicit status validation (including `MKCOL 405` idempotency)
//! - Manual redirect cap (<= 5) & strict `same_origin` credential isolation
//! - Basic + Digest authentication (`MD5` / `SHA-256`)
//! - Strict full-object `206 Partial Content` verification (`Content-Range`)
//! - Optimistic concurrency (`ETag` / `If-Match`) + LWW auto-merge on `412`

use core::fmt;
use std::collections::HashMap;
use std::time::Duration;

use aropass_core::{VaultSnapshot, merge_snapshots};
use aropass_crypto::{DerivedSubkey, KdfParams};
use aropass_storage::{open_envelope_with_key, seal_envelope_with_key};
use base64::{Engine as _, engine::general_purpose};
use md5::Digest as _;
use rand_core::{OsRng, RngCore};
use reqwest::{
    Client, Method,
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, LOCATION, WWW_AUTHENTICATE},
    redirect::Policy,
};
use sha2::Sha256;
use thiserror::Error;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

/// Maximum redirects followed manually so PUT is never downgraded to GET.
pub const MAX_REDIRECTS: usize = 5;
/// Default connection timeout matching FlClash WebDAV tuning.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Default transfer timeout matching FlClash WebDAV tuning.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

/// WebDAV protocol and sync errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DavError {
    /// URL could not be parsed.
    #[error("invalid WebDAV URL: {0}")]
    InvalidUrl(String),
    /// Insecure HTTP URL rejected unless explicitly permitted.
    #[error("insecure HTTP WebDAV endpoint rejected (use HTTPS)")]
    InsecureScheme,
    /// Unexpected HTTP status code.
    #[error("WebDAV {method} {path} failed with status {status}")]
    HttpStatus {
        method: &'static str,
        path: String,
        status: u16,
    },
    /// Optimistic lock conflict (`412 Precondition Failed`).
    #[error("remote vault changed concurrently (HTTP 412 Precondition Failed)")]
    PreconditionFailed,
    /// Server returned partial 206 that does not span the whole file.
    #[error("partial 206 response does not cover complete object")]
    IncompletePartialResponse,
    /// Redirect limit exceeded.
    #[error("exceeded maximum redirect limit ({MAX_REDIRECTS})")]
    TooManyRedirects,
    /// HTTP transport failure.
    #[error("WebDAV transport error: {0}")]
    Transport(String),
    /// Local E2EE envelope or serialization error.
    #[error("vault envelope error: {0}")]
    Storage(String),
}

/// WebDAV configuration for Aropass encrypted remote backup/sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DavConfig {
    pub base_url: Url,
    pub app_dir: String,
    pub vault_filename: String,
    pub allow_insecure_http: bool,
}

impl DavConfig {
    /// Build a validated `DavConfig`. Rejects non-HTTPS unless `allow_insecure_http` is set.
    pub fn new(
        raw_url: &str,
        app_dir: impl Into<String>,
        vault_filename: impl Into<String>,
        allow_insecure_http: bool,
    ) -> Result<Self, DavError> {
        let base_url = Url::parse(raw_url.trim()).map_err(|e| DavError::InvalidUrl(e.to_string()))?;
        match base_url.scheme() {
            "https" => {}
            "http" if allow_insecure_http => {}
            "http" => return Err(DavError::InsecureScheme),
            other => return Err(DavError::InvalidUrl(format!("unsupported scheme {other}"))),
        }
        if base_url.host_str().is_none() {
            return Err(DavError::InvalidUrl("missing host".to_owned()));
        }
        Ok(Self {
            base_url,
            app_dir: app_dir.into(),
            vault_filename: vault_filename.into(),
            allow_insecure_http,
        })
    }

    /// Root collection path for Aropass files (e.g. `"/Aropass"`).
    #[must_use]
    pub fn root_path(&self) -> String {
        format!("/{}", self.app_dir.trim_matches('/'))
    }

    /// Remote encrypted vault file path (e.g. `"/Aropass/vault.aropass"`).
    #[must_use]
    pub fn vault_path(&self) -> String {
        format!("{}/{}", self.root_path(), self.vault_filename.trim_matches('/'))
    }

    /// Credential deduplication tuple ignoring filename (mirrors FlClash `DAVConnectionController`).
    #[must_use]
    pub fn connection_identity(&self, user: &str) -> (String, String) {
        (self.base_url.as_str().to_owned(), user.to_owned())
    }
}

/// WebDAV credentials stored with zeroization on drop.
#[derive(Clone)]
pub struct DavCredentials {
    pub username: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for DavCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DavCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Downloaded WebDAV object paired with its optional `ETag`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteObject {
    pub bytes: Vec<u8>,
    pub etag: Option<String>,
}

/// Result of a full WebDAV E2EE vault synchronization pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub snapshot: VaultSnapshot,
    pub etag: Option<String>,
    pub conflict_retried: bool,
}

/// WebDAV operations and their accepted HTTP status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DavMethod {
    Options,
    Mkcol,
    Put,
    Get,
    Propfind,
}

impl DavMethod {
    /// HTTP method string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Options => "OPTIONS",
            Self::Mkcol => "MKCOL",
            Self::Put => "PUT",
            Self::Get => "GET",
            Self::Propfind => "PROPFIND",
        }
    }

    /// Accepted HTTP status codes per FlClash production rules.
    /// Notably, `MKCOL` treats `405 Method Not Allowed` as idempotent success
    /// when the directory already exists.
    #[must_use]
    pub fn is_accepted_status(self, status: u16) -> bool {
        match self {
            Self::Options => matches!(status, 200 | 204),
            Self::Mkcol => matches!(status, 200 | 201 | 204 | 405),
            Self::Put => matches!(status, 200 | 201 | 204),
            Self::Get => matches!(status, 200 | 206),
            Self::Propfind => matches!(status, 200 | 207),
        }
    }

    fn to_reqwest_method(self) -> Result<Method, DavError> {
        Method::from_bytes(self.as_str().as_bytes())
            .map_err(|e| DavError::Transport(e.to_string()))
    }
}

/// Resolve a relative WebDAV path onto `base`, optionally enforcing a trailing
/// slash for collections (required by Nginx/SabreDAV/Nextcloud `MKCOL`).
pub fn resolve_dav_url(base: &Url, path: &str, collection: bool) -> Result<Url, DavError> {
    let mut url = base.clone();
    let mut segments: Vec<String> = base
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default();

    for seg in path.split('/').filter(|s| !s.is_empty()) {
        segments.push(seg.to_owned());
    }

    let joined = if segments.is_empty() {
        "/".to_owned()
    } else if collection {
        format!("/{}/", segments.join("/"))
    } else {
        format!("/{}", segments.join("/"))
    };
    url.set_path(&joined);
    Ok(url)
}

fn effective_port(url: &Url) -> Option<u16> {
    url.port_or_known_default()
}

/// Strict same-origin check used before attaching `Authorization` headers
/// across redirects (prevents credential leaks to third-party redirect targets).
#[must_use]
pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && effective_port(a) == effective_port(b)
}

/// Validate that a `206 Partial Content` response spans the complete object (`0-(len-1)/len`),
/// matching FlClash's `_coversWhole`.
#[must_use]
pub fn covers_whole_content_range(content_range: Option<&str>, body_len: usize) -> bool {
    let Some(raw) = content_range else {
        return false;
    };
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("BYTES "))
    else {
        return false;
    };
    let Some((range_part, total_str)) = rest.split_once('/') else {
        return false;
    };
    let Some((start_str, end_str)) = range_part.split_once('-') else {
        return false;
    };
    let (Ok(start), Ok(end), Ok(total)) = (
        start_str.trim().parse::<usize>(),
        end_str.trim().parse::<usize>(),
        total_str.trim().parse::<usize>(),
    ) else {
        return false;
    };
    total == body_len && start == 0 && (total == 0 || end == total - 1)
}

/// Parsed HTTP Digest challenge from `WWW-Authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub qop: Option<String>,
    pub opaque: Option<String>,
    pub algorithm: String,
}

impl DigestChallenge {
    /// Parse a `Digest ...` challenge header.
    #[must_use]
    pub fn parse(header: &str) -> Option<Self> {
        let lower = header.to_ascii_lowercase();
        let idx = lower.find("digest")?;
        let rest = header.get(idx + 6..)?.trim();
        let params = parse_kv_params(rest);
        let realm = params.get("realm")?.clone();
        let nonce = params.get("nonce")?.clone();
        Some(Self {
            realm,
            nonce,
            qop: params.get("qop").cloned(),
            opaque: params.get("opaque").cloned(),
            algorithm: params
                .get("algorithm")
                .cloned()
                .unwrap_or_else(|| "MD5".to_owned()),
        })
    }

    /// Build a `Digest` `Authorization` header value for a single request.
    #[must_use]
    pub fn authorize_header(
        &self,
        user: &str,
        password: &str,
        method: &str,
        request_uri: &str,
        nc: u32,
        cnonce: &str,
    ) -> Option<String> {
        let algo_upper = self.algorithm.to_ascii_uppercase();
        let hash_fn: fn(&str) -> String = match algo_upper.as_str() {
            "MD5" | "MD5-SESS" => md5_hex,
            "SHA-256" | "SHA-256-SESS" => sha256_hex,
            _ => return None,
        };

        let ha1_base = hash_fn(&format!("{user}:{}:{password}", self.realm));
        let ha1 = if algo_upper.ends_with("-SESS") {
            hash_fn(&format!("{ha1_base}:{}:{cnonce}", self.nonce))
        } else {
            ha1_base
        };

        let ha2 = hash_fn(&format!("{method}:{request_uri}"));
        let nc_str = format!("{nc:08x}");

        let use_auth_qop = self
            .qop
            .as_deref()
            .is_some_and(|q| q.split(',').any(|p| p.trim().eq_ignore_ascii_case("auth")));

        let response = if use_auth_qop {
            hash_fn(&format!("{ha1}:{}:{nc_str}:{cnonce}:auth:{ha2}", self.nonce))
        } else {
            hash_fn(&format!("{ha1}:{}:{ha2}", self.nonce))
        };

        let mut parts = vec![
            format!("username=\"{user}\""),
            format!("realm=\"{}\"", self.realm),
            format!("nonce=\"{}\"", self.nonce),
            format!("uri=\"{request_uri}\""),
            format!("algorithm={}", self.algorithm),
            format!("response=\"{response}\""),
        ];
        if use_auth_qop {
            parts.push("qop=auth".to_owned());
            parts.push(format!("nc={nc_str}"));
            parts.push(format!("cnonce=\"{cnonce}\""));
        }
        if let Some(op) = &self.opaque {
            parts.push(format!("opaque=\"{op}\""));
        }

        Some(format!("Digest {}", parts.join(", ")))
    }
}

/// Build an HTTP `Basic` `Authorization` header value.
#[must_use]
pub fn basic_auth_header(user: &str, password: &str) -> String {
    let encoded = general_purpose::STANDARD.encode(format!("{user}:{password}").as_bytes());
    format!("Basic {encoded}")
}

#[derive(Default)]
struct DigestState {
    challenge: Option<DigestChallenge>,
    nonce_count: u32,
}

/// Async FlClash-aligned WebDAV client with E2EE vault sync.
pub struct DavClient {
    config: DavConfig,
    creds: DavCredentials,
    http: Client,
    digest_state: Mutex<DigestState>,
}

impl DavClient {
    /// Construct a new `DavClient` with disabled automatic redirects so `PUT`
    /// methods and cross-origin `Authorization` stripping are strictly enforced.
    pub fn new(config: DavConfig, creds: DavCredentials) -> Result<Self, DavError> {
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TRANSFER_TIMEOUT)
            .build()
            .map_err(|e| DavError::Transport(e.to_string()))?;

        Ok(Self {
            config,
            creds,
            http,
            digest_state: Mutex::new(DigestState::default()),
        })
    }

    /// Borrow underlying configuration.
    #[must_use]
    pub const fn config(&self) -> &DavConfig {
        &self.config
    }

    /// Ping WebDAV server root with `OPTIONS /` (accepts `200` / `204`).
    pub async fn ping(&self) -> Result<(), DavError> {
        let _ = self.send(DavMethod::Options, "/", true, None, None).await?;
        Ok(())
    }

    /// Ensure root app collection exists (`MKCOL`, accepting `405` as already-exists).
    pub async fn ensure_root(&self) -> Result<(), DavError> {
        let root = self.config.root_path();
        let _ = self.send(DavMethod::Mkcol, &root, true, None, None).await?;
        Ok(())
    }

    /// Download remote vault bytes paired with its `ETag`, returning `Ok(None)` on `404`.
    pub async fn download_with_etag(&self) -> Result<Option<RemoteObject>, DavError> {
        let path = self.config.vault_path();
        let resp = match self.send_allowing_404(DavMethod::Get, &path, false, None, None).await? {
            Some(r) => r,
            None => return Ok(None),
        };

        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_range = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DavError::Transport(e.to_string()))?
            .to_vec();

        if status == 206 && !covers_whole_content_range(content_range.as_deref(), bytes.len()) {
            return Err(DavError::IncompletePartialResponse);
        }

        Ok(Some(RemoteObject { bytes, etag }))
    }

    /// Upload encrypted vault bytes using `PUT`, optionally guarded by `If-Match`.
    pub async fn upload_with_etag(
        &self,
        bytes: &[u8],
        if_match: Option<&str>,
    ) -> Result<Option<String>, DavError> {
        self.ensure_root().await?;
        let path = self.config.vault_path();
        let resp = self
            .send(DavMethod::Put, &path, false, Some(bytes), if_match)
            .await?;
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(etag)
    }

    /// Perform a zero-knowledge WebDAV synchronization pass:
    /// download -> decrypt -> LWW merge -> E2EE seal -> `MKCOL` + conditional `PUT`.
    /// On `412 Precondition Failed`, re-downloads, re-merges, and retries once.
    pub async fn sync_vault_snapshot(
        &self,
        local: &VaultSnapshot,
        key: &DerivedSubkey,
        salt: &[u8; 32],
        kdf_params: KdfParams,
    ) -> Result<SyncOutcome, DavError> {
        let first_remote = self.download_with_etag().await?;
        let (mut merged, mut expected_etag) = match first_remote {
            Some(obj) => {
                let remote_snap = open_envelope_with_key(&obj.bytes, key)
                    .map_err(|e| DavError::Storage(e.to_string()))?;
                (merge_snapshots(local, &remote_snap), obj.etag)
            }
            None => (local.clone(), None),
        };

        let sealed = seal_envelope_with_key(&merged, key, salt, kdf_params)
            .map_err(|e| DavError::Storage(e.to_string()))?;

        match self
            .upload_with_etag(&sealed, expected_etag.as_deref())
            .await
        {
            Ok(new_etag) => Ok(SyncOutcome {
                snapshot: merged,
                etag: new_etag,
                conflict_retried: false,
            }),
            Err(DavError::PreconditionFailed) => {
                let latest = self.download_with_etag().await?;
                if let Some(obj) = latest {
                    let remote_snap = open_envelope_with_key(&obj.bytes, key)
                        .map_err(|e| DavError::Storage(e.to_string()))?;
                    merged = merge_snapshots(&merged, &remote_snap);
                    expected_etag = obj.etag;
                } else {
                    expected_etag = None;
                }

                let resealed = seal_envelope_with_key(&merged, key, salt, kdf_params)
                    .map_err(|e| DavError::Storage(e.to_string()))?;
                let new_etag = self
                    .upload_with_etag(&resealed, expected_etag.as_deref())
                    .await?;
                Ok(SyncOutcome {
                    snapshot: merged,
                    etag: new_etag,
                    conflict_retried: true,
                })
            }
            Err(err) => Err(err),
        }
    }

    async fn authorization_header(&self, method: &str, uri: &Url, origin: &Url) -> Option<String> {
        if !same_origin(uri, origin) {
            return None;
        }
        if self.creds.username.is_empty() && self.creds.password.is_empty() {
            return None;
        }
        let mut state = self.digest_state.lock().await;
        if let Some(challenge) = state.challenge.clone() {
            state.nonce_count = state.nonce_count.saturating_add(1);
            let nc = state.nonce_count;
            let cnonce = random_cnonce();
            let req_uri = match uri.query() {
                Some(q) => format!("{}?{q}", uri.path()),
                None => uri.path().to_owned(),
            };
            if let Some(hdr) = challenge.authorize_header(
                &self.creds.username,
                &self.creds.password,
                method,
                &req_uri,
                nc,
                &cnonce,
            ) {
                return Some(hdr);
            }
        }
        Some(basic_auth_header(&self.creds.username, &self.creds.password))
    }

    async fn adopt_digest_challenge(&self, headers: &reqwest::header::HeaderMap) -> bool {
        for value in headers.get_all(WWW_AUTHENTICATE) {
            if let Ok(raw) = value.to_str()
                && let Some(chal) = DigestChallenge::parse(raw)
            {
                let mut state = self.digest_state.lock().await;
                state.challenge = Some(chal);
                state.nonce_count = 0;
                return true;
            }
        }
        false
    }

    async fn send(
        &self,
        method: DavMethod,
        path: &str,
        collection: bool,
        body: Option<&[u8]>,
        if_match: Option<&str>,
    ) -> Result<reqwest::Response, DavError> {
        match self
            .send_inner(method, path, collection, body, if_match, false)
            .await?
        {
            Some(resp) => Ok(resp),
            None => Err(DavError::HttpStatus {
                method: method.as_str(),
                path: path.to_owned(),
                status: 404,
            }),
        }
    }

    async fn send_allowing_404(
        &self,
        method: DavMethod,
        path: &str,
        collection: bool,
        body: Option<&[u8]>,
        if_match: Option<&str>,
    ) -> Result<Option<reqwest::Response>, DavError> {
        self.send_inner(method, path, collection, body, if_match, true)
            .await
    }

    async fn send_inner(
        &self,
        method: DavMethod,
        path: &str,
        collection: bool,
        body: Option<&[u8]>,
        if_match: Option<&str>,
        allow_404: bool,
    ) -> Result<Option<reqwest::Response>, DavError> {
        let origin = resolve_dav_url(&self.config.base_url, path, collection)?;
        let mut current = origin.clone();
        let mut retried_auth = false;
        let req_method = method.to_reqwest_method()?;

        for redirects in 0..=MAX_REDIRECTS {
            let mut req = self.http.request(req_method.clone(), current.clone());
            if let Some(auth) = self
                .authorization_header(method.as_str(), &current, &origin)
                .await
            {
                req = req.header(AUTHORIZATION, auth);
            }
            if let Some(bytes) = body {
                req = req
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(CONTENT_LENGTH, bytes.len())
                    .body(bytes.to_vec());
            }
            if let Some(etag) = if_match
                && same_origin(&current, &origin)
            {
                req = req.header(IF_MATCH, etag);
            }

            let resp = req
                .send()
                .await
                .map_err(|e| DavError::Transport(e.to_string()))?;
            let status = resp.status().as_u16();

            if allow_404 && status == 404 {
                return Ok(None);
            }
            if method.is_accepted_status(status) {
                return Ok(Some(resp));
            }
            if status == 412 {
                return Err(DavError::PreconditionFailed);
            }
            if status == 401
                && !retried_auth
                && same_origin(&current, &origin)
                && self.adopt_digest_challenge(resp.headers()).await
            {
                retried_auth = true;
                continue;
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
            {
                if redirects >= MAX_REDIRECTS {
                    return Err(DavError::TooManyRedirects);
                }
                current = current
                    .join(loc)
                    .map_err(|e| DavError::InvalidUrl(e.to_string()))?;
                continue;
            }

            return Err(DavError::HttpStatus {
                method: method.as_str(),
                path: path.to_owned(),
                status,
            });
        }

        Err(DavError::TooManyRedirects)
    }
}

fn random_cnonce() -> String {
    let mut buf = [0u8; 8];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn md5_hex(input: &str) -> String {
    let mut h = md5::Md5::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

fn sha256_hex(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(h.finalize())
}

fn parse_kv_params(input: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut chars = input.char_indices().peekable();
    while let Some((_, ch)) = chars.peek().copied() {
        if ch.is_whitespace() || ch == ',' {
            let _ = chars.next();
            continue;
        }
        let mut key = String::new();
        while let Some((_, c)) = chars.peek().copied() {
            if c == '=' {
                let _ = chars.next();
                break;
            }
            key.push(c.to_ascii_lowercase());
            let _ = chars.next();
        }
        let val = if matches!(chars.peek(), Some((_, '"'))) {
            let _ = chars.next();
            let mut quoted = String::new();
            for (_, c) in chars.by_ref() {
                if c == '"' {
                    break;
                }
                quoted.push(c);
            }
            quoted
        } else {
            let mut bare = String::new();
            while let Some((_, c)) = chars.peek().copied() {
                if c == ',' {
                    let _ = chars.next();
                    break;
                }
                bare.push(c);
                let _ = chars.next();
            }
            bare.trim().to_owned()
        };
        if !key.is_empty() {
            out.insert(key.trim().to_owned(), val);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn reject_insecure_http_by_default() {
        assert!(matches!(
            DavConfig::new("http://nas.local/dav", "Aropass", "vault.aropass", false),
            Err(DavError::InsecureScheme)
        ));
        assert!(
            DavConfig::new(
                "https://dav.jianguoyun.com/dav",
                "Aropass",
                "vault.aropass",
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn mkcol_405_and_flclash_status_rules() {
        assert!(DavMethod::Options.is_accepted_status(204));
        assert!(!DavMethod::Options.is_accepted_status(405));
        assert!(DavMethod::Mkcol.is_accepted_status(405));
        assert!(DavMethod::Put.is_accepted_status(201));
        assert!(DavMethod::Get.is_accepted_status(206));
    }

    #[test]
    fn same_origin_strips_cross_host_and_port_redirects() {
        let origin = Url::parse("https://dav.example.com:443/Aropass/vault.aropass").unwrap();
        let same = Url::parse("https://dav.example.com/cdn/vault.aropass").unwrap();
        let diff_host = Url::parse("https://evil.example.net/vault.aropass").unwrap();
        let diff_scheme = Url::parse("http://dav.example.com/vault.aropass").unwrap();

        assert!(same_origin(&origin, &same));
        assert!(!same_origin(&origin, &diff_host));
        assert!(!same_origin(&origin, &diff_scheme));
    }

    #[test]
    fn content_range_206_must_cover_whole_object() {
        assert!(covers_whole_content_range(Some("bytes 0-99/100"), 100));
        assert!(!covers_whole_content_range(Some("bytes 0-49/100"), 100));
        assert!(!covers_whole_content_range(Some("bytes 10-99/100"), 90));
        assert!(!covers_whole_content_range(None, 100));
    }

    #[test]
    fn digest_challenge_parse_and_rfc_authorize() {
        let hdr = "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
        let chal = DigestChallenge::parse(hdr).unwrap();
        assert_eq!(chal.realm, "testrealm@host.com");
        assert_eq!(chal.algorithm, "MD5");

        let auth = chal
            .authorize_header("Mufasa", "Circle Of Life", "GET", "/dir/index.html", 1, "0a4f113b")
            .unwrap();
        assert!(auth.contains("response=\"6629fae49393a05397450978507c4ef1\""));
    }

    #[test]
    fn resolve_collection_adds_trailing_slash() {
        let base = Url::parse("https://dav.example.com/remote.php/dav/files/user").unwrap();
        let dir = resolve_dav_url(&base, "/Aropass", true).unwrap();
        let file = resolve_dav_url(&base, "/Aropass/vault.aropass", false).unwrap();
        assert_eq!(
            dir.as_str(),
            "https://dav.example.com/remote.php/dav/files/user/Aropass/"
        );
        assert_eq!(
            file.as_str(),
            "https://dav.example.com/remote.php/dav/files/user/Aropass/vault.aropass"
        );
    }
}
