//! HTTP client for Bitwarden / Vaultwarden prelogin, OAuth2 token login,
//! vault sync, and cipher CRUD operations.

use core::fmt;
use std::collections::BTreeMap;
use std::time::Duration;

use aropass_core::VaultEntry;
use reqwest::header::CONTENT_TYPE;
use reqwest::redirect::Policy;
use reqwest::{Client, Method};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{SymmetricKey, encrypt_aes256_cbc_hmac, validate_kdf_safety_floor};
use crate::mapper::{
    BitwardenCipherDto, BitwardenFolderDto, cipher_to_vault_entry, decrypt_folders,
    vault_entry_to_cipher_request,
};
use crate::{BitwardenError, BitwardenKdf, ServerEndpoints};

const KDF_TYPE_PBKDF2_SHA256: u32 = 0;
const KDF_TYPE_ARGON2ID: u32 = 1;

/// Bounded retry policy for transient Bitwarden/Vaultwarden throttling responses (`429` / `503`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BwRetryPolicy {
    pub max_retries: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for BwRetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(5),
        }
    }
}

fn parse_retry_after_secs(header_val: &str) -> Option<u64> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn retry_delay_from_headers(
    policy: &BwRetryPolicy,
    headers: &reqwest::header::HeaderMap,
    attempt: u32,
) -> Duration {
    if let Some(secs) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_retry_after_secs)
    {
        return Duration::from_secs(secs).min(policy.max_delay);
    }
    let multiplier = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
    policy
        .base_delay
        .saturating_mul(multiplier)
        .min(policy.max_delay)
}

#[derive(Serialize)]
struct CreateFolderRequest<'a> {
    name: &'a str,
}

/// Two-factor authentication proof attached to `/identity/connect/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorSubmission {
    pub provider: u32,
    pub token: String,
    pub remember: bool,
}

/// Login parameters sent to `/identity/connect/token`.
#[derive(Clone)]
pub struct LoginRequest {
    pub email: String,
    pub master_password_hash: String,
    pub device_identifier: String,
    pub device_name: String,
    pub two_factor: Option<TwoFactorSubmission>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("master_password_hash", &"[REDACTED]")
            .field("device_identifier", &self.device_identifier)
            .field("device_name", &self.device_name)
            .field("has_two_factor", &self.two_factor.is_some())
            .finish()
    }
}

/// Authenticated Bitwarden/Vaultwarden OAuth2 session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AuthSession {
    pub access_token: String,
    pub refresh_token: Option<String>,
    #[zeroize(skip)]
    pub expires_in: u64,
    pub protected_symmetric_key: Option<String>,
    #[zeroize(skip)]
    pub kdf: Option<BitwardenKdf>,
}

impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("access_token", &"[REDACTED]")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_in", &self.expires_in)
            .field("has_protected_key", &self.protected_symmetric_key.is_some())
            .field("kdf", &self.kdf)
            .finish()
    }
}

/// Outcome of a password login attempt.
#[derive(Debug, Clone)]
pub enum AuthOutcome {
    Authenticated(AuthSession),
    TwoFactorRequired { providers: Vec<u32> },
}

/// Full decrypted snapshot downloaded from `GET /api/sync`.
#[derive(Debug, Clone)]
pub struct SyncedBitwardenVault {
    pub folders: BTreeMap<String, String>,
    pub entries: Vec<VaultEntry>,
    pub skipped_cipher_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreloginResponse {
    kdf: u32,
    kdf_iterations: u32,
    #[serde(default)]
    kdf_memory: Option<u32>,
    #[serde(default)]
    kdf_parallelism: Option<u32>,
}

#[derive(Serialize)]
struct PreloginRequest<'a> {
    email: &'a str,
}

#[derive(Deserialize)]
struct TokenSuccessResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
    #[serde(default, rename = "Key")]
    key: Option<String>,
    #[serde(default, rename = "Kdf")]
    kdf: Option<u32>,
    #[serde(default, rename = "KdfIterations")]
    kdf_iterations: Option<u32>,
    #[serde(default, rename = "KdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(default, rename = "KdfParallelism")]
    kdf_parallelism: Option<u32>,
}

const fn default_expires_in() -> u64 {
    3600
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default, rename = "TwoFactorProviders")]
    two_factor_providers: Option<Vec<serde_json::Value>>,
    #[serde(default, rename = "TwoFactorProviders2")]
    two_factor_providers2: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncApiResponse {
    #[serde(default)]
    folders: Vec<BitwardenFolderDto>,
    #[serde(default)]
    ciphers: Vec<BitwardenCipherDto>,
}

#[derive(Deserialize)]
struct CipherIdResponse {
    id: String,
}

fn parse_kdf_fields(
    kdf: u32,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<BitwardenKdf, BitwardenError> {
    let parsed = match kdf {
        KDF_TYPE_PBKDF2_SHA256 => BitwardenKdf::Pbkdf2Sha256 { iterations },
        KDF_TYPE_ARGON2ID => BitwardenKdf::Argon2id {
            iterations,
            memory_mib: memory.unwrap_or(64),
            parallelism: parallelism.unwrap_or(4),
        },
        other => {
            return Err(BitwardenError::Api {
                status: 400,
                message: format!("unsupported KDF algorithm code: {other}"),
            });
        }
    };
    validate_kdf_safety_floor(parsed)?;
    Ok(parsed)
}

fn parse_token_session(resp: TokenSuccessResponse) -> Result<AuthSession, BitwardenError> {
    let kdf = match (resp.kdf, resp.kdf_iterations) {
        (Some(k), Some(iters)) => Some(parse_kdf_fields(
            k,
            iters,
            resp.kdf_memory,
            resp.kdf_parallelism,
        )?),
        _ => None,
    };
    Ok(AuthSession {
        access_token: resp.access_token,
        refresh_token: resp.refresh_token,
        expires_in: resp.expires_in,
        protected_symmetric_key: resp.key,
        kdf,
    })
}

fn extract_two_factor_providers(err: &TokenErrorResponse) -> Vec<u32> {
    let mut providers = Vec::new();
    if let Some(map) = &err.two_factor_providers2 {
        for key in map.keys() {
            if let Ok(num) = key.parse::<u32>() {
                providers.push(num);
            }
        }
    }
    if providers.is_empty()
        && let Some(arr) = &err.two_factor_providers
    {
        for item in arr {
            if let Some(num) = item.as_u64().and_then(|v| u32::try_from(v).ok()) {
                providers.push(num);
            } else if let Some(s) = item.as_str()
                && let Ok(num) = s.parse::<u32>()
            {
                providers.push(num);
            }
        }
    }
    providers.sort_unstable();
    providers.dedup();
    providers
}

/// Bitwarden / Vaultwarden async HTTP protocol client.
#[derive(Debug, Clone)]
pub struct BitwardenClient {
    endpoints: ServerEndpoints,
    http: Client,
    retry_policy: BwRetryPolicy,
}

impl BitwardenClient {
    /// Creates a client with redirect following disabled so auth tokens never cross origins.
    pub fn new(endpoints: ServerEndpoints) -> Result<Self, BitwardenError> {
        Self::with_retry_policy(endpoints, BwRetryPolicy::default())
    }

    /// Creates a client with an explicit bounded retry policy for transient
    /// `429` / `503` throttling responses.
    pub fn with_retry_policy(
        endpoints: ServerEndpoints,
        retry_policy: BwRetryPolicy,
    ) -> Result<Self, BitwardenError> {
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| BitwardenError::Http(e.to_string()))?;
        Ok(Self {
            endpoints,
            http,
            retry_policy,
        })
    }

    #[must_use]
    pub const fn endpoints(&self) -> &ServerEndpoints {
        &self.endpoints
    }

    #[must_use]
    pub const fn retry_policy(&self) -> BwRetryPolicy {
        self.retry_policy
    }

    async fn send_with_retry<F>(&self, build: F) -> Result<reqwest::Response, BitwardenError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut attempt = 0u32;
        loop {
            let resp = build()
                .send()
                .await
                .map_err(|e| BitwardenError::Http(e.to_string()))?;
            let status = resp.status().as_u16();
            if matches!(status, 429 | 503) && attempt < self.retry_policy.max_retries {
                let delay = retry_delay_from_headers(&self.retry_policy, resp.headers(), attempt);
                drop(resp);
                attempt = attempt.saturating_add(1);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }
            return Ok(resp);
        }
    }

    async fn ensure_success(
        resp: reqwest::Response,
    ) -> Result<reqwest::Response, BitwardenError> {
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(BitwardenError::Unauthorized);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Api {
                status: status.as_u16(),
                message: text,
            });
        }
        Ok(resp)
    }

    fn identity_path(&self, suffix: &str) -> String {
        format!(
            "{}/{}",
            self.endpoints.identity_url.as_str().trim_end_matches('/'),
            suffix.trim_start_matches('/')
        )
    }

    fn api_path(&self, suffix: &str) -> String {
        format!(
            "{}/{}",
            self.endpoints.api_url.as_str().trim_end_matches('/'),
            suffix.trim_start_matches('/')
        )
    }

    async fn send_json_request<B: Serialize>(
        &self,
        method: Method,
        url: String,
        access_token: Option<&str>,
        payload: &B,
    ) -> Result<reqwest::Response, BitwardenError> {
        let body =
            serde_json::to_vec(payload).map_err(|e| BitwardenError::Decode(e.to_string()))?;
        self.send_with_retry(|| {
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(body.clone());
            if let Some(token) = access_token {
                req = req.bearer_auth(token);
            }
            req
        })
        .await
    }

    async fn read_json_response<T: DeserializeOwned>(
        resp: reqwest::Response,
    ) -> Result<T, BitwardenError> {
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| BitwardenError::Http(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| BitwardenError::Decode(e.to_string()))
    }

    /// Queries `/identity/accounts/prelogin` and enforces KDF safety bounds.
    pub async fn prelogin(&self, email: &str) -> Result<BitwardenKdf, BitwardenError> {
        let normalized_email = email.trim().to_ascii_lowercase();
        let url = self.identity_path("accounts/prelogin");
        let resp = self
            .send_json_request(
                Method::POST,
                url,
                None,
                &PreloginRequest {
                    email: &normalized_email,
                },
            )
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Api {
                status: status.as_u16(),
                message: text,
            });
        }

        let parsed: PreloginResponse = Self::read_json_response(resp).await?;
        parse_kdf_fields(
            parsed.kdf,
            parsed.kdf_iterations,
            parsed.kdf_memory,
            parsed.kdf_parallelism,
        )
    }

    /// Authenticates via `/identity/connect/token` using master password hash (+ optional 2FA).
    pub async fn login_password(&self, req: &LoginRequest) -> Result<AuthOutcome, BitwardenError> {
        let normalized_email = req.email.trim().to_ascii_lowercase();
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_owned()),
            ("username", normalized_email),
            ("password", req.master_password_hash.clone()),
            ("scope", "api offline_access".to_owned()),
            ("client_id", "desktop".to_owned()),
            ("deviceType", "2".to_owned()),
            ("deviceIdentifier", req.device_identifier.clone()),
            ("deviceName", req.device_name.clone()),
        ];

        if let Some(ref tf) = req.two_factor {
            form.push(("twoFactorProvider", tf.provider.to_string()));
            form.push(("twoFactorToken", tf.token.clone()));
            form.push(("twoFactorRemember", if tf.remember { "1" } else { "0" }.to_owned()));
        }

        let url = self.identity_path("connect/token");
        let resp = self
            .http
            .post(url)
            .form(&form)
            .send()
            .await
            .map_err(|e| BitwardenError::Http(e.to_string()))?;

        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| BitwardenError::Http(e.to_string()))?;

        if status.is_success() {
            let ok_payload: TokenSuccessResponse = serde_json::from_slice(&body)
                .map_err(|e| BitwardenError::Decode(e.to_string()))?;
            let session = parse_token_session(ok_payload)?;
            return Ok(AuthOutcome::Authenticated(session));
        }

        if status.as_u16() == 400
            && let Ok(err_payload) = serde_json::from_slice::<TokenErrorResponse>(&body)
        {
            let providers = extract_two_factor_providers(&err_payload);
            if !providers.is_empty() {
                return Ok(AuthOutcome::TwoFactorRequired { providers });
            }
            if let Some(desc) = err_payload.error_description {
                return Err(BitwardenError::Api {
                    status: 400,
                    message: desc,
                });
            }
        }

        if status.as_u16() == 401 {
            return Err(BitwardenError::Unauthorized);
        }

        Err(BitwardenError::Api {
            status: status.as_u16(),
            message: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    /// Renews an access token using a previously issued `refresh_token`.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<AuthSession, BitwardenError> {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", "desktop"),
        ];
        let url = self.identity_path("connect/token");
        let resp = self
            .http
            .post(url)
            .form(&form)
            .send()
            .await
            .map_err(|e| BitwardenError::Http(e.to_string()))?;

        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(BitwardenError::Unauthorized);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Api {
                status: status.as_u16(),
                message: text,
            });
        }
        let ok_payload: TokenSuccessResponse = Self::read_json_response(resp).await?;
        parse_token_session(ok_payload)
    }

    /// Downloads and client-side decrypts folders and ciphers via `GET /api/sync`.
    pub async fn sync_vault(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
    ) -> Result<SyncedBitwardenVault, BitwardenError> {
        let url = self.api_path("sync");
        let resp = self
            .send_with_retry(|| self.http.get(url.clone()).bearer_auth(access_token))
            .await?;

        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(BitwardenError::Unauthorized);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Api {
                status: status.as_u16(),
                message: text,
            });
        }

        let payload: SyncApiResponse = Self::read_json_response(resp).await?;

        let folders = decrypt_folders(vault_key, &payload.folders)?;
        let mut entries = Vec::with_capacity(payload.ciphers.len());
        let mut skipped_cipher_count = 0_usize;

        for cipher in &payload.ciphers {
            match cipher_to_vault_entry(vault_key, cipher, &folders)? {
                Some(entry) => entries.push(entry),
                None => skipped_cipher_count += 1,
            }
        }

        Ok(SyncedBitwardenVault {
            folders,
            entries,
            skipped_cipher_count,
        })
    }

    /// Encrypts and creates a folder on the server via `POST /api/folders`.
    pub async fn create_folder(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
        folder_name: &str,
    ) -> Result<BitwardenFolderDto, BitwardenError> {
        let encrypted_name = encrypt_aes256_cbc_hmac(vault_key, folder_name.as_bytes())?;
        let payload = CreateFolderRequest {
            name: &encrypted_name,
        };
        let url = self.api_path("folders");
        let resp = self
            .send_json_request(Method::POST, url, Some(access_token), &payload)
            .await?;
        let resp = Self::ensure_success(resp).await?;
        Self::read_json_response(resp).await
    }

    /// Encrypts and creates a cipher on the server via `POST /api/ciphers`, returning remote ID.
    pub async fn create_cipher(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
        entry: &VaultEntry,
    ) -> Result<String, BitwardenError> {
        self.create_cipher_in_folder(access_token, vault_key, entry, None)
            .await
    }

    /// Encrypts and creates a cipher possibly filed under `folder_id`.
    pub async fn create_cipher_in_folder(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
        entry: &VaultEntry,
        folder_id: Option<String>,
    ) -> Result<String, BitwardenError> {
        let payload = vault_entry_to_cipher_request(vault_key, entry, folder_id)?;
        let url = self.api_path("ciphers");
        let resp = self
            .send_json_request(Method::POST, url, Some(access_token), &payload)
            .await?;
        let resp = Self::ensure_success(resp).await?;
        let created: CipherIdResponse = Self::read_json_response(resp).await?;
        Ok(created.id)
    }

    /// Encrypts and updates a remote cipher via `PUT /api/ciphers/{remote_id}`.
    pub async fn update_cipher(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
        remote_id: &str,
        entry: &VaultEntry,
    ) -> Result<(), BitwardenError> {
        self.update_cipher_in_folder(access_token, vault_key, remote_id, entry, None)
            .await
    }

    /// Encrypts and updates a remote cipher possibly reassigning its `folder_id`.
    pub async fn update_cipher_in_folder(
        &self,
        access_token: &str,
        vault_key: &SymmetricKey,
        remote_id: &str,
        entry: &VaultEntry,
        folder_id: Option<String>,
    ) -> Result<(), BitwardenError> {
        let payload = vault_entry_to_cipher_request(vault_key, entry, folder_id)?;
        let url = self.api_path(&format!("ciphers/{remote_id}"));
        let resp = self
            .send_json_request(Method::PUT, url, Some(access_token), &payload)
            .await?;
        let _ = Self::ensure_success(resp).await?;
        Ok(())
    }

    /// Moves a cipher to trash (`soft_delete=true`) or permanently deletes it.
    pub async fn delete_cipher(
        &self,
        access_token: &str,
        remote_id: &str,
        soft_delete: bool,
    ) -> Result<(), BitwardenError> {
        let (method, url) = if soft_delete {
            (
                Method::PUT,
                self.api_path(&format!("ciphers/{remote_id}/delete")),
            )
        } else {
            (Method::DELETE, self.api_path(&format!("ciphers/{remote_id}")))
        };
        let resp = self
            .send_with_retry(|| {
                self.http
                    .request(method.clone(), url.clone())
                    .bearer_auth(access_token)
            })
            .await?;
        let _ = Self::ensure_success(resp).await?;
        Ok(())
    }
}
