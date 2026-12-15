//! Bitwarden & Vaultwarden zero-knowledge synchronization engine.

pub mod crypto;
pub mod mapper;
pub mod protocol;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub use crypto::{
    MasterKey, SymmetricKey, decrypt_aes256_cbc_hmac, derive_master_key,
    derive_master_password_hash, encrypt_aes256_cbc_hmac, stretch_master_key,
    unwrap_protected_symmetric_key, validate_kdf_safety_floor, wrap_symmetric_key,
};
pub use mapper::{
    BitwardenCipherDto, BitwardenCipherUpsertDto, BitwardenFolderDto, BitwardenLoginDto,
    BitwardenLoginUriDto, cipher_to_vault_entry, decrypt_folders, merge_bitwarden_into_snapshot,
    parse_rfc3339_utc_ms, vault_entry_to_cipher_request,
};
pub use protocol::{
    AuthOutcome, AuthSession, BitwardenClient, BwRetryPolicy, LoginRequest, SyncedBitwardenVault,
    TwoFactorSubmission,
};

/// Errors raised by Bitwarden / Vaultwarden client synchronization.
#[derive(Debug, Error)]
pub enum BitwardenError {
    /// Server base URL is invalid.
    #[error("invalid Bitwarden server URL: {0}")]
    InvalidServerUrl(String),
    /// Server reported KDF configuration outside safe minimums.
    #[error("unsafe KDF parameters returned by server")]
    UnsafeKdfParams,
    /// Invalid CipherString formatting or padding.
    #[error("invalid Bitwarden CipherString: {0}")]
    InvalidCipherString(String),
    /// CipherString HMAC-SHA256 verification failed prior to decryption.
    #[error("CipherString MAC mismatch")]
    MacMismatch,
    /// Cryptographic primitive error.
    #[error("cryptographic error: {0}")]
    Crypto(String),
    /// Network / transport failure.
    #[error("HTTP transport error: {0}")]
    Http(String),
    /// Invalid JSON payload from server.
    #[error("failed to decode server JSON response: {0}")]
    Decode(String),
    /// Missing or rejected OAuth2 access token.
    #[error("unauthorized Bitwarden/Vaultwarden request")]
    Unauthorized,
    /// Non-success status code from Bitwarden/Vaultwarden API.
    #[error("Bitwarden API returned HTTP {status}: {message}")]
    Api { status: u16, message: String },
}

/// Bitwarden server endpoints derived from a base URL (official cloud or Vaultwarden).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    pub base_url: Url,
    pub identity_url: Url,
    pub api_url: Url,
}

impl ServerEndpoints {
    /// Construct official Bitwarden US cloud endpoints.
    pub fn official_us() -> Result<Self, BitwardenError> {
        Self::from_base("https://vault.bitwarden.com")
    }

    /// Construct official Bitwarden EU cloud endpoints.
    pub fn official_eu() -> Result<Self, BitwardenError> {
        Self::from_base("https://vault.bitwarden.eu")
    }

    /// Construct endpoints from a self-hosted Vaultwarden or custom Bitwarden HTTPS base URL.
    pub fn from_base(raw: &str) -> Result<Self, BitwardenError> {
        Self::from_base_internal(raw, false)
    }

    /// Same as [`ServerEndpoints::from_base`] while permitting plaintext HTTP on loopback (`127.0.0.1` / `localhost`) for tests.
    pub fn from_base_allow_http_loopback(raw: &str) -> Result<Self, BitwardenError> {
        Self::from_base_internal(raw, true)
    }

    fn from_base_internal(raw: &str, allow_http_loopback: bool) -> Result<Self, BitwardenError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let base_url =
            Url::parse(trimmed).map_err(|e| BitwardenError::InvalidServerUrl(e.to_string()))?;

        let is_https = base_url.scheme() == "https";
        let is_loopback_http = allow_http_loopback
            && base_url.scheme() == "http"
            && matches!(base_url.host_str(), Some("127.0.0.1" | "localhost"));
        if !is_https && !is_loopback_http {
            return Err(BitwardenError::InvalidServerUrl(
                "HTTPS is required for Bitwarden endpoints".to_owned(),
            ));
        }

        let base_str = base_url.as_str().trim_end_matches('/');
        let identity_url = Url::parse(&format!("{base_str}/identity"))
            .map_err(|e| BitwardenError::InvalidServerUrl(e.to_string()))?;
        let api_url = Url::parse(&format!("{base_str}/api"))
            .map_err(|e| BitwardenError::InvalidServerUrl(e.to_string()))?;
        Ok(Self {
            base_url,
            identity_url,
            api_url,
        })
    }
}

/// Server-advertised KDF configuration from `/identity/accounts/prelogin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitwardenKdf {
    Pbkdf2Sha256 { iterations: u32 },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resolves_self_hosted_vaultwarden_endpoints() {
        let ep = ServerEndpoints::from_base("https://bw.example.org/").unwrap();
        assert_eq!(ep.identity_url.as_str(), "https://bw.example.org/identity");
        assert_eq!(ep.api_url.as_str(), "https://bw.example.org/api");

        let eu = ServerEndpoints::official_eu().unwrap();
        assert_eq!(eu.base_url.as_str(), "https://vault.bitwarden.eu/");
        assert!(ServerEndpoints::from_base("http://bw.example.org").is_err());
        assert!(ServerEndpoints::from_base_allow_http_loopback("http://127.0.0.1:8080").is_ok());
    }
}
