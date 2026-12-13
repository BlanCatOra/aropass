//! Open-source opt-in zero-knowledge client for Aropass Cloud Sync.
//!
//! Privacy invariant: authenticated sync endpoints strictly require
//! [`CloudIdentityState::Enabled`]. When cloud sync is [`CloudIdentityState::Disabled`]
//! (the default), every cloud API refuses locally with [`CloudSyncError::CloudSyncDisabled`]
//! without issuing any network traffic or transmitting UUIDs/device digests.

use std::time::Duration;

use aropass_core::{CloudIdentityState, VaultSnapshot, merge_snapshots};
use aropass_crypto::{DerivedSubkey, KdfParams};
use aropass_storage::{open_envelope_with_key, seal_envelope_with_key};
use reqwest::header::{CONTENT_TYPE, ETAG, IF_MATCH};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const HEADER_ACCOUNT_UUID: &str = "x-aropass-account";
pub const HEADER_ENTITLEMENT_ACTIVE: &str = "x-aropass-entitlement-active";

/// Errors returned by Aropass Cloud Sync client operations.
#[derive(Debug, Error)]
pub enum CloudSyncError {
    /// Cloud sync was disabled; local policy forbids transmitting account UUIDs or device digests.
    #[error("Aropass Cloud Sync is disabled (opt-in required)")]
    CloudSyncDisabled,
    /// Invalid or insecure endpoint base URL.
    #[error("invalid cloud sync base URL: {0}")]
    InvalidUrl(String),
    /// Server rejected cloud write because trial/paid entitlement expired (reads remain enabled).
    #[error("cloud subscription expired; vault reads remain available")]
    SubscriptionExpired,
    /// Concurrent write conflicted with server `ETag` (`412 Precondition Failed`).
    #[error("sync precondition failed (remote etag: {current_etag:?})")]
    PreconditionFailed { current_etag: Option<String> },
    /// Code redemption failed cleanly.
    #[error("redemption rejected (HTTP {status}): {message}")]
    RedeemRejected { status: u16, message: String },
    /// Local E2EE storage envelope sealing or decryption failed.
    #[error("vault envelope crypto error: {0}")]
    Storage(#[from] aropass_storage::StorageError),
    /// Network / transport failure.
    #[error("HTTP error: {0}")]
    Http(String),
    /// JSON payload decoding failure.
    #[error("response decode error: {0}")]
    Decode(String),
    /// Generic non-success API status.
    #[error("cloud API error HTTP {status}: {message}")]
    Api { status: u16, message: String },
}

/// Validated Aropass Cloud Sync service endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudEndpoints {
    pub base_url: Url,
}

impl CloudEndpoints {
    /// Parses a production HTTPS cloud sync base URL (rejects plaintext HTTP).
    pub fn from_base(raw: &str) -> Result<Self, CloudSyncError> {
        Self::from_base_internal(raw, false)
    }

    /// Parses a cloud sync base URL permitting `http://` strictly on loopback (`127.0.0.1` / `localhost`) for tests.
    pub fn from_base_allow_http_loopback(raw: &str) -> Result<Self, CloudSyncError> {
        Self::from_base_internal(raw, true)
    }

    fn from_base_internal(raw: &str, allow_http_loopback: bool) -> Result<Self, CloudSyncError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let base_url =
            Url::parse(trimmed).map_err(|e| CloudSyncError::InvalidUrl(e.to_string()))?;
        let is_https = base_url.scheme() == "https";
        let is_loopback_http = allow_http_loopback
            && base_url.scheme() == "http"
            && matches!(base_url.host_str(), Some("127.0.0.1" | "localhost"));
        if !is_https && !is_loopback_http {
            return Err(CloudSyncError::InvalidUrl(
                "HTTPS is required for cloud sync endpoints".to_owned(),
            ));
        }
        Ok(Self { base_url })
    }

    fn endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.base_url.as_str().trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PricingQuoteRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_hint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PricePlan {
    pub cycle: String,
    pub currency: String,
    pub amount_minor: u64,
    pub display_price: String,
    pub discount_label: Option<String>,
    pub duration_days: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PricingQuoteResponse {
    pub tier: String,
    pub currency: String,
    pub proxy_override_applied: bool,
    pub channel_locked: bool,
    pub plans: Vec<PricePlan>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActivateCloudRequest {
    pub opt_in_device_fp_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referral_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActivateCloudResponse {
    pub account_uuid: String,
    pub referral_code: String,
    pub trial_granted_days: u32,
    pub referral_bonus_days: u32,
    pub referral_reward_settled_for_inviter: bool,
    pub entitlement_until_unix: u64,
    pub already_registered: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CloudEntitlementStatus {
    pub account_uuid: String,
    pub referral_code: String,
    pub entitlement_active: bool,
    pub entitlement_until_unix: u64,
    pub read_and_export_allowed: bool,
    pub cloud_write_allowed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedeemCodeResponse {
    pub outcome: String,
    pub added_days: u32,
    pub paid_until_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudPullResult {
    pub snapshot: VaultSnapshot,
    pub etag: String,
    pub entitlement_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudPushResult {
    pub version: u64,
    pub etag: String,
    pub merged_remote: bool,
    pub merged_snapshot: VaultSnapshot,
}

/// Client-side sealing material used to encrypt snapshots into `AROP` v1 envelopes before upload.
#[derive(Clone, Copy)]
pub struct CloudSealKey<'a> {
    pub vault_key: &'a DerivedSubkey,
    pub salt: &'a [u8; 32],
    pub kdf_params: KdfParams,
}

#[derive(Serialize)]
struct RedeemRequest<'a> {
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel_hint: Option<&'a str>,
}

#[derive(Deserialize)]
struct PutVaultResp {
    version: u64,
    etag: String,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error_code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    current_etag: Option<String>,
}

/// Zero-knowledge HTTP sync client for opted-in Aropass Cloud Sync accounts.
#[derive(Debug, Clone)]
pub struct CloudSyncClient {
    endpoints: CloudEndpoints,
    http: Client,
}

impl CloudSyncClient {
    /// Creates a client with redirect following disabled so `X-Aropass-Account` never leaks.
    pub fn new(endpoints: CloudEndpoints) -> Result<Self, CloudSyncError> {
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;
        Ok(Self { endpoints, http })
    }

    fn require_opt_in_uuid(identity: &CloudIdentityState) -> Result<&str, CloudSyncError> {
        match identity {
            CloudIdentityState::Disabled => Err(CloudSyncError::CloudSyncDisabled),
            CloudIdentityState::Enabled { account_uuid, .. } => {
                if account_uuid.trim().is_empty() {
                    Err(CloudSyncError::CloudSyncDisabled)
                } else {
                    Ok(account_uuid.as_str())
                }
            }
        }
    }

    async fn send_json<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        account_uuid: Option<&str>,
        payload: &B,
    ) -> Result<reqwest::Response, CloudSyncError> {
        let body =
            serde_json::to_vec(payload).map_err(|e| CloudSyncError::Decode(e.to_string()))?;
        let mut req = self
            .http
            .request(method, self.endpoints.endpoint(path))
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(uuid) = account_uuid {
            req = req.header(HEADER_ACCOUNT_UUID, uuid);
        }
        req.send()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))
    }

    async fn decode_json<T: DeserializeOwned>(
        resp: reqwest::Response,
    ) -> Result<T, CloudSyncError> {
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;
        if !status.is_success() {
            let msg = serde_json::from_slice::<ErrorEnvelope>(&bytes)
                .map(|e| format!("{}: {}", e.error_code, e.message))
                .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned());
            return Err(CloudSyncError::Api {
                status: status.as_u16(),
                message: msg,
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| CloudSyncError::Decode(e.to_string()))
    }

    /// Queries ephemeral geo-pricing options before opting in.
    pub async fn fetch_pricing_quote(
        &self,
        req: &PricingQuoteRequest,
    ) -> Result<PricingQuoteResponse, CloudSyncError> {
        let resp = self
            .send_json(Method::POST, "/v1/pricing/quote", None, req)
            .await?;
        Self::decode_json(resp).await
    }

    /// Registers or re-attaches an explicit opt-in cloud identity (7-day new-device trial / referral).
    pub async fn activate_opt_in(
        &self,
        req: &ActivateCloudRequest,
    ) -> Result<ActivateCloudResponse, CloudSyncError> {
        let resp = self
            .send_json(Method::POST, "/v1/cloud/activate", None, req)
            .await?;
        Self::decode_json(resp).await
    }

    /// Reads current subscription & referral entitlement status for an opted-in account.
    pub async fn fetch_status(
        &self,
        identity: &CloudIdentityState,
    ) -> Result<CloudEntitlementStatus, CloudSyncError> {
        let uuid = Self::require_opt_in_uuid(identity)?;
        let resp = self
            .http
            .get(self.endpoints.endpoint("/v1/cloud/status"))
            .header(HEADER_ACCOUNT_UUID, uuid)
            .send()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;
        Self::decode_json(resp).await
    }

    /// Redeems an Afdian/third-party Crockford code or X promo code for the opted-in account.
    pub async fn redeem_code(
        &self,
        identity: &CloudIdentityState,
        code: &str,
        channel_hint: Option<&str>,
    ) -> Result<RedeemCodeResponse, CloudSyncError> {
        let uuid = Self::require_opt_in_uuid(identity)?;
        let resp = self
            .send_json(
                Method::POST,
                "/v1/codes/redeem",
                Some(uuid),
                &RedeemRequest { code, channel_hint },
            )
            .await?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;
        if !status.is_success() {
            let msg = serde_json::from_slice::<ErrorEnvelope>(&bytes)
                .map(|e| e.message)
                .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned());
            return Err(CloudSyncError::RedeemRejected {
                status: status.as_u16(),
                message: msg,
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| CloudSyncError::Decode(e.to_string()))
    }

    /// Downloads and locally decrypts the E2EE vault blob (`GET /v1/sync/vault`).
    ///
    /// Always works even after subscription expiration so users are never locked out of their data.
    pub async fn pull_snapshot(
        &self,
        identity: &CloudIdentityState,
        vault_key: &DerivedSubkey,
    ) -> Result<Option<CloudPullResult>, CloudSyncError> {
        let uuid = Self::require_opt_in_uuid(identity)?;
        let resp = self
            .http
            .get(self.endpoints.endpoint("/v1/sync/vault"))
            .header(HEADER_ACCOUNT_UUID, uuid)
            .send()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(CloudSyncError::Api {
                status: status.as_u16(),
                message: text,
            });
        }

        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_owned())
            .unwrap_or_default();
        let entitlement_active = resp
            .headers()
            .get(HEADER_ENTITLEMENT_ACTIVE)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));

        let envelope_bytes = resp
            .bytes()
            .await
            .map_err(|e| CloudSyncError::Http(e.to_string()))?;
        let snapshot = open_envelope_with_key(&envelope_bytes, vault_key)?;

        Ok(Some(CloudPullResult {
            snapshot,
            etag,
            entitlement_active,
        }))
    }

    /// Seals locally with `AROP` v1 AEAD and pushes via `PUT /v1/sync/vault`.
    ///
    /// On `412 Precondition Failed`, pulls remote state, merges deterministically via LWW + tombstones,
    /// re-seals, and retries up to `max_retries` times.
    pub async fn push_snapshot_with_lww(
        &self,
        identity: &CloudIdentityState,
        seal: CloudSealKey<'_>,
        local: &VaultSnapshot,
        expected_etag: Option<&str>,
        max_retries: usize,
    ) -> Result<CloudPushResult, CloudSyncError> {
        let uuid = Self::require_opt_in_uuid(identity)?;
        let mut working_snapshot = local.clone();
        let mut current_etag = expected_etag.map(|s| s.trim().trim_matches('"').to_owned());
        let mut merged_remote = false;

        for attempt in 0..=max_retries {
            let sealed_bytes = seal_envelope_with_key(
                &working_snapshot,
                seal.vault_key,
                seal.salt,
                seal.kdf_params,
            )?;
            let mut req = self
                .http
                .put(self.endpoints.endpoint("/v1/sync/vault"))
                .header(HEADER_ACCOUNT_UUID, uuid)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(sealed_bytes);

            if let Some(ref etag) = current_etag {
                req = req.header(IF_MATCH, format!("\"{etag}\""));
            }

            let resp = req
                .send()
                .await
                .map_err(|e| CloudSyncError::Http(e.to_string()))?;
            let status = resp.status();

            if status == StatusCode::PAYMENT_REQUIRED {
                return Err(CloudSyncError::SubscriptionExpired);
            }

            if status == StatusCode::PRECONDITION_FAILED {
                let bytes = resp.bytes().await.unwrap_or_default();
                let current_server_etag = serde_json::from_slice::<ErrorEnvelope>(&bytes)
                    .ok()
                    .and_then(|e| e.current_etag);

                if attempt >= max_retries {
                    return Err(CloudSyncError::PreconditionFailed {
                        current_etag: current_server_etag,
                    });
                }

                if let Some(remote) = self.pull_snapshot(identity, seal.vault_key).await? {
                    working_snapshot = merge_snapshots(&working_snapshot, &remote.snapshot);
                    current_etag = if remote.etag.is_empty() {
                        current_server_etag
                    } else {
                        Some(remote.etag)
                    };
                    merged_remote = true;
                    continue;
                }
                return Err(CloudSyncError::PreconditionFailed {
                    current_etag: current_server_etag,
                });
            }

            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(CloudSyncError::Api {
                    status: status.as_u16(),
                    message: text,
                });
            }

            let parsed: PutVaultResp = Self::decode_json(resp).await?;
            return Ok(CloudPushResult {
                version: parsed.version,
                etag: parsed.etag,
                merged_remote,
                merged_snapshot: working_snapshot,
            });
        }

        Err(CloudSyncError::PreconditionFailed {
            current_etag: None,
        })
    }
}
