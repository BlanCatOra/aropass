//! Local TCP mock cloud server integration tests for `aropass-sync-cloud`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use aropass_core::{CloudIdentityState, VaultEntry, VaultSnapshot};
use aropass_crypto::{KdfParams, SubkeyDomain, derive_master_key_argon2id, derive_subkey_hkdf};
use aropass_storage::seal_envelope_with_key;
use aropass_sync_cloud::{
    ActivateCloudRequest, CloudEndpoints, CloudSealKey, CloudSyncClient, CloudSyncError,
    HEADER_ACCOUNT_UUID, HEADER_ENTITLEMENT_ACTIVE, PricingQuoteRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Default)]
struct MockCloudState {
    hits: usize,
    entitlement_active: bool,
    entitlement_until_unix: u64,
    etag: String,
    version: u64,
    blob: Option<Vec<u8>>,
}

async fn spawn_mock_cloud(state: Arc<Mutex<MockCloudState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_conn(stream, st).await;
            });
        }
    });

    format!("http://{addr}")
}

async fn read_http(stream: &mut TcpStream) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_len = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let start = header_end + 4;
    while buf.len() < start + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[start..buf.len().min(start + content_len)].to_vec();
    Some((method, path, headers, body))
}

async fn send_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        402 => "Payment Required",
        404 => "Not Found",
        412 => "Precondition Failed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<MockCloudState>>) -> Option<()> {
    let (method, path, headers, body) = read_http(&mut stream).await?;
    let mut st = state.lock().await;
    st.hits += 1;

    if method == "POST" && path == "/v1/pricing/quote" {
        let json = r#"{"tier":"CNY","currency":"CNY","proxy_override_applied":true,"channel_locked":false,"plans":[{"cycle":"monthly","currency":"CNY","amount_minor":599,"display_price":"¥5.99","discount_label":null,"duration_days":30}]}"#;
        send_bytes(&mut stream, 200, "application/json", &[], json.as_bytes()).await;
        return Some(());
    }

    if method == "POST" && path == "/v1/cloud/activate" {
        st.entitlement_active = true;
        st.entitlement_until_unix = 1_750_604_800;
        let json = r#"{"account_uuid":"acct-uuid-optin-1","referral_code":"INV-ABC123","trial_granted_days":7,"referral_bonus_days":0,"referral_reward_settled_for_inviter":false,"entitlement_until_unix":1750604800,"already_registered":false}"#;
        send_bytes(&mut stream, 200, "application/json", &[], json.as_bytes()).await;
        return Some(());
    }

    assert!(headers.contains_key(HEADER_ACCOUNT_UUID));

    if method == "GET" && path == "/v1/cloud/status" {
        let json = serde_json::json!({
            "account_uuid": "acct-uuid-optin-1",
            "referral_code": "INV-ABC123",
            "entitlement_active": st.entitlement_active,
            "entitlement_until_unix": st.entitlement_until_unix,
            "read_and_export_allowed": true,
            "cloud_write_allowed": st.entitlement_active
        })
        .to_string();
        send_bytes(&mut stream, 200, "application/json", &[], json.as_bytes()).await;
        return Some(());
    }

    if method == "POST" && path == "/v1/codes/redeem" {
        st.entitlement_until_unix += 30 * 86_400;
        let json = serde_json::json!({
            "outcome": "redeemed_single_use",
            "added_days": 30,
            "paid_until_unix": st.entitlement_until_unix
        })
        .to_string();
        send_bytes(&mut stream, 200, "application/json", &[], json.as_bytes()).await;
        return Some(());
    }

    if method == "GET" && path == "/v1/sync/vault" {
        let Some(ref blob) = st.blob else {
            send_bytes(&mut stream, 404, "application/json", &[], b"{}").await;
            return Some(());
        };
        let etag_hdr = format!("\"{}\"", st.etag);
        let active_hdr = if st.entitlement_active { "true" } else { "false" };
        send_bytes(
            &mut stream,
            200,
            "application/octet-stream",
            &[
                ("ETag", &etag_hdr),
                (HEADER_ENTITLEMENT_ACTIVE, active_hdr),
            ],
            blob,
        )
        .await;
        return Some(());
    }

    if method == "PUT" && path == "/v1/sync/vault" {
        if !st.entitlement_active {
            let json = r#"{"error_code":"subscription_expired","message":"expired"}"#;
            send_bytes(&mut stream, 402, "application/json", &[], json.as_bytes()).await;
            return Some(());
        }
        if st.blob.is_some() {
            let provided = headers
                .get("if-match")
                .map(|s| s.trim().trim_matches('"').to_owned());
            if provided.as_deref() != Some(st.etag.as_str()) {
                let json = serde_json::json!({
                    "error_code": "precondition_failed",
                    "message": "etag mismatch",
                    "current_etag": st.etag
                })
                .to_string();
                send_bytes(&mut stream, 412, "application/json", &[], json.as_bytes()).await;
                return Some(());
            }
        }
        st.version += 1;
        st.etag = format!("v{}-etag", st.version);
        st.blob = Some(body);
        let etag_hdr = format!("\"{}\"", st.etag);
        let json = serde_json::json!({
            "version": st.version,
            "etag": st.etag
        })
        .to_string();
        send_bytes(
            &mut stream,
            200,
            "application/json",
            &[("ETag", &etag_hdr)],
            json.as_bytes(),
        )
        .await;
        return Some(());
    }

    send_bytes(&mut stream, 404, "application/json", &[], b"{}").await;
    Some(())
}

#[tokio::test]
async fn privacy_gate_e2ee_lww_conflict_merge_and_no_lockin_reads() {
    let salt = [0x42_u8; 32];
    let kdf = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let mk = derive_master_key_argon2id(b"cloud-master-pw", &salt, kdf).unwrap();
    let vault_key = derive_subkey_hkdf(&mk, &salt, SubkeyDomain::VaultKey).unwrap();

    // Seed remote blob with entry `remote-1` so initial push hits 412 conflict & merges
    let mut remote_snap = VaultSnapshot::default();
    remote_snap.entries.insert(
        "remote-1".to_owned(),
        VaultEntry {
            id: "remote-1".to_owned(),
            title: "PhoneEntry".to_owned(),
            username: "mobile_user".to_owned(),
            password: "MobilePassword99!".to_owned(),
            url: None,
            notes: String::new(),
            otp: None,
            folder: None,
            favorite: false,
            updated_at_ms: 5_000,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        },
    );
    let initial_blob = seal_envelope_with_key(&remote_snap, &vault_key, &salt, kdf).unwrap();

    let state = Arc::new(Mutex::new(MockCloudState {
        hits: 0,
        entitlement_active: true,
        entitlement_until_unix: 1_750_604_800,
        etag: "v1-etag".to_owned(),
        version: 1,
        blob: Some(initial_blob),
    }));

    let base_url = spawn_mock_cloud(Arc::clone(&state)).await;
    assert!(CloudEndpoints::from_base(&base_url).is_err());
    let client =
        CloudSyncClient::new(CloudEndpoints::from_base_allow_http_loopback(&base_url).unwrap())
            .unwrap();

    // 1. Privacy gate blocks DISABLED identity with zero network requests
    let disabled = CloudIdentityState::Disabled;
    assert!(matches!(
        client.fetch_status(&disabled).await,
        Err(CloudSyncError::CloudSyncDisabled)
    ));
    assert!(matches!(
        client.pull_snapshot(&disabled, &vault_key).await,
        Err(CloudSyncError::CloudSyncDisabled)
    ));
    assert_eq!(state.lock().await.hits, 0);

    // 2. Pricing quote + explicit opt-in activation + code redemption
    let quote = client
        .fetch_pricing_quote(&PricingQuoteRequest {
            country_code: Some("US".to_owned()),
            locale: Some("zh-CN".to_owned()),
            timezone: Some("Asia/Shanghai".to_owned()),
            asn_type: Some("datacenter".to_owned()),
            channel_hint: None,
        })
        .await
        .unwrap();
    assert_eq!(quote.tier, "CNY");
    assert_eq!(quote.plans[0].display_price, "¥5.99");

    let act = client
        .activate_opt_in(&ActivateCloudRequest {
            opt_in_device_fp_hex: hex_digest_byte(0xAA),
            account_uuid: None,
            referral_code: None,
        })
        .await
        .unwrap();
    let enabled = CloudIdentityState::Enabled {
        account_uuid: act.account_uuid,
        opt_in_device_digest_hex: hex_digest_byte(0xAA),
    };

    let redeem = client
        .redeem_code(&enabled, "ARO-1234-5678-90AB", Some("afdian"))
        .await
        .unwrap();
    assert_eq!(redeem.added_days, 30);

    let st = client.fetch_status(&enabled).await.unwrap();
    assert!(st.cloud_write_allowed);

    // 3. Push local snapshot with stale ETag -> 412 triggers pull + LWW merge + retry
    let mut local_snap = VaultSnapshot::default();
    local_snap.entries.insert(
        "local-1".to_owned(),
        VaultEntry {
            id: "local-1".to_owned(),
            title: "DesktopSecretTitle".to_owned(),
            username: "alice_desktop".to_owned(),
            password: "UltraSecretDesktopPassword!".to_owned(),
            url: None,
            notes: String::new(),
            otp: None,
            folder: None,
            favorite: true,
            updated_at_ms: 6_000,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        },
    );

    let seal = CloudSealKey {
        vault_key: &vault_key,
        salt: &salt,
        kdf_params: kdf,
    };

    let push_res = client
        .push_snapshot_with_lww(&enabled, seal, &local_snap, Some("v0-stale"), 2)
        .await
        .unwrap();
    assert!(push_res.merged_remote);
    assert_eq!(push_res.merged_snapshot.entries.len(), 2);

    // Assert server stored strictly encrypted AROP v1 envelope (zero plaintext!)
    {
        let st_guard = state.lock().await;
        let stored_blob = st_guard.blob.as_ref().unwrap();
        assert!(stored_blob.starts_with(b"AROP"));
        let stored_lossy = String::from_utf8_lossy(stored_blob);
        assert!(!stored_lossy.contains("DesktopSecretTitle"));
        assert!(!stored_lossy.contains("UltraSecretDesktopPassword!"));
        assert!(!stored_lossy.contains("PhoneEntry"));
    }

    // 4. Subscription expires -> PUT rejected (SubscriptionExpired), GET STILL succeeds!
    {
        let mut st_guard = state.lock().await;
        st_guard.entitlement_active = false;
    }
    let exp_err = client
        .push_snapshot_with_lww(
            &enabled,
            seal,
            &push_res.merged_snapshot,
            Some(&push_res.etag),
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(exp_err, CloudSyncError::SubscriptionExpired));

    let pulled_expired = client
        .pull_snapshot(&enabled, &vault_key)
        .await
        .unwrap()
        .unwrap();
    assert!(!pulled_expired.entitlement_active);
    assert_eq!(pulled_expired.snapshot.entries.len(), 2);
}

fn hex_digest_byte(val: u8) -> String {
    format!("{val:02x}").repeat(32)
}
