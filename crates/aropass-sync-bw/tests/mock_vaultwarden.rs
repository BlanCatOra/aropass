//! Local TCP mock Vaultwarden server integration tests for `aropass-sync-bw`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};
use aropass_sync_bw::{
    AuthOutcome, BitwardenCipherDto, BitwardenCipherUpsertDto, BitwardenClient, BitwardenError,
    BitwardenFolderDto, BitwardenKdf, BitwardenLoginDto, LoginRequest, ServerEndpoints,
    SymmetricKey, TwoFactorSubmission, derive_master_key, derive_master_password_hash,
    encrypt_aes256_cbc_hmac, merge_bitwarden_into_snapshot, stretch_master_key,
    unwrap_protected_symmetric_key, wrap_symmetric_key,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Default)]
struct MockServerState {
    kdf_mode: u32,
    kdf_iterations: u32,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    protected_key: String,
    tamper_sync_mac: bool,
    folders: Vec<BitwardenFolderDto>,
    ciphers: Vec<BitwardenCipherDto>,
    raw_received_cipher_bodies: Vec<String>,
    next_id: usize,
}

#[derive(Deserialize)]
struct PreloginReq {
    email: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreloginResp {
    kdf: u32,
    kdf_iterations: u32,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
}

async fn spawn_mock_vaultwarden(state: Arc<Mutex<MockServerState>>) -> String {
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

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, BTreeMap<String, String>, Vec<u8>)> {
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

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.lines();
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

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..buf.len().min(body_start + content_len)].to_vec();
    Some((method, path, headers, body))
}

async fn write_json_response(stream: &mut TcpStream, status: u16, json_body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<MockServerState>>) -> Option<()> {
    let (method, path, headers, body) = read_http_request(&mut stream).await?;

    if method == "POST" && path == "/identity/accounts/prelogin" {
        let req: PreloginReq = serde_json::from_slice(&body).ok()?;
        if req.email.is_empty() {
            write_json_response(&mut stream, 400, "{}").await;
            return Some(());
        }
        let st = state.lock().await;
        let payload = serde_json::to_string(&PreloginResp {
            kdf: st.kdf_mode,
            kdf_iterations: st.kdf_iterations,
            kdf_memory: st.kdf_memory,
            kdf_parallelism: st.kdf_parallelism,
        })
        .ok()?;
        write_json_response(&mut stream, 200, &payload).await;
        return Some(());
    }

    if method == "POST" && path == "/identity/connect/token" {
        let form_str = String::from_utf8_lossy(&body);
        if form_str.contains("grant_type=refresh_token") {
            let st = state.lock().await;
            let resp = serde_json::json!({
                "access_token": "tok-refreshed-2",
                "refresh_token": "ref-tok-2",
                "expires_in": 3600,
                "Key": st.protected_key
            })
            .to_string();
            write_json_response(&mut stream, 200, &resp).await;
            return Some(());
        }

        if !form_str.contains("twoFactorToken=123456") {
            let resp = r#"{"error":"invalid_grant","TwoFactorProviders":[0],"TwoFactorProviders2":{"0":null}}"#;
            write_json_response(&mut stream, 400, resp).await;
            return Some(());
        }

        let st = state.lock().await;
        let resp = serde_json::json!({
            "access_token": "tok-initial-1",
            "refresh_token": "ref-tok-1",
            "expires_in": 3600,
            "Key": st.protected_key,
            "Kdf": st.kdf_mode,
            "KdfIterations": st.kdf_iterations,
            "KdfMemory": st.kdf_memory,
            "KdfParallelism": st.kdf_parallelism
        })
        .to_string();
        write_json_response(&mut stream, 200, &resp).await;
        return Some(());
    }

    let auth_ok = headers
        .get("authorization")
        .is_some_and(|v| v == "Bearer tok-initial-1" || v == "Bearer tok-refreshed-2");
    if !auth_ok {
        write_json_response(&mut stream, 401, r#"{"error":"unauthorized"}"#).await;
        return Some(());
    }

    if method == "GET" && path == "/api/sync" {
        let st = state.lock().await;
        let mut ciphers = st.ciphers.clone();
        if st.tamper_sync_mac
            && let Some(first) = ciphers.first_mut()
            && let Some((prefix, mac_b64)) = first.name.rsplit_once('|')
        {
            let replacement = if mac_b64.starts_with('A') { 'B' } else { 'A' };
            first.name = format!("{prefix}|{replacement}{}", &mac_b64[1..]);
        }
        let resp = serde_json::json!({
            "folders": st.folders,
            "ciphers": ciphers
        })
        .to_string();
        write_json_response(&mut stream, 200, &resp).await;
        return Some(());
    }

    if method == "POST" && path == "/api/ciphers" {
        let raw_text = String::from_utf8_lossy(&body).into_owned();
        let dto: BitwardenCipherUpsertDto = serde_json::from_slice(&body).ok()?;
        let mut st = state.lock().await;
        st.raw_received_cipher_bodies.push(raw_text);
        st.next_id += 1;
        let id = format!("cipher-remote-{}", st.next_id);
        st.ciphers.push(BitwardenCipherDto {
            id: id.clone(),
            cipher_type: dto.cipher_type,
            name: dto.name,
            notes: dto.notes,
            folder_id: dto.folder_id,
            favorite: dto.favorite,
            login: dto.login,
            secure_note: dto.secure_note,
            revision_date: Some("2026-12-09T12:30:00Z".to_owned()),
            deleted_date: None,
        });
        write_json_response(&mut stream, 200, &format!(r#"{{"id":"{id}"}}"#)).await;
        return Some(());
    }

    if method == "PUT" && path.starts_with("/api/ciphers/") {
        let id = path.trim_start_matches("/api/ciphers/").to_owned();
        let dto: BitwardenCipherUpsertDto = serde_json::from_slice(&body).ok()?;
        let mut st = state.lock().await;
        if let Some(existing) = st.ciphers.iter_mut().find(|c| c.id == id) {
            existing.name = dto.name;
            existing.notes = dto.notes;
            existing.login = dto.login;
            existing.favorite = dto.favorite;
        }
        write_json_response(&mut stream, 200, "{}").await;
        return Some(());
    }

    if method == "DELETE" && path.starts_with("/api/ciphers/") {
        let id = path.trim_start_matches("/api/ciphers/").to_owned();
        let mut st = state.lock().await;
        st.ciphers.retain(|c| c.id != id);
        write_json_response(&mut stream, 200, "{}").await;
        return Some(());
    }

    write_json_response(&mut stream, 404, "{}").await;
    Some(())
}

#[tokio::test]
async fn end_to_end_vaultwarden_prelogin_2fa_sync_and_tamper_rejection() {
    let email = "alice@example.com";
    let password = b"correct-vault-passphrase!";
    let kdf = BitwardenKdf::Argon2id {
        iterations: 2,
        memory_mib: 16,
        parallelism: 1,
    };
    let mk = derive_master_key(password, email, kdf).unwrap();
    let stretched = stretch_master_key(&mk).unwrap();
    let vault_key = SymmetricKey {
        enc_key: [0x55; 32],
        mac_key: [0x66; 32],
    };
    let protected_key = wrap_symmetric_key(&stretched, &vault_key).unwrap();

    let initial_folder = BitwardenFolderDto {
        id: "folder-1".to_owned(),
        name: encrypt_aes256_cbc_hmac(&vault_key, b"Work").unwrap(),
        revision_date: None,
    };
    let initial_cipher = BitwardenCipherDto {
        id: "cipher-1".to_owned(),
        cipher_type: 1,
        name: encrypt_aes256_cbc_hmac(&vault_key, b"GitHub").unwrap(),
        notes: Some(encrypt_aes256_cbc_hmac(&vault_key, b"hardware backup").unwrap()),
        folder_id: Some("folder-1".to_owned()),
        favorite: true,
        login: Some(BitwardenLoginDto {
            username: Some(encrypt_aes256_cbc_hmac(&vault_key, b"alice").unwrap()),
            password: Some(encrypt_aes256_cbc_hmac(&vault_key, b"gh-secret-pw").unwrap()),
            totp: Some(encrypt_aes256_cbc_hmac(&vault_key, b"JBSWY3DPEHPK3PXP").unwrap()),
            uris: Vec::new(),
        }),
        secure_note: None,
        revision_date: Some("2026-12-09T10:00:00Z".to_owned()),
        deleted_date: None,
    };

    let state = Arc::new(Mutex::new(MockServerState {
        kdf_mode: 1,
        kdf_iterations: 2,
        kdf_memory: Some(16),
        kdf_parallelism: Some(1),
        protected_key,
        tamper_sync_mac: false,
        folders: vec![initial_folder],
        ciphers: vec![initial_cipher],
        raw_received_cipher_bodies: Vec::new(),
        next_id: 1,
    }));

    let base_url = spawn_mock_vaultwarden(Arc::clone(&state)).await;
    let endpoints = ServerEndpoints::from_base_allow_http_loopback(&base_url).unwrap();
    let client = BitwardenClient::new(endpoints).unwrap();

    // 1. Prelogin Argon2id
    let server_kdf = client.prelogin(email).await.unwrap();
    assert_eq!(server_kdf, kdf);

    // 2. Password login -> 2FA required -> Retry with TOTP code
    let login_hash = derive_master_password_hash(&mk, password);
    let outcome_1 = client
        .login_password(&LoginRequest {
            email: email.to_owned(),
            master_password_hash: login_hash.clone(),
            device_identifier: "dev-1".to_owned(),
            device_name: "Aropass Desktop".to_owned(),
            two_factor: None,
        })
        .await
        .unwrap();
    assert!(matches!(outcome_1, AuthOutcome::TwoFactorRequired { providers } if providers == vec![0]));

    let outcome_2 = client
        .login_password(&LoginRequest {
            email: email.to_owned(),
            master_password_hash: login_hash,
            device_identifier: "dev-1".to_owned(),
            device_name: "Aropass Desktop".to_owned(),
            two_factor: Some(TwoFactorSubmission {
                provider: 0,
                token: "123456".to_owned(),
                remember: false,
            }),
        })
        .await
        .unwrap();

    let session = match outcome_2 {
        AuthOutcome::Authenticated(s) => s,
        other => panic!("expected authenticated session, got {other:?}"),
    };

    // Unwrap symmetric vault key & refresh access token
    let unwrapped_key =
        unwrap_protected_symmetric_key(&stretched, session.protected_symmetric_key.as_deref().unwrap())
            .unwrap();
    assert_eq!(unwrapped_key, vault_key);

    let refreshed = client
        .refresh_token(session.refresh_token.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(refreshed.access_token, "tok-refreshed-2");

    // 3. GET /api/sync -> decrypt Login + folder + TOTP secret cleanly
    let synced = client
        .sync_vault(&refreshed.access_token, &unwrapped_key)
        .await
        .unwrap();
    assert_eq!(synced.folders.get("folder-1").map(String::as_str), Some("Work"));
    assert_eq!(synced.entries.len(), 1);
    assert_eq!(synced.entries[0].title, "GitHub");
    assert_eq!(synced.entries[0].folder.as_deref(), Some("Work"));
    assert!(synced.entries[0].otp.is_some());

    // 4. Create new cipher -> verify zero plaintext leaves client & roundtrips cleanly
    let new_entry = VaultEntry {
        id: "local-new-1".to_owned(),
        title: "BankPortal".to_owned(),
        username: "bob".to_owned(),
        password: "UltraSecretBankPassword99!".to_owned(),
        url: Some("https://bank.example.com".to_owned()),
        notes: "Checking pin 9944".to_owned(),
        otp: Some(OtpAccount {
            issuer: "Bank".to_owned(),
            account_name: "bob".to_owned(),
            secret: b"12345678901234567890".to_vec(),
            algorithm: OtpAlgorithm::Sha256,
            digits: 8,
            kind: OtpKind::Totp { period: 60 },
        }),
        folder: None,
        favorite: false,
        updated_at_ms: 2_000_000,
        deleted_at_ms: None,
        attachments: Vec::new(),
        passkeys: Vec::new(),
    };

    let created_id = client
        .create_cipher(&refreshed.access_token, &unwrapped_key, &new_entry)
        .await
        .unwrap();
    assert_eq!(created_id, "cipher-remote-2");

    {
        let st = state.lock().await;
        let sent_json = &st.raw_received_cipher_bodies[0];
        assert!(!sent_json.contains("BankPortal"));
        assert!(!sent_json.contains("UltraSecretBankPassword99!"));
        assert!(!sent_json.contains("Checking pin 9944"));
        assert!(!sent_json.contains("https://bank.example.com"));
    }

    let synced_after = client
        .sync_vault(&refreshed.access_token, &unwrapped_key)
        .await
        .unwrap();
    let merged = merge_bitwarden_into_snapshot(&VaultSnapshot::default(), &synced_after.entries);
    let bank = merged.entries.get("cipher-remote-2").unwrap();
    assert_eq!(bank.title, "BankPortal");
    assert_eq!(bank.password, "UltraSecretBankPassword99!");
    assert_eq!(bank.otp.as_ref().map(|o| o.digits), Some(8));

    // Update & delete
    let mut updated_entry = new_entry.clone();
    updated_entry.password = "RotatedPassword2026!".to_owned();
    client
        .update_cipher(&refreshed.access_token, &unwrapped_key, &created_id, &updated_entry)
        .await
        .unwrap();
    let synced_upd = client
        .sync_vault(&refreshed.access_token, &unwrapped_key)
        .await
        .unwrap();
    assert_eq!(
        synced_upd
            .entries
            .iter()
            .find(|e| e.id == created_id)
            .unwrap()
            .password,
        "RotatedPassword2026!"
    );

    client
        .delete_cipher(&refreshed.access_token, &created_id, false)
        .await
        .unwrap();

    // 5. Corrupt MAC on server response -> must reject with MacMismatch
    {
        let mut st = state.lock().await;
        st.tamper_sync_mac = true;
    }
    let tampered_err = client
        .sync_vault(&refreshed.access_token, &unwrapped_key)
        .await
        .unwrap_err();
    assert!(matches!(tampered_err, BitwardenError::MacMismatch));

    // 6. Unsafe low-iteration KDF from server must be rejected
    {
        let mut st = state.lock().await;
        st.kdf_mode = 0;
        st.kdf_iterations = 5_000;
        st.kdf_memory = None;
        st.kdf_parallelism = None;
    }
    let downgrade_err = client.prelogin(email).await.unwrap_err();
    assert!(matches!(downgrade_err, BitwardenError::UnsafeKdfParams));
}
