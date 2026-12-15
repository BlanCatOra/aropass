//! Local TCP mock Vaultwarden server integration tests for `aropass-sync-bw`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use aropass_core::{PasskeyCredential, VaultAttachment, VaultEntry, VaultSnapshot};
use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};
use aropass_sync_bw::{
    AuthOutcome, BitwardenCipherDto, BitwardenCipherUpsertDto, BitwardenClient, BitwardenError,
    BitwardenFolderDto, BitwardenKdf, BitwardenLoginDto, BitwardenLoginUriDto, BwRetryPolicy,
    LoginRequest, ServerEndpoints, SymmetricKey, TwoFactorSubmission, decrypt_aes256_cbc_hmac,
    derive_master_key, derive_master_password_hash, encrypt_aes256_cbc_hmac,
    merge_bitwarden_into_snapshot, parse_rfc3339_utc_ms, stretch_master_key,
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
    raw_received_folder_bodies: Vec<String>,
    /// `(method, path_prefix, retry_after)` entries consumed once by the mock.
    retry_injections: VecDeque<(String, String, String)>,
    next_id: usize,
}

#[derive(Deserialize)]
struct PreloginReq {
    email: String,
}

#[derive(Deserialize)]
struct FolderUpsertReq {
    name: String,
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

async fn write_json_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    json_body: &str,
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        json_body.len()
    );
    for (key, value) in extra_headers {
        resp.push_str(&format!("{key}: {value}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(json_body);
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn write_json_response(stream: &mut TcpStream, status: u16, json_body: &str) {
    write_json_response_with_headers(stream, status, &[], json_body).await;
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<MockServerState>>) -> Option<()> {
    let (method, path, headers, body) = read_http_request(&mut stream).await?;

    let injected_retry_after = {
        let mut st = state.lock().await;
        let pos = st
            .retry_injections
            .iter()
            .position(|(m, p, _)| m == &method && path.starts_with(p.as_str()));
        pos.and_then(|idx| st.retry_injections.remove(idx))
            .map(|(_, _, retry_after)| retry_after)
    };
    if let Some(retry_after) = injected_retry_after {
        write_json_response_with_headers(
            &mut stream,
            429,
            &[("Retry-After", retry_after.as_str())],
            "{}",
        )
        .await;
        return Some(());
    }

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

    if method == "POST" && path == "/api/folders" {
        let raw_text = String::from_utf8_lossy(&body).into_owned();
        let req: FolderUpsertReq = serde_json::from_slice(&body).ok()?;
        let mut st = state.lock().await;
        st.raw_received_folder_bodies.push(raw_text);
        st.next_id += 1;
        let id = format!("folder-remote-{}", st.next_id);
        let folder = BitwardenFolderDto {
            id: id.clone(),
            name: req.name,
            revision_date: Some(format!(
                "2026-12-09T12:30:{:02}.1234567+02:00",
                st.next_id % 60
            )),
        };
        let payload = serde_json::to_string(&folder).ok()?;
        st.folders.push(folder);
        drop(st);
        write_json_response(&mut stream, 200, &payload).await;
        return Some(());
    }

    if method == "POST" && path == "/api/ciphers" {
        let raw_text = String::from_utf8_lossy(&body).into_owned();
        let dto: BitwardenCipherUpsertDto = serde_json::from_slice(&body).ok()?;
        let mut st = state.lock().await;
        st.raw_received_cipher_bodies.push(raw_text);
        st.next_id += 1;
        let id = format!("cipher-remote-{}", st.next_id);
        let revision_date = format!("2026-12-09T12:30:{:02}+02:00", st.next_id % 60);
        st.ciphers.push(BitwardenCipherDto {
            id: id.clone(),
            cipher_type: dto.cipher_type,
            name: dto.name,
            notes: dto.notes,
            folder_id: dto.folder_id,
            favorite: dto.favorite,
            login: dto.login,
            secure_note: dto.secure_note,
            revision_date: Some(revision_date),
            deleted_date: None,
        });
        write_json_response(&mut stream, 200, &format!(r#"{{"id":"{id}"}}"#)).await;
        return Some(());
    }

    if method == "PUT" && path.starts_with("/api/ciphers/") && path.ends_with("/delete") {
        let id = path
            .trim_start_matches("/api/ciphers/")
            .trim_end_matches("/delete")
            .to_owned();
        let mut st = state.lock().await;
        if let Some(existing) = st.ciphers.iter_mut().find(|c| c.id == id) {
            existing.deleted_date = Some("2026-12-09T13:00:00+02:00".to_owned());
        }
        drop(st);
        write_json_response(&mut stream, 200, "{}").await;
        return Some(());
    }

    if method == "PUT" && path.starts_with("/api/ciphers/") {
        let id = path.trim_start_matches("/api/ciphers/").to_owned();
        let dto: BitwardenCipherUpsertDto = serde_json::from_slice(&body).ok()?;
        let mut st = state.lock().await;
        if let Some(existing) = st.ciphers.iter_mut().find(|c| c.id == id) {
            existing.name = dto.name;
            existing.notes = dto.notes;
            existing.folder_id = dto.folder_id;
            existing.login = dto.login;
            existing.secure_note = dto.secure_note;
            existing.favorite = dto.favorite;
            existing.revision_date = Some("2026-12-09T14:00:00+02:00".to_owned());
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
        raw_received_folder_bodies: Vec::new(),
        retry_injections: VecDeque::new(),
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

#[tokio::test]
async fn pbkdf2_sha256_600k_and_argon2id_prelogin_login_key_unwrap() {
    let email = "pbkdf2@example.test";
    let password = b"pbkdf2-master-passphrase!";
    let vault_key = SymmetricKey {
        enc_key: [0x11; 32],
        mac_key: [0x22; 32],
    };

    let state = Arc::new(Mutex::new(MockServerState {
        kdf_mode: 0,
        kdf_iterations: 600_000,
        kdf_memory: None,
        kdf_parallelism: None,
        protected_key: String::new(),
        tamper_sync_mac: false,
        folders: Vec::new(),
        ciphers: Vec::new(),
        raw_received_cipher_bodies: Vec::new(),
        raw_received_folder_bodies: Vec::new(),
        retry_injections: VecDeque::new(),
        next_id: 0,
    }));

    let base_url = spawn_mock_vaultwarden(Arc::clone(&state)).await;
    let endpoints = ServerEndpoints::from_base_allow_http_loopback(&base_url).unwrap();
    let policy = BwRetryPolicy {
        max_retries: 2,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
    };
    let client = BitwardenClient::with_retry_policy(endpoints, policy).unwrap();
    assert_eq!(client.retry_policy(), policy);

    let scenarios = [
        BitwardenKdf::Pbkdf2Sha256 {
            iterations: 600_000,
        },
        BitwardenKdf::Argon2id {
            iterations: 2,
            memory_mib: 16,
            parallelism: 1,
        },
    ];

    for kdf in scenarios {
        let mk = derive_master_key(password, email, kdf).unwrap();
        let stretched = stretch_master_key(&mk).unwrap();
        let protected_key = wrap_symmetric_key(&stretched, &vault_key).unwrap();
        {
            let mut st = state.lock().await;
            match kdf {
                BitwardenKdf::Pbkdf2Sha256 { iterations } => {
                    st.kdf_mode = 0;
                    st.kdf_iterations = iterations;
                    st.kdf_memory = None;
                    st.kdf_parallelism = None;
                }
                BitwardenKdf::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                } => {
                    st.kdf_mode = 1;
                    st.kdf_iterations = iterations;
                    st.kdf_memory = Some(memory_mib);
                    st.kdf_parallelism = Some(parallelism);
                }
            }
            st.protected_key = protected_key;
            st.retry_injections.push_back((
                "POST".to_owned(),
                "/identity/accounts/prelogin".to_owned(),
                "0".to_owned(),
            ));
        }

        let server_kdf = client.prelogin(email).await.unwrap();
        assert_eq!(server_kdf, kdf);

        let login_hash = derive_master_password_hash(&mk, password);
        let outcome = client
            .login_password(&LoginRequest {
                email: email.to_owned(),
                master_password_hash: login_hash,
                device_identifier: "dev-kdf".to_owned(),
                device_name: "Aropass Desktop".to_owned(),
                two_factor: Some(TwoFactorSubmission {
                    provider: 0,
                    token: "123456".to_owned(),
                    remember: false,
                }),
            })
            .await
            .unwrap();
        let session = match outcome {
            AuthOutcome::Authenticated(session) => session,
            other => panic!("expected authenticated session, got {other:?}"),
        };
        assert_eq!(session.kdf, Some(kdf));
        let unwrapped = unwrap_protected_symmetric_key(
            &stretched,
            session.protected_symmetric_key.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(unwrapped, vault_key);
    }
}

#[tokio::test]
async fn vaultwarden_500_entries_folders_retry_and_metadata_preservation() {
    let vault_key = SymmetricKey {
        enc_key: [0x33; 32],
        mac_key: [0x44; 32],
    };
    let folder_count = 10usize;
    let entry_count = 500usize;

    let mut folders = Vec::with_capacity(folder_count);
    for f in 0..folder_count {
        folders.push(BitwardenFolderDto {
            id: format!("folder-{f}"),
            name: encrypt_aes256_cbc_hmac(&vault_key, format!("Folder {f}").as_bytes()).unwrap(),
            revision_date: Some("2026-12-09T12:00:00+02:00".to_owned()),
        });
    }

    let mut ciphers = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        let folder_id = format!("folder-{}", i % folder_count);
        let name = encrypt_aes256_cbc_hmac(&vault_key, format!("Entry {i}").as_bytes()).unwrap();
        let notes =
            encrypt_aes256_cbc_hmac(&vault_key, format!("Note body {i}").as_bytes()).unwrap();
        let revision_date = if i % 2 == 0 {
            format!("2026-12-09T12:30:{:02}+02:00", i % 60)
        } else {
            format!("2026-12-09T10:30:{:02}.1234567Z", i % 60)
        };
        if i % 2 == 0 {
            let login = BitwardenLoginDto {
                username: Some(
                    encrypt_aes256_cbc_hmac(&vault_key, format!("user{i}").as_bytes()).unwrap(),
                ),
                password: Some(
                    encrypt_aes256_cbc_hmac(&vault_key, format!("secret-pw-{i}").as_bytes())
                        .unwrap(),
                ),
                totp: Some(encrypt_aes256_cbc_hmac(&vault_key, b"JBSWY3DPEHPK3PXP").unwrap()),
                uris: vec![BitwardenLoginUriDto {
                    uri: Some(
                        encrypt_aes256_cbc_hmac(
                            &vault_key,
                            format!("https://site{i}.example.test").as_bytes(),
                        )
                        .unwrap(),
                    ),
                    match_type: Some(0),
                }],
            };
            ciphers.push(BitwardenCipherDto {
                id: format!("cipher-{i:03}"),
                cipher_type: 1,
                name,
                notes: Some(notes),
                folder_id: Some(folder_id),
                favorite: i % 3 == 0,
                login: Some(login),
                secure_note: None,
                revision_date: Some(revision_date),
                deleted_date: None,
            });
        } else {
            ciphers.push(BitwardenCipherDto {
                id: format!("cipher-{i:03}"),
                cipher_type: 2,
                name,
                notes: Some(notes),
                folder_id: Some(folder_id),
                favorite: false,
                login: None,
                secure_note: Some(aropass_sync_bw::mapper::BitwardenSecureNoteDto { note_type: 0 }),
                revision_date: Some(revision_date),
                deleted_date: None,
            });
        }
    }

    let state = Arc::new(Mutex::new(MockServerState {
        kdf_mode: 1,
        kdf_iterations: 2,
        kdf_memory: Some(16),
        kdf_parallelism: Some(1),
        protected_key: String::new(),
        tamper_sync_mac: false,
        folders,
        ciphers,
        raw_received_cipher_bodies: Vec::new(),
        raw_received_folder_bodies: Vec::new(),
        retry_injections: VecDeque::new(),
        next_id: 500,
    }));

    let base_url = spawn_mock_vaultwarden(Arc::clone(&state)).await;
    let endpoints = ServerEndpoints::from_base_allow_http_loopback(&base_url).unwrap();
    let policy = BwRetryPolicy {
        max_retries: 2,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
    };
    let client = BitwardenClient::with_retry_policy(endpoints, policy).unwrap();

    state.lock().await.retry_injections.push_back((
        "GET".to_owned(),
        "/api/sync".to_owned(),
        "0".to_owned(),
    ));
    let synced = client
        .sync_vault("tok-initial-1", &vault_key)
        .await
        .unwrap();
    assert_eq!(synced.folders.len(), 10);
    assert_eq!(
        synced.folders.get("folder-0").map(String::as_str),
        Some("Folder 0")
    );
    assert_eq!(synced.entries.len(), 500);
    assert_eq!(synced.skipped_cipher_count, 0);

    let expected_utc_base = parse_rfc3339_utc_ms("2026-12-09T10:30:00Z").unwrap();
    let by_id: BTreeMap<&str, &VaultEntry> = synced
        .entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let entry0 = by_id["cipher-000"];
    assert_eq!(entry0.title, "Entry 0");
    assert_eq!(entry0.folder.as_deref(), Some("Folder 0"));
    assert_eq!(entry0.url.as_deref(), Some("https://site0.example.test"));
    assert!(entry0.otp.is_some());
    assert_eq!(entry0.updated_at_ms, expected_utc_base);
    let entry1 = by_id["cipher-001"];
    assert_eq!(entry1.title, "Entry 1");
    assert!(entry1.password.is_empty());
    assert_eq!(entry1.notes, "Note body 1");
    assert_eq!(entry1.updated_at_ms, expected_utc_base + 1_000 + 123);

    state.lock().await.retry_injections.push_back((
        "POST".to_owned(),
        "/api/folders".to_owned(),
        "0".to_owned(),
    ));
    let new_folder = client
        .create_folder("tok-initial-1", &vault_key, "UltraSecretFolder")
        .await
        .unwrap();
    assert_eq!(new_folder.id, "folder-remote-501");
    let decrypted_folder_name =
        decrypt_aes256_cbc_hmac(&vault_key, &new_folder.name).unwrap();
    assert_eq!(&decrypted_folder_name[..], b"UltraSecretFolder");

    let new_entry = VaultEntry {
        id: "local-folder-entry".to_owned(),
        title: "UltraSecretTitle".to_owned(),
        username: "ultra-user@example.test".to_owned(),
        password: "UltraSecretPassword42!".to_owned(),
        url: Some("https://ultra-secret.example.test".to_owned()),
        notes: "UltraSecretNote42".to_owned(),
        otp: Some(OtpAccount {
            issuer: "UltraSecretIssuer".to_owned(),
            account_name: "ultra-user@example.test".to_owned(),
            secret: b"12345678901234567890".to_vec(),
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            kind: OtpKind::Totp { period: 30 },
        }),
        folder: Some("UltraSecretFolder".to_owned()),
        favorite: true,
        updated_at_ms: 2_000_000,
        deleted_at_ms: None,
        attachments: Vec::new(),
        passkeys: Vec::new(),
    };

    state.lock().await.retry_injections.push_back((
        "POST".to_owned(),
        "/api/ciphers".to_owned(),
        "0".to_owned(),
    ));
    let created_id = client
        .create_cipher_in_folder(
            "tok-initial-1",
            &vault_key,
            &new_entry,
            Some(new_folder.id.clone()),
        )
        .await
        .unwrap();
    assert_eq!(created_id, "cipher-remote-502");

    let mut updated_entry = new_entry.clone();
    updated_entry.password = "RotatedSecretPassword99!".to_owned();
    state.lock().await.retry_injections.push_back((
        "PUT".to_owned(),
        format!("/api/ciphers/{created_id}"),
        "0".to_owned(),
    ));
    client
        .update_cipher_in_folder(
            "tok-initial-1",
            &vault_key,
            &created_id,
            &updated_entry,
            Some(new_folder.id.clone()),
        )
        .await
        .unwrap();

    let synced_after_update = client
        .sync_vault("tok-initial-1", &vault_key)
        .await
        .unwrap();
    let created = synced_after_update
        .entries
        .iter()
        .find(|entry| entry.id == created_id)
        .unwrap();
    assert_eq!(created.title, "UltraSecretTitle");
    assert_eq!(created.password, "RotatedSecretPassword99!");
    assert_eq!(created.folder.as_deref(), Some("UltraSecretFolder"));

    state.lock().await.retry_injections.push_back((
        "PUT".to_owned(),
        format!("/api/ciphers/{created_id}/delete"),
        "0".to_owned(),
    ));
    client
        .delete_cipher("tok-initial-1", &created_id, true)
        .await
        .unwrap();
    let synced_after_delete = client
        .sync_vault("tok-initial-1", &vault_key)
        .await
        .unwrap();
    let tomb = synced_after_delete
        .entries
        .iter()
        .find(|entry| entry.id == created_id)
        .unwrap();
    assert!(tomb.is_deleted());
    assert!(tomb.deleted_at_ms.is_some());

    {
        let st = state.lock().await;
        let forbidden = [
            "UltraSecretTitle",
            "UltraSecretPassword42!",
            "RotatedSecretPassword99!",
            "UltraSecretNote42",
            "https://ultra-secret.example.test",
            "UltraSecretFolder",
            "ultra-user@example.test",
            "UltraSecretIssuer",
            "JBSWY3DPEHPK3PXP",
        ];
        for body in st
            .raw_received_cipher_bodies
            .iter()
            .chain(st.raw_received_folder_bodies.iter())
        {
            for needle in forbidden {
                assert!(
                    !body.contains(needle),
                    "plaintext {needle} leaked in raw server JSON: {body}"
                );
            }
        }
        assert!(!st.raw_received_cipher_bodies.is_empty());
        assert!(!st.raw_received_folder_bodies.is_empty());
    }

    let mut local_snapshot = VaultSnapshot::default();
    for entry in &synced.entries {
        let mut local_entry = entry.clone();
        local_entry.attachments.push(
            VaultAttachment::from_bytes(
                format!("att-{}", entry.id),
                format!("{}.txt", entry.id),
                "text/plain".to_owned(),
                format!("local-payload-{}", entry.id).as_bytes(),
                entry.updated_at_ms,
            )
            .unwrap(),
        );
        local_entry.passkeys.push(PasskeyCredential {
            id: format!("pk-{}", entry.id),
            rp_id: "merge.example.test".to_owned(),
            rp_name: "Merge Test".to_owned(),
            user_handle_b64: "dXNlcg==".to_owned(),
            user_name: format!("merge-user-{}", entry.id),
            credential_id_b64: "Y3JlZA==".to_owned(),
            private_key_pkcs8_b64: "a2V5".to_owned(),
            sign_count: 1,
            created_at_ms: entry.updated_at_ms,
        });
        local_snapshot.entries.insert(entry.id.clone(), local_entry);
    }

    let mut remote_entries = Vec::new();
    for entry in synced.entries.iter().take(50) {
        let mut remote = entry.clone();
        remote.title = format!("Remote Concurrent {}", entry.id);
        remote.password = "remote-new-password".to_owned();
        remote.updated_at_ms = entry.updated_at_ms + 60_000;
        remote.attachments.clear();
        remote.passkeys.clear();
        remote_entries.push(remote);
    }
    let tomb_id = synced.entries[100].id.clone();
    let mut remote_tomb = synced.entries[100].clone();
    remote_tomb.updated_at_ms += 60_000;
    remote_tomb.deleted_at_ms = Some(remote_tomb.updated_at_ms);
    remote_tomb.attachments.clear();
    remote_tomb.passkeys.clear();
    remote_entries.push(remote_tomb);

    let merged = merge_bitwarden_into_snapshot(&local_snapshot, &remote_entries);
    assert_eq!(merged.entries.len(), 500);
    for (id, entry) in &merged.entries {
        if id == &tomb_id {
            assert!(entry.is_deleted());
            continue;
        }
        assert_eq!(entry.attachments.len(), 1, "local attachment lost for {id}");
        assert_eq!(entry.passkeys.len(), 1, "local passkey lost for {id}");
        assert_eq!(entry.attachments[0].filename, format!("{id}.txt"));
        assert_eq!(entry.passkeys[0].user_name, format!("merge-user-{id}"));
    }
    let changed = merged.entries.get("cipher-000").unwrap();
    assert_eq!(changed.title, "Remote Concurrent cipher-000");
    assert_eq!(changed.password, "remote-new-password");
    assert!(merged.entries.get(tomb_id.as_str()).unwrap().is_deleted());
}
