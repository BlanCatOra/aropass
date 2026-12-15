#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aropass_core::{
    PasskeyCredential, VaultAttachment, VaultEntry, VaultSnapshot, import_bitwarden_json,
    merge_snapshots,
};
use aropass_crypto::{KdfParams, SubkeyDomain, derive_master_key_argon2id, derive_subkey_hkdf};
use aropass_storage::{open_envelope_with_key, seal_envelope_with_key};
use aropass_sync_webdav::{
    DavClient, DavConfig, DavCredentials, DavError, DavRetryPolicy, PropfindMeta,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Default)]
struct MockState {
    files: HashMap<String, (Vec<u8>, String)>,
    saw_auth_headers: Vec<Option<String>>,
    etag_seq: u32,
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> (String, String, HashMap<String, String>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading request headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading request body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..body_start + content_len].to_vec();
    (method, path, headers, body)
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut raw = format!("HTTP/1.1 {status_line}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
}

fn entry(id: &str, title: &str, ts: u64) -> VaultEntry {
    VaultEntry {
        id: id.to_owned(),
        title: title.to_owned(),
        username: "user".to_owned(),
        password: format!("pw-{title}"),
        url: None,
        notes: String::new(),
        otp: None,
        folder: None,
        favorite: false,
        updated_at_ms: ts,
        deleted_at_ms: None,
        attachments: Vec::new(),
        passkeys: Vec::new(),
    }
}

fn test_key_and_salt() -> (aropass_crypto::DerivedSubkey, [u8; 32]) {
    let salt = [42u8; 32];
    let master = derive_master_key_argon2id(b"pw", &salt, KdfParams::fast_for_tests()).unwrap();
    let key = derive_subkey_hkdf(&master, &salt, SubkeyDomain::WebDavEnvelopeKey).unwrap();
    (key, salt)
}

#[tokio::test]
async fn digest_auth_mkcol_405_and_e2ee_round_trip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_srv = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let st = Arc::clone(&state_srv);
            tokio::spawn(async move {
                let (method, path, headers, body) = read_http_request(&mut sock).await;
                let auth = headers.get("authorization").cloned();
                if !auth.as_deref().is_some_and(|a| a.starts_with("Digest ")) {
                    write_http_response(
                        &mut sock,
                        "401 Unauthorized",
                        &[(
                            "WWW-Authenticate",
                            "Digest realm=\"aropass-dav\", qop=\"auth\", nonce=\"abc123\", algorithm=SHA-256",
                        )],
                        b"",
                    )
                    .await;
                    return;
                }

                match method.as_str() {
                    "OPTIONS" => {
                        write_http_response(&mut sock, "204 No Content", &[], b"").await;
                    }
                    "MKCOL" => {
                        // Simulate already-existing collection returning 405
                        write_http_response(&mut sock, "405 Method Not Allowed", &[], b"").await;
                    }
                    "PUT" => {
                        let etag = {
                            let mut guard = st.lock().unwrap();
                            guard.etag_seq += 1;
                            let etag = format!("\"v{}\"", guard.etag_seq);
                            guard.files.insert(path, (body, etag.clone()));
                            etag
                        };
                        write_http_response(&mut sock, "201 Created", &[("ETag", &etag)], b"").await;
                    }
                    "GET" => {
                        let maybe = st.lock().unwrap().files.get(&path).cloned();
                        if let Some((data, etag)) = maybe {
                            write_http_response(&mut sock, "200 OK", &[("ETag", &etag)], &data).await;
                        } else {
                            write_http_response(&mut sock, "404 Not Found", &[], b"").await;
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "alice".to_owned(),
        password: Zeroizing::new("secret".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();
    client.ping().await.unwrap();

    let (key, salt) = test_key_and_salt();
    let mut local = VaultSnapshot::default();
    local.entries.insert("1".into(), entry("1", "GitHub", 100));

    let out = client
        .sync_vault_snapshot(&local, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap();
    assert!(!out.conflict_retried);
    assert_eq!(out.etag.as_deref(), Some("\"v1\""));

    let remote = client.download_with_etag().await.unwrap().unwrap();
    let opened = open_envelope_with_key(&remote.bytes, &key).unwrap();
    assert_eq!(opened, local);
}

#[tokio::test]
async fn cross_origin_redirect_never_forwards_authorization() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_state = Arc::new(Mutex::new(MockState::default()));
    let target_srv = Arc::clone(&target_state);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let (_m, _p, headers, _b) = read_http_request(&mut sock).await;
            target_srv
                .lock()
                .unwrap()
                .saw_auth_headers
                .push(headers.get("authorization").cloned());
            write_http_response(&mut sock, "200 OK", &[], b"ok").await;
        }
    });

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = origin_listener.accept().await {
            let _ = read_http_request(&mut sock).await;
            let loc = format!("http://127.0.0.1:{target_port}/redirected");
            write_http_response(&mut sock, "302 Found", &[("Location", &loc)], b"").await;
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{origin_port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "alice".to_owned(),
        password: Zeroizing::new("secret".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();
    client.ping().await.unwrap();

    let saw = target_state.lock().unwrap().saw_auth_headers.clone();
    assert_eq!(saw, vec![None], "Authorization leaked across redirect origin!");
}

#[tokio::test]
async fn partial_206_accepts_full_object_and_rejects_truncated() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let call_count = Arc::new(Mutex::new(0u32));
    let count_srv = Arc::clone(&call_count);

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => break,
            };
            let cnt = Arc::clone(&count_srv);
            tokio::spawn(async move {
                let (_m, _p, _h, _b) = read_http_request(&mut sock).await;
                let idx = {
                    let mut g = cnt.lock().unwrap();
                    *g += 1;
                    *g
                };
                if idx == 1 {
                    write_http_response(
                        &mut sock,
                        "206 Partial Content",
                        &[("Content-Range", "bytes 0-5/6")],
                        b"abcdef",
                    )
                    .await;
                } else {
                    write_http_response(
                        &mut sock,
                        "206 Partial Content",
                        &[("Content-Range", "bytes 0-2/6")],
                        b"abc",
                    )
                    .await;
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();

    let ok_obj = client.download_with_etag().await.unwrap().unwrap();
    assert_eq!(ok_obj.bytes, b"abcdef");

    let err = client.download_with_etag().await.unwrap_err();
    assert_eq!(err, DavError::IncompletePartialResponse);
}

#[tokio::test]
async fn concurrent_412_triggers_refetch_lww_merge_and_retry() {
    let (key, salt) = test_key_and_salt();

    let mut initial_remote = VaultSnapshot::default();
    initial_remote
        .entries
        .insert("r1".into(), entry("r1", "Remote v1", 100));
    let bytes_v1 = seal_envelope_with_key(&initial_remote, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    let mut concurrent_remote = initial_remote.clone();
    concurrent_remote
        .entries
        .insert("r2".into(), entry("r2", "Remote Concurrent", 300));
    let bytes_v2 = seal_envelope_with_key(&concurrent_remote, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    let state = Arc::new(Mutex::new((
        1u32, // GET call counter
        bytes_v1,
        bytes_v2,
        Option::<Vec<u8>>::None,
    )));
    let state_srv = Arc::clone(&state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => break,
            };
            let st = Arc::clone(&state_srv);
            tokio::spawn(async move {
                let (method, _p, headers, body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "MKCOL" => write_http_response(&mut sock, "201 Created", &[], b"").await,
                    "GET" => {
                        let (status, etag, payload) = {
                            let mut g = st.lock().unwrap();
                            if g.0 == 1 {
                                g.0 += 1;
                                ("200 OK", "\"v1\"", g.1.clone())
                            } else {
                                ("200 OK", "\"v2\"", g.2.clone())
                            }
                        };
                        write_http_response(&mut sock, status, &[("ETag", etag)], &payload).await;
                    }
                    "PUT" => {
                        let if_match = headers.get("if-match").map(String::as_str);
                        if if_match == Some("\"v1\"") {
                            write_http_response(&mut sock, "412 Precondition Failed", &[], b"")
                                .await;
                        } else if if_match == Some("\"v2\"") {
                            st.lock().unwrap().3 = Some(body);
                            write_http_response(&mut sock, "200 OK", &[("ETag", "\"v3\"")], b"")
                                .await;
                        } else {
                            write_http_response(&mut sock, "400 Bad Request", &[], b"").await;
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();

    let mut local = VaultSnapshot::default();
    local.entries.insert("l1".into(), entry("l1", "Local Edit", 250));

    let outcome = client
        .sync_vault_snapshot(&local, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap();

    assert!(outcome.conflict_retried);
    assert_eq!(outcome.etag.as_deref(), Some("\"v3\""));
    assert!(outcome.snapshot.entries.contains_key("l1"));
    assert!(outcome.snapshot.entries.contains_key("r1"));
    assert!(outcome.snapshot.entries.contains_key("r2"));

    let uploaded = state.lock().unwrap().3.clone().unwrap();
    let server_snap = open_envelope_with_key(&uploaded, &key).unwrap();
    assert_eq!(server_snap, outcome.snapshot);
}

#[tokio::test]
async fn jianguoyun_weak_unquoted_etag_retry_and_nested_mkcol() {
    #[derive(Default)]
    struct State {
        mkcol_paths: Vec<String>,
        get_count: u32,
        put_requests: Vec<(String, Option<String>, Vec<u8>)>,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(State::default()));
    let state_srv = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            tokio::spawn(async move {
                let (method, path, headers, body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "MKCOL" => {
                        let code = {
                            let mut g = st.lock().unwrap();
                            g.mkcol_paths.push(path.clone());
                            if path == "/Apps/" { 405 } else { 201 }
                        };
                        if code == 405 {
                            write_http_response(&mut sock, "405 Method Not Allowed", &[], b"")
                                .await;
                        } else {
                            write_http_response(&mut sock, "201 Created", &[], b"").await;
                        }
                    }
                    "GET" => {
                        let attempt = {
                            let mut g = st.lock().unwrap();
                            g.get_count += 1;
                            g.get_count
                        };
                        if attempt == 1 {
                            write_http_response(
                                &mut sock,
                                "429 Too Many Requests",
                                &[("Retry-After", "0")],
                                b"",
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut sock,
                                "200 OK",
                                &[("ETag", "W/\"weak-1\"")],
                                b"sealed-bytes",
                            )
                            .await;
                        }
                    }
                    "PUT" => {
                        let if_match = headers.get("if-match").cloned();
                        {
                            let mut g = st.lock().unwrap();
                            g.put_requests
                                .push((path.clone(), if_match.clone(), body.clone()));
                        }
                        if if_match.as_deref() == Some("\"weak-1\"") {
                            write_http_response(
                                &mut sock,
                                "201 Created",
                                &[("ETag", "plain-2")],
                                b"",
                            )
                            .await;
                        } else {
                            write_http_response(
                                &mut sock,
                                "412 Precondition Failed",
                                &[],
                                b"",
                            )
                            .await;
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Apps/Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let policy = DavRetryPolicy {
        max_retries: 2,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
    };
    let client = DavClient::with_retry_policy(cfg, creds, policy).unwrap();
    assert_eq!(client.retry_policy(), policy);

    let obj = client.download_with_etag().await.unwrap().unwrap();
    assert_eq!(obj.etag.as_deref(), Some("\"weak-1\""));
    assert_eq!(obj.bytes, b"sealed-bytes");

    let etag = client
        .upload_with_etag(b"new-vault-bytes", Some("W/\"weak-1\""))
        .await
        .unwrap();
    assert_eq!(etag.as_deref(), Some("\"plain-2\""));

    let g = state.lock().unwrap();
    assert_eq!(g.get_count, 2, "429 Retry-After: 0 must be retried once");
    assert_eq!(
        g.mkcol_paths,
        vec!["/Apps/".to_owned(), "/Apps/Aropass/".to_owned()]
    );
    assert_eq!(g.put_requests.len(), 1);
    assert_eq!(g.put_requests[0].0, "/Apps/Aropass/vault.aropass");
    assert_eq!(g.put_requests[0].1.as_deref(), Some("\"weak-1\""));
    assert_eq!(g.put_requests[0].2.as_slice(), b"new-vault-bytes");
}

#[tokio::test]
async fn mkcol_409_creates_parent_and_retries_child() {
    #[derive(Default)]
    struct State {
        calls: HashMap<String, u32>,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(State::default()));
    let state_srv = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            tokio::spawn(async move {
                let (method, path, _headers, _body) = read_http_request(&mut sock).await;
                if method != "MKCOL" {
                    write_http_response(&mut sock, "400 Bad Request", &[], b"").await;
                    return;
                }
                let attempt = {
                    let mut g = st.lock().unwrap();
                    let counter = g.calls.entry(path.clone()).or_insert(0);
                    *counter += 1;
                    *counter
                };
                if path == "/Deep/Child/" && attempt == 1 {
                    write_http_response(&mut sock, "409 Conflict", &[], b"").await;
                } else {
                    write_http_response(&mut sock, "201 Created", &[], b"").await;
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Deep/Child",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();
    client.ensure_root().await.unwrap();

    let calls = state.lock().unwrap().calls.clone();
    assert_eq!(calls.get("/Deep/"), Some(&2));
    assert_eq!(calls.get("/Deep/Child/"), Some(&2));
}

#[tokio::test]
async fn alist_propfind_207_and_same_origin_307_preserves_put_payload() {
    #[derive(Default)]
    struct State {
        propfind_depths: Vec<Option<String>>,
        redirect_put_body: Option<Vec<u8>>,
    }

    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/Aropass/vault.aropass</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>W/&quot;alist-etag&quot;</D:getetag>
        <D:getcontentlength>42</D:getcontentlength>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(State::default()));
    let state_srv = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            tokio::spawn(async move {
                let (method, path, headers, body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "PROPFIND" => {
                        st.lock()
                            .unwrap()
                            .propfind_depths
                            .push(headers.get("depth").cloned());
                        if path == "/dav/Aropass/vault.aropass" {
                            write_http_response(
                                &mut sock,
                                "207 Multi-Status",
                                &[("Content-Type", "application/xml")],
                                xml.as_bytes(),
                            )
                            .await;
                        } else {
                            write_http_response(&mut sock, "404 Not Found", &[], b"").await;
                        }
                    }
                    "MKCOL" => {
                        write_http_response(&mut sock, "201 Created", &[], b"").await;
                    }
                    "GET" => {
                        write_http_response(&mut sock, "404 Not Found", &[], b"").await;
                    }
                    "PUT" => {
                        if path == "/dav/Aropass/vault.aropass" {
                            write_http_response(
                                &mut sock,
                                "307 Temporary Redirect",
                                &[("Location", "/dav/redirect-target/vault.aropass")],
                                b"",
                            )
                            .await;
                        } else if path == "/dav/redirect-target/vault.aropass" {
                            st.lock().unwrap().redirect_put_body = Some(body.clone());
                            write_http_response(
                                &mut sock,
                                "200 OK",
                                &[("ETag", "alist-final")],
                                b"",
                            )
                            .await;
                        } else {
                            write_http_response(&mut sock, "404 Not Found", &[], b"").await;
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}/dav"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg.clone(), creds.clone()).unwrap();

    let meta = client.propfind_vault().await.unwrap().unwrap();
    assert_eq!(
        meta,
        PropfindMeta {
            etag: Some("\"alist-etag\"".to_owned()),
            content_length: Some(42),
        }
    );

    let missing_cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}/dav"),
        "Aropass",
        "missing.aropass",
        true,
    )
    .unwrap();
    let missing_client = DavClient::new(missing_cfg, creds).unwrap();
    assert_eq!(missing_client.propfind_vault().await.unwrap(), None);

    let (key, salt) = test_key_and_salt();
    let mut local = VaultSnapshot::default();
    local.entries.insert("l1".into(), entry("l1", "Alist Local", 100));

    let outcome = client
        .sync_vault_snapshot(&local, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap();
    assert!(!outcome.conflict_retried);
    assert_eq!(outcome.etag.as_deref(), Some("\"alist-final\""));

    let g = state.lock().unwrap();
    assert!(g.propfind_depths.iter().all(|d| d.as_deref() == Some("0")));
    let redirect_body = g.redirect_put_body.clone().unwrap();
    let opened = open_envelope_with_key(&redirect_body, &key).unwrap();
    assert_eq!(opened, local);
}

#[tokio::test]
async fn nextcloud_propfind_and_multi_step_412_conflict_retry() {
    let (key, salt) = test_key_and_salt();
    let mut remote_v1 = VaultSnapshot::default();
    remote_v1
        .entries
        .insert("r1".into(), entry("r1", "Remote One", 100));
    let bytes_v1 =
        seal_envelope_with_key(&remote_v1, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    let mut remote_v2 = remote_v1.clone();
    remote_v2
        .entries
        .insert("r2".into(), entry("r2", "Remote Two", 200));
    let bytes_v2 =
        seal_envelope_with_key(&remote_v2, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    let mut remote_v3 = remote_v2.clone();
    remote_v3
        .entries
        .insert("r3".into(), entry("r3", "Remote Three", 300));
    let bytes_v3 =
        seal_envelope_with_key(&remote_v3, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    struct State {
        bytes: Vec<u8>,
        etag: String,
        get_count: u32,
        put_count: u32,
        uploaded: Option<Vec<u8>>,
    }

    let state = Arc::new(Mutex::new(State {
        bytes: bytes_v1,
        etag: "\"nc-1\"".to_owned(),
        get_count: 0,
        put_count: 0,
        uploaded: None,
    }));
    let state_srv = Arc::clone(&state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            let bytes_v2 = bytes_v2.clone();
            let bytes_v3 = bytes_v3.clone();
            tokio::spawn(async move {
                let (method, path, headers, body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "PROPFIND" => {
                        if path == "/remote.php/dav/files/alice/Aropass/vault.aropass" {
                            let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Aropass/vault.aropass</d:href>
    <d:propstat>
      <d:prop>
        <d:getetag>&quot;nc-1&quot;</d:getetag>
        <d:getcontentlength>123</d:getcontentlength>
      </d:prop>
    </d:propstat>
  </d:response>
</d:multistatus>"#;
                            write_http_response(
                                &mut sock,
                                "207 Multi-Status",
                                &[("Content-Type", "application/xml")],
                                xml.as_bytes(),
                            )
                            .await;
                        } else {
                            write_http_response(&mut sock, "404 Not Found", &[], b"").await;
                        }
                    }
                    "MKCOL" => {
                        write_http_response(&mut sock, "201 Created", &[], b"").await;
                    }
                    "GET" => {
                        let (etag, bytes) = {
                            let mut g = st.lock().unwrap();
                            g.get_count += 1;
                            (g.etag.clone(), g.bytes.clone())
                        };
                        write_http_response(&mut sock, "200 OK", &[("ETag", &etag)], &bytes).await;
                    }
                    "PUT" => {
                        let if_match = headers.get("if-match").cloned();
                        let response = {
                            let mut g = st.lock().unwrap();
                            g.put_count += 1;
                            match if_match.as_deref() {
                                Some("\"nc-1\"") => {
                                    g.bytes = bytes_v2.clone();
                                    g.etag = "\"nc-2\"".to_owned();
                                    ("412 Precondition Failed", None)
                                }
                                Some("\"nc-2\"") => {
                                    g.bytes = bytes_v3.clone();
                                    g.etag = "\"nc-3\"".to_owned();
                                    ("412 Precondition Failed", None)
                                }
                                Some("\"nc-3\"") => {
                                    g.uploaded = Some(body.clone());
                                    g.bytes = body.clone();
                                    g.etag = "\"nc-4\"".to_owned();
                                    ("200 OK", Some("\"nc-4\""))
                                }
                                _ => ("400 Bad Request", None),
                            }
                        };
                        match response {
                            ("200 OK", Some(etag)) => {
                                write_http_response(&mut sock, "200 OK", &[("ETag", etag)], b"")
                                    .await;
                            }
                            (status_line, _) => {
                                write_http_response(&mut sock, status_line, &[], b"").await;
                            }
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}/remote.php/dav/files/alice"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "alice".to_owned(),
        password: Zeroizing::new("secret".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();

    let meta = client.propfind_vault().await.unwrap().unwrap();
    assert_eq!(
        meta,
        PropfindMeta {
            etag: Some("\"nc-1\"".to_owned()),
            content_length: Some(123),
        }
    );

    let mut local = VaultSnapshot::default();
    local
        .entries
        .insert("l1".into(), entry("l1", "Local Edit", 250));

    let outcome = client
        .sync_vault_snapshot(&local, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap();
    assert!(outcome.conflict_retried);
    assert_eq!(outcome.etag.as_deref(), Some("\"nc-4\""));
    assert!(outcome.snapshot.entries.contains_key("l1"));
    assert!(outcome.snapshot.entries.contains_key("r1"));
    assert!(outcome.snapshot.entries.contains_key("r2"));
    assert!(outcome.snapshot.entries.contains_key("r3"));

    let g = state.lock().unwrap();
    assert_eq!(g.put_count, 3);
    assert_eq!(g.get_count, 3);
    let uploaded = g.uploaded.clone().unwrap();
    let server_snap = open_envelope_with_key(&uploaded, &key).unwrap();
    assert_eq!(server_snap, outcome.snapshot);
}

#[tokio::test]
async fn persistent_412_stops_after_three_retries() {
    let (key, salt) = test_key_and_salt();
    let mut remote = VaultSnapshot::default();
    remote
        .entries
        .insert("r1".into(), entry("r1", "Remote", 100));
    let remote_bytes =
        seal_envelope_with_key(&remote, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    let state = Arc::new(Mutex::new((0u32, 0u32))); // (get_count, put_count)
    let state_srv = Arc::clone(&state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            let remote_bytes = remote_bytes.clone();
            tokio::spawn(async move {
                let (method, _path, _headers, _body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "MKCOL" => write_http_response(&mut sock, "201 Created", &[], b"").await,
                    "GET" => {
                        st.lock().unwrap().0 += 1;
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("ETag", "\"p-1\"")],
                            &remote_bytes,
                        )
                        .await;
                    }
                    "PUT" => {
                        st.lock().unwrap().1 += 1;
                        write_http_response(&mut sock, "412 Precondition Failed", &[], b"").await;
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();
    let mut local = VaultSnapshot::default();
    local
        .entries
        .insert("l1".into(), entry("l1", "Local", 200));

    let err = client
        .sync_vault_snapshot(&local, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap_err();
    assert_eq!(err, DavError::PreconditionFailed);
    let (gets, puts) = *state.lock().unwrap();
    assert_eq!(gets, 4);
    assert_eq!(puts, 4);
}

fn stress_entry(
    template: &VaultEntry,
    id: &str,
    title: &str,
    folder: &str,
    updated_at_ms: u64,
) -> VaultEntry {
    let payload = format!("attachment-body-{id}").into_bytes();
    let attachment = VaultAttachment::from_bytes(
        format!("att-{id}"),
        format!("{id}.txt"),
        "text/plain".to_owned(),
        &payload,
        updated_at_ms,
    )
    .unwrap();
    VaultEntry {
        id: id.to_owned(),
        title: title.to_owned(),
        username: format!("user-{id}"),
        password: format!("pw-{id}"),
        url: Some(format!("https://{id}.example.test")),
        notes: format!("note for {id}"),
        otp: template.otp.clone(),
        folder: Some(folder.to_owned()),
        favorite: false,
        updated_at_ms,
        deleted_at_ms: None,
        attachments: vec![attachment],
        passkeys: vec![PasskeyCredential {
            id: format!("pk-{id}"),
            rp_id: format!("{id}.example.test"),
            rp_name: title.to_owned(),
            user_handle_b64: "dXNlcg==".to_owned(),
            user_name: format!("user-{id}"),
            credential_id_b64: "Y3JlZA==".to_owned(),
            private_key_pkcs8_b64: "a2V5".to_owned(),
            sign_count: 1,
            created_at_ms: updated_at_ms,
        }],
    }
}

#[tokio::test]
async fn stress_500_entries_multi_device_conflict_converges_lww() {
    let (key, salt) = test_key_and_salt();
    let imported = import_bitwarden_json(
        r#"{"items":[{"type":1,"name":"Template","login":{"username":"template","totp":"JBSWY3DPEHPK3PXP"}}]}"#,
        1_000,
    )
    .unwrap();
    let template = &imported[0];
    assert!(template.otp.is_some());

    let mut base = VaultSnapshot::default();
    for i in 0..500u64 {
        let id = format!("entry-{i:03}");
        let folder = format!("Folder {:02}", i % 10);
        base.entries.insert(
            id.clone(),
            stress_entry(template, &id, &format!("Base {i}"), &folder, 1_000 + i),
        );
    }

    let mut device_a = base.clone();
    for i in (0..500u64).step_by(10) {
        let id = format!("entry-{i:03}");
        if let Some(entry) = device_a.entries.get_mut(&id) {
            entry.title = format!("A edit {i}");
            entry.password = format!("pw-a-{i}");
            entry.updated_at_ms = 10_000 + i;
        }
    }
    for i in (5..500u64).step_by(25) {
        let id = format!("entry-{i:03}");
        if let Some(entry) = device_a.entries.get_mut(&id) {
            entry.updated_at_ms = 20_000 + i;
            entry.deleted_at_ms = Some(20_000 + i);
        }
    }
    for j in 0..12u64 {
        let id = format!("entry-a-{j:02}");
        device_a.entries.insert(
            id.clone(),
            stress_entry(
                template,
                &id,
                &format!("A new {j}"),
                &format!("Folder {:02}", j % 10),
                40_000 + j,
            ),
        );
    }

    let mut device_b = base.clone();
    for i in (0..500u64).step_by(15) {
        let id = format!("entry-{i:03}");
        let ts = if i % 60 == 0 { 9_000 + i } else { 15_000 + i };
        if let Some(entry) = device_b.entries.get_mut(&id) {
            entry.title = format!("B edit {i}");
            entry.password = format!("pw-b-{i}");
            entry.notes = format!("B note {i}");
            entry.updated_at_ms = ts;
        }
    }
    for i in (8..500u64).step_by(40) {
        let id = format!("entry-{i:03}");
        if let Some(entry) = device_b.entries.get_mut(&id) {
            entry.updated_at_ms = 25_000 + i;
            entry.deleted_at_ms = Some(25_000 + i);
        }
    }
    for j in 0..15u64 {
        let id = format!("entry-b-{j:02}");
        device_b.entries.insert(
            id.clone(),
            stress_entry(
                template,
                &id,
                &format!("B new {j}"),
                &format!("Folder {:02}", (j + 3) % 10),
                45_000 + j,
            ),
        );
    }

    let bytes_base = seal_envelope_with_key(&base, &key, &salt, KdfParams::fast_for_tests()).unwrap();
    let bytes_device_b =
        seal_envelope_with_key(&device_b, &key, &salt, KdfParams::fast_for_tests()).unwrap();

    struct State {
        bytes: Vec<u8>,
        etag: String,
        get_count: u32,
        put_count: u32,
        uploaded: Option<Vec<u8>>,
    }
    let state = Arc::new(Mutex::new(State {
        bytes: bytes_base,
        etag: "\"stress-1\"".to_owned(),
        get_count: 0,
        put_count: 0,
        uploaded: None,
    }));
    let state_srv = Arc::clone(&state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_srv);
            let bytes_device_b = bytes_device_b.clone();
            tokio::spawn(async move {
                let (method, _path, headers, body) = read_http_request(&mut sock).await;
                match method.as_str() {
                    "MKCOL" => write_http_response(&mut sock, "201 Created", &[], b"").await,
                    "GET" => {
                        let (etag, bytes) = {
                            let mut g = st.lock().unwrap();
                            g.get_count += 1;
                            (g.etag.clone(), g.bytes.clone())
                        };
                        write_http_response(&mut sock, "200 OK", &[("ETag", &etag)], &bytes).await;
                    }
                    "PUT" => {
                        let if_match = headers.get("if-match").cloned();
                        let outcome = {
                            let mut g = st.lock().unwrap();
                            match if_match.as_deref() {
                                Some("\"stress-1\"") => {
                                    g.put_count += 1;
                                    g.bytes = bytes_device_b.clone();
                                    g.etag = "\"stress-2\"".to_owned();
                                    ("412 Precondition Failed", None)
                                }
                                Some("\"stress-2\"") => {
                                    g.put_count += 1;
                                    g.uploaded = Some(body.clone());
                                    g.bytes = body.clone();
                                    g.etag = "\"stress-3\"".to_owned();
                                    ("200 OK", Some(g.etag.clone()))
                                }
                                _ => ("400 Bad Request", None),
                            }
                        };
                        match outcome {
                            ("200 OK", Some(etag)) => {
                                write_http_response(
                                    &mut sock,
                                    "200 OK",
                                    &[("ETag", &etag)],
                                    b"",
                                )
                                .await;
                            }
                            (status_line, _) => {
                                write_http_response(&mut sock, status_line, &[], b"").await;
                            }
                        }
                    }
                    _ => write_http_response(&mut sock, "400 Bad Request", &[], b"").await,
                }
            });
        }
    });

    let cfg = DavConfig::new(
        &format!("http://127.0.0.1:{port}"),
        "Aropass",
        "vault.aropass",
        true,
    )
    .unwrap();
    let creds = DavCredentials {
        username: "u".to_owned(),
        password: Zeroizing::new("p".to_owned()),
    };
    let client = DavClient::new(cfg, creds).unwrap();

    let outcome = client
        .sync_vault_snapshot(&device_a, &key, &salt, KdfParams::fast_for_tests())
        .await
        .unwrap();

    assert!(outcome.conflict_retried);
    assert_eq!(outcome.etag.as_deref(), Some("\"stress-3\""));

    let first_merged = merge_snapshots(&device_a, &base);
    let expected = merge_snapshots(&first_merged, &device_b);
    assert_eq!(outcome.snapshot, expected);
    assert_eq!(outcome.snapshot.entries.len(), 500 + 12 + 15);
    assert_eq!(outcome.snapshot.entries["entry-000"].title, "A edit 0");
    assert_eq!(outcome.snapshot.entries["entry-090"].title, "B edit 90");
    assert!(outcome.snapshot.entries["entry-005"].is_deleted());
    assert!(outcome.snapshot.entries["entry-008"].is_deleted());
    assert!(outcome.snapshot.entries.contains_key("entry-a-00"));
    assert!(outcome.snapshot.entries.contains_key("entry-b-00"));

    for entry in outcome.snapshot.entries.values() {
        assert_eq!(entry.attachments.len(), 1, "attachment lost for {}", entry.id);
        assert_eq!(entry.passkeys.len(), 1, "passkey lost for {}", entry.id);
        assert!(entry.otp.is_some(), "TOTP lost for {}", entry.id);
        assert_eq!(
            entry.attachments[0].decode_bytes().unwrap(),
            format!("attachment-body-{}", entry.id).into_bytes()
        );
        assert_eq!(
            entry.passkeys[0].rp_id,
            format!("{}.example.test", entry.id)
        );
        assert_eq!(entry.passkeys[0].user_name, format!("user-{}", entry.id));
    }

    let g = state.lock().unwrap();
    assert_eq!(g.get_count, 2);
    assert_eq!(g.put_count, 2);
    let uploaded = g.uploaded.clone().unwrap();
    let server_snap = open_envelope_with_key(&uploaded, &key).unwrap();
    assert_eq!(server_snap, outcome.snapshot);
}
