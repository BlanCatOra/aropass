#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aropass_core::{VaultEntry, VaultSnapshot};
use aropass_crypto::{KdfParams, SubkeyDomain, derive_master_key_argon2id, derive_subkey_hkdf};
use aropass_storage::{open_envelope_with_key, seal_envelope_with_key};
use aropass_sync_webdav::{DavClient, DavConfig, DavCredentials, DavError};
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
