#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use aropass_core::{PasskeyCredential, VaultEntry, VaultSnapshot};
use aropass_crypto::KdfParams;
use aropass_native_host::{
    NATIVE_HOST_NAME, NativeRequest, NativeResponse, read_frame, write_frame,
};
use aropass_otp::{OtpAccount, OtpAlgorithm, OtpKind};
use aropass_storage::{atomic_write_bytes, seal_vault_with_password};
use serde_json::Value;

fn temp_vault_path() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aropass-native-host-e2e-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir.join("e2e-vault.aropass")
}

fn create_test_vault(vault_path: &std::path::Path) {
    let mut snap = VaultSnapshot::default();
    snap.entries.insert(
        "gh-1".to_owned(),
        VaultEntry {
            id: "gh-1".to_owned(),
            title: "GitHub".to_owned(),
            username: "alice".to_owned(),
            password: "CorrectHorseBatteryStaple!".to_owned(),
            url: Some("https://github.com".to_owned()),
            notes: String::new(),
            otp: Some(OtpAccount {
                issuer: "GitHub".to_owned(),
                account_name: "alice".to_owned(),
                secret: b"12345678901234567890".to_vec(),
                algorithm: OtpAlgorithm::Sha1,
                digits: 6,
                kind: OtpKind::Totp { period: 30 },
            }),
            folder: Some("Work".to_owned()),
            favorite: true,
            updated_at_ms: 1_700_000_000_000,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: vec![PasskeyCredential {
                id: "pk-gh-1".to_owned(),
                rp_id: "github.com".to_owned(),
                rp_name: "GitHub".to_owned(),
                user_handle_b64: "YWxpY2UtaGFuZGxl".to_owned(),
                user_name: "alice".to_owned(),
                credential_id_b64: "Z2gtY3JlZA==".to_owned(),
                private_key_pkcs8_b64: "cGtjczg=".to_owned(),
                sign_count: 7,
                created_at_ms: 1_700_000_000_000,
            }],
        },
    );
    snap.entries.insert(
        "ex-2".to_owned(),
        VaultEntry {
            id: "ex-2".to_owned(),
            title: "Example Org".to_owned(),
            username: "bob".to_owned(),
            password: "UnrelatedExamplePassword2!".to_owned(),
            url: Some("https://example.org".to_owned()),
            notes: String::new(),
            otp: None,
            folder: None,
            favorite: false,
            updated_at_ms: 1_700_000_000_000,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        },
    );
    let kdf = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let sealed = seal_vault_with_password(&snap, b"e2e-master-password", kdf).unwrap();
    atomic_write_bytes(vault_path, &sealed).unwrap();
}

#[test]
fn cli_manifest_flags_and_real_child_process_stdio_protocol() {
    let bin = env!("CARGO_BIN_EXE_aropass-native-host");

    // 1. CLI --print-manifest-chrome & --print-manifest-firefox
    let chrome_out = Command::new(bin)
        .args([
            "--print-manifest-chrome",
            "abcdefghijklmnopqrstuvwxyzabcdef",
        ])
        .output()
        .unwrap();
    assert!(
        chrome_out.status.success(),
        "chrome manifest CLI failed: {}",
        String::from_utf8_lossy(&chrome_out.stderr)
    );
    let chrome_json: Value = serde_json::from_slice(&chrome_out.stdout).unwrap();
    assert_eq!(chrome_json["name"].as_str(), Some(NATIVE_HOST_NAME));
    assert_eq!(chrome_json["type"].as_str(), Some("stdio"));
    assert_eq!(
        chrome_json["allowed_origins"][0].as_str(),
        Some("chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/")
    );

    let firefox_out = Command::new(bin)
        .args(["--print-manifest-firefox", "aropass@example.org"])
        .output()
        .unwrap();
    assert!(
        firefox_out.status.success(),
        "firefox manifest CLI failed: {}",
        String::from_utf8_lossy(&firefox_out.stderr)
    );
    let firefox_json: Value = serde_json::from_slice(&firefox_out.stdout).unwrap();
    assert_eq!(firefox_json["name"].as_str(), Some(NATIVE_HOST_NAME));
    assert_eq!(firefox_json["type"].as_str(), Some("stdio"));
    assert_eq!(
        firefox_json["allowed_extensions"][0].as_str(),
        Some("aropass@example.org")
    );

    // 2. Real child process stdio length-prefixed JSON E2E
    let vault_path = temp_vault_path();
    create_test_vault(&vault_path);

    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_in = BufWriter::new(child.stdin.take().unwrap());
    let mut child_out = BufReader::new(child.stdout.take().unwrap());

    let roundtrip = |writer: &mut BufWriter<std::process::ChildStdin>,
                     reader: &mut BufReader<std::process::ChildStdout>,
                     req: &NativeRequest|
     -> NativeResponse {
        let payload = serde_json::to_vec(req).unwrap();
        write_frame(writer, &payload).unwrap();
        writer.flush().unwrap();
        let resp_bytes = read_frame(reader)
            .unwrap()
            .expect("native host child closed stdout unexpectedly");
        serde_json::from_slice(&resp_bytes).unwrap()
    };

    match roundtrip(&mut child_in, &mut child_out, &NativeRequest::Ping) {
        NativeResponse::Pong {
            protocol_version,
            unlocked,
            cloud_identity_enabled,
        } => {
            assert_eq!(protocol_version, 1);
            assert!(!unlocked);
            assert!(!cloud_identity_enabled);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::Unlock {
            vault_path: vault_path.to_string_lossy().into_owned(),
            master_password: "e2e-master-password".to_owned(),
        },
    ) {
        NativeResponse::Unlocked { active_entries } => {
            assert_eq!(active_entries, 2);
        }
        other => panic!("expected Unlocked, got {other:?}"),
    }

    match roundtrip(&mut child_in, &mut child_out, &NativeRequest::Status) {
        NativeResponse::Status {
            unlocked,
            active_entries,
            cloud_identity_enabled,
        } => {
            assert!(unlocked);
            assert_eq!(active_entries, 2);
            assert!(!cloud_identity_enabled);
        }
        other => panic!("expected Status(unlocked=true), got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchCredentials {
            origin: "https://github.com".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        },
    ) {
        NativeResponse::Matches {
            origin,
            credentials,
        } => {
            assert_eq!(origin, "https://github.com");
            assert_eq!(credentials.len(), 1);
            assert_eq!(credentials[0].title, "GitHub");
            assert_eq!(credentials[0].username, "alice");
            assert_eq!(credentials[0].totp_code.as_deref().map(str::len), Some(6));
        }
        other => panic!("expected Matches for https://github.com, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchCredentials {
            origin: "http://github.com".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        },
    ) {
        NativeResponse::Matches { credentials, .. } => {
            assert!(credentials.is_empty(), "plaintext http:// non-loopback must be rejected");
        }
        other => panic!("expected empty Matches for http://github.com, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchCredentials {
            origin: "https://evil-github.com".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        },
    ) {
        NativeResponse::Matches { credentials, .. } => {
            assert!(credentials.is_empty(), "spoofed suffix origin must not match");
        }
        other => panic!("expected empty Matches for evil-github.com, got {other:?}"),
    }

    // ----- MatchPasskeys: strict origin + rp_id matching --------------------
    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchPasskeys {
            origin: "https://github.com".to_owned(),
        },
    ) {
        NativeResponse::PasskeyMatches { origin, passkeys } => {
            assert_eq!(origin, "https://github.com");
            assert_eq!(passkeys.len(), 1);
            assert_eq!(passkeys[0].entry_id, "gh-1");
            assert_eq!(passkeys[0].rp_id, "github.com");
            assert_eq!(passkeys[0].user_name, "alice");
            assert_eq!(passkeys[0].sign_count, 7);
        }
        other => panic!("expected PasskeyMatches, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchPasskeys {
            origin: "https://gist.github.com".to_owned(),
        },
    ) {
        NativeResponse::PasskeyMatches { passkeys, .. } => assert_eq!(passkeys.len(), 1),
        other => panic!("expected PasskeyMatches sub-domain match, got {other:?}"),
    }

    for hostile_origin in [
        "https://evil-github.com",
        "http://github.com",
        "file:///tmp/phish.html",
    ] {
        match roundtrip(
            &mut child_in,
            &mut child_out,
            &NativeRequest::MatchPasskeys {
                origin: hostile_origin.to_owned(),
            },
        ) {
            NativeResponse::PasskeyMatches { passkeys, .. } => {
                assert!(
                    passkeys.is_empty(),
                    "{hostile_origin} must not receive passkeys"
                );
            }
            other => panic!("expected empty PasskeyMatches, got {other:?}"),
        }
    }

    // ----- SaveCredential writes a real encrypted vault to disk -------------
    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::SaveCredential {
            origin: "http://insecure.example".to_owned(),
            title: "Insecure".to_owned(),
            username: "mallory".to_owned(),
            password: "pw".to_owned(),
            url: None,
            folder: None,
        },
    ) {
        NativeResponse::Error { code, .. } => assert_eq!(code, "invalid_origin"),
        other => panic!("expected invalid_origin, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::SaveCredential {
            origin: "https://mail.proton.me".to_owned(),
            title: "Proton Mail".to_owned(),
            username: "alice@pm.me".to_owned(),
            password: String::new(),
            url: None,
            folder: None,
        },
    ) {
        NativeResponse::Error { code, .. } => assert_eq!(code, "invalid_input"),
        other => panic!("expected invalid_input, got {other:?}"),
    }

    let saved_entry_id = match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::SaveCredential {
            origin: "https://mail.proton.me".to_owned(),
            title: "Proton Mail".to_owned(),
            username: "alice@pm.me".to_owned(),
            password: "E2E!ProtonSecret99".to_owned(),
            url: None,
            folder: Some("Mail".to_owned()),
        },
    ) {
        NativeResponse::CredentialSaved {
            entry_id,
            active_entries,
        } => {
            assert_eq!(active_entries, 3);
            assert_eq!(entry_id.len(), 32);
            entry_id
        }
        other => panic!("expected CredentialSaved, got {other:?}"),
    };

    // Saving the same host+username updates in place instead of inserting.
    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::SaveCredential {
            origin: "https://mail.proton.me".to_owned(),
            title: "Proton Mail".to_owned(),
            username: "alice@pm.me".to_owned(),
            password: "E2E!ProtonSecret2026".to_owned(),
            url: None,
            folder: None,
        },
    ) {
        NativeResponse::CredentialSaved {
            entry_id,
            active_entries,
        } => {
            assert_eq!(entry_id, saved_entry_id);
            assert_eq!(active_entries, 3);
        }
        other => panic!("expected CredentialSaved update, got {other:?}"),
    }

    // The credential is now served after a fresh lock/unlock cycle.
    match roundtrip(&mut child_in, &mut child_out, &NativeRequest::Lock) {
        NativeResponse::Locked => {}
        other => panic!("expected Locked, got {other:?}"),
    }
    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::Unlock {
            vault_path: vault_path.to_string_lossy().into_owned(),
            master_password: "e2e-master-password".to_owned(),
        },
    ) {
        NativeResponse::Unlocked { active_entries } => assert_eq!(active_entries, 3),
        other => panic!("expected Unlocked with the saved credential, got {other:?}"),
    }
    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::MatchCredentials {
            origin: "https://mail.proton.me".to_owned(),
            unix_timestamp: Some(1_700_000_000),
        },
    ) {
        NativeResponse::Matches { credentials, .. } => {
            assert_eq!(credentials.len(), 1);
            assert_eq!(credentials[0].username, "alice@pm.me");
            assert_eq!(credentials[0].password, "E2E!ProtonSecret2026");
        }
        other => panic!("expected Matches for the saved credential, got {other:?}"),
    }

    match roundtrip(
        &mut child_in,
        &mut child_out,
        &NativeRequest::GeneratePassword {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        },
    ) {
        NativeResponse::GeneratedPassword {
            value,
            entropy_bits,
        } => {
            assert_eq!(value.len(), 24);
            assert!(entropy_bits > 80.0);
        }
        other => panic!("expected GeneratedPassword, got {other:?}"),
    }

    match roundtrip(&mut child_in, &mut child_out, &NativeRequest::Lock) {
        NativeResponse::Locked => {}
        other => panic!("expected Locked, got {other:?}"),
    }

    match roundtrip(&mut child_in, &mut child_out, &NativeRequest::Status) {
        NativeResponse::Status {
            unlocked,
            active_entries,
            cloud_identity_enabled,
        } => {
            assert!(!unlocked);
            assert_eq!(active_entries, 0);
            assert!(!cloud_identity_enabled);
        }
        other => panic!("expected Status(unlocked=false), got {other:?}"),
    }

    drop(child_in);
    let status = child.wait().unwrap();
    assert!(status.success(), "native host should exit cleanly on stdin EOF");

    if let Some(parent) = vault_path.parent() {
        let _ = fs::remove_dir_all(parent);
    }
}

#[test]
fn browser_launcher_origin_and_parent_window_still_serve_stdio() {
    let bin = env!("CARGO_BIN_EXE_aropass-native-host");
    let mut child = Command::new(bin)
        .args([
            "chrome-extension://ckedghlhcoifbkgafnekdhdfppkbkoom/",
            "--parent-window=0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_in = BufWriter::new(child.stdin.take().unwrap());
    let mut child_out = BufReader::new(child.stdout.take().unwrap());
    write_frame(
        &mut child_in,
        &serde_json::to_vec(&NativeRequest::Status).unwrap(),
    )
    .unwrap();
    child_in.flush().unwrap();
    let frame = read_frame(&mut child_out)
        .unwrap()
        .expect("native host must answer despite browser launcher arguments");
    match serde_json::from_slice::<NativeResponse>(&frame).unwrap() {
        NativeResponse::Status {
            unlocked,
            active_entries,
            cloud_identity_enabled,
        } => {
            assert!(!unlocked);
            assert_eq!(active_entries, 0);
            assert!(!cloud_identity_enabled);
        }
        other => panic!("expected Status, got {other:?}"),
    }
    drop(child_in);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native host should exit cleanly on stdin EOF: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
