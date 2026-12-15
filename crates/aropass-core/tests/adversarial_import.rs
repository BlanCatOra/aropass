#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Adversarial portability-codec tests: truncated, corrupt and hostile inputs
//! for every importer must return a `Result` and never panic, hang or allocate
//! unboundedly.

use aropass_core::{
    VaultEntry, VaultSnapshot,
    export_keepass_xml, import_1password_1pux, import_1password_csv, import_bitwarden_json,
    import_browser_csv, import_keepass_kdbx, import_keepass_xml,
};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn random_text(seed: &mut u64, len: usize, alphabet: &[u8]) -> String {
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = (next_u64(seed) as usize) % alphabet.len();
        out.push(char::from(alphabet[idx]));
    }
    out
}

fn random_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push((next_u64(seed) & 0xFF) as u8);
    }
    out
}

#[test]
fn adversarial_bitwarden_json_and_browser_csv_never_panic() {
    let fixed = [
        "",
        "{}",
        "{\"encrypted\":true,\"items\":[]}",
        "{\"items\":[null, 123, {}]}",
        "name,url,username,password,note\n",
        "name,url,username,password,note\n\"unclosed,https://x,u,p,\"note",
        "a,b,c\r\n\r\n",
    ];
    for sample in fixed {
        let _ = import_bitwarden_json(sample, 1_000);
        let _ = import_browser_csv(sample, 1_000);
    }

    let mut seed: u64 = 0x0BAD_F00D_1337_BEEF;
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789{}\":[],\\\r\n\"' ";
    for _ in 0..400 {
        let len = (next_u64(&mut seed) as usize) % 220;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (next_u64(&mut seed) as usize) % alphabet.len();
            s.push(char::from(alphabet[idx]));
        }
        let _ = import_bitwarden_json(&s, 1_000);
        let _ = import_browser_csv(&format!("name,url,username,password,note\n{s}"), 1_000);
    }
}

#[test]
fn adversarial_keepass_xml_never_panics() {
    let fixed = [
        "",
        "   ",
        "<KeePassFile/>",
        "<KeePassFile><Root><Group><Name>x</Name>",
        "</Group></KeePassFile>",
        "<Entry><String><Key>Title</Key>",
        "<Entry><Binary><Key>a</Key>",
        "<!DOCTYPE bomby [<!ENTITY bomby \"bomby\">]><KeePassFile>&bomby;</KeePassFile>",
        "<Group><Name>Recycle Bin</Name><Entry/></Group>",
        "<Value Protected=\"True\">!!!!not base64!!!!</Value>",
    ];
    for sample in fixed {
        let _ = import_keepass_xml(sample, 1_000);
    }

    let mut seed: u64 = 0xDEAD_BEEF_0BAD_5EED;
    let xml_alphabet = b"<>/\\\"'=&;abcKeePassFileGrouEntryNmURLValues 0123";
    for _ in 0..400 {
        let len = (next_u64(&mut seed) as usize) % 260;
        let sample = random_text(&mut seed, len, xml_alphabet);
        let _ = import_keepass_xml(&sample, 1_000);
        let _ = import_keepass_xml(&format!("<KeePassFile><Root>{sample}</Root></KeePassFile>"), 7);
    }

    // Byte-level corruption of a valid document must also be handled cleanly.
    let mut snapshot = VaultSnapshot::default();
    snapshot.entries.insert(
        "x".to_owned(),
        VaultEntry {
            id: "x".to_owned(),
            title: "GitHub & Co <work>".to_owned(),
            username: "octo".to_owned(),
            password: "pw".to_owned(),
            url: Some("https://github.com/?a=1&b=2".to_owned()),
            notes: "note".to_owned(),
            otp: None,
            folder: Some("Work/Team".to_owned()),
            favorite: true,
            updated_at_ms: 5,
            deleted_at_ms: None,
            attachments: Vec::new(),
            passkeys: Vec::new(),
        },
    );
    let good = export_keepass_xml(&snapshot).unwrap();
    let good_bytes = good.as_bytes();
    for _ in 0..400 {
        let mut corrupted = good_bytes.to_vec();
        if !corrupted.is_empty() {
            let pos = (next_u64(&mut seed) as usize) % corrupted.len();
            corrupted[pos] ^= 1 << (next_u64(&mut seed) % 8);
        }
        if let Ok(text) = String::from_utf8(corrupted.clone()) {
            let _ = import_keepass_xml(&text, 1_000);
        }
        let _ = import_keepass_xml(&String::from_utf8_lossy(&corrupted), 1_000);
    }
}

#[test]
fn adversarial_kdbx_never_panics() {
    let mut seed: u64 = 0x1234_5678_9ABC_DEF0;

    // Completely random buffers.
    for _ in 0..300 {
        let len = (next_u64(&mut seed) as usize) % 512;
        let bytes = random_bytes(&mut seed, len);
        let _ = import_keepass_kdbx(&bytes, "pw", 1);
    }

    // Random buffers that start with the real KDBX signature.
    let mut prefix = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
    prefix.extend_from_slice(&0x0004_0000_u32.to_le_bytes());
    for _ in 0..300 {
        let mut bytes = prefix.clone();
        let len = (next_u64(&mut seed) as usize) % 400;
        bytes.extend_from_slice(&random_bytes(&mut seed, len));
        let _ = import_keepass_kdbx(&bytes, "pw", 1);
    }

    // KDBX 3.x signature with a UInt16-length header and extreme field lengths.
    let mut v3 = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
    v3.extend_from_slice(&0x0003_0001_u32.to_le_bytes());
    v3.extend_from_slice(&[0x04, 0xFF, 0xFF]);
    v3.extend_from_slice(&[0x06, 0x08, 0x00]);
    v3.extend_from_slice(&9_999_999_999_u64.to_le_bytes());
    v3.extend_from_slice(&[0x00, 0x04, 0x00, 0x0D, 0x0A, 0x0D, 0x0A]);
    let _ = import_keepass_kdbx(&v3, "pw", 1);
}

#[test]
fn adversarial_1pux_and_one_password_csv_never_panic() {
    let mut seed: u64 = 0xFACE_B00C_1234_5678;

    for _ in 0..300 {
        let len = (next_u64(&mut seed) as usize) % 300;
        let bytes = random_bytes(&mut seed, len);
        let _ = import_1password_1pux(&bytes, 1);
    }

    // A real (minimal) ZIP skeleton with a bogus central directory.
    let mut zip = vec![0x50, 0x4B, 0x03, 0x04];
    zip.extend_from_slice(&random_bytes(&mut seed, 100));
    zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip.extend_from_slice(&random_bytes(&mut seed, 40));
    let _ = import_1password_1pux(&zip, 1);

    let csv_alphabet = b"abc\",\r\n019-";
    for _ in 0..400 {
        let len = (next_u64(&mut seed) as usize) % 200;
        let sample = random_text(&mut seed, len, csv_alphabet);
        let _ = import_1password_csv(&sample, 1);
        let _ = import_1password_csv(
            &format!("Title,Url,Username,Password,OTPAuth,Notes,Vault\n{sample}"),
            1,
        );
    }
}
