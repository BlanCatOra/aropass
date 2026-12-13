#![allow(clippy::unwrap_used, clippy::expect_used)]

use aropass_core::{import_bitwarden_json, import_browser_csv};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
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
