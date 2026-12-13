#![allow(clippy::unwrap_used, clippy::expect_used)]

use aropass_otp::{
    decode_base32_secret, decode_google_migration_uri, parse_ms_authenticator_csv,
    parse_otpauth_uri,
};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn adversarial_otp_uris_migration_protobufs_base32_and_csv_never_panic() {
    let fixed = [
        "",
        "http://not-otpauth",
        "otpauth://totp/",
        "otpauth://totp/Issuer:Acc?secret=INVALID===&digits=999&period=0",
        "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=notanumber",
        "otpauth-migration://offline?data=",
        "otpauth-migration://offline?data=____!!!!",
        "otpauth-migration://offline?data=////////",
        "otpauth-migration://offline?data=Cg",
        "name,username,secret\n",
        "\"unterminated,row\n\0\x01\x02",
    ];
    for sample in fixed {
        let _ = decode_base32_secret(sample);
        let _ = parse_otpauth_uri(sample);
        let _ = decode_google_migration_uri(sample);
        let _ = parse_ms_authenticator_csv(sample);
    }

    let mut seed: u64 = 0x1234_5678_9ABC_DEF0;
    let ascii = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_=-:&?,\n\"'\\";
    for _ in 0..600 {
        let len = (next_u64(&mut seed) as usize) % 160;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let idx = (next_u64(&mut seed) as usize) % ascii.len();
            s.push(char::from(ascii[idx]));
        }
        let _ = decode_base32_secret(&s);
        let _ = parse_otpauth_uri(&format!("otpauth://totp/{s}"));
        let _ = decode_google_migration_uri(&format!("otpauth-migration://offline?data={s}"));
        let _ = parse_ms_authenticator_csv(&s);
    }
}
