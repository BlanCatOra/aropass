#![allow(clippy::unwrap_used, clippy::expect_used)]

use aropass_crypto::{KdfParams, SubkeyDomain, derive_master_key_argon2id, derive_subkey_hkdf};
use aropass_storage::{EnvelopeHeader, open_envelope_with_key, open_vault_with_password};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn adversarial_envelope_bytes_never_panic_on_header_or_aead_open() {
    let salt = [0x42_u8; 32];
    let kdf = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let master = derive_master_key_argon2id(b"correct-horse", &salt, kdf).unwrap();
    let key = derive_subkey_hkdf(&master, &salt, SubkeyDomain::VaultKey).unwrap();

    let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for iteration in 0..600_usize {
        let len = (next_u64(&mut seed) as usize) % 256;
        let mut buf = vec![0_u8; len];
        for b in &mut buf {
            *b = (next_u64(&mut seed) & 0xFF) as u8;
        }
        if iteration % 3 == 0 && len >= 4 {
            buf[0..4].copy_from_slice(b"AROP");
            if len >= 6 {
                buf[4..6].copy_from_slice(&1_u16.to_le_bytes());
            }
        }

        let _ = EnvelopeHeader::parse(&buf);
        let _ = open_envelope_with_key(&buf, &key);
        if iteration < 20 {
            // Restrict password-derived Argon2id open iterations so test runs fast
            let _ = open_vault_with_password(&buf, b"guess");
        }
    }

    // Explicit regression assertions for malicious untrusted AROP v1 KDF header values.
    let crafted_bad_kdf = [
        (u32::MAX, 3_u32, 4_u32),
        (65_536, u32::MAX, 4),
        (65_536, 3, u32::MAX),
        (0, 1, 1),
        (65_536, 0, 1),
        (65_536, 1, 0),
        (64, 1, 16), // violates memory_kib >= 8 * parallelism
    ];
    for (mem, iters, par) in crafted_bad_kdf {
        let mut crafted = vec![0_u8; 82];
        crafted[0..4].copy_from_slice(b"AROP");
        crafted[4..6].copy_from_slice(&1_u16.to_le_bytes());
        crafted[6..10].copy_from_slice(&mem.to_le_bytes());
        crafted[10..14].copy_from_slice(&iters.to_le_bytes());
        crafted[14..18].copy_from_slice(&par.to_le_bytes());
        assert!(EnvelopeHeader::parse(&crafted).is_err());
        assert!(open_vault_with_password(&crafted, b"guess").is_err());
    }
}
