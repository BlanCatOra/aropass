//! Bitwarden / Vaultwarden client-side zero-knowledge cryptography.
//!
//! Implements PBKDF2-SHA256 and Argon2id master key derivation with enforced
//! safety floors, HKDF-SHA256 expand-only key stretching, AES-256-CBC with
//! encrypt-then-MAC (`HMAC-SHA256`), and symmetric key unwrapping.

use core::fmt;

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{BitwardenError, BitwardenKdf};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Minimum accepted PBKDF2-SHA256 iteration count from a server prelogin response.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Minimum accepted Argon2id iterations.
pub const MIN_ARGON2_ITERATIONS: u32 = 2;
/// Minimum accepted Argon2id memory in MiB.
pub const MIN_ARGON2_MEMORY_MIB: u32 = 16;
/// Minimum accepted Argon2id parallelism lanes.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;

/// Raw 256-bit master key derived from the user's master password and normalized email.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MasterKey").field(&"[REDACTED]").finish()
    }
}

impl MasterKey {
    /// Returns the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 512-bit Bitwarden symmetric key split into AES-256 encryption and HMAC-SHA256 keys.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKey")
            .field("enc_key", &"[REDACTED]")
            .field("mac_key", &"[REDACTED]")
            .finish()
    }
}

impl SymmetricKey {
    /// Constructs a [`SymmetricKey`] from a 64-byte slice (`enc_key || mac_key`).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BitwardenError> {
        if bytes.len() != 64 {
            return Err(BitwardenError::InvalidCipherString(
                "symmetric key plaintext must be 64 bytes".to_owned(),
            ));
        }
        let mut enc_key = [0_u8; 32];
        let mut mac_key = [0_u8; 32];
        enc_key.copy_from_slice(&bytes[..32]);
        mac_key.copy_from_slice(&bytes[32..64]);
        Ok(Self { enc_key, mac_key })
    }

    /// Serializes `enc_key || mac_key` into a zeroizing 64-byte buffer.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut buf = Zeroizing::new([0_u8; 64]);
        buf[..32].copy_from_slice(&self.enc_key);
        buf[32..64].copy_from_slice(&self.mac_key);
        buf
    }
}

/// Validates server-supplied KDF parameters against minimum downgrade floors.
pub fn validate_kdf_safety_floor(kdf: BitwardenKdf) -> Result<(), BitwardenError> {
    match kdf {
        BitwardenKdf::Pbkdf2Sha256 { iterations } => {
            if iterations < MIN_PBKDF2_ITERATIONS {
                return Err(BitwardenError::UnsafeKdfParams);
            }
        }
        BitwardenKdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            if iterations < MIN_ARGON2_ITERATIONS
                || memory_mib < MIN_ARGON2_MEMORY_MIB
                || parallelism < MIN_ARGON2_PARALLELISM
            {
                return Err(BitwardenError::UnsafeKdfParams);
            }
        }
    }
    Ok(())
}

/// Derives the 32-byte Bitwarden master key after verifying safe KDF bounds.
pub fn derive_master_key(
    password: &[u8],
    email: &str,
    kdf: BitwardenKdf,
) -> Result<MasterKey, BitwardenError> {
    validate_kdf_safety_floor(kdf)?;
    let normalized_email = email.trim().to_ascii_lowercase();
    let mut out = [0_u8; 32];

    match kdf {
        BitwardenKdf::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(password, normalized_email.as_bytes(), iterations, &mut out);
        }
        BitwardenKdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            let mem_kib = memory_mib
                .checked_mul(1024)
                .ok_or(BitwardenError::UnsafeKdfParams)?;
            let params = Params::new(mem_kib, iterations, parallelism, Some(32))
                .map_err(|_| BitwardenError::UnsafeKdfParams)?;
            let email_hash = Sha256::digest(normalized_email.as_bytes());
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password, &email_hash, &mut out)
                .map_err(|e| BitwardenError::Crypto(e.to_string()))?;
        }
    }

    Ok(MasterKey(out))
}

/// Computes the Base64-encoded login master password hash sent to `/identity/connect/token`.
#[must_use]
pub fn derive_master_password_hash(master_key: &MasterKey, password: &[u8]) -> String {
    let mut out = Zeroizing::new([0_u8; 32]);
    pbkdf2_hmac::<Sha256>(master_key.as_bytes(), password, 1, out.as_mut());
    general_purpose::STANDARD.encode(out.as_ref())
}

/// Stretches the 32-byte [`MasterKey`] via HKDF-SHA256 expand-only (`from_prk`) into enc + mac keys.
pub fn stretch_master_key(master_key: &MasterKey) -> Result<SymmetricKey, BitwardenError> {
    let hkdf = Hkdf::<Sha256>::from_prk(master_key.as_bytes())
        .map_err(|_| BitwardenError::Crypto("invalid master key length for HKDF".to_owned()))?;
    let mut enc_key = [0_u8; 32];
    let mut mac_key = [0_u8; 32];
    hkdf.expand(b"enc", &mut enc_key)
        .map_err(|_| BitwardenError::Crypto("HKDF expand failed for enc key".to_owned()))?;
    hkdf.expand(b"mac", &mut mac_key)
        .map_err(|_| BitwardenError::Crypto("HKDF expand failed for mac key".to_owned()))?;
    Ok(SymmetricKey { enc_key, mac_key })
}

/// Encrypts `plaintext` as a Bitwarden Type-2 CipherString (`2.<iv>|<ct>|<mac>`).
pub fn encrypt_aes256_cbc_hmac(
    key: &SymmetricKey,
    plaintext: &[u8],
) -> Result<String, BitwardenError> {
    let mut iv = [0_u8; 16];
    OsRng.fill_bytes(&mut iv);
    encrypt_aes256_cbc_hmac_with_iv(key, plaintext, &iv)
}

pub(crate) fn encrypt_aes256_cbc_hmac_with_iv(
    key: &SymmetricKey,
    plaintext: &[u8],
    iv: &[u8; 16],
) -> Result<String, BitwardenError> {
    let cipher = Aes256CbcEnc::new_from_slices(&key.enc_key, iv)
        .map_err(|e| BitwardenError::Crypto(e.to_string()))?;
    let ciphertext = cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut mac = HmacSha256::new_from_slice(&key.mac_key)
        .map_err(|e| BitwardenError::Crypto(e.to_string()))?;
    mac.update(iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        general_purpose::STANDARD.encode(iv),
        general_purpose::STANDARD.encode(&ciphertext),
        general_purpose::STANDARD.encode(tag),
    ))
}

/// Verifies HMAC-SHA256 in constant time BEFORE decrypting AES-256-CBC CipherString `2.<iv>|<ct>|<mac>`.
pub fn decrypt_aes256_cbc_hmac(
    key: &SymmetricKey,
    cipher_string: &str,
) -> Result<Zeroizing<Vec<u8>>, BitwardenError> {
    let body = cipher_string
        .trim()
        .strip_prefix("2.")
        .ok_or_else(|| BitwardenError::InvalidCipherString("unsupported cipher type".to_owned()))?;

    let mut parts = body.split('|');
    let iv_b64 = parts
        .next()
        .ok_or_else(|| BitwardenError::InvalidCipherString("missing IV".to_owned()))?;
    let ct_b64 = parts
        .next()
        .ok_or_else(|| BitwardenError::InvalidCipherString("missing ciphertext".to_owned()))?;
    let mac_b64 = parts
        .next()
        .ok_or_else(|| BitwardenError::InvalidCipherString("missing MAC".to_owned()))?;
    if parts.next().is_some() {
        return Err(BitwardenError::InvalidCipherString(
            "unexpected extra CipherString segment".to_owned(),
        ));
    }

    let iv = general_purpose::STANDARD
        .decode(iv_b64)
        .map_err(|_| BitwardenError::InvalidCipherString("invalid IV base64".to_owned()))?;
    let ciphertext = general_purpose::STANDARD
        .decode(ct_b64)
        .map_err(|_| BitwardenError::InvalidCipherString("invalid ciphertext base64".to_owned()))?;
    let provided_mac = general_purpose::STANDARD
        .decode(mac_b64)
        .map_err(|_| BitwardenError::InvalidCipherString("invalid MAC base64".to_owned()))?;

    if iv.len() != 16 || ciphertext.is_empty() || ciphertext.len() % 16 != 0 || provided_mac.len() != 32 {
        return Err(BitwardenError::InvalidCipherString(
            "invalid CipherString component length".to_owned(),
        ));
    }

    let mut mac = HmacSha256::new_from_slice(&key.mac_key)
        .map_err(|e| BitwardenError::Crypto(e.to_string()))?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let expected_mac = mac.finalize().into_bytes();

    if !bool::from(expected_mac.as_slice().ct_eq(&provided_mac)) {
        return Err(BitwardenError::MacMismatch);
    }

    let cipher = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
        .map_err(|e| BitwardenError::Crypto(e.to_string()))?;
    let plaintext = cipher
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .map_err(|_| BitwardenError::InvalidCipherString("PKCS7 unpad failed".to_owned()))?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypts a nullable UTF-8 string into `Option<CipherString>`.
pub(crate) fn encrypt_opt_str(
    key: &SymmetricKey,
    value: Option<&str>,
) -> Result<Option<String>, BitwardenError> {
    match value {
        Some(v) if !v.is_empty() => encrypt_aes256_cbc_hmac(key, v.as_bytes()).map(Some),
        _ => Ok(None),
    }
}

/// Decrypts an optional CipherString to UTF-8 string.
pub(crate) fn decrypt_opt_str(
    key: &SymmetricKey,
    cipher_string: Option<&str>,
) -> Result<Option<String>, BitwardenError> {
    match cipher_string {
        Some(cs) if !cs.trim().is_empty() => {
            let bytes = decrypt_aes256_cbc_hmac(key, cs)?;
            String::from_utf8(bytes.to_vec())
                .map(Some)
                .map_err(|e| BitwardenError::InvalidCipherString(format!("invalid UTF-8: {e}")))
        }
        _ => Ok(None),
    }
}

/// Unwraps the vault symmetric key protected by the stretched master key.
pub fn unwrap_protected_symmetric_key(
    stretched: &SymmetricKey,
    protected_key: &str,
) -> Result<SymmetricKey, BitwardenError> {
    let raw = decrypt_aes256_cbc_hmac(stretched, protected_key)?;
    SymmetricKey::from_slice(&raw)
}

/// Wraps a vault symmetric key using the stretched master key.
pub fn wrap_symmetric_key(
    stretched: &SymmetricKey,
    vault_key: &SymmetricKey,
) -> Result<String, BitwardenError> {
    let raw = vault_key.to_bytes();
    encrypt_aes256_cbc_hmac(stretched, raw.as_ref())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn kdf_rejects_downgrades_below_safety_floor() {
        assert!(matches!(
            validate_kdf_safety_floor(BitwardenKdf::Pbkdf2Sha256 { iterations: 99_999 }),
            Err(BitwardenError::UnsafeKdfParams)
        ));
        assert!(matches!(
            validate_kdf_safety_floor(BitwardenKdf::Argon2id {
                iterations: 1,
                memory_mib: 64,
                parallelism: 4,
            }),
            Err(BitwardenError::UnsafeKdfParams)
        ));
        assert!(matches!(
            validate_kdf_safety_floor(BitwardenKdf::Argon2id {
                iterations: 3,
                memory_mib: 15,
                parallelism: 4,
            }),
            Err(BitwardenError::UnsafeKdfParams)
        ));
    }

    #[test]
    fn pbkdf2_and_argon2id_derivation_and_hkdf_expand_work() {
        let mk_pbkdf2 = derive_master_key(
            b"correct horse battery staple",
            "  Alice@Example.COM ",
            BitwardenKdf::Pbkdf2Sha256 {
                iterations: 100_000,
            },
        )
        .unwrap();
        let mk_same = derive_master_key(
            b"correct horse battery staple",
            "alice@example.com",
            BitwardenKdf::Pbkdf2Sha256 {
                iterations: 100_000,
            },
        )
        .unwrap();
        assert_eq!(mk_pbkdf2, mk_same);

        let login_hash = derive_master_password_hash(&mk_pbkdf2, b"correct horse battery staple");
        assert!(!login_hash.is_empty());

        let mk_argon2 = derive_master_key(
            b"correct horse battery staple",
            "alice@example.com",
            BitwardenKdf::Argon2id {
                iterations: 2,
                memory_mib: 16,
                parallelism: 1,
            },
        )
        .unwrap();
        assert_ne!(mk_argon2.as_bytes(), mk_pbkdf2.as_bytes());

        let stretched = stretch_master_key(&mk_argon2).unwrap();
        assert_ne!(stretched.enc_key, stretched.mac_key);

        let vault_key = SymmetricKey {
            enc_key: [0x11; 32],
            mac_key: [0x22; 32],
        };
        let wrapped = wrap_symmetric_key(&stretched, &vault_key).unwrap();
        let unwrapped = unwrap_protected_symmetric_key(&stretched, &wrapped).unwrap();
        assert_eq!(unwrapped, vault_key);
    }

    #[test]
    fn cipher_string_roundtrip_and_tamper_detection() {
        let key = SymmetricKey {
            enc_key: [0x33; 32],
            mac_key: [0x44; 32],
        };
        let cs = encrypt_aes256_cbc_hmac(&key, b"super-secret-vault-value").unwrap();
        assert!(cs.starts_with("2."));
        let plain = decrypt_aes256_cbc_hmac(&key, &cs).unwrap();
        assert_eq!(&plain[..], b"super-secret-vault-value");

        // Corrupt ciphertext character before decrypt
        let parts: Vec<&str> = cs.strip_prefix("2.").unwrap().split('|').collect();
        let mut ct_bytes = general_purpose::STANDARD.decode(parts[1]).unwrap();
        ct_bytes[0] ^= 0x01;
        let tampered_ct = format!(
            "2.{}|{}|{}",
            parts[0],
            general_purpose::STANDARD.encode(ct_bytes),
            parts[2]
        );
        assert!(matches!(
            decrypt_aes256_cbc_hmac(&key, &tampered_ct),
            Err(BitwardenError::MacMismatch)
        ));
    }
}
