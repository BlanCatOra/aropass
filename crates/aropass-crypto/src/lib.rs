//! Zero-knowledge cryptographic primitives for Aropass.

use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Nonce length in bytes for XChaCha20-Poly1305.
pub const XCHACHA_NONCE_LEN: usize = 24;
/// Minimum recommended salt length in bytes.
pub const MIN_SALT_LEN: usize = 16;
/// Minimum accepted Argon2id memory parameter in KiB (respecting `>= 8 * p`).
pub const MIN_KDF_MEMORY_KIB: u32 = 64;
/// Maximum accepted Argon2id memory parameter in KiB (1 GiB DoS ceiling).
pub const MAX_KDF_MEMORY_KIB: u32 = 1_048_576;
/// Minimum accepted Argon2id time cost / iterations.
pub const MIN_KDF_ITERATIONS: u32 = 1;
/// Maximum accepted Argon2id time cost / iterations.
pub const MAX_KDF_ITERATIONS: u32 = 64;
/// Minimum accepted Argon2id parallelism / lanes.
pub const MIN_KDF_PARALLELISM: u32 = 1;
/// Maximum accepted Argon2id parallelism / lanes.
pub const MAX_KDF_PARALLELISM: u32 = 64;

/// Errors returned by cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Master password was empty.
    #[error("password must not be empty")]
    EmptyPassword,
    /// Salt length is shorter than required minimum.
    #[error("salt must be at least {MIN_SALT_LEN} bytes")]
    SaltTooShort,
    /// Invalid Argon2id parameters.
    #[error("invalid Argon2id parameters: {0}")]
    InvalidKdfParams(String),
    /// Key derivation failed.
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    /// Encryption failed.
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    /// Decryption or tag verification failed.
    #[error("AEAD decryption failed or ciphertext was tampered")]
    DecryptionFailed,
    /// Ciphertext payload was shorter than nonce + authentication tag.
    #[error("ciphertext payload is malformed or truncated")]
    MalformedCiphertext,
}

/// Argon2id parameters for master key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65536 KiB = 64 MiB).
    pub memory_kib: u32,
    /// Time cost / iterations (default: 3).
    pub iterations: u32,
    /// Degree of parallelism / lanes (default: 4).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

impl KdfParams {
    /// Lightweight Argon2id parameters strictly for fast unit tests.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 4_096,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Enforce safe bounds so untrusted envelope headers cannot trigger arithmetic
    /// overflow or excessive memory allocation before AEAD authentication.
    pub fn validate(self) -> Result<(), CryptoError> {
        if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&self.parallelism) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "parallelism {} out of range {}..={}",
                self.parallelism, MIN_KDF_PARALLELISM, MAX_KDF_PARALLELISM
            )));
        }
        if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&self.iterations) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "iterations {} out of range {}..={}",
                self.iterations, MIN_KDF_ITERATIONS, MAX_KDF_ITERATIONS
            )));
        }
        if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(CryptoError::InvalidKdfParams(format!(
                "memory_kib {} out of range {}..={}",
                self.memory_kib, MIN_KDF_MEMORY_KIB, MAX_KDF_MEMORY_KIB
            )));
        }
        let min_for_lanes = self.parallelism.saturating_mul(8);
        if self.memory_kib < min_for_lanes {
            return Err(CryptoError::InvalidKdfParams(format!(
                "memory_kib {} smaller than 8 * parallelism ({min_for_lanes})",
                self.memory_kib
            )));
        }
        Ok(())
    }
}

/// Master key held in memory and wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Construct a `MasterKey` from raw key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow key bytes for cryptographic derivation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Domain separation labels for HKDF-SHA256 subkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubkeyDomain {
    /// Primary local encrypted vault storage key.
    VaultKey,
    /// End-to-end encrypted WebDAV envelope key.
    WebDavEnvelopeKey,
    /// Encrypted portable backup archive key.
    BackupKey,
    /// Optional opt-in cloud sync envelope key.
    CloudSyncKey,
}

impl SubkeyDomain {
    const fn info(self) -> &'static [u8] {
        match self {
            Self::VaultKey => b"aropass.hkdf.v1.vault",
            Self::WebDavEnvelopeKey => b"aropass.hkdf.v1.webdav-envelope",
            Self::BackupKey => b"aropass.hkdf.v1.backup",
            Self::CloudSyncKey => b"aropass.hkdf.v1.cloud-sync",
        }
    }
}

/// Domain-separated 256-bit subkey wiped automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedSubkey([u8; 32]);

impl fmt::Debug for DerivedSubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedSubkey([REDACTED])")
    }
}

impl DerivedSubkey {
    /// Borrow subkey bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derive a 256-bit master key using Argon2id.
pub fn derive_master_key_argon2id(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<MasterKey, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if salt.len() < MIN_SALT_LEN {
        return Err(CryptoError::SaltTooShort);
    }
    params.validate()?;

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

    Ok(MasterKey(out))
}

/// Derive a domain-separated 256-bit subkey from a `MasterKey` via HKDF-SHA256.
pub fn derive_subkey_hkdf(
    master: &MasterKey,
    salt: &[u8],
    domain: SubkeyDomain,
) -> Result<DerivedSubkey, CryptoError> {
    if salt.len() < MIN_SALT_LEN {
        return Err(CryptoError::SaltTooShort);
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), master.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(domain.info(), &mut okm)
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(DerivedSubkey(okm))
}

/// Encrypt `plaintext` with XChaCha20-Poly1305 and bind `aad`.
/// Returns `nonce (24 bytes) || ciphertext || tag (16 bytes)`.
pub fn encrypt_xchacha20poly1305(
    key: &DerivedSubkey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `nonce (24 bytes) || ciphertext || tag (16 bytes)` with XChaCha20-Poly1305.
pub fn decrypt_xchacha20poly1305(
    key: &DerivedSubkey,
    nonce_and_ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    // 24-byte nonce + 16-byte Poly1305 tag minimum
    if nonce_and_ciphertext.len() < XCHACHA_NONCE_LEN + 16 {
        return Err(CryptoError::MalformedCiphertext);
    }

    let (nonce_bytes, ciphertext) = nonce_and_ciphertext.split_at(XCHACHA_NONCE_LEN);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = XNonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

/// Compute a one-way BLAKE3 device digest for Aropass Cloud Sync.
///
/// Privacy invariant: this function must ONLY be invoked after the user has
/// explicitly opted in to Aropass Cloud Sync. Offline, WebDAV, and Bitwarden
/// modes must never compute or transmit device fingerprints.
#[must_use]
pub fn compute_opt_in_device_fingerprint(
    domain_salt: &[u8],
    normalized_signals: &[&str],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aropass.device_fp.v1");
    hasher.update(&(domain_salt.len() as u32).to_le_bytes());
    hasher.update(domain_salt);
    hasher.update(&(normalized_signals.len() as u32).to_le_bytes());
    for sig in normalized_signals {
        let trimmed = sig.trim();
        hasher.update(&(trimmed.len() as u32).to_le_bytes());
        hasher.update(trimmed.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_and_hkdf_domain_separation() {
        let salt = b"0123456789abcdef";
        let master =
            derive_master_key_argon2id(b"correct horse battery staple", salt, KdfParams::fast_for_tests())
                .unwrap();
        let k_vault = derive_subkey_hkdf(&master, salt, SubkeyDomain::VaultKey).unwrap();
        let k_dav = derive_subkey_hkdf(&master, salt, SubkeyDomain::WebDavEnvelopeKey).unwrap();
        let k_bak = derive_subkey_hkdf(&master, salt, SubkeyDomain::BackupKey).unwrap();

        assert_ne!(k_vault.as_bytes(), k_dav.as_bytes());
        assert_ne!(k_vault.as_bytes(), k_bak.as_bytes());
        assert_ne!(k_dav.as_bytes(), k_bak.as_bytes());
    }

    #[test]
    fn xchacha_round_trip_and_tamper_detection() {
        let salt = b"fedcba9876543210";
        let master =
            derive_master_key_argon2id(b"s3cret-passphrase", salt, KdfParams::fast_for_tests())
                .unwrap();
        let key = derive_subkey_hkdf(&master, salt, SubkeyDomain::WebDavEnvelopeKey).unwrap();

        let aad = b"aropass-envelope-v1";
        let msg = b"top-secret-vault-payload";
        let mut sealed = encrypt_xchacha20poly1305(&key, msg, aad).unwrap();

        let plain = decrypt_xchacha20poly1305(&key, &sealed, aad).unwrap();
        assert_eq!(plain.as_slice(), msg);

        // Wrong AAD must fail
        assert!(matches!(
            decrypt_xchacha20poly1305(&key, &sealed, b"wrong-aad"),
            Err(CryptoError::DecryptionFailed)
        ));

        // Tampered ciphertext byte must fail
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;
        assert!(matches!(
            decrypt_xchacha20poly1305(&key, &sealed, aad),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn reject_short_salt_or_empty_password() {
        assert!(matches!(
            derive_master_key_argon2id(b"", b"0123456789abcdef", KdfParams::fast_for_tests()),
            Err(CryptoError::EmptyPassword)
        ));
        assert!(matches!(
            derive_master_key_argon2id(b"pw", b"short", KdfParams::fast_for_tests()),
            Err(CryptoError::SaltTooShort)
        ));
    }

    #[test]
    fn opt_in_device_fingerprint_is_deterministic_and_frame_safe() {
        let fp1 = compute_opt_in_device_fingerprint(b"tenant-v1", &["machine-a", "vol-1"]);
        let fp2 = compute_opt_in_device_fingerprint(b"tenant-v1", &["machine-a", "vol-1"]);
        let fp_ambiguous = compute_opt_in_device_fingerprint(b"tenant-v1", &["machine-", "avol-1"]);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp_ambiguous);
    }

    #[test]
    fn reject_extreme_or_malformed_kdf_params_without_panic() {
        let invalid_cases = [
            KdfParams {
                memory_kib: u32::MAX,
                iterations: 3,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: u32::MAX,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 3,
                parallelism: u32::MAX,
            },
            KdfParams {
                memory_kib: 0,
                iterations: 1,
                parallelism: 1,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 0,
                parallelism: 1,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 1,
                parallelism: 0,
            },
            KdfParams {
                memory_kib: 64,
                iterations: 1,
                parallelism: 16,
            },
        ];
        for bad in invalid_cases {
            assert!(matches!(bad.validate(), Err(CryptoError::InvalidKdfParams(_))));
            assert!(matches!(
                derive_master_key_argon2id(b"pw", b"0123456789abcdef", bad),
                Err(CryptoError::InvalidKdfParams(_))
            ));
        }
    }
}
