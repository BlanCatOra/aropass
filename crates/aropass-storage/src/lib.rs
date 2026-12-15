//! Versioned E2EE vault envelope, Windows-safe atomic file replacement,
//! and rotated encrypted local backups.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aropass_core::VaultSnapshot;
use aropass_crypto::{
    CryptoError, DerivedSubkey, KdfParams, SubkeyDomain, decrypt_xchacha20poly1305,
    derive_master_key_argon2id, derive_subkey_hkdf, encrypt_xchacha20poly1305,
};
use rand_core::{OsRng, RngCore};
use thiserror::Error;
use zeroize::Zeroizing;

/// Magic header identifying an Aropass E2EE vault envelope.
pub const ENVELOPE_MAGIC: &[u8; 4] = b"AROP";
/// Current envelope format version.
pub const ENVELOPE_VERSION: u16 = 1;
/// Header length in bytes: magic(4) + version(2) + kdf(12) + salt(32).
pub const ENVELOPE_HEADER_LEN: usize = 50;

/// Errors returned by encrypted storage and atomic persistence operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Underlying cryptographic failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Envelope magic, version, or header length is invalid.
    #[error("invalid or unsupported vault envelope: {0}")]
    MalformedEnvelope(String),
    /// JSON serialization or deserialization failed.
    #[error("vault serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Filesystem I/O failed.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed 50-byte unencrypted metadata header (bound via AAD during AEAD encryption).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u16,
    pub kdf_params: KdfParams,
    pub salt: [u8; 32],
}

impl EnvelopeHeader {
    /// Encode header into canonical 50-byte slice (used directly as AEAD AAD).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ENVELOPE_HEADER_LEN] {
        let mut buf = [0u8; ENVELOPE_HEADER_LEN];
        buf[0..4].copy_from_slice(ENVELOPE_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..10].copy_from_slice(&self.kdf_params.memory_kib.to_le_bytes());
        buf[10..14].copy_from_slice(&self.kdf_params.iterations.to_le_bytes());
        buf[14..18].copy_from_slice(&self.kdf_params.parallelism.to_le_bytes());
        buf[18..50].copy_from_slice(&self.salt);
        buf
    }

    /// Decode and validate header from raw envelope prefix.
    pub fn parse(bytes: &[u8]) -> Result<(&[u8], Self, &[u8]), StorageError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(StorageError::MalformedEnvelope(
                "envelope shorter than 50-byte header".to_owned(),
            ));
        }
        let (hdr_bytes, payload) = bytes.split_at(ENVELOPE_HEADER_LEN);
        if &hdr_bytes[0..4] != ENVELOPE_MAGIC {
            return Err(StorageError::MalformedEnvelope("bad magic bytes".to_owned()));
        }
        let version = u16::from_le_bytes([hdr_bytes[4], hdr_bytes[5]]);
        if version != ENVELOPE_VERSION {
            return Err(StorageError::MalformedEnvelope(format!(
                "unsupported envelope version {version}"
            )));
        }
        let memory_kib =
            u32::from_le_bytes([hdr_bytes[6], hdr_bytes[7], hdr_bytes[8], hdr_bytes[9]]);
        let iterations =
            u32::from_le_bytes([hdr_bytes[10], hdr_bytes[11], hdr_bytes[12], hdr_bytes[13]]);
        let parallelism =
            u32::from_le_bytes([hdr_bytes[14], hdr_bytes[15], hdr_bytes[16], hdr_bytes[17]]);

        let mut salt = [0u8; 32];
        salt.copy_from_slice(&hdr_bytes[18..50]);

        let kdf_params = KdfParams {
            memory_kib,
            iterations,
            parallelism,
        };
        kdf_params
            .validate()
            .map_err(|e| StorageError::MalformedEnvelope(e.to_string()))?;

        Ok((
            hdr_bytes,
            Self {
                version,
                kdf_params,
                salt,
            },
            payload,
        ))
    }
}

/// Seal a `VaultSnapshot` with a pre-derived subkey and explicit salt/KDF header.
pub fn seal_envelope_with_key(
    snapshot: &VaultSnapshot,
    key: &DerivedSubkey,
    salt: &[u8; 32],
    kdf_params: KdfParams,
) -> Result<Vec<u8>, StorageError> {
    let header = EnvelopeHeader {
        version: ENVELOPE_VERSION,
        kdf_params,
        salt: *salt,
    };
    let header_bytes = header.to_bytes();
    let json_bytes = Zeroizing::new(serde_json::to_vec(snapshot)?);
    let sealed = encrypt_xchacha20poly1305(key, &json_bytes, &header_bytes)?;

    let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + sealed.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Open and authenticate a `VaultSnapshot` envelope using a pre-derived subkey.
pub fn open_envelope_with_key(
    bytes: &[u8],
    key: &DerivedSubkey,
) -> Result<VaultSnapshot, StorageError> {
    let (hdr_bytes, _header, payload) = EnvelopeHeader::parse(bytes)?;
    let plain = decrypt_xchacha20poly1305(key, payload, hdr_bytes)?;
    let snapshot: VaultSnapshot = serde_json::from_slice(&plain)?;
    Ok(snapshot)
}

/// Seal a `VaultSnapshot` directly from a master password (generates fresh 32-byte salt).
pub fn seal_vault_with_password(
    snapshot: &VaultSnapshot,
    password: &[u8],
    kdf_params: KdfParams,
) -> Result<Vec<u8>, StorageError> {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let master = derive_master_key_argon2id(password, &salt, kdf_params)?;
    let key = derive_subkey_hkdf(&master, &salt, SubkeyDomain::VaultKey)?;
    seal_envelope_with_key(snapshot, &key, &salt, kdf_params)
}

/// Open a password-sealed `VaultSnapshot` envelope.
pub fn open_vault_with_password(
    bytes: &[u8],
    password: &[u8],
) -> Result<VaultSnapshot, StorageError> {
    let (hdr_bytes, header, payload) = EnvelopeHeader::parse(bytes)?;
    let master = derive_master_key_argon2id(password, &header.salt, header.kdf_params)?;
    let key = derive_subkey_hkdf(&master, &header.salt, SubkeyDomain::VaultKey)?;
    let plain = decrypt_xchacha20poly1305(&key, payload, hdr_bytes)?;
    let snapshot: VaultSnapshot = serde_json::from_slice(&plain)?;
    Ok(snapshot)
}

fn random_hex_suffix() -> String {
    let mut buf = [0u8; 6];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(12);
    for b in buf {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Atomically write `bytes` to `path` safely on both Windows and POSIX without `unsafe`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.aropass".to_owned());
    let suffix = random_hex_suffix();
    let dir_base = parent.unwrap_or_else(|| Path::new("."));
    let tmp_path = dir_base.join(format!("{file_name}.tmp.{suffix}"));
    let prev_path = dir_base.join(format!("{file_name}.prev.{suffix}"));

    {
        let mut tmp_file = File::create(&tmp_path)?;
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
    }

    if path.exists() {
        fs::rename(path, &prev_path)?;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::rename(&prev_path, path);
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(err));
        }
        let _ = fs::remove_file(&prev_path);
    } else if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }

    Ok(())
}

/// Write a timestamped encrypted backup file and prune oldest backups beyond `max_keep`.
pub fn write_rotated_backup(
    backup_dir: &Path,
    prefix: &str,
    bytes: &[u8],
    max_keep: usize,
) -> Result<PathBuf, StorageError> {
    fs::create_dir_all(backup_dir)?;
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let tag = random_hex_suffix();
    let filename = format!("{prefix}-{millis:016}-{tag}.aropass");
    let target = backup_dir.join(filename);
    atomic_write_bytes(&target, bytes)?;

    let mut matching: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(backup_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(prefix) && name.ends_with(".aropass") {
            matching.push((name, entry.path()));
        }
    }

    matching.sort_by(|a, b| b.0.cmp(&a.0));
    if max_keep > 0 {
        for (_, old_path) in matching.into_iter().skip(max_keep) {
            let _ = fs::remove_file(old_path);
        }
    }

    Ok(target)
}

/// Re-key an encrypted vault envelope from `old_password` to `new_password` with a fresh salt.
pub fn rekey_vault_envelope(
    existing_bytes: &[u8],
    old_password: &[u8],
    new_password: &[u8],
    new_kdf: KdfParams,
) -> Result<Vec<u8>, StorageError> {
    let snapshot = open_vault_with_password(existing_bytes, old_password)?;
    seal_vault_with_password(&snapshot, new_password, new_kdf)
}

/// Re-key a vault file on disk after writing a pre-rekey encrypted backup snapshot.
pub fn rekey_vault_file_with_backup(
    vault_path: &Path,
    backup_dir: &Path,
    old_password: &[u8],
    new_password: &[u8],
    new_kdf: KdfParams,
    max_backups: usize,
) -> Result<PathBuf, StorageError> {
    let existing_bytes = fs::read(vault_path)?;
    let rekeyed = rekey_vault_envelope(&existing_bytes, old_password, new_password, new_kdf)?;
    let backup_path = write_rotated_backup(backup_dir, "pre-rekey", &existing_bytes, max_backups)?;
    atomic_write_bytes(vault_path, &rekeyed)?;
    Ok(backup_path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aropass_core::VaultEntry;

    fn sample_snapshot() -> VaultSnapshot {
        let mut snap = VaultSnapshot::default();
        snap.entries.insert(
            "id-1".to_owned(),
            VaultEntry {
                id: "id-1".to_owned(),
                title: "Proton".to_owned(),
                username: "alice@example.com".to_owned(),
                password: "super-secret-password".to_owned(),
                url: Some("https://proton.me".to_owned()),
                notes: "backup notes".to_owned(),
                otp: None,
                folder: Some("Personal".to_owned()),
                favorite: true,
                updated_at_ms: 1_700_000_000_000,
                deleted_at_ms: None,
                attachments: Vec::new(),
                passkeys: Vec::new(),
            },
        );
        snap
    }

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aropass-storage-{label}-{}", random_hex_suffix()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn password_seal_open_and_tamper_checks() {
        let snap = sample_snapshot();
        let mut sealed =
            seal_vault_with_password(&snap, b"master-pass", KdfParams::fast_for_tests()).unwrap();

        let opened = open_vault_with_password(&sealed, b"master-pass").unwrap();
        assert_eq!(opened, snap);

        assert!(open_vault_with_password(&sealed, b"wrong-pass").is_err());

        // Tamper unencrypted KDF header field (AAD check must reject)
        sealed[7] ^= 0x01;
        assert!(open_vault_with_password(&sealed, b"master-pass").is_err());
    }

    #[test]
    fn key_seal_and_open_round_trip() {
        let snap = sample_snapshot();
        let salt = [7u8; 32];
        let master =
            derive_master_key_argon2id(b"pw", &salt, KdfParams::fast_for_tests()).unwrap();
        let key = derive_subkey_hkdf(&master, &salt, SubkeyDomain::WebDavEnvelopeKey).unwrap();

        let sealed = seal_envelope_with_key(&snap, &key, &salt, KdfParams::fast_for_tests()).unwrap();
        let opened = open_envelope_with_key(&sealed, &key).unwrap();
        assert_eq!(opened, snap);
    }

    #[test]
    fn atomic_write_overwrites_existing_file_cleanly() {
        let dir = temp_dir("atomic");
        let path = dir.join("vault.aropass");

        atomic_write_bytes(&path, b"first-version").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first-version");

        atomic_write_bytes(&path, b"second-version-payload").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second-version-payload");

        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["vault.aropass"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotated_backup_keeps_newest_max_keep() {
        let dir = temp_dir("rotate");
        for i in 0..5u8 {
            let _ = write_rotated_backup(&dir, "vault", &[i; 8], 3).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        let count = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".aropass"))
            .count();
        assert_eq!(count, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_rotates_salt_invalidates_old_password_and_preserves_backup() {
        let dir = temp_dir("rekey");
        let vault_path = dir.join("vault.aropass");
        let backup_dir = dir.join("backups");
        let snap = sample_snapshot();
        let initial =
            seal_vault_with_password(&snap, b"old-master-pw", KdfParams::fast_for_tests()).unwrap();
        atomic_write_bytes(&vault_path, &initial).unwrap();
        let (_, old_hdr, _) = EnvelopeHeader::parse(&initial).unwrap();

        let backup_path = rekey_vault_file_with_backup(
            &vault_path,
            &backup_dir,
            b"old-master-pw",
            b"new-master-pw-2026!",
            KdfParams::fast_for_tests(),
            3,
        )
        .unwrap();
        assert!(backup_path.exists());

        let rotated_bytes = fs::read(&vault_path).unwrap();
        let (_, new_hdr, _) = EnvelopeHeader::parse(&rotated_bytes).unwrap();
        assert_ne!(old_hdr.salt, new_hdr.salt);
        assert!(open_vault_with_password(&rotated_bytes, b"old-master-pw").is_err());
        assert_eq!(
            open_vault_with_password(&rotated_bytes, b"new-master-pw-2026!").unwrap(),
            snap
        );

        let backup_bytes = fs::read(&backup_path).unwrap();
        assert_eq!(
            open_vault_with_password(&backup_bytes, b"old-master-pw").unwrap(),
            snap
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_header_kdf_or_salt_fails_aead_aad_check() {
        let snap = sample_snapshot();
        let salt = [9u8; 32];
        let params = KdfParams::fast_for_tests();
        let master = derive_master_key_argon2id(b"pw", &salt, params).unwrap();
        let key = derive_subkey_hkdf(&master, &salt, SubkeyDomain::VaultKey).unwrap();
        let original = seal_envelope_with_key(&snap, &key, &salt, params).unwrap();

        let mut bad_salt_hdr = original.clone();
        bad_salt_hdr[25] ^= 0x80;
        assert!(open_envelope_with_key(&bad_salt_hdr, &key).is_err());

        let mut bad_kdf_hdr = original;
        bad_kdf_hdr[10] ^= 0x01;
        assert!(open_envelope_with_key(&bad_kdf_hdr, &key).is_err());
    }
}
