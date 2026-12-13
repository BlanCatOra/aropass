//! In-memory vault session plus the on-disk encrypted envelope bridge.
//!
//! The session owns the decrypted snapshot and the master password; dropping it
//! wipes both, because [`aropass_core::VaultEntry`] zeroizes its secrets on drop
//! and the password is held in a [`Zeroizing`].

use std::fs;
use std::path::{Path, PathBuf};

use aropass_core::VaultSnapshot;
use aropass_crypto::{
    KdfParams, SubkeyDomain, derive_master_key_argon2id, derive_subkey_hkdf,
};
use aropass_storage::{EnvelopeHeader, atomic_write_bytes, open_envelope_with_key, seal_envelope_with_key};
use zeroize::Zeroizing;

/// A vault that is currently unlocked in memory.
pub struct VaultSession {
    /// Backing `.aropass` file, or `None` for the in-memory demo vault.
    pub path: Option<PathBuf>,
    /// Master password, wiped when the session is dropped.
    pub password: Zeroizing<String>,
    /// 32-byte Argon2 salt persisted in the envelope header.
    pub salt: [u8; 32],
    /// Decrypted snapshot.
    pub snapshot: VaultSnapshot,
    /// True when the in-memory snapshot is newer than the file on disk.
    pub dirty: bool,
}

impl VaultSession {
    /// Build a session over freshly opened or created vault contents.
    #[must_use]
    pub fn open(
        path: Option<PathBuf>,
        password: Zeroizing<String>,
        salt: [u8; 32],
        snapshot: VaultSnapshot,
    ) -> Self {
        Self {
            path,
            password,
            salt,
            snapshot,
            dirty: false,
        }
    }

    /// True when a real encrypted file backs this session.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Number of active (non-deleted) entries.
    #[must_use]
    pub fn active_entry_count(&self) -> usize {
        self.snapshot
            .entries
            .values()
            .filter(|entry| !entry.is_deleted())
            .count()
    }
}

/// KDF parameters used for vault envelopes written by this client.
///
/// The parameters are stored in the envelope header, so a vault written with
/// these values opens on any platform regardless of build profile.
#[must_use]
pub fn vault_kdf_params() -> KdfParams {
    KdfParams::default()
}

/// Vault material returned by a background open job.
pub struct OpenedVault {
    /// Decrypted contents.
    pub snapshot: VaultSnapshot,
    /// Salt read from the envelope header.
    pub salt: [u8; 32],
}

fn derive_vault_key(
    password: &str,
    salt: &[u8; 32],
    params: KdfParams,
    domain: SubkeyDomain,
) -> Result<aropass_crypto::DerivedSubkey, String> {
    let master = derive_master_key_argon2id(password.as_bytes(), salt, params)
        .map_err(|err| err.to_string())?;
    derive_subkey_hkdf(&master, salt, domain).map_err(|err| err.to_string())
}

/// Read, authenticate, and decrypt an existing `.aropass` file.
pub fn open_vault_file(path: &Path, password: &str) -> Result<OpenedVault, String> {
    if password.is_empty() {
        return Err("Master password is required.".to_owned());
    }
    let bytes = fs::read(path).map_err(|err| format!("Could not read vault file: {err}"))?;
    let (_, header, _) = EnvelopeHeader::parse(&bytes).map_err(|err| err.to_string())?;
    let key = derive_vault_key(password, &header.salt, header.kdf_params, SubkeyDomain::VaultKey)?;
    let snapshot = open_envelope_with_key(&bytes, &key).map_err(|err| err.to_string())?;
    Ok(OpenedVault {
        snapshot,
        salt: header.salt,
    })
}

/// Create a brand new vault file and return the salt written into its header.
pub fn create_vault_file(
    path: &Path,
    password: &str,
    salt: &[u8; 32],
    snapshot: &VaultSnapshot,
) -> Result<(), String> {
    if password.is_empty() {
        return Err("Master password is required.".to_owned());
    }
    persist_vault(path, password, salt, snapshot, vault_kdf_params())
}

/// Seal the snapshot and atomically replace the vault file.
pub fn persist_vault(
    path: &Path,
    password: &str,
    salt: &[u8; 32],
    snapshot: &VaultSnapshot,
    params: KdfParams,
) -> Result<(), String> {
    let key = derive_vault_key(password, salt, params, SubkeyDomain::VaultKey)?;
    let sealed = seal_envelope_with_key(snapshot, &key, salt, params).map_err(|err| err.to_string())?;
    atomic_write_bytes(path, &sealed).map_err(|err| err.to_string())
}

/// Derive the end-to-end WebDAV envelope key from the same master password
/// and salt, using HKDF domain separation so local and remote ciphertexts
/// never share a key.
pub fn derive_webdav_key(
    password: &str,
    salt: &[u8; 32],
) -> Result<aropass_crypto::DerivedSubkey, String> {
    derive_vault_key(password, salt, vault_kdf_params(), SubkeyDomain::WebDavEnvelopeKey)
}

/// Derive the opt-in Aropass Cloud Sync envelope key. Only reached after the
/// user explicitly enabled cloud sync.
pub fn derive_cloud_key(
    password: &str,
    salt: &[u8; 32],
) -> Result<aropass_crypto::DerivedSubkey, String> {
    derive_vault_key(password, salt, vault_kdf_params(), SubkeyDomain::CloudSyncKey)
}

/// Read the Argon2 salt stored in an existing `.aropass` envelope header.
pub fn read_vault_salt(path: &Path) -> Result<[u8; 32], String> {
    let bytes = fs::read(path).map_err(|err| format!("Could not read vault file: {err}"))?;
    let (_, header, _) = EnvelopeHeader::parse(&bytes).map_err(|err| err.to_string())?;
    Ok(header.salt)
}
