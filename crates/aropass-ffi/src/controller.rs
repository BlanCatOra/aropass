#![forbid(unsafe_code)]

//! Pure safe controller backing [`crate::AropassVaultHandle`].
//!
//! All state mutations, E2EE vault sealing/opening, OTP migration codecs,
//! autofill domain matching, and privacy-by-default cloud opt-in guards live
//! in this `#![forbid(unsafe_code)]` module.

use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use aropass_core::{
    CloudIdentityState, VaultAttachment, VaultEntry, VaultSnapshot, export_bitwarden_json,
    export_keepass_xml, import_1password_1pux, import_1password_csv, import_bitwarden_json,
    import_browser_csv, import_keepass_kdbx, import_keepass_xml,
};use aropass_crypto::{
    DerivedSubkey, KdfParams, MasterKey, SubkeyDomain, compute_opt_in_device_fingerprint,
    derive_master_key_argon2id, derive_subkey_hkdf,
};
use aropass_otp::{
    OtpAccount, OtpKind, decode_google_migration_uri, encode_google_migration_uri,
    parse_ms_authenticator_csv, parse_otpauth_uri, to_otpauth_uri,
};
use aropass_storage::{
    EnvelopeHeader, atomic_write_bytes, open_envelope_with_key, seal_envelope_with_key,
};
use aropass_view_logic::{
    PassphraseOptions, PasswordGenOptions, analyze_watchtower, build_authenticator_cards,
    filter_active_entries, generate_passphrase, generate_password, passphrase_entropy_bits,
    password_entropy_bits,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand_core::{OsRng, RngCore};
use url::Url;

use crate::{
    FfiAttachmentPayload, FfiAutofillCandidate, FfiCloudIdentityStatus, FfiError,
    FfiGeneratedSecret, FfiMissingTwoFactorFinding, FfiOtpCodeView, FfiPasskeyCredential,
    FfiPasskeyInput, FfiPassphraseOptions, FfiPasswordGenOptions, FfiReusedPasswordGroup,
    FfiVaultAttachment, FfiVaultEntry, FfiVaultEntryInput, FfiWatchtowerReport,
    FfiWeakPasswordFinding,
};

struct UnlockedVault {
    path: PathBuf,
    _master_key: MasterKey,
    vault_key: DerivedSubkey,
    salt: [u8; 32],
    kdf_params: KdfParams,
    snapshot: VaultSnapshot,
    cloud_identity: CloudIdentityState,
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        self.salt = [0_u8; 32];
        self.snapshot.entries.clear();
        self.cloud_identity = CloudIdentityState::Disabled;
    }
}

pub struct VaultController {
    inner: RwLock<Option<UnlockedVault>>,
}

impl Default for VaultController {
    fn default() -> Self {
        Self::new()
    }
}

fn current_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn generate_entry_id() -> String {
    let mut b = [0_u8; 16];
    OsRng.fill_bytes(&mut b);
    let mut hex_out = String::with_capacity(32);
    for byte in b {
        hex_out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        hex_out.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
    }
    hex_out
}

fn entry_to_ffi(e: &VaultEntry) -> FfiVaultEntry {
    let otpauth_uri = e.otp.as_ref().and_then(|o| to_otpauth_uri(o).ok());
    FfiVaultEntry {
        id: e.id.clone(),
        title: e.title.clone(),
        username: e.username.clone(),
        password: e.password.clone(),
        url: e.url.clone(),
        notes: e.notes.clone(),
        has_otp: e.otp.is_some(),
        otpauth_uri,
        folder: e.folder.clone(),
        favorite: e.favorite,
        updated_at_ms: e.updated_at_ms,
        attachment_count: u32::try_from(e.attachments.len()).unwrap_or(u32::MAX),
        passkey_count: u32::try_from(e.passkeys.len()).unwrap_or(u32::MAX),
    }
}

fn attachment_to_ffi(a: &VaultAttachment) -> FfiVaultAttachment {
    FfiVaultAttachment {
        id: a.id.clone(),
        filename: a.filename.clone(),
        mime_type: a.mime_type.clone(),
        size_bytes: a.size_bytes,
        updated_at_ms: a.updated_at_ms,
    }
}

fn passkey_to_ffi(p: &aropass_core::PasskeyCredential) -> FfiPasskeyCredential {
    FfiPasskeyCredential {
        id: p.id.clone(),
        rp_id: p.rp_id.clone(),
        rp_name: p.rp_name.clone(),
        user_handle_b64: p.user_handle_b64.clone(),
        user_name: p.user_name.clone(),
        credential_id_b64: p.credential_id_b64.clone(),
        sign_count: p.sign_count,
        created_at_ms: p.created_at_ms,
    }
}

fn import_error(e: aropass_core::ImportExportError) -> FfiError {
    FfiError::ImportExport(e.to_string())
}

fn decode_base64(raw: &str) -> Result<Vec<u8>, FfiError> {
    BASE64_STANDARD
        .decode(raw.trim())
        .map_err(|e| FfiError::InvalidInput(format!("invalid base64 payload: {e}")))
}

fn otp_period_and_steam(kind: OtpKind) -> (Option<u64>, bool) {
    match kind {
        OtpKind::Totp { period } => (Some(period), false),
        OtpKind::Steam { period } => (Some(period), true),
        OtpKind::Hotp { .. } => (None, false),
    }
}

fn otp_account_to_view(
    entry_id: String,
    otp: &OtpAccount,
    fallback_title: &str,
    fallback_username: &str,
    unix_timestamp: u64,
) -> Result<FfiOtpCodeView, FfiError> {
    let code = otp
        .generate_at(unix_timestamp)
        .map_err(|e| FfiError::Otp(e.to_string()))?;
    let previous_code = otp
        .previous_code_at(unix_timestamp)
        .map_err(|e| FfiError::Otp(e.to_string()))?;
    let next_code = otp
        .next_code_at(unix_timestamp)
        .map_err(|e| FfiError::Otp(e.to_string()))?;
    let remaining_seconds = otp.remaining_seconds(unix_timestamp).unwrap_or(0);
    let (period_opt, is_steam) = otp_period_and_steam(otp.kind);

    Ok(FfiOtpCodeView {
        entry_id,
        issuer: if otp.issuer.is_empty() {
            fallback_title.to_owned()
        } else {
            otp.issuer.clone()
        },
        account_name: if otp.account_name.is_empty() {
            fallback_username.to_owned()
        } else {
            otp.account_name.clone()
        },
        code,
        previous_code,
        next_code,
        remaining_seconds,
        period_seconds: period_opt.unwrap_or(30),
        digits: otp.digits,
        is_steam,
    })
}

fn normalize_domain_query(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Ok(parsed) = Url::parse(&trimmed)
        && let Some(host) = parsed.host_str()
    {
        return host.trim_start_matches("www.").to_owned();
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .to_owned()
}

fn host_matches(entry_url: &str, normalized_target: &str) -> bool {
    if normalized_target.is_empty() {
        return false;
    }
    let entry_host = normalize_domain_query(entry_url);
    if entry_host.is_empty() {
        return false;
    }
    entry_host == normalized_target
        || entry_host.ends_with(&format!(".{normalized_target}"))
        || normalized_target.ends_with(&format!(".{entry_host}"))
}

fn save_unlocked(vault: &UnlockedVault) -> Result<(), FfiError> {
    let sealed = seal_envelope_with_key(
        &vault.snapshot,
        &vault.vault_key,
        &vault.salt,
        vault.kdf_params,
    )
    .map_err(|e| FfiError::Storage(e.to_string()))?;
    atomic_write_bytes(&vault.path, &sealed).map_err(|e| FfiError::Storage(e.to_string()))
}

impl VaultController {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(None),
        }
    }

    pub fn is_unlocked(&self) -> Result<bool, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.is_some())
    }

    pub fn lock(&self) -> Result<(), FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        *guard = None;
        Ok(())
    }

    pub fn create_new_vault(&self, path: &str, master_password: &str) -> Result<(), FfiError> {
        self.create_new_vault_with_kdf(path, master_password, KdfParams::default())
    }

    pub(crate) fn create_new_vault_with_kdf(
        &self,
        path: &str,
        master_password: &str,
        kdf_params: KdfParams,
    ) -> Result<(), FfiError> {
        if master_password.is_empty() {
            return Err(FfiError::Crypto("master password must not be empty".to_owned()));
        }
        let vault_path = PathBuf::from(path);
        let mut salt = [0_u8; 32];
        OsRng.fill_bytes(&mut salt);

        let master_key = derive_master_key_argon2id(master_password.as_bytes(), &salt, kdf_params)
            .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let vault_key = derive_subkey_hkdf(&master_key, &salt, SubkeyDomain::VaultKey)
            .map_err(|e| FfiError::Crypto(e.to_string()))?;

        let unlocked = UnlockedVault {
            path: vault_path,
            _master_key: master_key,
            vault_key,
            salt,
            kdf_params,
            snapshot: VaultSnapshot::default(),
            cloud_identity: CloudIdentityState::Disabled,
        };
        save_unlocked(&unlocked)?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        *guard = Some(unlocked);
        Ok(())
    }

    pub fn unlock(&self, path: &str, master_password: &str) -> Result<(), FfiError> {
        if master_password.is_empty() {
            return Err(FfiError::Crypto("master password must not be empty".to_owned()));
        }
        let vault_path = Path::new(path).to_path_buf();
        let raw = std::fs::read(&vault_path).map_err(|e| FfiError::Storage(e.to_string()))?;
        let (_, header, _) =
            EnvelopeHeader::parse(&raw).map_err(|e| FfiError::Storage(e.to_string()))?;

        let master_key =
            derive_master_key_argon2id(master_password.as_bytes(), &header.salt, header.kdf_params)
                .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let vault_key = derive_subkey_hkdf(&master_key, &header.salt, SubkeyDomain::VaultKey)
            .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let snapshot =
            open_envelope_with_key(&raw, &vault_key).map_err(|e| FfiError::Storage(e.to_string()))?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        *guard = Some(UnlockedVault {
            path: vault_path,
            _master_key: master_key,
            vault_key,
            salt: header.salt,
            kdf_params: header.kdf_params,
            snapshot,
            cloud_identity: CloudIdentityState::Disabled,
        });
        Ok(())
    }

    pub fn list_entries(&self, query: &str) -> Result<Vec<FfiVaultEntry>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        Ok(filter_active_entries(&vault.snapshot, query)
            .into_iter()
            .map(entry_to_ffi)
            .collect())
    }

    pub fn upsert_entry(&self, input: FfiVaultEntryInput) -> Result<FfiVaultEntry, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;

        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(generate_entry_id, ToOwned::to_owned);

        let otp = match input
            .otpauth_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(uri) => {
                Some(parse_otpauth_uri(uri).map_err(|e| FfiError::Otp(e.to_string()))?)
            }
            None => None,
        };

        let now_ms = current_epoch_ms();
        // Editing title/password on mobile must never drop attachments or
        // passkeys that were stored against the same entry id.
        let (attachments, passkeys) = vault
            .snapshot
            .entries
            .get(&id)
            .map_or_else(|| (Vec::new(), Vec::new()), |existing| {
                (existing.attachments.clone(), existing.passkeys.clone())
            });

        let entry = VaultEntry {
            id: id.clone(),
            title: input.title,
            username: input.username,
            password: input.password,
            url: input.url.filter(|u| !u.trim().is_empty()),
            notes: input.notes,
            otp,
            folder: input.folder.filter(|f| !f.trim().is_empty()),
            favorite: input.favorite,
            updated_at_ms: now_ms,
            deleted_at_ms: None,
            attachments,
            passkeys,
        };

        vault.snapshot.entries.insert(id, entry.clone());
        save_unlocked(vault)?;
        Ok(entry_to_ffi(&entry))
    }

    pub fn delete_entry(&self, entry_id: &str) -> Result<(), FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let existing = vault
            .snapshot
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        let now_ms = current_epoch_ms();
        existing.updated_at_ms = now_ms;
        existing.deleted_at_ms = Some(now_ms);
        save_unlocked(vault)
    }

    pub fn list_folders(&self) -> Result<Vec<String>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        Ok(vault.snapshot.list_folders())
    }

    pub fn rename_folder(&self, old_name: &str, new_name: &str) -> Result<u32, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let updated = vault
            .snapshot
            .rename_folder(old_name, new_name, current_epoch_ms());
        if updated > 0 {
            save_unlocked(vault)?;
        }
        Ok(u32::try_from(updated).unwrap_or(u32::MAX))
    }

    pub fn delete_folder(&self, folder_name: &str) -> Result<u32, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let updated = vault.snapshot.delete_folder(folder_name, current_epoch_ms());
        if updated > 0 {
            save_unlocked(vault)?;
        }
        Ok(u32::try_from(updated).unwrap_or(u32::MAX))
    }

    pub fn list_attachments(&self, entry_id: &str) -> Result<Vec<FfiVaultAttachment>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let entry = vault
            .snapshot
            .entries
            .get(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        Ok(entry.attachments.iter().map(attachment_to_ffi).collect())
    }

    pub fn get_attachment(
        &self,
        entry_id: &str,
        attachment_id: &str,
    ) -> Result<FfiAttachmentPayload, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let entry = vault
            .snapshot
            .entries
            .get(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        let attachment = entry
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .ok_or_else(|| FfiError::EntryNotFound(attachment_id.to_owned()))?;
        Ok(FfiAttachmentPayload {
            attachment: attachment_to_ffi(attachment),
            data_base64: attachment.data_base64.clone(),
        })
    }

    pub fn add_attachment(
        &self,
        entry_id: &str,
        filename: &str,
        mime_type: &str,
        data_base64: &str,
    ) -> Result<FfiVaultAttachment, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let now_ms = current_epoch_ms();
        let attachment = VaultAttachment::from_base64(
            generate_entry_id(),
            filename.to_owned(),
            if mime_type.trim().is_empty() {
                "application/octet-stream".to_owned()
            } else {
                mime_type.to_owned()
            },
            data_base64.to_owned(),
            now_ms,
        )
        .map_err(import_error)?;

        let entry = vault
            .snapshot
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        entry.attachments.push(attachment.clone());
        entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
        save_unlocked(vault)?;
        Ok(attachment_to_ffi(&attachment))
    }

    pub fn delete_attachment(
        &self,
        entry_id: &str,
        attachment_id: &str,
    ) -> Result<(), FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let now_ms = current_epoch_ms();
        let entry = vault
            .snapshot
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        let before = entry.attachments.len();
        entry.attachments.retain(|a| a.id != attachment_id);
        if entry.attachments.len() == before {
            return Err(FfiError::EntryNotFound(attachment_id.to_owned()));
        }
        entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
        save_unlocked(vault)
    }

    pub fn list_passkeys(&self, entry_id: &str) -> Result<Vec<FfiPasskeyCredential>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let entry = vault
            .snapshot
            .entries
            .get(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        Ok(entry.passkeys.iter().map(passkey_to_ffi).collect())
    }

    pub fn add_passkey(
        &self,
        entry_id: &str,
        input: FfiPasskeyInput,
    ) -> Result<FfiPasskeyCredential, FfiError> {
        if input.rp_id.trim().is_empty() {
            return Err(FfiError::InvalidInput(
                "passkey rp_id must not be empty".to_owned(),
            ));
        }
        if input.credential_id_b64.trim().is_empty() {
            return Err(FfiError::InvalidInput(
                "passkey credential_id_b64 must not be empty".to_owned(),
            ));
        }
        if input.private_key_pkcs8_b64.trim().is_empty() {
            return Err(FfiError::InvalidInput(
                "passkey private_key_pkcs8_b64 must not be empty".to_owned(),
            ));
        }

        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let now_ms = current_epoch_ms();
        let credential = aropass_core::PasskeyCredential {
            id: generate_entry_id(),
            rp_id: input.rp_id.trim().to_ascii_lowercase(),
            rp_name: input.rp_name,
            user_handle_b64: input.user_handle_b64,
            user_name: input.user_name,
            credential_id_b64: input.credential_id_b64,
            private_key_pkcs8_b64: input.private_key_pkcs8_b64,
            sign_count: 0,
            created_at_ms: now_ms,
        };

        let entry = vault
            .snapshot
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        entry.passkeys.push(credential.clone());
        entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
        save_unlocked(vault)?;
        Ok(passkey_to_ffi(&credential))
    }

    pub fn delete_passkey(&self, entry_id: &str, passkey_id: &str) -> Result<(), FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let now_ms = current_epoch_ms();
        let entry = vault
            .snapshot
            .entries
            .get_mut(entry_id)
            .ok_or_else(|| FfiError::EntryNotFound(entry_id.to_owned()))?;
        let before = entry.passkeys.len();
        entry.passkeys.retain(|p| p.id != passkey_id);
        if entry.passkeys.len() == before {
            return Err(FfiError::EntryNotFound(passkey_id.to_owned()));
        }
        entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
        save_unlocked(vault)
    }

    pub fn authenticator_cards(
        &self,
        unix_timestamp: u64,
        query: &str,
    ) -> Result<Vec<FfiOtpCodeView>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let cards = build_authenticator_cards(&vault.snapshot, unix_timestamp, query);

        let mut out = Vec::with_capacity(cards.len());
        for card in cards {
            let entry = vault
                .snapshot
                .entries
                .get(&card.entry_id)
                .ok_or_else(|| FfiError::EntryNotFound(card.entry_id.clone()))?;
            let otp = entry
                .otp
                .as_ref()
                .ok_or_else(|| FfiError::Otp("missing OTP account".to_owned()))?;
            let (period_opt, is_steam) = otp_period_and_steam(otp.kind);
            out.push(FfiOtpCodeView {
                entry_id: card.entry_id,
                issuer: card.issuer,
                account_name: card.account_name,
                code: card.current_code,
                previous_code: card.previous_code,
                next_code: card.next_code,
                remaining_seconds: card.remaining_seconds.unwrap_or(0),
                period_seconds: period_opt.unwrap_or(30),
                digits: otp.digits,
                is_steam,
            });
        }
        Ok(out)
    }

    pub fn match_autofill_candidates(
        &self,
        domain_or_package: &str,
    ) -> Result<Vec<FfiAutofillCandidate>, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;

        let norm_target = normalize_domain_query(domain_or_package);
        let raw_lower = domain_or_package.trim().to_ascii_lowercase();
        let pkg_tokens: Vec<&str> = raw_lower
            .split('.')
            .filter(|seg| seg.len() >= 3 && !matches!(*seg, "com" | "org" | "net" | "app" | "android"))
            .collect();

        let now_s = current_epoch_ms() / 1000;
        let candidates = filter_active_entries(&vault.snapshot, "")
            .into_iter()
            .filter(|entry| {
                let url_hit = entry
                    .url
                    .as_deref()
                    .is_some_and(|u| host_matches(u, &norm_target));
                let title_lower = entry.title.to_ascii_lowercase();
                let title_hit = (!norm_target.is_empty() && title_lower.contains(&norm_target))
                    || pkg_tokens.iter().any(|tok| title_lower.contains(*tok));
                url_hit || title_hit
            })
            .map(|entry| {
                let current_totp = entry
                    .otp
                    .as_ref()
                    .and_then(|otp| otp.generate_at(now_s).ok());
                FfiAutofillCandidate {
                    entry_id: entry.id.clone(),
                    title: entry.title.clone(),
                    username: entry.username.clone(),
                    password: entry.password.clone(),
                    url: entry.url.clone(),
                    current_totp,
                }
            })
            .collect();

        Ok(candidates)
    }

    pub fn import_google_migration_uri(&self, uri: &str) -> Result<u32, FfiError> {
        let accounts =
            decode_google_migration_uri(uri).map_err(|e| FfiError::Otp(e.to_string()))?;
        self.import_otp_accounts(accounts)
    }

    pub fn export_google_migration_uri(&self, batch_id: i32) -> Result<String, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let accounts: Vec<OtpAccount> = filter_active_entries(&vault.snapshot, "")
            .into_iter()
            .filter_map(|e| e.otp.clone())
            .collect();
        encode_google_migration_uri(&accounts, batch_id).map_err(|e| FfiError::Otp(e.to_string()))
    }

    pub fn import_microsoft_csv(&self, csv_text: &str) -> Result<u32, FfiError> {
        let accounts =
            parse_ms_authenticator_csv(csv_text).map_err(|e| FfiError::Otp(e.to_string()))?;
        self.import_otp_accounts(accounts)
    }

    fn import_otp_accounts(&self, accounts: Vec<OtpAccount>) -> Result<u32, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let now_ms = current_epoch_ms();
        let count = u32::try_from(accounts.len()).unwrap_or(u32::MAX);

        for acc in accounts {
            let id = generate_entry_id();
            let title = if acc.issuer.is_empty() {
                acc.account_name.clone()
            } else {
                acc.issuer.clone()
            };
            let username = acc.account_name.clone();
            vault.snapshot.entries.insert(
                id.clone(),
                VaultEntry {
                    id,
                    title,
                    username,
                    password: String::new(),
                    url: None,
                    notes: String::new(),
                    otp: Some(acc),
                    folder: Some("Authenticator".to_owned()),
                    favorite: false,
                    updated_at_ms: now_ms,
                    deleted_at_ms: None,
                    attachments: Vec::new(),
                    passkeys: Vec::new(),
                },
            );
        }

        save_unlocked(vault)?;
        Ok(count)
    }

    pub fn import_bitwarden_json(&self, json_text: &str) -> Result<u32, FfiError> {
        let imported = import_bitwarden_json(json_text, current_epoch_ms())
            .map_err(|e| FfiError::Storage(e.to_string()))?;
        let count = u32::try_from(imported.len()).unwrap_or(u32::MAX);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        for entry in imported {
            vault.snapshot.entries.insert(entry.id.clone(), entry);
        }
        save_unlocked(vault)?;
        Ok(count)
    }

    pub fn export_bitwarden_json(&self) -> Result<String, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        export_bitwarden_json(&vault.snapshot).map_err(|e| FfiError::Storage(e.to_string()))
    }

    pub fn import_browser_csv(&self, csv_text: &str) -> Result<u32, FfiError> {
        let imported = import_browser_csv(csv_text, current_epoch_ms())
            .map_err(|e| FfiError::Storage(e.to_string()))?;
        let count = u32::try_from(imported.len()).unwrap_or(u32::MAX);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        for entry in imported {
            vault.snapshot.entries.insert(entry.id.clone(), entry);
        }
        save_unlocked(vault)?;
        Ok(count)
    }

    /// Inserts freshly imported entries and re-seals the vault atomically.
    fn store_imported_entries(&self, imported: Vec<VaultEntry>) -> Result<u32, FfiError> {
        let count = u32::try_from(imported.len()).unwrap_or(u32::MAX);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        for entry in imported {
            vault.snapshot.entries.insert(entry.id.clone(), entry);
        }
        save_unlocked(vault)?;
        Ok(count)
    }

    pub fn import_keepass_xml(&self, xml_text: &str) -> Result<u32, FfiError> {
        let imported = import_keepass_xml(xml_text, current_epoch_ms()).map_err(import_error)?;
        self.store_imported_entries(imported)
    }

    pub fn export_keepass_xml(&self) -> Result<String, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        export_keepass_xml(&vault.snapshot).map_err(import_error)
    }

    pub fn import_keepass_kdbx(
        &self,
        data_base64: &str,
        master_password: &str,
    ) -> Result<u32, FfiError> {
        let bytes = decode_base64(data_base64)?;
        let imported = import_keepass_kdbx(&bytes, master_password, current_epoch_ms())
            .map_err(import_error)?;
        self.store_imported_entries(imported)
    }

    pub fn import_1password_1pux(&self, data_base64: &str) -> Result<u32, FfiError> {
        let bytes = decode_base64(data_base64)?;
        let imported = import_1password_1pux(&bytes, current_epoch_ms()).map_err(import_error)?;
        self.store_imported_entries(imported)
    }

    pub fn import_1password_csv(&self, csv_text: &str) -> Result<u32, FfiError> {
        let imported = import_1password_csv(csv_text, current_epoch_ms()).map_err(import_error)?;
        self.store_imported_entries(imported)
    }

    pub fn rotate_master_password(
        &self,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), FfiError> {
        if old_password.is_empty() || new_password.is_empty() {
            return Err(FfiError::Crypto(
                "both old and new master passwords must be non-empty".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;

        let existing_bytes =
            std::fs::read(&vault.path).map_err(|e| FfiError::Storage(e.to_string()))?;
        let (_, hdr, _) =
            EnvelopeHeader::parse(&existing_bytes).map_err(|e| FfiError::Storage(e.to_string()))?;
        let verify_master =
            derive_master_key_argon2id(old_password.as_bytes(), &hdr.salt, hdr.kdf_params)
                .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let verify_key = derive_subkey_hkdf(&verify_master, &hdr.salt, SubkeyDomain::VaultKey)
            .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let _ = open_envelope_with_key(&existing_bytes, &verify_key)
            .map_err(|e| FfiError::Crypto(e.to_string()))?;

        let mut new_salt = [0_u8; 32];
        OsRng.fill_bytes(&mut new_salt);
        let new_master =
            derive_master_key_argon2id(new_password.as_bytes(), &new_salt, vault.kdf_params)
                .map_err(|e| FfiError::Crypto(e.to_string()))?;
        let new_vault_key =
            derive_subkey_hkdf(&new_master, &new_salt, SubkeyDomain::VaultKey)
                .map_err(|e| FfiError::Crypto(e.to_string()))?;

        let sealed = seal_envelope_with_key(
            &vault.snapshot,
            &new_vault_key,
            &new_salt,
            vault.kdf_params,
        )
        .map_err(|e| FfiError::Storage(e.to_string()))?;
        atomic_write_bytes(&vault.path, &sealed).map_err(|e| FfiError::Storage(e.to_string()))?;

        vault._master_key = new_master;
        vault.vault_key = new_vault_key;
        vault.salt = new_salt;
        Ok(())
    }

    pub fn cloud_identity_status(&self) -> Result<FfiCloudIdentityStatus, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        Ok(cloud_status_from_state(&vault.cloud_identity))
    }

    pub fn opt_in_cloud_identity(
        &self,
        account_uuid: &str,
        device_signals: Vec<String>,
    ) -> Result<FfiCloudIdentityStatus, FfiError> {
        if account_uuid.trim().is_empty() {
            return Err(FfiError::Crypto(
                "account_uuid is required when opting into Aropass Cloud Sync".to_owned(),
            ));
        }
        let signal_refs: Vec<&str> = device_signals.iter().map(String::as_str).collect();
        let digest = compute_opt_in_device_fingerprint(b"aropass-android-optin-v1", &signal_refs);
        let mut digest_hex = String::with_capacity(64);
        for byte in digest {
            digest_hex.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
            digest_hex.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
        }

        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        vault.cloud_identity = CloudIdentityState::Enabled {
            account_uuid: account_uuid.trim().to_owned(),
            opt_in_device_digest_hex: digest_hex,
        };
        Ok(cloud_status_from_state(&vault.cloud_identity))
    }

    pub fn disable_cloud_identity(&self) -> Result<FfiCloudIdentityStatus, FfiError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        vault.cloud_identity = CloudIdentityState::Disabled;
        Ok(cloud_status_from_state(&vault.cloud_identity))
    }

    pub fn run_watchtower(&self) -> Result<FfiWatchtowerReport, FfiError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| FfiError::LockPoisoned)?;
        let vault = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        let report = analyze_watchtower(&vault.snapshot);

        let weak_passwords = report
            .weak_passwords
            .iter()
            .map(|f| FfiWeakPasswordFinding {
                entry_id: f.entry_id.clone(),
                title: f.title.clone(),
                reasons: f.reasons.iter().map(|r| r.label().to_owned()).collect(),
            })
            .collect();
        let reused_passwords = report
            .reused_passwords
            .iter()
            .map(|g| FfiReusedPasswordGroup {
                entry_ids: g.entry_ids.clone(),
                titles: g.titles.clone(),
            })
            .collect();
        let missing_two_factor = report
            .missing_two_factor
            .iter()
            .map(|m| FfiMissingTwoFactorFinding {
                entry_id: m.entry_id.clone(),
                title: m.title.clone(),
            })
            .collect();

        Ok(FfiWatchtowerReport {
            scanned_entries: u32::try_from(report.scanned_entries).unwrap_or(u32::MAX),
            weak_passwords,
            reused_passwords,
            missing_two_factor,
            flagged_entry_count: u32::try_from(report.flagged_entry_count()).unwrap_or(u32::MAX),
        })
    }
}

pub fn generate_strong_password(
    options: FfiPasswordGenOptions,
) -> Result<FfiGeneratedSecret, FfiError> {
    let opts = PasswordGenOptions {
        length: usize::try_from(options.length).unwrap_or(usize::MAX),
        uppercase: options.uppercase,
        lowercase: options.lowercase,
        digits: options.digits,
        symbols: options.symbols,
        exclude_ambiguous: options.exclude_ambiguous,
    };
    let value = generate_password(&opts).map_err(|e| FfiError::InvalidInput(e.to_string()))?;
    Ok(FfiGeneratedSecret {
        value,
        entropy_bits: password_entropy_bits(&opts),
    })
}

pub fn generate_strong_passphrase(
    options: FfiPassphraseOptions,
) -> Result<FfiGeneratedSecret, FfiError> {
    let opts = PassphraseOptions {
        word_count: usize::try_from(options.word_count).unwrap_or(usize::MAX),
        separator: options.separator,
        capitalize: options.capitalize,
        include_number: options.include_number,
    };
    let value = generate_passphrase(&opts).map_err(|e| FfiError::InvalidInput(e.to_string()))?;
    Ok(FfiGeneratedSecret {
        value,
        entropy_bits: passphrase_entropy_bits(&opts),
    })
}

fn cloud_status_from_state(state: &CloudIdentityState) -> FfiCloudIdentityStatus {
    match state {
        CloudIdentityState::Disabled => FfiCloudIdentityStatus {
            enabled: false,
            account_uuid: None,
            opt_in_device_digest_hex: None,
        },
        CloudIdentityState::Enabled {
            account_uuid,
            opt_in_device_digest_hex,
        } => FfiCloudIdentityStatus {
            enabled: true,
            account_uuid: Some(account_uuid.clone()),
            opt_in_device_digest_hex: Some(opt_in_device_digest_hex.clone()),
        },
    }
}

pub fn parse_otpauth_preview(uri: &str, unix_timestamp: u64) -> Result<FfiOtpCodeView, FfiError> {
    let otp = parse_otpauth_uri(uri).map_err(|e| FfiError::Otp(e.to_string()))?;
    otp_account_to_view(String::new(), &otp, &otp.issuer, &otp.account_name, unix_timestamp)
}
