//! Windows Hello biometric unlock.
//!
//! Aropass never stores a master password in the clear and never passes it as a
//! command-line argument. Enrollment asks Windows Hello to verify the user,
//! then hands the master password to a hidden `powershell.exe` helper over
//! `stdin`; the helper encrypts it with Windows DPAPI
//! (`DataProtectionScope::CurrentUser`) and returns only the protected Base64
//! blob. Unlock verifies the user again, unprotects the blob inside the helper,
//! and returns the recovered password to the app through `stdout` wrapped in a
//! [`Zeroizing<String>`].
//!
//! The enrollment file `%APPDATA%\Aropass\hello_unlock.bin` is a small JSON
//! record `{ "vault_path_hash": "<sha256 hex>", "protected_b64": "<dpapi>" }`.
//! The path hash binds the enrollment to one vault so a copied file can never
//! unlock a different vault, and changing the master password clears it.
//!
//! Everything that can be tested without a live Windows Hello prompt (path
//! hashing, JSON round-trips, path-mismatch rejection, parser helpers, secure
//! removal) is split into pure functions covered by unit tests.

use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// `CREATE_NO_WINDOW`: never flash a console window for a background helper.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// File name stored next to `desktop_prefs.json` under `%APPDATA%\Aropass`.
const HELLO_FILE_NAME: &str = "hello_unlock.bin";

/// Output markers printed by the PowerShell helpers.
const AVAIL_PREFIX: &str = "AROPASS_AVAIL:";
const VERIFY_PREFIX: &str = "AROPASS_VERIFY:";
const PROTECTED_PREFIX: &str = "AROPASS_PROTECTED:";
const PASSWORD_PREFIX: &str = "AROPASS_PASSWORD:";

/// Whether Windows Hello can be used on this device right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HelloAvailability {
    /// Windows Hello is configured and ready.
    Available,
    /// The device supports it, but this Windows account has not set it up.
    NotConfigured,
    /// Not supported, disabled by policy, or the check failed.
    #[default]
    Unavailable,
}

/// Outcome of a `UserConsentVerifier::RequestVerificationAsync` prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloVerification {
    /// The user proved who they are.
    Verified,
    /// The prompt was dismissed, cancelled, or ran out of retries.
    Cancelled,
    /// This Windows account has no Windows Hello configured.
    NotConfigured,
    /// The device has no usable Windows Hello authenticator.
    Unavailable,
    /// The helper could not complete; carries the raw detail.
    Failed(String),
}

impl HelloVerification {
    /// Convert a non-verified outcome into a clean, user-facing error string.
    pub fn require_verified(&self) -> Result<(), String> {
        match self {
            Self::Verified => Ok(()),
            Self::Cancelled => Err(String::from(
                "Windows Hello verification was cancelled or did not succeed.",
            )),
            Self::NotConfigured => Err(String::from(
                "Windows Hello is not set up for this Windows account.",
            )),
            Self::Unavailable => Err(String::from(
                "Windows Hello is not available on this device.",
            )),
            Self::Failed(detail) => Err(format!("Windows Hello verification failed: {detail}")),
        }
    }
}

/// On-disk enrollment record binding one DPAPI-protected secret to one vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloEnrollment {
    /// Lowercase SHA-256 hex of the normalized vault path.
    pub vault_path_hash: String,
    /// Base64 of the DPAPI-protected UTF-8 master password.
    pub protected_b64: String,
}

impl HelloEnrollment {
    /// Canonical JSON form written to `hello_unlock.bin`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"vault_path_hash\":\"{}\",\"protected_b64\":\"{}\"}}\n",
            escape_json(&self.vault_path_hash),
            escape_json(&self.protected_b64)
        )
    }
}

fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Normalize a vault path before hashing: forward slashes, no `\\?\` prefix,
/// no duplicate or trailing separators, and lowercase (Windows paths are
/// case-insensitive).
fn normalize_vault_path(raw: &str) -> String {
    let mut value = raw.trim().replace('\\', "/");
    loop {
        if let Some(rest) = value.strip_prefix("//?/") {
            value = rest.to_owned();
        } else if let Some(rest) = value.strip_prefix("//./") {
            value = rest.to_owned();
        } else {
            break;
        }
    }
    let mut collapsed = String::with_capacity(value.len());
    let mut previous_slash = false;
    for ch in value.chars() {
        if ch == '/' {
            if !previous_slash {
                collapsed.push('/');
            }
            previous_slash = true;
        } else {
            collapsed.push(ch);
            previous_slash = false;
        }
    }
    let trimmed = if collapsed == "/" {
        collapsed.as_str()
    } else {
        collapsed.trim_end_matches('/')
    };
    if trimmed.is_empty() {
        collapsed.to_lowercase()
    } else {
        trimmed.to_lowercase()
    }
}

/// Lowercase SHA-256 hex of the normalized vault path, binding an enrollment to
/// exactly one `.aropass` file.
#[must_use]
pub fn vault_path_hash(path: &Path) -> String {
    let normalized = normalize_vault_path(&path.to_string_lossy());
    hex_lower(&Sha256::digest(normalized.as_bytes()))
}

/// `%APPDATA%\Aropass` (or the platform equivalent).
fn aropass_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("APPDATA").or_else(|| std::env::var_os("USERPROFILE"))?;
        Some(PathBuf::from(base).join("Aropass"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
            })?;
        Some(base.join("Aropass"))
    }
}

/// `%APPDATA%\Aropass\hello_unlock.bin`.
#[must_use]
pub fn hello_enrollment_path() -> Option<PathBuf> {
    aropass_dir().map(|dir| dir.join(HELLO_FILE_NAME))
}

/// Extract one JSON string value for `key` from a flat object.
fn json_string_field(raw: &str, key: &str) -> Option<String> {
    let (_, rest) = raw.split_once(&format!("\"{key}\""))?;
    let (_, after_colon) = rest.split_once(':')?;
    let mut chars = after_colon.trim_start().strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            },
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

/// Parse the `hello_unlock.bin` JSON record. Damaged or missing fields yield
/// `None` so the caller can surface a tamper error instead of prompting.
#[must_use]
pub fn parse_hello_record(raw: &str) -> Option<HelloEnrollment> {
    let hash = json_string_field(raw, "vault_path_hash")?;
    let protected = json_string_field(raw, "protected_b64")?;
    let hash = hash.trim().to_ascii_lowercase();
    let protected = protected.trim().to_owned();
    if hash.is_empty() || protected.is_empty() {
        return None;
    }
    Some(HelloEnrollment {
        vault_path_hash: hash,
        protected_b64: protected,
    })
}

/// True when `record` was enrolled for `vault_path`.
#[must_use]
pub fn record_matches_vault(record: &HelloEnrollment, vault_path: &Path) -> bool {
    record.vault_path_hash.eq_ignore_ascii_case(&vault_path_hash(vault_path))
}

/// Validate a raw enrollment document against a vault path, rejecting damaged
/// JSON, a path mismatch, and a non-Base64 protected blob without prompting.
pub fn validate_enrollment_record(raw: &str, vault_path: &Path) -> Result<HelloEnrollment, String> {
    let record = parse_hello_record(raw).ok_or_else(|| {
        String::from("The Windows Hello enrollment file is damaged or was modified.")
    })?;
    if !record_matches_vault(&record, vault_path) {
        return Err(String::from(
            "The Windows Hello enrollment belongs to a different vault.",
        ));
    }
    if BASE64_STANDARD
        .decode(record.protected_b64.as_bytes())
        .is_err()
    {
        return Err(String::from(
            "The Windows Hello enrollment file is damaged or was modified.",
        ));
    }
    Ok(record)
}

/// Load and validate `hello_unlock.bin` for `vault_path`.
pub fn load_enrollment_for_vault(vault_path: &Path) -> Result<HelloEnrollment, String> {
    let path = hello_enrollment_path()
        .ok_or_else(|| String::from("No %APPDATA% folder is available for Windows Hello."))?;
    load_enrollment_from(&path, vault_path)
}

fn load_enrollment_from(path: &Path, vault_path: &Path) -> Result<HelloEnrollment, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(String::from("Windows Hello is not enabled for this vault."));
        }
        Err(err) => {
            return Err(format!(
                "Couldn't read the Windows Hello enrollment: {err}"
            ));
        }
    };
    validate_enrollment_record(&raw, vault_path)
}

/// True when `vault_path` has a valid Windows Hello enrollment.
#[must_use]
pub fn has_hello_enrollment(vault_path: &Path) -> bool {
    load_enrollment_for_vault(vault_path).is_ok()
}

/// Overwrite and remove an enrollment file so removed material is not left in
/// the old blocks, returning `true` when a file was actually removed.
fn remove_file_secure(path: &Path) -> Result<bool, String> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("Couldn't inspect the Windows Hello file: {err}")),
    };
    if meta.is_file() {
        let len = usize::try_from(meta.len()).unwrap_or(0).min(1_048_576);
        if len > 0
            && let Ok(mut file) = fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0_u8; len];
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    fs::remove_file(path).map_err(|err| format!("Couldn't remove the Windows Hello file: {err}"))?;
    Ok(true)
}

/// Remove `hello_unlock.bin` unconditionally. Returns `true` when a file existed.
pub fn disable_hello() -> Result<bool, String> {
    let Some(path) = hello_enrollment_path() else {
        return Ok(false);
    };
    remove_file_secure(&path)
}

/// Remove `hello_unlock.bin` only when it was enrolled for `vault_path`.
///
/// Called after a successful master password rotation so a stale password is
/// never left protected on disk.
pub fn clear_hello_for_vault(vault_path: &Path) -> Result<bool, String> {
    let Some(path) = hello_enrollment_path() else {
        return Ok(false);
    };
    clear_hello_at(&path, vault_path)
}

fn clear_hello_at(path: &Path, vault_path: &Path) -> Result<bool, String> {
    match fs::read_to_string(path) {
        Ok(raw) => match parse_hello_record(&raw) {
            Some(record) if record_matches_vault(&record, vault_path) => remove_file_secure(path),
            Some(_) => Ok(false),
            // A damaged enrollment is useless; clear it so it can't linger.
            None => remove_file_secure(path),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => remove_file_secure(path),
    }
}

/// Base64 of the UTF-16LE script, the encoding `-EncodedCommand` expects.
#[must_use]
fn encode_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    BASE64_STANDARD.encode(bytes)
}

/// Extract the last value that follows `prefix` on any output line.
fn marker_value<'a>(output: &'a str, prefix: &str) -> Option<&'a str> {
    let mut found = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            found = Some(rest.trim());
        }
    }
    found
}

/// Map the `CheckAvailabilityAsync` helper output to [`HelloAvailability`].
#[must_use]
pub fn parse_availability_output(output: &str) -> HelloAvailability {
    let Some(value) = marker_value(output, AVAIL_PREFIX) else {
        return HelloAvailability::Unavailable;
    };
    match value.to_ascii_lowercase().as_str() {
        "available" => HelloAvailability::Available,
        "notconfiguredforuser" | "notconfigured" => HelloAvailability::NotConfigured,
        _ => HelloAvailability::Unavailable,
    }
}

/// Map the `RequestVerificationAsync` helper output to [`HelloVerification`].
#[must_use]
pub fn parse_verification_output(output: &str) -> HelloVerification {
    let Some(value) = marker_value(output, VERIFY_PREFIX) else {
        return HelloVerification::Failed(String::from("no verification result"));
    };
    match value.to_ascii_lowercase().as_str() {
        "verified" => HelloVerification::Verified,
        "canceled" | "cancelled" | "retriesexhausted" => HelloVerification::Cancelled,
        "notconfiguredforuser" | "notconfigured" => HelloVerification::NotConfigured,
        "devicenotpresent" | "disabledbypolicy" | "devicebusy" | "unavailable" => {
            HelloVerification::Unavailable
        }
        _ => HelloVerification::Failed(value.to_owned()),
    }
}

/// Extract and validate the DPAPI-protected Base64 blob from helper output.
pub fn parse_protected_output(output: &str) -> Result<String, String> {
    let Some(value) = marker_value(output, PROTECTED_PREFIX) else {
        return Err(String::from(
            "Windows Hello did not return a protected secret.",
        ));
    };
    if value.is_empty() || BASE64_STANDARD.decode(value.as_bytes()).is_err() {
        return Err(String::from(
            "The Windows Hello enrollment data is damaged or was modified.",
        ));
    }
    Ok(value.to_owned())
}

/// Extract the recovered password from helper output into a [`Zeroizing`] string.
pub fn parse_password_output(output: &str) -> Result<Zeroizing<String>, String> {
    let Some(value) = marker_value(output, PASSWORD_PREFIX) else {
        return Err(String::from(
            "Windows Hello did not return the protected password.",
        ));
    };
    let bytes = BASE64_STANDARD
        .decode(value.as_bytes())
        .map_err(|_| String::from("The Windows Hello secret is damaged or was modified."))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| String::from("The Windows Hello secret is not valid UTF-8."))?;
    if text.is_empty() {
        return Err(String::from(
            "The Windows Hello secret is empty; use your master password instead.",
        ));
    }
    Ok(Zeroizing::new(text))
}

/// Shared WinRT await helper used by all three PowerShell bridges.
const WINRT_PRELUDE: &str = r#"$ErrorActionPreference = 'Stop'
[void][Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType=WindowsRuntime]
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Wait-WinRt($operation, $resultType) {
    $task = $asTask.MakeGenericMethod($resultType).Invoke($null, @($operation))
    $task.Wait()
    return $task.Result
}
"#;

fn availability_script() -> String {
    format!(
        r#"{WINRT_PRELUDE}try {{
    $state = Wait-WinRt ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
    [Console]::Out.WriteLine('{AVAIL_PREFIX}' + $state.ToString())
}} catch {{
    [Console]::Out.WriteLine('{AVAIL_PREFIX}Unavailable')
}}
"#
    )
}

fn enroll_script() -> String {
    format!(
        r#"{WINRT_PRELUDE}try {{
    $result = Wait-WinRt ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('Enable Aropass Windows Hello unlock')) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
    [Console]::Out.WriteLine('{VERIFY_PREFIX}' + $result.ToString())
    if ($result.ToString() -eq 'Verified') {{
        $secretIn = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
        Add-Type -AssemblyName System.Security
        $protected = [System.Security.Cryptography.ProtectedData]::Protect($secretIn, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [Console]::Out.WriteLine('{PROTECTED_PREFIX}' + [Convert]::ToBase64String($protected))
    }}
}} catch {{
    [Console]::Out.WriteLine('{VERIFY_PREFIX}Error:' + $_.Exception.Message)
}}
"#
    )
}

fn unlock_script() -> String {
    format!(
        r#"{WINRT_PRELUDE}try {{
    $result = Wait-WinRt ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('Unlock Aropass vault')) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
    [Console]::Out.WriteLine('{VERIFY_PREFIX}' + $result.ToString())
    if ($result.ToString() -eq 'Verified') {{
        $protectedBytes = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
        Add-Type -AssemblyName System.Security
        $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        [Console]::Out.WriteLine('{PASSWORD_PREFIX}' + [Convert]::ToBase64String($plain))
    }}
}} catch {{
    [Console]::Out.WriteLine('{VERIFY_PREFIX}Error:' + $_.Exception.Message)
}}
"#
    )
}

/// Run a PowerShell helper with `CREATE_NO_WINDOW`, feeding any secret bytes
/// only through `stdin` and reading the result from `stdout`.
fn run_powershell(script: &str, stdin_data: Option<&str>) -> Result<String, String> {
    #[cfg(not(windows))]
    {
        let _ = (script, stdin_data);
        Err(String::from("Windows Hello is only available on Windows."))
    }
    #[cfg(windows)]
    {
        let encoded = encode_command(script);
        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-STA",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command
            .spawn()
            .map_err(|err| format!("Couldn't start Windows Hello: {err}"))?;
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(data.as_bytes());
                let _ = stdin.flush();
            }
        } else {
            drop(child.stdin.take());
        }
        let output = child
            .wait_with_output()
            .map_err(|err| format!("Windows Hello helper failed: {err}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() && stdout.trim().is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Windows Hello helper failed: {}",
                stderr.trim()
            ));
        }
        Ok(stdout)
    }
}

/// Probe `UserConsentVerifier::CheckAvailabilityAsync` without prompting.
#[must_use]
pub fn check_availability() -> HelloAvailability {
    match run_powershell(&availability_script(), None) {
        Ok(output) => parse_availability_output(&output),
        Err(_) => HelloAvailability::Unavailable,
    }
}

/// Verify the user with Windows Hello and store a DPAPI-protected copy of the
/// vault's master password bound to `vault_path`.
pub fn enroll_hello(vault_path: &Path, master_password: &str) -> Result<(), String> {
    if master_password.is_empty() {
        return Err(String::from("The master password is required for Windows Hello."));
    }
    let secret = BASE64_STANDARD.encode(master_password.as_bytes());
    let output = run_powershell(&enroll_script(), Some(&secret))?;
    parse_verification_output(&output).require_verified()?;
    let protected_b64 = parse_protected_output(&output)?;
    let record = HelloEnrollment {
        vault_path_hash: vault_path_hash(vault_path),
        protected_b64,
    };
    let path = hello_enrollment_path()
        .ok_or_else(|| String::from("No %APPDATA% folder is available for Windows Hello."))?;
    write_enrollment(&path, &record)
}

fn write_enrollment(path: &Path, record: &HelloEnrollment) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("Couldn't create {}: {err}", parent.display()))?;
    }
    let temp = path.with_extension("bin.tmp");
    fs::write(&temp, record.to_json())
        .map_err(|err| format!("Couldn't write the Windows Hello enrollment: {err}"))?;
    fs::rename(&temp, path)
        .map_err(|err| format!("Couldn't finalize the Windows Hello enrollment: {err}"))
}

/// Verify the user with Windows Hello and recover the vault's master password.
///
/// The password is returned inside [`Zeroizing`] so it is wiped when dropped.
pub fn unlock_with_hello(vault_path: &Path) -> Result<Zeroizing<String>, String> {
    let record = load_enrollment_for_vault(vault_path)?;
    let output = run_powershell(&unlock_script(), Some(&record.protected_b64))?;
    parse_verification_output(&output).require_verified()?;
    parse_password_output(&output)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("aropass-hello-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn path_hash_is_normalized_lowercase_sha256() {
        let windows = vault_path_hash(Path::new(r"C:\AppData\Test\Aropass\main.aropass"));
        let lower = vault_path_hash(Path::new("c:/appdata/test/aropass/main.aropass"));
        let extended = vault_path_hash(Path::new(r"\\?\C:\AppData\Test\Aropass\main.aropass"));
        let trailing = vault_path_hash(Path::new(r"C:\AppData\Test\Aropass\main.aropass\\"));
        assert_eq!(windows, lower);
        assert_eq!(windows, extended);
        assert_eq!(windows, trailing);
        assert_eq!(windows.len(), 64);
        assert!(windows.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(
            windows,
            vault_path_hash(Path::new(r"C:\AppData\Test\Aropass\other.aropass"))
        );
    }

    #[test]
    fn record_json_round_trips_and_deserializes() {
        let record = HelloEnrollment {
            vault_path_hash: vault_path_hash(Path::new(r"C:\vaults\main.aropass")),
            protected_b64: BASE64_STANDARD.encode([1_u8, 2, 3, 4]),
        };
        let json = record.to_json();
        assert!(json.contains("\"vault_path_hash\""));
        assert!(json.contains("\"protected_b64\""));
        assert_eq!(parse_hello_record(&json), Some(record.clone()));
        // Tolerates whitespace and unknown fields.
        let untidy = format!("{{ \"extra\": 3, \"protected_b64\" : \"{}\" , \"vault_path_hash\":\"{}\" }}", record.protected_b64, record.vault_path_hash);
        assert_eq!(parse_hello_record(&untidy), Some(record));
        assert_eq!(parse_hello_record(""), None);
        assert_eq!(parse_hello_record("{}"), None);
        assert_eq!(parse_hello_record("not json"), None);
        assert_eq!(parse_hello_record("{\"vault_path_hash\":\"\"}"), None);
    }

    #[test]
    fn path_mismatch_and_tamper_are_rejected_without_prompting() {
        let enrolled = Path::new(r"C:\vaults\main.aropass");
        let other = Path::new(r"C:\vaults\other.aropass");
        let record = HelloEnrollment {
            vault_path_hash: vault_path_hash(enrolled),
            protected_b64: BASE64_STANDARD.encode(b"ciphertext"),
        };
        assert!(record_matches_vault(&record, enrolled));
        assert!(!record_matches_vault(&record, other));
        assert!(validate_enrollment_record(&record.to_json(), enrolled).is_ok());
        let mismatch = validate_enrollment_record(&record.to_json(), other).unwrap_err();
        assert!(mismatch.contains("different vault"));

        let mut damaged = record.clone();
        damaged.protected_b64 = "!!!not base64!!!".to_owned();
        let tamper = validate_enrollment_record(&damaged.to_json(), enrolled).unwrap_err();
        assert!(tamper.contains("damaged") || tamper.contains("modified"));
        assert!(validate_enrollment_record("{broken", enrolled).is_err());
    }

    #[test]
    fn clear_hello_removes_only_matching_or_damaged_enrollments() {
        let dir = temp_path("clear");
        let file = dir.join(HELLO_FILE_NAME);
        let vault = Path::new(r"C:\vaults\main.aropass");
        let other = Path::new(r"C:\vaults\other.aropass");

        // Missing file is a quiet no-op.
        assert!(!clear_hello_at(&file, vault).unwrap());

        let record = HelloEnrollment {
            vault_path_hash: vault_path_hash(other),
            protected_b64: BASE64_STANDARD.encode(b"protected"),
        };
        fs::write(&file, record.to_json()).unwrap();
        // Another vault's enrollment stays untouched.
        assert!(!clear_hello_at(&file, vault).unwrap());
        assert!(file.exists());

        // The matching vault clears it (and the file is gone).
        assert!(clear_hello_at(&file, other).unwrap());
        assert!(!file.exists());
        assert!(!clear_hello_at(&file, other).unwrap());

        // A damaged file is removed rather than left behind.
        fs::write(&file, "not a record").unwrap();
        assert!(clear_hello_at(&file, vault).unwrap());
        assert!(!file.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_enrollment_from_disk_rejects_wrong_vault_and_missing_file() {
        let dir = temp_path("load");
        let file = dir.join(HELLO_FILE_NAME);
        let vault = Path::new(r"C:\vaults\main.aropass");
        let other = Path::new(r"C:\vaults\other.aropass");
        assert!(load_enrollment_from(&file, vault).is_err());

        let record = HelloEnrollment {
            vault_path_hash: vault_path_hash(vault),
            protected_b64: BASE64_STANDARD.encode(b"secret"),
        };
        fs::write(&file, record.to_json()).unwrap();
        assert_eq!(load_enrollment_from(&file, vault).unwrap(), record);
        assert!(load_enrollment_from(&file, other).is_err());

        fs::write(&file, "{\"vault_path_hash\":\"abc\"}").unwrap();
        assert!(load_enrollment_from(&file, vault).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn availability_output_is_mapped_with_safe_defaults() {
        assert_eq!(
            parse_availability_output("AROPASS_AVAIL:Available\n"),
            HelloAvailability::Available
        );
        assert_eq!(
            parse_availability_output("AROPASS_AVAIL:NotConfiguredForUser"),
            HelloAvailability::NotConfigured
        );
        assert_eq!(
            parse_availability_output("AROPASS_AVAIL:DeviceNotPresent"),
            HelloAvailability::Unavailable
        );
        assert_eq!(
            parse_availability_output("AROPASS_AVAIL:DisabledByPolicy"),
            HelloAvailability::Unavailable
        );
        assert_eq!(parse_availability_output(""), HelloAvailability::Unavailable);
        assert_eq!(parse_availability_output("garbage"), HelloAvailability::Unavailable);
        assert_eq!(
            parse_availability_output("noise\nAROPASS_AVAIL:available\n"),
            HelloAvailability::Available
        );
    }

    #[test]
    fn verification_output_maps_every_result() {
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:Verified"),
            HelloVerification::Verified
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:Canceled"),
            HelloVerification::Cancelled
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:RetriesExhausted"),
            HelloVerification::Cancelled
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:NotConfiguredForUser"),
            HelloVerification::NotConfigured
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:DisabledByPolicy"),
            HelloVerification::Unavailable
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:DeviceBusy"),
            HelloVerification::Unavailable
        );
        assert_eq!(
            parse_verification_output("AROPASS_VERIFY:Error:boom"),
            HelloVerification::Failed(String::from("Error:boom"))
        );
        assert!(matches!(
            parse_verification_output(""),
            HelloVerification::Failed(_)
        ));

        assert!(HelloVerification::Verified.require_verified().is_ok());
        assert!(HelloVerification::Cancelled
            .require_verified()
            .unwrap_err()
            .contains("cancelled"));
        assert!(HelloVerification::NotConfigured
            .require_verified()
            .unwrap_err()
            .contains("not set up"));
        assert!(HelloVerification::Unavailable
            .require_verified()
            .unwrap_err()
            .contains("not available"));
        assert!(HelloVerification::Failed("boom".into())
            .require_verified()
            .unwrap_err()
            .contains("boom"));
    }

    #[test]
    fn protected_and_password_outputs_decode_cleanly() {
        let protected = BASE64_STANDARD.encode(b"dpapi-blob");
        let output = format!("AROPASS_VERIFY:Verified\nAROPASS_PROTECTED:{protected}\n");
        assert_eq!(parse_protected_output(&output).unwrap(), protected);
        assert!(parse_protected_output("AROPASS_VERIFY:Verified").is_err());
        assert!(parse_protected_output("AROPASS_PROTECTED:@@@").is_err());

        let secret = "hunter2-密码-!";
        let encoded = BASE64_STANDARD.encode(secret.as_bytes());
        let output = format!("AROPASS_VERIFY:Verified\nAROPASS_PASSWORD:{encoded}\n");
        let recovered = parse_password_output(&output).unwrap();
        assert_eq!(recovered.as_str(), secret);
        assert!(parse_password_output("AROPASS_PASSWORD:").is_err());
        assert!(parse_password_output("AROPASS_PASSWORD:@@@").is_err());
        assert!(parse_password_output("AROPASS_VERIFY:Verified").is_err());
    }

    #[test]
    fn helper_scripts_use_winrt_and_dpapi_without_embedding_secrets() {
        let avail = availability_script();
        assert!(avail.contains("CheckAvailabilityAsync"));
        assert!(avail.contains("AROPASS_AVAIL:"));
        let enroll = enroll_script();
        assert!(enroll.contains("RequestVerificationAsync('Enable Aropass Windows Hello unlock')"));
        assert!(enroll.contains("ProtectedData]::Protect"));
        assert!(enroll.contains("DataProtectionScope]::CurrentUser"));
        assert!(enroll.contains("[Console]::In.ReadToEnd()"));
        assert!(enroll.contains("AROPASS_PROTECTED:"));
        let unlock = unlock_script();
        assert!(unlock.contains("RequestVerificationAsync('Unlock Aropass vault')"));
        assert!(unlock.contains("ProtectedData]::Unprotect"));
        assert!(unlock.contains("DataProtectionScope]::CurrentUser"));
        assert!(unlock.contains("AROPASS_PASSWORD:"));
        // Encoded commands are valid Base64 and decodable back to UTF-16LE.
        let encoded = encode_command("Write-Output 'ok'");
        let raw = BASE64_STANDARD.decode(encoded).unwrap();
        let (pairs, _) = raw.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), "Write-Output 'ok'");
    }

    #[test]
    fn enrollment_path_sits_under_the_aropass_appdata_folder() {
        if let Some(path) = hello_enrollment_path() {
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some("hello_unlock.bin")
            );
            assert_eq!(
                path.parent().and_then(|d| d.file_name()),
                Some(std::ffi::OsStr::new("Aropass"))
            );
        }
    }
}
