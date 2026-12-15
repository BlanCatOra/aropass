//! Windows system-tray resident mode.
//!
//! The tray icon is owned by exactly one child `powershell.exe` running a small
//! `System.Windows.Forms.NotifyIcon` host. The parent never calls a Win32 API
//! and never needs `unsafe`: it writes the host script into the child's `stdin`
//! and reads single-line commands back from the child's `stdout`.
//!
//! `powershell.exe -Command -` runs a command REPL over `stdin`: every complete
//! line is executed as soon as it arrives, so the host starts immediately while
//! the pipe stays open. The final script statement
//! (`[System.Windows.Forms.Application]::Run()`) blocks inside the WinForms
//! message pump, which is exactly what a `NotifyIcon` needs. [`Drop`] writes the
//! `exit` signal *and* kills the child handle, so a closed, crashed, or locked
//! app never leaves an orphan PowerShell process behind.
//!
//! Nothing is spawned unless the user turns the switch on: both preferences
//! default to `false` so automated test and QA launches stay window-only.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};

use crate::assets::AROPASS_ICO_BYTES;

/// `CREATE_NO_WINDOW`: never flash a console window for a background helper.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Placeholder inside [`NOTIFY_ICON_SCRIPT`] replaced by the icon path.
const ICON_PLACEHOLDER: &str = "__AROPASS_ICON__";

/// What the tray host can ask the app to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    /// `Show Aropass`, or a double-click on the icon.
    Show,
    /// `Quick Lock` in the context menu.
    QuickLock,
    /// `Quit` in the context menu, or the host going away.
    Quit,
}

/// Parse one line of the child protocol.
///
/// Unknown lines (PowerShell banners, blank lines, partial writes) yield `None`
/// so the caller can keep draining the channel. A `prefix:` is tolerated
/// because PowerShell may emit `Verbose`-style labels.
#[must_use]
pub fn parse_tray_event(line: &str) -> Option<TrayEvent> {
    let normalized = line.trim().to_ascii_lowercase();
    let token = normalized.rsplit(':').next().unwrap_or_default().trim();
    match token {
        "show" | "open" | "restore" => Some(TrayEvent::Show),
        "quick_lock" | "quick-lock" | "quicklock" | "lock" => Some(TrayEvent::QuickLock),
        "quit" | "exit" | "close" => Some(TrayEvent::Quit),
        _ => None,
    }
}

/// Resident-mode preferences, stored beside `ui_prefs.json` and
/// `shark_prefs.json` without ever touching either of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DesktopPrefs {
    /// Hide the window instead of keeping it visible after a tray quick lock.
    pub minimize_to_tray: bool,
    /// Keep the notification-area icon alive.
    pub tray_enabled: bool,
}

impl DesktopPrefs {
    /// Both switches off, matching `{"minimize_to_tray":false,"tray_enabled":false}`.
    pub const OFF: Self = Self {
        minimize_to_tray: false,
        tray_enabled: false,
    };

    /// Canonical on-disk form, so reading then writing is a fixed point.
    #[must_use]
    pub fn to_json(self) -> String {
        format!(
            "{{\"minimize_to_tray\":{},\"tray_enabled\":{}}}\n",
            self.minimize_to_tray, self.tray_enabled
        )
    }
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
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(base.join("Aropass"))
    }
}

/// `%APPDATA%\Aropass\desktop_prefs.json`, a sibling of the other preference files.
#[must_use]
pub fn desktop_prefs_path() -> Option<PathBuf> {
    aropass_dir().map(|dir| dir.join("desktop_prefs.json"))
}

/// `%APPDATA%\Aropass\aropass.ico`, the icon the tray host loads.
#[must_use]
pub fn tray_icon_path() -> Option<PathBuf> {
    aropass_dir().map(|dir| dir.join("aropass.ico"))
}

/// Read the first boolean that follows `"key":` in the flat preference object.
#[must_use]
fn json_bool(raw: &str, key: &str) -> Option<bool> {
    let (_, rest) = raw.split_once(&format!("\"{key}\""))?;
    let (_, after_colon) = rest.split_once(':')?;
    let value = after_colon.trim_start();
    if value.starts_with("true") {
        Some(true)
    } else if value.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Pure parser: tolerate missing keys, extra whitespace, and unknown fields.
#[must_use]
pub fn parse_desktop_prefs(raw: &str) -> DesktopPrefs {
    DesktopPrefs {
        minimize_to_tray: json_bool(raw, "minimize_to_tray").unwrap_or(false),
        tray_enabled: json_bool(raw, "tray_enabled").unwrap_or(false),
    }
}

/// Read the persisted resident-mode switches, defaulting to both off.
#[must_use]
pub fn load_desktop_prefs() -> DesktopPrefs {
    let Some(path) = desktop_prefs_path() else {
        return DesktopPrefs::OFF;
    };
    match fs::read_to_string(path) {
        Ok(raw) => parse_desktop_prefs(&raw),
        Err(_) => DesktopPrefs::OFF,
    }
}

/// Persist both switches. Failures are intentionally ignored: a read-only
/// profile must not break the app, it only forgets the preference.
pub fn save_desktop_prefs(prefs: DesktopPrefs) {
    let Some(path) = desktop_prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, prefs.to_json());
}

/// Copy the embedded icon next to the preferences, rewriting it only when the
/// bytes on disk differ from the bytes compiled into this build.
pub fn materialize_tray_icon() -> Result<PathBuf, String> {
    let path = tray_icon_path()
        .ok_or_else(|| String::from("no %APPDATA% folder is available for the tray icon"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("couldn't create {}: {err}", parent.display()))?;
    }
    let already_current = fs::read(&path).is_ok_and(|on_disk| on_disk == AROPASS_ICO_BYTES);
    if !already_current {
        fs::write(&path, AROPASS_ICO_BYTES)
            .map_err(|err| format!("couldn't write {}: {err}", path.display()))?;
    }
    Ok(path)
}

/// The child script, one complete statement per line so that the `-Command -`
/// REPL can execute it incrementally. The last statement blocks in the WinForms
/// message pump.
const NOTIFY_ICON_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
function Emit { param([string] $Line) [Console]::Out.WriteLine($Line); [Console]::Out.Flush() }
$state = [hashtable]::Synchronized(@{ Quitting = $false })
$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = New-Object System.Drawing.Icon('__AROPASS_ICON__')
$icon.Text = 'Aropass'
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$showItem = $menu.Items.Add('Show Aropass')
$lockItem = $menu.Items.Add('Quick Lock')
$quitItem = $menu.Items.Add('Quit')
$icon.ContextMenuStrip = $menu
$teardown = { if (-not $state.Quitting) { $state.Quitting = $true; $icon.Visible = $false; $icon.Dispose(); Emit 'quit' }; [System.Windows.Forms.Application]::ExitThread() }
$showItem.add_Click({ Emit 'show' })
$lockItem.add_Click({ Emit 'quick_lock' })
$quitItem.add_Click($teardown)
$icon.add_MouseDoubleClick({ Emit 'show' })
$icon.Visible = $true
[System.Windows.Forms.Application]::Run()
"#;

/// Render the host script with the icon path substituted.
///
/// Single quotes are doubled so a path containing an apostrophe cannot break
/// out of the PowerShell string literal.
#[must_use]
pub fn notify_icon_script(icon_path: &Path) -> String {
    let escaped = icon_path.display().to_string().replace('\'', "''");
    NOTIFY_ICON_SCRIPT.replace(ICON_PLACEHOLDER, &escaped)
}

/// Suppress the console window of the helper process.
fn apply_creation_flags(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = (command, CREATE_NO_WINDOW);
    }
}

/// Drain the child's `stdout` on a helper thread, forwarding parsed events.
fn spawn_event_reader(stdout: ChildStdout) -> Receiver<TrayEvent> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            if let Some(event) = parse_tray_event(&line)
                && sender.send(event).is_err()
            {
                break;
            }
        }
    });
    receiver
}

/// Live handle on the tray host child process.
pub struct TrayController {
    child: Child,
    stdin: Option<ChildStdin>,
    events: Receiver<TrayEvent>,
}

impl TrayController {
    /// Materialize the icon and start the hidden PowerShell tray host.
    pub fn spawn() -> Result<Self, String> {
        let icon = materialize_tray_icon()?;
        let script = notify_icon_script(&icon);

        let mut command = Command::new("powershell.exe");
        command
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        apply_creation_flags(&mut command);

        let mut child = command
            .spawn()
            .map_err(|err| format!("couldn't start the tray host: {err}"))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| String::from("the tray host exposes no stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| String::from("the tray host exposes no stdout"))?;

        stdin
            .write_all(script.as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|err| {
                let _ = child.kill();
                let _ = child.wait();
                format!("couldn't hand the tray script to the host: {err}")
            })?;

        let events = spawn_event_reader(stdout);
        Ok(Self {
            child,
            stdin: Some(stdin),
            events,
        })
    }

    /// Non-blocking poll for the next tray command.
    #[must_use]
    pub fn try_recv(&self) -> Option<TrayEvent> {
        self.events.try_recv().ok()
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        // Best-effort graceful signal first, then a hard guarantee: `kill` plus
        // `wait` makes it impossible to leave an orphan host behind.
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"exit\n");
            let _ = stdin.flush();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn default_preferences_are_both_off() {
        assert_eq!(DesktopPrefs::default(), DesktopPrefs::OFF);
        const {
            assert!(!DesktopPrefs::OFF.tray_enabled);
            assert!(!DesktopPrefs::OFF.minimize_to_tray);
        }
    }

    #[test]
    fn canonical_preferences_round_trip() {
        let body = DesktopPrefs::OFF.to_json();
        assert_eq!(
            body.trim(),
            "{\"minimize_to_tray\":false,\"tray_enabled\":false}"
        );
        assert_eq!(parse_desktop_prefs(&body), DesktopPrefs::OFF);

        let on = DesktopPrefs {
            minimize_to_tray: true,
            tray_enabled: true,
        };
        assert_eq!(parse_desktop_prefs(&on.to_json()), on);
    }

    #[test]
    fn every_preference_combination_round_trips() {
        for minimize_to_tray in [false, true] {
            for tray_enabled in [false, true] {
                let prefs = DesktopPrefs {
                    minimize_to_tray,
                    tray_enabled,
                };
                assert_eq!(parse_desktop_prefs(&prefs.to_json()), prefs);
            }
        }
    }

    #[test]
    fn parser_tolerates_missing_unknown_and_untidy_input() {
        assert_eq!(parse_desktop_prefs(""), DesktopPrefs::OFF);
        assert_eq!(parse_desktop_prefs("{}"), DesktopPrefs::OFF);
        assert_eq!(parse_desktop_prefs("not json at all"), DesktopPrefs::OFF);
        assert_eq!(
            parse_desktop_prefs("{\n  \"tray_enabled\" : true ,\n  \"extra\": 3\n}"),
            DesktopPrefs {
                minimize_to_tray: false,
                tray_enabled: true,
            }
        );
        // `minimize_to_tray` must not be picked up by the `tray_enabled` lookup.
        assert_eq!(
            parse_desktop_prefs("{\"minimize_to_tray\":true,\"tray_enabled\":false}"),
            DesktopPrefs {
                minimize_to_tray: true,
                tray_enabled: false,
            }
        );
        // A non-boolean scalar falls back to the safe default.
        assert_eq!(
            parse_desktop_prefs("{\"tray_enabled\":\"yes\"}"),
            DesktopPrefs::OFF
        );
    }

    #[test]
    fn preference_paths_sit_beside_the_other_prefs() {
        if let Some(path) = desktop_prefs_path() {
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("desktop_prefs.json")
            );
            assert_eq!(
                path.parent().and_then(|dir| dir.file_name()),
                Some(std::ffi::OsStr::new("Aropass"))
            );
        }
        if let Some(path) = tray_icon_path() {
            assert_eq!(
                path.file_name().and_then(|name| name.to_str()),
                Some("aropass.ico")
            );
        }
    }

    #[test]
    fn protocol_parser_maps_every_command() {
        assert_eq!(parse_tray_event("show"), Some(TrayEvent::Show));
        assert_eq!(parse_tray_event("quick_lock"), Some(TrayEvent::QuickLock));
        assert_eq!(parse_tray_event("quit"), Some(TrayEvent::Quit));
        assert_eq!(parse_tray_event("  Show  \n"), Some(TrayEvent::Show));
        assert_eq!(parse_tray_event("QUICK_LOCK"), Some(TrayEvent::QuickLock));
        assert_eq!(parse_tray_event("quick-lock"), Some(TrayEvent::QuickLock));
        assert_eq!(parse_tray_event("event:show"), Some(TrayEvent::Show));
        assert_eq!(parse_tray_event(""), None);
        assert_eq!(parse_tray_event("Aropass"), None);
        assert_eq!(parse_tray_event("WARNING: something"), None);
    }

    #[test]
    fn script_uses_the_icon_and_exposes_the_menu_contract() {
        let script =
            notify_icon_script(Path::new(r"C:\AppData\Test\Roaming\Aropass\aropass.ico"));
        assert!(script.contains(r"C:\AppData\Test\Roaming\Aropass\aropass.ico"));
        assert!(!script.contains(ICON_PLACEHOLDER));
        assert!(script.contains("System.Windows.Forms.NotifyIcon"));
        assert!(script.contains("Show Aropass"));
        assert!(script.contains("Quick Lock"));
        assert!(script.contains("Quit"));
        assert!(script.contains("add_MouseDoubleClick"));
        assert!(script.contains("Emit 'show'"));
        assert!(script.contains("Emit 'quick_lock'"));
        assert!(script.contains("Emit 'quit'"));
        assert!(script.contains("[System.Windows.Forms.Application]::Run()"));
        assert!(script.contains("$icon.Text = 'Aropass'"));
    }

    #[test]
    fn script_escapes_apostrophes_in_the_icon_path() {
        let script = notify_icon_script(Path::new(r"C:\Vaults\O'Brien\aropass.ico"));
        assert!(script.contains(r"C:\Vaults\O''Brien\aropass.ico"));
    }

    #[test]
    fn every_script_line_is_a_complete_statement() {
        // The `-Command -` REPL executes line by line, so an unbalanced line
        // would hang the host waiting for the rest of the construct.
        for line in notify_icon_script(Path::new("C:\\tmp\\aropass.ico")).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            assert_eq!(
                trimmed.matches('{').count(),
                trimmed.matches('}').count(),
                "unbalanced braces on line: {trimmed}"
            );
            assert_eq!(
                trimmed.matches('(').count(),
                trimmed.matches(')').count(),
                "unbalanced parens on line: {trimmed}"
            );
        }
    }

    #[test]
    fn embedded_icon_is_a_real_windows_icon() {
        assert!(AROPASS_ICO_BYTES.len() > 100);
        // ICONDIR: reserved u16 = 0, type u16 = 1 (icon), count u16 >= 1.
        assert_eq!(&AROPASS_ICO_BYTES[0..4], &[0x00, 0x00, 0x01, 0x00]);
        let count = u16::from_le_bytes([AROPASS_ICO_BYTES[4], AROPASS_ICO_BYTES[5]]);
        assert!(count >= 1);
    }
}