//! CLI / stdio entrypoint for `aropass-native-host`.

use std::env;
use std::io;
use std::process::ExitCode;

use aropass_native_host::{NativeHostSession, chrome_host_manifest, firefox_host_manifest};

/// Chrome/Edge append launcher metadata that is not an Aropass CLI command:
/// the calling extension origin (`chrome-extension://<id>/`), an optional
/// `--parent-window=<hwnd>` (or the HWND as a separate token), and on some
/// builds a bare numeric window handle.
fn is_browser_launcher_argument(arg: &str) -> bool {
    arg.starts_with("--parent-window")
        || arg.starts_with("chrome-extension://")
        || arg.starts_with("moz-extension://")
        || (!arg.is_empty() && arg.chars().all(|c| c.is_ascii_digit()))
}

fn print_help() {
    eprintln!(
        "aropass-native-host\n\n\
         Usage:\n  \
           aropass-native-host                              Run Native Messaging stdio loop\n  \
           aropass-native-host --print-manifest-chrome ID   Print Chrome/Edge host manifest JSON\n  \
           aropass-native-host --print-manifest-firefox ID  Print Firefox host manifest JSON"
    );
}

fn main() -> ExitCode {
    // Chrome/Edge on Windows append the caller origin and `--parent-window`
    // when launching native messaging hosts. Treat both as launcher metadata,
    // not CLI commands, so the stdio loop still starts.
    let args: Vec<String> = env::args()
        .skip(1)
        .filter(|arg| !is_browser_launcher_argument(arg))
        .collect();
    let binary_path = env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "aropass-native-host".to_owned());

    match args.as_slice() {
        [] => {}
        [flag, id] if flag == "--print-manifest-chrome" => {
            match chrome_host_manifest(&binary_path, id) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("manifest error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        [flag, id] if flag == "--print-manifest-firefox" => {
            match firefox_host_manifest(&binary_path, id) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("manifest error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => {
            print_help();
            return ExitCode::FAILURE;
        }
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    let mut session = NativeHostSession::new();
    match session.serve_stdio(&mut reader, &mut writer) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("native messaging error: {err}");
            ExitCode::FAILURE
        }
    }
}
