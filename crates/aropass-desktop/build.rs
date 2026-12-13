use std::{
    env, fs,
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

fn find_on_path(file_name: &OsStr) -> Option<PathBuf> {
    let search_path = env::var_os("PATH")?;
    env::split_paths(&search_path)
        .map(|directory| directory.join(file_name))
        .find(|candidate| candidate.is_file())
}

fn find_windows_sdk_rc() -> Option<PathBuf> {
    let program_files = env::var_os("ProgramFiles(x86)")?;
    let bin_directory = PathBuf::from(program_files)
        .join("Windows Kits")
        .join("10")
        .join("bin");
    let mut versions = fs::read_dir(bin_directory)
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect::<Vec<_>>();
    versions.sort();
    versions
        .into_iter()
        .rev()
        .map(|version| version.join("x64").join("rc.exe"))
        .find(|candidate| candidate.is_file())
}

fn find_rc() -> Option<PathBuf> {
    find_on_path(OsStr::new("rc.exe")).or_else(find_windows_sdk_rc)
}

fn main() {
    println!("cargo:rerun-if-changed=aropass.rc");
    println!("cargo:rerun-if-changed=assets/aropass.ico");

    if !matches!(env::var("CARGO_CFG_TARGET_OS"), Ok(target) if target == "windows") {
        return;
    }
    if !Path::new("assets/aropass.ico").is_file() {
        return;
    }

    let Some(rc_exe) = find_rc() else {
        println!("cargo:warning=rc.exe was not found; the application icon was not embedded");
        return;
    };
    let Some(out_directory) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        println!("cargo:warning=OUT_DIR is unavailable; the application icon was not embedded");
        return;
    };
    let resource = out_directory.join("aropass.res");
    let result = Command::new(rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&resource)
        .arg("aropass.rc")
        .status();

    match result {
        Ok(status) if status.success() => {
            println!(
                "cargo:rustc-link-arg-bin=aropass-desktop={}",
                resource.display()
            );
        }
        Ok(status) => {
            println!("cargo:warning=Resource compilation failed with status {status}");
        }
        Err(error) => {
            println!("cargo:warning=Resource compilation could not start: {error}");
        }
    }
}
