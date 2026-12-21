//! Embeds the application icon into the Windows executable.
//!
//! The icon is optional: if no Windows SDK resource compiler is available the
//! build still succeeds, and the window/taskbar icon is still supplied at
//! runtime from the embedded PNG.
//!
//! Copyright (C) 2026 Fulcrum007
//! SPDX-License-Identifier: Apache-2.0

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Some(rc) = env::var_os("RC") {
        let path = PathBuf::from(rc);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };
    let roots = [
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"),
        PathBuf::from(r"C:\Program Files\Windows Kits\10\bin"),
    ];
    let mut candidates = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let candidate = entry.path().join(arch).join("rc.exe");
            if candidate.is_file() {
                candidates.push(candidate);
            }
        }
    }
    // Directory names are SDK versions; lexicographic order picks the newest
    // for the current 10.0.x scheme.
    candidates.sort();
    candidates.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon.png");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!(
            "cargo:warning=rc.exe was not found; the executable icon resource was not embedded"
        );
        return;
    };

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"));
    let icon_path = manifest_dir.join("assets").join("icon.ico");
    if !icon_path.is_file() {
        println!("cargo:warning=assets/icon.ico was not found; skipping the executable icon");
        return;
    }

    let rc_path = out_dir.join("oxide_archive.rc");
    let res_path = out_dir.join("oxide_archive.res");
    let icon_for_rc = icon_path.to_string_lossy().replace('\\', "/");
    if let Err(e) = fs::write(&rc_path, format!("1 ICON \"{}\"\n", icon_for_rc)) {
        println!("cargo:warning=failed to write the icon resource script: {e}");
        return;
    }

    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();
    match status {
        Ok(status) if status.success() => {
            println!(
                "cargo:rustc-link-arg-bin=oxide-archive={}",
                res_path.display()
            );
        }
        Ok(status) => {
            println!(
                "cargo:warning=rc.exe exited with {status}; the executable icon resource was not embedded"
            );
        }
        Err(e) => {
            println!(
                "cargo:warning=failed to run rc.exe ({e}); the executable icon resource was not embedded"
            );
        }
    }
}
