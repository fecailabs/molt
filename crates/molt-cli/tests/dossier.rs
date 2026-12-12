//! End-to-end tests for `molt dossier` and `molt bundle`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use molt_testkit::{PeBuilder, Sym};
use serde_json::Value;

fn molt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_molt"))
        .args(args)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap()
}

fn w(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
}

fn dialog() -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&0x80C8_0000_u32.to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    d.extend_from_slice(&1_u16.to_le_bytes());
    for v in [0_u16, 0, 180, 60] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(&[0, 0, 0, 0]);
    w(&mut d, "Preferences");
    while d.len() % 4 != 0 {
        d.push(0);
    }
    d.extend_from_slice(&0x5001_0003_u32.to_le_bytes());
    d.extend_from_slice(&0_u32.to_le_bytes());
    for v in [7_u16, 7, 120, 10, 1001] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.extend_from_slice(&[0xff, 0xff, 0x80, 0x00]);
    w(&mut d, "Start with &Windows");
    d.extend_from_slice(&[0, 0]);
    d
}

fn menu() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0];
    m.extend_from_slice(&(0x10_u16 | 0x80).to_le_bytes());
    w(&mut m, "&File");
    m.extend_from_slice(&0x80_u16.to_le_bytes());
    m.extend_from_slice(&40001_u16.to_le_bytes());
    w(&mut m, "E&xport...\tCtrl+E");
    m
}

fn native_program() -> Vec<u8> {
    PeBuilder::new()
        .version_string("ProductName", "Note Pad Pro")
        .import("KERNEL32.dll", &[Sym::Name("CreateFileW"), Sym::Name("ReadFile")])
        .import("USER32.dll", &[Sym::Name("MessageBoxW"), Sym::Name("CreateWindowExW")])
        .import("ADVAPI32.dll", &[Sym::Name("RegQueryValueExW")])
        .resource(5, 101, &dialog())
        .resource(4, 1, &menu())
        .section_bytes(b"https://api.notepadpro.example/v2/sync\0Software\\NotePadPro\\Settings\0Text files (*.txt;*.md)\0")
        .icon()
        .build()
}

#[test]
fn dossier_for_a_native_program() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("notepadpro.exe");
    fs::write(&exe, native_program()).unwrap();
    let ws = dir.path().join("ws");
    let out = molt(&[
        "dossier",
        "--json",
        exe.to_str().unwrap(),
        "-o",
        ws.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let d = &v["result"]["dossier"];
    assert_eq!(d["app"]["id"], "note-pad-pro");
    assert_eq!(d["recovery"]["kind"], "native");
    assert_eq!(d["ui_counts"]["dialogs"], 1);
    assert_eq!(d["ui_counts"]["menus"], 1);
    assert_eq!(d["api_areas"]["registry"], 1);
    assert!(
        d["strings"]["urls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u == "https://api.notepadpro.example/v2/sync")
    );
    assert!(d["stacks"][0]["stack"].as_str().unwrap().contains("Qt 6"));

    for f in [
        "DOSSIER.md",
        "LEDGER.md",
        "dossier.json",
        "api.json",
        "ui.json",
        "original/notepadpro.exe",
        "resources/icon.ico",
    ] {
        assert!(ws.join(f).is_file(), "{f} missing");
    }
    let ledger = fs::read_to_string(ws.join("LEDGER.md")).unwrap();
    assert!(ledger.contains("File › Export... (Ctrl+E)"), "{ledger}");
    assert!(ledger.contains("Dialog “Preferences”"));
    assert!(ledger.contains("checkbox Start with Windows"));
    assert!(ledger.contains("Software\\NotePadPro\\Settings"));
    assert!(ledger.contains("`*.md`"));
    let api: Value = serde_json::from_slice(&fs::read(ws.join("api.json")).unwrap()).unwrap();
    let reg = api
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["function"] == "RegQueryValueExW")
        .unwrap();
    assert!(reg["linux"].as_str().unwrap().contains("config file"));
    let summary = fs::read_to_string(ws.join("DOSSIER.md")).unwrap();
    assert!(summary.contains("rea:open_binary"));

    // A second run needs --overwrite; a non-dossier directory is protected.
    assert_eq!(
        molt(&["dossier", exe.to_str().unwrap(), "-o", ws.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    assert!(
        molt(&[
            "dossier",
            exe.to_str().unwrap(),
            "-o",
            ws.to_str().unwrap(),
            "--overwrite"
        ])
        .status
        .success()
    );
    let other = dir.path().join("precious");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("keep.txt"), "x").unwrap();
    let out = molt(&[
        "dossier",
        exe.to_str().unwrap(),
        "-o",
        other.to_str().unwrap(),
        "--overwrite",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(other.join("keep.txt").is_file());
}

fn script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn bundle_a_native_build_and_package_it() {
    let dir = tempfile::tempdir().unwrap();
    let build = dir.path().join("build");
    fs::create_dir_all(build.join("bin")).unwrap();
    script(
        &build.join("bin/notepad"),
        "#!/bin/sh\necho native notepad \"$@\"\n",
    );
    fs::write(build.join("README"), "docs").unwrap();
    let out_dir = dir.path().join("out");
    let r = molt(&[
        "bundle",
        build.to_str().unwrap(),
        "--exec",
        "bin/notepad",
        "--name",
        "Note Pad Pro",
        "--version",
        "1.0",
        "--console",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let bundle = out_dir.join("note-pad-pro");
    let run = Command::new(bundle.join("bin/note-pad-pro"))
        .arg("hi")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "native notepad hi"
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(bundle.join("molt.json")).unwrap()).unwrap();
    assert_eq!(manifest["launch"]["runner"]["kind"], "native");
    assert!(
        molt(&["package", bundle.to_str().unwrap(), "--format", "tar"])
            .status
            .success()
    );
    assert!(out_dir.join("note-pad-pro-1.0-linux.tar.gz").is_file());
}

#[test]
fn bundle_refuses_windows_executables_and_escapes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.exe"), PeBuilder::new().build()).unwrap();
    let r = molt(&[
        "bundle",
        dir.path().to_str().unwrap(),
        "--exec",
        "app.exe",
        "--name",
        "X",
        "-o",
        dir.path().join("o").to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r.stderr).contains("Windows executable"));
    let r = molt(&[
        "bundle",
        dir.path().to_str().unwrap(),
        "--exec",
        "../etc/passwd",
        "--name",
        "X",
    ]);
    assert_eq!(r.status.code(), Some(1));
}
