//! End-to-end tests for `molt plan` and `molt convert`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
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

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, data).unwrap();
    path.to_str().unwrap().to_owned()
}

fn sample() -> Vec<u8> {
    PeBuilder::new()
        .import("MSVCP140.dll", &[Sym::Name("x")])
        .version_string("ProductName", "Sample Tool")
        .icon()
        .build()
}

#[test]
fn plan_reports_analysis_and_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write(dir.path(), "sample.exe", &sample());
    let out = molt(&["plan", "--json", &exe]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["command"], "plan");
    assert_eq!(v["result"]["analysis"]["detections"][0]["family"], "native");
    let c = &v["result"]["plan"]["candidates"][0];
    assert_eq!(c["strategy"], "wine");
    assert_eq!(c["requires"][0]["available"], false);
    assert_eq!(v["result"]["plan"]["app"]["id"], "sample-tool");
}

#[test]
fn blocked_input_exits_with_3() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write(
        dir.path(),
        "drv.sys",
        &PeBuilder::new().subsystem(1).build(),
    );
    let out = molt(&["plan", &exe]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stdout).contains("BLOCKED"));
    let out = molt(&[
        "convert",
        &exe,
        "-o",
        dir.path().join("out").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("kernel-driver"));
    assert!(!dir.path().join("out").exists());
}

#[test]
fn convert_writes_a_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write(dir.path(), "sample.exe", &sample());
    let out_dir = dir.path().join("out");
    let out = molt(&["convert", "--json", &exe, "-o", out_dir.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let root = out_dir.join("sample-tool");
    assert_eq!(v["result"]["bundle"]["root"], root.to_str().unwrap());
    assert!(root.join("bin/sample-tool").is_file());
    assert!(root.join("payload/sample.exe").is_file());
    assert!(root.join("share/icons/sample-tool.ico").is_file());
    assert!(root.join("molt.json").is_file());
    // No staging directories are left behind.
    let leftovers: Vec<_> = fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty());
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("molt.json")).unwrap()).unwrap();
    assert_eq!(manifest["launch"]["runner"]["verbs"][0], "vcrun2022");
}

#[test]
fn convert_refuses_to_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write(dir.path(), "sample.exe", &sample());
    let out_dir = dir.path().join("out");
    let o = out_dir.to_str().unwrap();
    assert!(molt(&["convert", &exe, "-o", o]).status.success());

    let out = molt(&["convert", &exe, "-o", o]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--overwrite"));
    assert!(
        molt(&["convert", &exe, "-o", o, "--overwrite"])
            .status
            .success()
    );

    // A directory that is not a bundle is never replaced.
    let victim = out_dir.join("sample-tool");
    fs::remove_dir_all(&victim).unwrap();
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("precious.txt"), b"keep").unwrap();
    let out = molt(&["convert", &exe, "-o", o, "--overwrite"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(victim.join("precious.txt").is_file());
}

#[test]
fn unknown_strategy_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let exe = write(dir.path(), "sample.exe", &sample());
    let out = molt(&[
        "convert",
        &exe,
        "--strategy",
        "nope",
        "-o",
        dir.path().join("o").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not apply"));
}
