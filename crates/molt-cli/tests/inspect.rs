//! End-to-end tests for `molt inspect`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::process::{Command, Output};

use molt_testkit::{Clr, PeBuilder, Sym};
use serde_json::Value;

fn molt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_molt"))
        .args(args)
        .output()
        .unwrap()
}

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn json_report_has_envelope_and_facts() {
    let dir = tempfile::tempdir().unwrap();
    let exe = PeBuilder::new()
        .pe32()
        .import("mscoree.dll", &[Sym::Name("_CorExeMain")])
        .clr(Clr {
            version: "v4.0.30319",
            flags: 1,
            strings: vec!["System.Windows.Forms"],
        })
        .version_string("ProductName", "Sample")
        .build();
    let path = write(dir.path(), "sample.exe", &exe);

    let out = molt(&["inspect", "--json", &path]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], 1);
    assert_eq!(v["command"], "inspect");
    assert_eq!(v["input"]["size"], exe.len());
    assert_eq!(v["input"]["sha256"].as_str().unwrap().len(), 64);
    let r = &v["result"];
    assert_eq!(r["machine"], "i386");
    assert_eq!(r["format"], "pe32");
    assert_eq!(r["subsystem"], "windows-gui");
    assert_eq!(r["clr"]["metadata_version"], "v4.0.30319");
    assert_eq!(r["version"]["strings"]["ProductName"], "Sample");
    assert_eq!(r["imports"][0]["dll"], "mscoree.dll");
    assert_eq!(r["imports"][0]["symbols"][0]["name"], "_CorExeMain");
}

#[test]
fn text_report_is_readable() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "a.exe", &PeBuilder::new().build());
    let out = molt(&["inspect", &path]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("PE32+ x86-64 gui"), "{text}");
    assert!(text.contains(".rdata"));
}

#[test]
fn rejects_non_pe_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "notes.txt", b"hello");
    let out = molt(&["inspect", &path]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a valid PE image"));
}

#[test]
fn rejects_missing_file_and_directories() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.exe");
    let out = molt(&["inspect", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let out = molt(&["inspect", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
}
