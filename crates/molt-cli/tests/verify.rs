//! End-to-end tests for `molt verify`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use molt_pack::{BundleSpec, Source, payload_dir, write};
use molt_strategy::{AppMeta, Launch, PayloadInfo, Runner};
use serde_json::Value;

/// Writes a bundle whose program is a shell script.
fn bundle(root: &Path, gui: bool, script: Option<&str>) {
    let app = AppMeta {
        id: "probe".into(),
        name: "Probe".into(),
        version: None,
        comment: None,
        publisher: None,
        gui,
    };
    let launch = Launch {
        runner: Runner::Native,
        workdir: String::new(),
        program: "run.sh".into(),
        args: Vec::new(),
        env: BTreeMap::new(),
    };
    let payload = PayloadInfo {
        whole_directory: false,
        reason: "test".into(),
        exe: "run.sh".into(),
        files: 1,
        skipped_links: Vec::new(),
        nested: None,
        icon: None,
    };
    let spec = BundleSpec {
        app: &app,
        source: Source {
            file: "probe.exe".into(),
            sha256: "00".repeat(32),
            size: 1,
        },
        strategy: "test",
        classification: "native/win32".into(),
        launch: &launch,
        payload: &payload,
        icon: None,
    };
    write(root, &spec).unwrap();
    if let Some(body) = script {
        let dir = payload_dir(root);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.sh");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn verify(root: &Path, timeout: &str, extra: &[&str]) -> (Output, Value) {
    let mut args = vec![
        "verify",
        "--json",
        "--timeout",
        timeout,
        root.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    // A display is set so the smoke test never waits for Xvfb to start;
    // the probe scripts do not open windows.
    let out = Command::new(env!("CARGO_BIN_EXE_molt"))
        .args(&args)
        .env("DISPLAY", ":molt-test")
        .output()
        .unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out, v)
}

fn status(v: &Value, name: &str) -> String {
    v["result"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == name)
        .map(|c| c["status"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join(",")
}

fn detail(v: &Value, name: &str) -> String {
    v["result"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .and_then(|c| c["detail"].as_str())
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn clean_exit_passes_and_arguments_reach_the_program() {
    let dir = tempfile::tempdir().unwrap();
    bundle(
        dir.path(),
        false,
        Some("[ \"$1\" = \"--version\" ] && echo probe 1.0"),
    );
    let (out, v) = verify(dir.path(), "20", &["--", "--version"]);
    assert!(out.status.success(), "{v}");
    assert_eq!(v["result"]["passed"], true);
    assert_eq!(status(&v, "smoke-test"), "pass");
}

#[test]
fn long_running_gui_passes() {
    let dir = tempfile::tempdir().unwrap();
    bundle(dir.path(), true, Some("sleep 30"));
    let (out, v) = verify(dir.path(), "2", &[]);
    assert!(out.status.success(), "{v}");
    assert!(detail(&v, "smoke-test").contains("still running"));
}

#[test]
fn crashing_gui_fails_with_exit_4() {
    let dir = tempfile::tempdir().unwrap();
    bundle(
        dir.path(),
        true,
        Some("echo 'cannot open display' >&2; exit 2"),
    );
    let (out, v) = verify(dir.path(), "20", &[]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(status(&v, "smoke-test"), "fail");
    assert!(detail(&v, "smoke-test").contains("cannot open display"));
}

#[test]
fn missing_payload_fails_statically() {
    let dir = tempfile::tempdir().unwrap();
    bundle(dir.path(), true, None);
    let (out, v) = verify(dir.path(), "20", &[]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(status(&v, "payload"), "fail");
    assert_eq!(status(&v, "smoke-test"), "skip");
}
