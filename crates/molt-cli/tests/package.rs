//! End-to-end tests for `molt package`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use molt_testkit::PeBuilder;
use serde_json::Value;

fn molt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_molt"))
        .args(args)
        .env("PATH", "/nonexistent")
        .output()
        .unwrap()
}

/// Converts a sample program and returns the bundle path.
fn bundle(dir: &Path) -> PathBuf {
    let exe = dir.join("viewer.exe");
    fs::write(
        &exe,
        PeBuilder::new()
            .version_string("ProductName", "Image Viewer")
            .version_string("ProductVersion", "2.1")
            .icon()
            .build(),
    )
    .unwrap();
    let out = dir.join("out");
    let r = molt(&[
        "convert",
        exe.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    out.join("image-viewer")
}

fn package(bundle: &Path, format: &str) -> Value {
    let r = molt(&[
        "package",
        "--json",
        bundle.to_str().unwrap(),
        "--format",
        format,
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    serde_json::from_slice(&r.stdout).unwrap()
}

#[test]
fn tarball() {
    let dir = tempfile::tempdir().unwrap();
    let b = bundle(dir.path());
    let v = package(&b, "tar");
    assert_eq!(v["command"], "package");
    assert_eq!(v["result"]["format"], "tar");
    let file = PathBuf::from(v["result"]["file"].as_str().unwrap());
    assert!(file.ends_with("image-viewer-2.1-linux.tar.gz"));
    let list = Command::new("tar").arg("tzf").arg(&file).output();
    if let Ok(list) = list {
        let names = String::from_utf8_lossy(&list.stdout);
        assert!(names.contains("image-viewer/bin/image-viewer"));
        assert!(names.contains("image-viewer/molt.json"));
    }
}

#[test]
fn appimage_without_the_tool_leaves_an_appdir() {
    let dir = tempfile::tempdir().unwrap();
    let b = bundle(dir.path());
    let v = package(&b, "appimage");
    let app_dir = PathBuf::from(v["result"]["app_dir"].as_str().unwrap());
    assert!(v["result"]["image"].is_null());
    assert!(
        v["result"]["command"]
            .as_str()
            .unwrap()
            .contains("appimagetool")
    );
    assert!(app_dir.join("AppRun").is_file());
    assert!(app_dir.join("image-viewer.desktop").is_file());
    assert!(app_dir.join("image-viewer.png").is_file());
    assert!(
        app_dir
            .join("usr/lib/image-viewer/bin/image-viewer")
            .is_file()
    );
    let desktop = fs::read_to_string(app_dir.join("image-viewer.desktop")).unwrap();
    assert!(desktop.contains("Exec=image-viewer"));
}

#[test]
fn flatpak_manifest_uses_the_wine_base_app() {
    let dir = tempfile::tempdir().unwrap();
    let b = bundle(dir.path());
    let v = package(&b, "flatpak");
    let manifest = PathBuf::from(v["result"]["manifest"].as_str().unwrap());
    let m: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(m["id"], "local.molt.image_viewer");
    assert_eq!(m["base"], "org.winehq.Wine");
    assert_eq!(m["command"], "image-viewer");
    let cmds: Vec<&str> = m["modules"][0]["build-commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert!(
        cmds.iter()
            .any(|c| c.contains("/app/share/applications/local.molt.image_viewer.desktop"))
    );
    assert!(
        manifest
            .parent()
            .unwrap()
            .join("bundle/molt.json")
            .is_file()
    );
}

#[test]
fn rejects_non_bundles() {
    let dir = tempfile::tempdir().unwrap();
    let r = molt(&["package", dir.path().to_str().unwrap(), "--format", "tar"]);
    assert_eq!(r.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r.stderr).contains("not a molt bundle"));
}
