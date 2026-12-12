//! Java strategy tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::zip::Archive;
use molt_strategy::{Environment, Java, Plan, Runner, Strategy, Subject, Tier, plan};
use molt_testkit::{PeBuilder, zip};

fn subject<T>(data: &[u8], path: &Path, f: impl FnOnce(&Subject<'_>) -> T) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    let env = Environment::with_tools(&["java", "wine"]);
    f(&Subject {
        path,
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir: None,
    })
}

/// A class file header for Java 17 (major 61).
const CLASS17: &[u8] = &[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 0];

fn jar(extra: &[(&str, &[u8], bool, u32)]) -> Vec<u8> {
    let mut entries: Vec<(&str, &[u8], bool, u32)> = vec![
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\r\nMain-Class: com.acme.Main\r\n\r\n",
            true,
            0,
        ),
        ("com/acme/Main.class", CLASS17, true, 0),
    ];
    entries.extend_from_slice(extra);
    zip(&entries)
}

fn launch4j(jar: &[u8]) -> Vec<u8> {
    PeBuilder::new()
        .section_bytes(b"launch4j\0")
        .overlay(jar)
        .build()
}

fn plan_at(data: &[u8], path: &Path) -> Plan {
    subject(data, path, plan)
}

#[test]
fn embedded_jar_runs_on_the_jvm() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Acme.exe");
    let data = launch4j(&jar(&[]));
    fs::write(&exe, &data).unwrap();

    let p = plan_at(&data, &exe);
    let c = p.chosen().unwrap();
    assert_eq!((c.strategy, c.tier), ("java", Tier::Runtime));
    assert_eq!(c.requires[0].tool, "java");
    assert!(c.requires[0].purpose.contains("Java 17"));
    assert!(c.notes.iter().any(|n| n.contains("com.acme.Main")));

    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, |s| Java.prepare(s, out.path()).unwrap());
    assert_eq!(launch.runner, Runner::Java);
    assert_eq!(launch.program, "Acme.jar");
    assert!(info.reason.contains("embedded JAR"));
    let written = fs::read(out.path().join("Acme.jar")).unwrap();
    let archive = Archive::open(&written).unwrap();
    assert!(archive.find("com/acme/Main.class").is_some());
}

#[test]
fn external_jar_in_lib_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Tool.exe");
    let data = PeBuilder::new().section_bytes(b"launch4j\0").build();
    fs::write(&exe, &data).unwrap();
    fs::create_dir(dir.path().join("lib")).unwrap();
    fs::write(dir.path().join("lib/tool.jar"), jar(&[])).unwrap();
    fs::write(
        dir.path().join("lib/helper.jar"),
        zip(&[("x.txt", b"x", false, 0)]),
    )
    .unwrap();

    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "java");

    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, |s| Java.prepare(s, out.path()).unwrap());
    assert!(info.whole_directory);
    assert_eq!(launch.workdir, "lib");
    assert_eq!(launch.program, "tool.jar");
    assert!(out.path().join("lib/helper.jar").is_file());
}

#[test]
fn launcher_without_jar_is_declined() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Tool.exe");
    let data = PeBuilder::new().section_bytes(b"launch4j\0").build();
    fs::write(&exe, &data).unwrap();
    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("--app-dir"));
}

#[test]
fn windows_only_jni_is_declined_but_portable_jni_is_fine() {
    let data = launch4j(&jar(&[("natives/lwjgl.dll", b"MZ", false, 0)]));
    let p = plan_at(&data, Path::new("g.exe"));
    assert!(p.rejected[0].reason.contains("lwjgl.dll"));

    let data = launch4j(&jar(&[
        ("natives/lwjgl.dll", b"MZ", false, 0),
        ("natives/liblwjgl.so", b"\x7fELF", false, 0),
    ]));
    let p = plan_at(&data, Path::new("g.exe"));
    assert_eq!(p.chosen().unwrap().strategy, "java");
}
