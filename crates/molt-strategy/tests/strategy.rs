//! Planning and payload tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::{
    AppMeta, Environment, Phase, Runner, Strategy, Subject, Tier, Wine, plan, slug,
};
use molt_testkit::{PeBuilder, Sym};

fn with_subject<T>(
    data: &[u8],
    path: &Path,
    env: &Environment,
    app_dir: Option<&Path>,
    f: impl FnOnce(&Subject<'_>) -> T,
) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    let subject = Subject {
        path,
        image: &image,
        analysis: &analysis,
        env,
        app_dir,
    };
    f(&subject)
}

#[test]
fn plain_program_falls_back_to_wine() {
    let data = PeBuilder::new()
        .import("MSVCP140.dll", &[Sym::Name("x")])
        .build();
    let env = Environment::with_tools(&["wine", "winetricks"]);
    let p = with_subject(&data, Path::new("tool.exe"), &env, None, plan);
    let chosen = p.chosen().unwrap();
    assert_eq!(chosen.strategy, "wine");
    assert_eq!(chosen.tier, Tier::Compatibility);
    assert!(chosen.can_convert());
    assert_eq!(chosen.requires[0].tool, "wine");
    assert_eq!(chosen.requires[0].phase, Phase::Run);
    assert!(chosen.requires[0].available);
    assert_eq!(chosen.requires[1].tool, "winetricks");
    assert!(chosen.requires[1].purpose.contains("vcrun2022"));
    assert_eq!(p.app.id, "tool");
}

#[test]
fn missing_runtime_tool_is_reported_not_fatal() {
    let data = PeBuilder::new().build();
    let env = Environment::default();
    let p = with_subject(&data, Path::new("a.exe"), &env, None, plan);
    let chosen = p.chosen().unwrap();
    assert!(!chosen.requires[0].available);
    assert!(chosen.can_convert());
}

#[test]
fn blocked_program_has_no_candidates() {
    let data = PeBuilder::new().subsystem(1).build();
    let env = Environment::with_tools(&["wine"]);
    let p = with_subject(&data, Path::new("drv.sys"), &env, None, plan);
    assert_eq!(p.candidates, vec![]);
}

#[test]
fn games_use_proton_when_available() {
    let data = PeBuilder::new()
        .import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
        .import("d3dx9_43.dll", &[Sym::Name("D3DXCreateTexture")])
        .build();

    let env = Environment::with_tools(&["umu-run", "wine"]);
    let config = with_subject(&data, Path::new("g.exe"), &env, None, Wine::config);
    assert!(config.proton);
    assert!(config.dxvk);
    assert_eq!(config.verbs, vec!["d3dx9"]);

    let env = Environment::with_tools(&["wine"]);
    let config = with_subject(&data, Path::new("g.exe"), &env, None, Wine::config);
    assert!(!config.proton);
    assert_eq!(config.verbs, vec!["d3dx9", "dxvk"]);
}

#[test]
fn app_meta_from_version_resource() {
    let data = PeBuilder::new()
        .version_string("ProductName", "Acme Editor Pro")
        .version_string("CompanyName", "Acme, Inc.")
        .version_string("FileDescription", "Edits text")
        .version_string("ProductVersion", "3.1")
        .build();
    let image = Image::parse(&data).unwrap();
    let meta = AppMeta::from_image(Path::new("/x/ACMEPRO.EXE"), &image);
    assert_eq!(meta.id, "acme-editor-pro");
    assert_eq!(meta.name, "Acme Editor Pro");
    assert_eq!(meta.version.as_deref(), Some("3.1"));
    assert_eq!(meta.publisher.as_deref(), Some("Acme, Inc."));
    assert_eq!(meta.comment.as_deref(), Some("Edits text"));
    assert!(meta.gui);
}

#[test]
fn slugs() {
    assert_eq!(slug("Foo  Bar!!").as_deref(), Some("foo-bar"));
    assert_eq!(slug("--").as_deref(), None);
    assert_eq!(slug("Ünïcode App").as_deref(), Some("n-code-app"));
    assert!(slug(&"x".repeat(100)).unwrap().len() <= 48);
}

#[test]
fn copies_only_the_exe_when_it_stands_alone() {
    let src = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let data = PeBuilder::new().build();
    let exe = src.path().join("solo.exe");
    fs::write(&exe, &data).unwrap();
    fs::write(src.path().join("unrelated.txt"), b"x").unwrap();

    let env = Environment::default();
    let (launch, info) = with_subject(&data, &exe, &env, None, |s| {
        Wine.prepare(s, &out.path().join("payload")).unwrap()
    });
    assert!(!info.whole_directory);
    assert_eq!(info.files, 1);
    assert!(out.path().join("payload/solo.exe").is_file());
    assert!(!out.path().join("payload/unrelated.txt").exists());
    assert_eq!(launch.program, "solo.exe");
    assert_eq!(launch.workdir, "");
    assert!(matches!(launch.runner, Runner::Wine(_)));
}

#[test]
fn copies_the_directory_when_the_exe_needs_it() {
    let src = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let data = PeBuilder::new()
        .import("Qt5Core.dll", &[Sym::Name("qVersion")])
        .build();
    let exe = src.path().join("app.exe");
    fs::write(&exe, &data).unwrap();
    fs::write(src.path().join("Qt5Core.dll"), b"MZ").unwrap();
    fs::create_dir(src.path().join("platforms")).unwrap();
    fs::write(src.path().join("platforms/qwindows.dll"), b"MZ").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src.path().join("escape")).unwrap();

    let env = Environment::default();
    let payload = out.path().join("payload");
    let (_, info) = with_subject(&data, &exe, &env, None, |s| {
        Wine.prepare(s, &payload).unwrap()
    });
    assert!(info.whole_directory);
    assert!(info.reason.contains("qt5core.dll"));
    assert_eq!(info.files, 3);
    assert_eq!(info.skipped_links, vec!["escape"]);
    assert!(payload.join("platforms/qwindows.dll").is_file());
    assert!(!payload.join("escape").exists());
}

#[test]
fn explicit_app_dir_keeps_subdirectory_layout() {
    let src = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let data = PeBuilder::new().build();
    fs::create_dir_all(src.path().join("bin/x64")).unwrap();
    let exe = src.path().join("bin/x64/game.exe");
    fs::write(&exe, &data).unwrap();
    fs::write(src.path().join("data.pak"), b"x").unwrap();

    let env = Environment::default();
    let payload = out.path().join("payload");
    let (launch, info) = with_subject(&data, &exe, &env, Some(src.path()), |s| {
        Wine.prepare(s, &payload).unwrap()
    });
    assert_eq!(info.exe, "bin/x64/game.exe");
    assert_eq!(launch.workdir, "bin/x64");
    assert_eq!(launch.program, "game.exe");
    assert!(payload.join("data.pak").is_file());
}
