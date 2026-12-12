//! Game engine and web runtime strategy tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::zip::Archive;
use molt_strategy::{Engine, Environment, Plan, Runner, Strategy, Subject, Web, plan};
use molt_testkit::{PeBuilder, Sym, zip};

fn subject<T>(data: &[u8], path: &Path, f: impl FnOnce(&Subject<'_>) -> T) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    let env = Environment::with_tools(&["godot", "love", "electron", "nw", "wine"]);
    f(&Subject {
        path,
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir: None,
    })
}

fn plan_at(data: &[u8], path: &Path) -> Plan {
    subject(data, path, plan)
}

fn pck(major: u32, minor: u32, patch: u32) -> Vec<u8> {
    let mut p = b"GDPC".to_vec();
    for v in [2, major, minor, patch] {
        p.extend_from_slice(&v.to_le_bytes());
    }
    p.extend_from_slice(b"...files...");
    p
}

fn embedded_godot() -> (Vec<u8>, Vec<u8>) {
    let pack = pck(4, 2, 1);
    let mut overlay = pack.clone();
    overlay.extend_from_slice(&(pack.len() as u64).to_le_bytes());
    overlay.extend_from_slice(b"GDPC");
    (PeBuilder::new().overlay(&overlay).build(), pack)
}

#[test]
fn embedded_godot_pack_is_extracted() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    let (data, pack) = embedded_godot();
    fs::write(&exe, &data).unwrap();
    let p = plan_at(&data, &exe);
    let c = p.chosen().unwrap();
    assert_eq!(c.strategy, "engine");
    assert!(c.summary.contains("Godot 4.2.1"));

    let out = tempfile::tempdir().unwrap();
    let (launch, _) = subject(&data, &exe, |s| Engine.prepare(s, out.path()).unwrap());
    assert_eq!(
        launch.runner,
        Runner::Engine {
            binary: "godot".into(),
            pre_args: vec!["--main-pack".into()]
        }
    );
    assert_eq!(launch.program, "game.pck");
    assert_eq!(fs::read(out.path().join("game.pck")).unwrap(), pack);
}

#[test]
fn godot_pack_next_to_the_exe() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Adventure.exe");
    let data = PeBuilder::new().section_bytes(b"Godot Engine\0").build();
    fs::write(&exe, &data).unwrap();
    fs::write(dir.path().join("Adventure.pck"), pck(3, 5, 3)).unwrap();
    let p = plan_at(&data, &exe);
    assert!(p.chosen().unwrap().summary.contains("Godot 3.5.3"));

    fs::write(dir.path().join("libgodotsteam.dll"), b"MZ").unwrap();
    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("libgodotsteam.dll"));
}

fn love_exe(game: &[u8]) -> Vec<u8> {
    PeBuilder::new()
        .import("love.dll", &[Sym::Name("luaopen_love")])
        .overlay(game)
        .build()
}

#[test]
fn fused_love_game_is_extracted() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    let data = love_exe(&zip(&[("main.lua", b"function love.draw() end", true, 0)]));
    fs::write(&exe, &data).unwrap();
    fs::write(dir.path().join("SDL2.dll"), b"MZ").unwrap();
    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "engine");

    let out = tempfile::tempdir().unwrap();
    let (launch, _) = subject(&data, &exe, |s| Engine.prepare(s, out.path()).unwrap());
    assert_eq!(launch.program, "game.love");
    let written = fs::read(out.path().join("game.love")).unwrap();
    assert!(Archive::open(&written).unwrap().find("main.lua").is_some());

    fs::write(dir.path().join("socket.dll"), b"MZ").unwrap();
    let p = plan_at(&data, &exe);
    assert!(p.rejected[0].reason.contains("socket.dll"));
}

#[test]
fn unity_is_explained_and_left_to_wine() {
    let data = PeBuilder::new()
        .import("UnityPlayer.dll", &[Sym::Name("UnityMain")])
        .build();
    let p = plan_at(&data, Path::new("g.exe"));
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert_eq!(p.rejected[0].strategy, "engine");
    assert!(p.rejected[0].reason.contains("Unity"));
}

fn electron_exe() -> Vec<u8> {
    PeBuilder::new()
        .section_bytes(
            b"ELECTRON_RUN_AS_NODE\0electron.asar\0Chrome/124.0 Electron/30.0.1 Safari\0",
        )
        .build()
}

#[test]
fn electron_keeps_only_the_resources() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Chat.exe");
    let data = electron_exe();
    fs::write(&exe, &data).unwrap();
    fs::create_dir_all(dir.path().join("resources/app.asar.unpacked/assets")).unwrap();
    fs::write(dir.path().join("resources/app.asar"), b"asar").unwrap();
    fs::write(
        dir.path().join("resources/app.asar.unpacked/assets/a.png"),
        b"png",
    )
    .unwrap();
    fs::write(dir.path().join("ffmpeg.dll"), b"MZ").unwrap();

    let p = plan_at(&data, &exe);
    let c = p.chosen().unwrap();
    assert_eq!(c.strategy, "web");
    assert!(c.requires[0].purpose.contains("30.0.1"));

    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, |s| Web.prepare(s, out.path()).unwrap());
    assert_eq!(
        launch.runner,
        Runner::Electron {
            version: Some("30.0.1".into()),
            bundled: None
        }
    );
    assert_eq!(launch.program, "resources/app.asar");
    assert_eq!(info.files, 2);
    assert!(out.path().join("resources/app.asar").is_file());
    assert!(!out.path().join("ffmpeg.dll").exists());
}

#[test]
fn electron_needs_its_resources_and_no_native_modules() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Chat.exe");
    let data = electron_exe();
    fs::write(&exe, &data).unwrap();
    let p = plan_at(&data, &exe);
    assert!(p.rejected[0].reason.contains("--app-dir"));

    fs::create_dir_all(
        dir.path()
            .join("resources/app.asar.unpacked/node_modules/keytar/build"),
    )
    .unwrap();
    fs::write(dir.path().join("resources/app.asar"), b"asar").unwrap();
    fs::write(
        dir.path()
            .join("resources/app.asar.unpacked/node_modules/keytar/build/keytar.node"),
        b"MZ",
    )
    .unwrap();
    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("keytar.node"));
}

#[test]
fn fused_nwjs_package() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("app.exe");
    let data = PeBuilder::new()
        .section_bytes(b"nw_elf.dll\0")
        .overlay(&zip(&[(
            "package.json",
            br#"{"main":"index.html"}"#,
            true,
            0,
        )]))
        .build();
    fs::write(&exe, &data).unwrap();
    let p = plan_at(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "web");
    let out = tempfile::tempdir().unwrap();
    let (launch, _) = subject(&data, &exe, |s| Web.prepare(s, out.path()).unwrap());
    assert_eq!(launch.program, "package.nw");
    assert!(out.path().join("package.nw").is_file());
}

#[test]
fn tauri_is_explained() {
    let data = PeBuilder::new()
        .section_bytes(b"__TAURI_INTERNALS__\0")
        .build();
    let p = plan_at(&data, Path::new("t.exe"));
    assert!(p.rejected[0].reason.contains("cargo tauri build"));
}

#[test]
fn chromium_apps_under_wine_get_no_dxvk() {
    use molt_strategy::Wine;
    // Electron imports Direct3D for ANGLE; that must not pull in DXVK.
    let data = PeBuilder::new()
        .section_bytes(b"ELECTRON_RUN_AS_NODE\0electron.asar\0")
        .import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
        .import("d3d12.dll", &[Sym::Name("D3D12CreateDevice")])
        .build();
    let image = Image::parse(&data).unwrap();
    let analysis = analyze(&image);
    let env = Environment::with_tools(&["wine", "umu-run"]);
    let cfg = Wine::config(&Subject {
        path: Path::new("app.exe"),
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir: None,
    });
    assert_eq!(cfg.verbs, Vec::<&str>::new());
    assert!(!cfg.dxvk && !cfg.vkd3d && !cfg.proton);

    // A CEF host is treated the same way.
    let data = PeBuilder::new()
        .import("libcef.dll", &[Sym::Name("cef_initialize")])
        .import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
        .build();
    let image = Image::parse(&data).unwrap();
    let analysis = analyze(&image);
    let cfg = Wine::config(&Subject {
        path: Path::new("app.exe"),
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir: None,
    });
    assert!(!cfg.dxvk);
}
