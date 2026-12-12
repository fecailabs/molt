//! Installer strategy tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;
use std::process::Command;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::{Environment, Installer, Plan, Strategy, Subject, plan};
use molt_testkit::{Clr, PeBuilder, Sym, zip};

fn subject<T>(data: &[u8], path: &Path, env: &Environment, f: impl FnOnce(&Subject<'_>) -> T) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    f(&Subject {
        path,
        image: &image,
        analysis: &analysis,
        env,
        app_dir: None,
    })
}

fn plan_at(data: &[u8], path: &Path, env: &Environment) -> Plan {
    subject(data, path, env, plan)
}

fn app(name: &'static str) -> Vec<u8> {
    PeBuilder::new()
        .version_string("ProductName", name)
        .icon()
        .build()
}

fn squirrel_setup(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut entries: Vec<(&str, &[u8], bool, u32)> = Vec::new();
    for (name, data) in files {
        entries.push((name, data, true, 0));
    }
    let nupkg = zip(&entries);
    let outer = zip(&[
        (
            "RELEASES",
            b"SHA1 App-1.0.0-full.nupkg 123".as_slice(),
            false,
            0,
        ),
        ("App-1.0.0-full.nupkg", &nupkg, false, 0),
    ]);
    PeBuilder::new()
        .version_string("ProductName", "Chat App")
        .section_bytes(b"SquirrelSetup\0")
        .rcdata(131, &outer)
        .build()
}

#[test]
fn squirrel_installer_is_unpacked_natively() {
    let main = app("Chat App");
    let data = squirrel_setup(&[
        ("lib/net45/ChatApp.exe", &main),
        ("lib/net45/Update.exe", &app("Updater")),
        ("lib/net45/data/strings.json", b"{}"),
        ("ChatApp.nuspec", b"<package/>"),
    ]);
    let env = Environment::with_tools(&["wine"]);
    let p = plan_at(&data, Path::new("Setup.exe"), &env);
    let c = p.chosen().unwrap();
    assert_eq!(c.strategy, "installer");
    assert_eq!(c.requires, vec![]);

    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("payload");
    let (launch, info) = subject(&data, Path::new("Setup.exe"), &env, |s| {
        Installer.prepare(s, &dest).unwrap()
    });
    assert_eq!(launch.program, "ChatApp.exe");
    assert_eq!(info.nested.as_deref(), Some("wine"));
    assert!(info.reason.contains("ChatApp.exe"), "{}", info.reason);
    assert!(info.icon.is_some());
    assert!(dest.join("ChatApp.exe").is_file());
    assert!(dest.join("data/strings.json").is_file());
    // The unpack folder is cleaned up.
    assert!(!out.path().join("payload.unpack").exists());
}

#[test]
fn unpacked_dotnet_program_gets_its_own_strategy() {
    let assembly = PeBuilder::new()
        .pe32()
        .import("mscoree.dll", &[Sym::Name("_CorExeMain")])
        .clr(Clr {
            version: "v4.0.30319",
            flags: 1,
            strings: vec!["mscorlib", "System.Windows.Forms"],
        })
        .version_string("ProductName", "Chat App")
        .build();
    let data = squirrel_setup(&[("lib/net45/ChatApp.exe", &assembly)]);
    let env = Environment::with_tools(&["mono", "wine"]);
    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, Path::new("Setup.exe"), &env, |s| {
        Installer.prepare(s, &out.path().join("payload")).unwrap()
    });
    assert_eq!(info.nested.as_deref(), Some("dotnet"));
    assert_eq!(launch.runner, molt_strategy::Runner::Mono);
}

#[test]
fn missing_unpack_tool_blocks_conversion_but_not_planning() {
    let data = PeBuilder::new().section_bytes(b"rDlPtS02\x87eVx").build();
    let env = Environment::with_tools(&["wine"]);
    let p = plan_at(&data, Path::new("setup.exe"), &env);
    let c = p.chosen().unwrap();
    // The installer candidate cannot convert without innoextract, so Wine
    // (which can) is ranked first.
    assert_eq!(c.strategy, "wine");
    let inst = p
        .candidates
        .iter()
        .find(|c| c.strategy == "installer")
        .unwrap();
    assert_eq!(inst.requires[0].tool, "innoextract");
    assert!(!inst.can_convert());
}

#[test]
fn unsupported_installers_are_explained() {
    let data = PeBuilder::new().extra_section(".wixburn").build();
    let p = plan_at(&data, Path::new("setup.exe"), &Environment::default());
    assert!(p.rejected[0].reason.contains("WiX"));
}

#[test]
fn seven_zip_sfx_with_real_7z() {
    if Command::new("7z").arg("i").output().is_err() {
        eprintln!("7z not available; skipping");
        return;
    }
    let src = tempfile::tempdir().unwrap();
    let files = src.path().join("files");
    fs::create_dir_all(files.join("bin")).unwrap();
    fs::write(files.join("bin/Editor.exe"), app("Editor")).unwrap();
    fs::write(files.join("uninstall.exe"), app("Uninstaller")).unwrap();
    fs::write(files.join("readme.txt"), b"hi").unwrap();
    let archive = src.path().join("p.7z");
    let status = Command::new("7z")
        .args(["a", "-bd", "-y"])
        .arg(&archive)
        .arg(files.join("bin"))
        .arg(files.join("uninstall.exe"))
        .arg(files.join("readme.txt"))
        .output()
        .unwrap();
    assert!(status.status.success());
    let data = PeBuilder::new()
        .version_string("ProductName", "Editor")
        .overlay(&fs::read(&archive).unwrap())
        .build();
    let exe = src.path().join("editor-setup.exe");
    fs::write(&exe, &data).unwrap();

    let env = Environment::with_tools(&["7z", "wine"]);
    let p = plan_at(&data, &exe, &env);
    assert_eq!(p.chosen().unwrap().strategy, "installer");

    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("payload");
    let (launch, info) = subject(&data, &exe, &env, |s| Installer.prepare(s, &dest).unwrap());
    assert_eq!(launch.program, "Editor.exe");
    assert_eq!(info.nested.as_deref(), Some("wine"));
    assert!(dest.join("Editor.exe").is_file());
}

#[test]
fn electron_builder_package_is_unpacked() {
    if Command::new("7z").arg("i").output().is_err() {
        eprintln!("7z not available; skipping");
        return;
    }
    // electron-builder: the NSIS payload holds $PLUGINSDIR/app-64.7z, which
    // holds the application.
    let src = tempfile::tempdir().unwrap();
    let app = src.path().join("app");
    fs::create_dir_all(app.join("resources")).unwrap();
    fs::write(app.join("Chat.exe"), app_exe()).unwrap();
    fs::write(app.join("resources/app.asar"), b"asar").unwrap();
    let inner = src.path().join("app-64.7z");
    assert!(
        Command::new("7z")
            .args(["a", "-bd", "-y"])
            .arg(&inner)
            .arg(app.join("Chat.exe"))
            .arg(app.join("resources"))
            .output()
            .unwrap()
            .status
            .success()
    );
    let outer_dir = src.path().join("outer");
    fs::create_dir_all(outer_dir.join("$PLUGINSDIR")).unwrap();
    fs::copy(&inner, outer_dir.join("$PLUGINSDIR/app-64.7z")).unwrap();
    fs::write(outer_dir.join("$PLUGINSDIR/System.dll"), b"MZ").unwrap();
    let outer = src.path().join("outer.7z");
    assert!(
        Command::new("7z")
            .args(["a", "-bd", "-y"])
            .arg(&outer)
            .arg(outer_dir.join("$PLUGINSDIR"))
            .output()
            .unwrap()
            .status
            .success()
    );
    let data = PeBuilder::new()
        .version_string("ProductName", "Chat")
        .overlay(&fs::read(&outer).unwrap())
        .build();
    let exe = src.path().join("Chat-Setup.exe");
    fs::write(&exe, &data).unwrap();

    let env = Environment::with_tools(&["7z", "wine"]);
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("payload");
    let (launch, info) = subject(&data, &exe, &env, |s| Installer.prepare(s, &dest).unwrap());
    assert_eq!(launch.program, "Chat.exe");
    assert!(dest.join("resources/app.asar").is_file(), "{}", info.reason);
}

fn app_exe() -> Vec<u8> {
    PeBuilder::new()
        .version_string("ProductName", "Chat")
        .build()
}
