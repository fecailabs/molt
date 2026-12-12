//! Bundle tests that run the generated scripts.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use molt_pack::{BundleSpec, Source, payload_dir, write};
use molt_strategy::{AppMeta, Launch, PayloadInfo, Runner, WineConfig};

fn app(name: &str) -> AppMeta {
    AppMeta {
        id: "demo-app".into(),
        name: name.into(),
        version: Some("1.0".into()),
        comment: Some("Demo program".into()),
        publisher: None,
        gui: true,
    }
}

fn wine_launch(verbs: Vec<&'static str>, proton: bool) -> Launch {
    Launch {
        runner: Runner::Wine(WineConfig {
            arch: "win64",
            proton,
            verbs,
            dxvk: false,
            vkd3d: false,
            dll_overrides: vec!["winemenubuilder.exe=d".into()],
        }),
        workdir: "sub dir".into(),
        program: "My App.exe".into(),
        args: vec!["--fixed".into()],
        env: BTreeMap::from([("WINEDEBUG".to_owned(), "-all".to_owned())]),
    }
}

fn payload_info() -> PayloadInfo {
    PayloadInfo {
        whole_directory: false,
        reason: "test".into(),
        exe: "sub dir/My App.exe".into(),
        files: 1,
        skipped_links: vec![],
        nested: None,
        icon: None,
    }
}

fn spec<'a>(app: &'a AppMeta, launch: &'a Launch, payload: &'a PayloadInfo) -> BundleSpec<'a> {
    BundleSpec {
        app,
        source: Source {
            file: "My App.exe".into(),
            sha256: "ab".repeat(32),
            size: 10,
        },
        strategy: "wine",
        classification: "native/win32".into(),
        launch,
        payload,
        icon: None,
    }
}

/// Writes an executable shell script.
fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn shellcheck(path: &Path) {
    if Command::new("shellcheck")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let out = Command::new("shellcheck")
        .args(["-s", "sh", "-S", "warning"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "shellcheck {}:\n{}",
        path.display(),
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn wine_launcher_quotes_arguments_and_prepares_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    let app = app("Demo");
    let launch = wine_launch(vec!["vcrun2022"], false);
    let info = payload_info();
    let bundle = write(&root, &spec(&app, &launch, &info)).unwrap();
    fs::create_dir_all(payload_dir(&root).join("sub dir")).unwrap();
    shellcheck(&bundle.launcher);
    shellcheck(&bundle.install);
    shellcheck(&root.join("uninstall.sh"));

    // Fake wine and winetricks record how they were called.
    let fakes = tmp.path().join("fakes");
    fs::create_dir(&fakes).unwrap();
    let log = tmp.path().join("log");
    script(
        &fakes.join("wine"),
        &format!(
            "{{ printf 'wine'; for a in \"$@\"; do printf ' [%s]' \"$a\"; done; printf ' pwd=%s prefix=%s debug=%s overrides=%s\\n' \"$(pwd)\" \"$WINEPREFIX\" \"$WINEDEBUG\" \"$WINEDLLOVERRIDES\"; }} >> {}",
            log.display()
        ),
    );
    script(
        &fakes.join("winetricks"),
        &format!("echo \"winetricks $* wine=$WINE\" >> {}", log.display()),
    );

    let home = tmp.path().join("home");
    let run = || {
        Command::new(&bundle.launcher)
            .args(["two words", "it's", "$HOME", ""])
            .env("PATH", format!("{}:/usr/bin:/bin", fakes.display()))
            .env("HOME", &home)
            .env_remove("XDG_DATA_HOME")
            .env_remove("WINEDEBUG")
            .env("WINEDLLOVERRIDES", "d3d9=n")
            .status()
            .unwrap()
    };
    assert!(run().success());
    assert!(run().success());

    let log = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    let prefix = home.join(".local/share/molt/demo-app/prefix");
    let payload = fs::canonicalize(payload_dir(&root).join("sub dir")).unwrap();
    // First run: wineboot, winetricks, program. Second run: program only.
    assert_eq!(lines.len(), 4, "{log}");
    assert!(lines[0].starts_with("wine [wineboot] [--init]"));
    assert!(lines[1].starts_with("winetricks --unattended vcrun2022 wine="));
    let expected = format!(
        "wine [My App.exe] [--fixed] [two words] [it's] [$HOME] [] pwd={} prefix={} debug=-all overrides=winemenubuilder.exe=d;d3d9=n",
        payload.display(),
        prefix.display()
    );
    assert_eq!(lines[2], expected);
    assert_eq!(lines[3], expected);
    assert!(prefix.join(".molt-ready").exists());
}

#[test]
fn proton_launcher_uses_umu() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    let app = app("Demo");
    let launch = wine_launch(vec![], true);
    let info = payload_info();
    let bundle = write(&root, &spec(&app, &launch, &info)).unwrap();
    shellcheck(&bundle.launcher);
    let text = fs::read_to_string(&bundle.launcher).unwrap();
    assert!(text.contains("exec umu-run 'My App.exe' '--fixed' \"$@\""));
    assert!(text.contains("GAMEID"));
    assert!(!text.contains("winetricks"));
}

#[test]
fn install_and_uninstall_for_hostile_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    let app = app("Evil $(touch pwned) `id` \\ name");
    let launch = wine_launch(vec![], false);
    let info = payload_info();
    let mut s = spec(&app, &launch, &info);
    s.icon = None;
    let bundle = write(&root, &s).unwrap();
    let home = tmp.path().join("home");

    let out = Command::new(&bundle.install)
        .env("HOME", &home)
        .env_remove("XDG_DATA_HOME")
        .env_remove("MOLT_BIN_DIR")
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!tmp.path().join("pwned").exists());

    let dest = home.join(".local/share/molt/apps/demo-app");
    assert!(dest.join("bin/demo-app").is_file());
    let link = home.join(".local/bin/demo-app");
    assert_eq!(fs::read_link(&link).unwrap(), dest.join("bin/demo-app"));
    let desktop =
        fs::read_to_string(home.join(".local/share/applications/molt-demo-app.desktop")).unwrap();
    assert!(
        desktop.contains("Name=Evil $(touch pwned) `id` \\\\ name"),
        "{desktop}"
    );
    assert!(desktop.contains(&format!(
        "Exec=\"{}\" %F",
        dest.join("bin/demo-app").display()
    )));
    assert!(desktop.contains("Terminal=false"));
    assert!(!desktop.contains("Icon="));

    let out = Command::new(dest.join("uninstall.sh"))
        .env("HOME", &home)
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!dest.exists());
    assert!(fs::symlink_metadata(&link).is_err());
}

#[test]
fn manifest_records_the_conversion() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app("Demo");
    let launch = wine_launch(vec!["dxvk"], false);
    let info = payload_info();
    write(tmp.path(), &spec(&app, &launch, &info)).unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(tmp.path().join("molt.json")).unwrap()).unwrap();
    assert_eq!(v["schema"], 1);
    assert_eq!(v["app"]["id"], "demo-app");
    assert_eq!(v["strategy"], "wine");
    assert_eq!(v["launch"]["runner"]["kind"], "wine");
    assert_eq!(v["launch"]["runner"]["verbs"][0], "dxvk");
    assert_eq!(v["source"]["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn every_runner_renders_valid_shell() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app("Demo");
    let info = payload_info();
    let runners = [
        Runner::Dotnet {
            runtime: Some("8".into()),
        },
        Runner::Mono,
        Runner::Electron {
            version: Some("30.0.1".into()),
            bundled: None,
        },
        Runner::Electron {
            version: None,
            bundled: Some("electron/electron".into()),
        },
        Runner::Python {
            version: Some("3.11".into()),
        },
        Runner::Java,
        Runner::Engine {
            binary: "godot".into(),
            pre_args: vec!["--main-pack".into()],
        },
        Runner::Native,
    ];
    for (i, runner) in runners.into_iter().enumerate() {
        let launch = Launch {
            runner,
            workdir: String::new(),
            program: "entry".into(),
            args: vec![],
            env: BTreeMap::new(),
        };
        let root = tmp.path().join(i.to_string());
        let bundle = write(&root, &spec(&app, &launch, &info)).unwrap();
        let out = Command::new("sh")
            .arg("-n")
            .arg(&bundle.launcher)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        shellcheck(&bundle.launcher);
    }
}

#[test]
fn wine_launcher_runs_without_winetricks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bundle");
    let app = app("Demo");
    let launch = wine_launch(vec!["vcrun2022"], false);
    let info = payload_info();
    let bundle = write(&root, &spec(&app, &launch, &info)).unwrap();
    fs::create_dir_all(payload_dir(&root).join("sub dir")).unwrap();
    let fakes = tmp.path().join("fakes");
    fs::create_dir(&fakes).unwrap();
    let log = tmp.path().join("log");
    script(
        &fakes.join("wine"),
        &format!("echo \"wine $*\" >> {}", log.display()),
    );
    // Only the fake wine and basic utilities are on PATH.
    for tool in ["readlink", "dirname", "mkdir", "touch"] {
        let real = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .unwrap();
        let real = String::from_utf8(real.stdout).unwrap();
        std::os::unix::fs::symlink(real.trim(), fakes.join(tool)).unwrap();
    }
    let out = Command::new(&bundle.launcher)
        .env("PATH", &fakes)
        .env("HOME", tmp.path().join("home"))
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("winetricks not found; skipping vcrun2022")
    );
    let log = fs::read_to_string(&log).unwrap();
    assert!(log.contains("wine My App.exe --fixed"), "{log}");
}
