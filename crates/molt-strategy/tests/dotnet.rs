//! .NET strategy tests.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
use std::path::Path;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::{DotNet, Environment, Plan, Runner, Strategy, Subject, Tier, plan};
use molt_testkit::{Clr, PeBuilder, Sym, dotnet_single_file};

fn subject<T>(
    data: &[u8],
    path: &Path,
    app_dir: Option<&Path>,
    f: impl FnOnce(&Subject<'_>) -> T,
) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    let env = Environment::with_tools(&["dotnet", "mono", "wine"]);
    f(&Subject {
        path,
        image: &image,
        analysis: &analysis,
        env: &env,
        app_dir,
    })
}

fn plan_for(data: &[u8], path: &Path) -> Plan {
    subject(data, path, None, plan)
}

fn framework_assembly(ui: &'static str, flags: u32) -> Vec<u8> {
    PeBuilder::new()
        .pe32()
        .import("mscoree.dll", &[Sym::Name("_CorExeMain")])
        .clr(Clr {
            version: "v4.0.30319",
            flags,
            strings: vec!["mscorlib", ui],
        })
        .build()
}

#[test]
fn winforms_framework_app_runs_on_mono() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Editor.exe");
    let data = framework_assembly("System.Windows.Forms", 1);
    fs::write(&exe, &data).unwrap();
    let p = plan_for(&data, &exe);
    let c = p.chosen().unwrap();
    assert_eq!((c.strategy, c.tier), ("dotnet", Tier::Runtime));
    assert_eq!(c.requires[0].tool, "mono");
    assert!(c.notes.iter().any(|n| n.contains("libgdiplus")));
    assert_eq!(p.candidates[1].strategy, "wine");

    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, None, |s| {
        DotNet.prepare(s, out.path()).unwrap()
    });
    assert_eq!(launch.runner, Runner::Mono);
    assert_eq!(launch.program, "Editor.exe");
    assert_eq!(info.files, 1);
}

#[test]
fn framework_app_with_sibling_assemblies_copies_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Tool.exe");
    let data = framework_assembly("System.Core", 1);
    fs::write(&exe, &data).unwrap();
    let lib = framework_assembly("System", 1);
    fs::write(dir.path().join("Tool.Core.dll"), lib).unwrap();
    fs::write(dir.path().join("Tool.exe.config"), "<configuration/>").unwrap();
    let out = tempfile::tempdir().unwrap();
    let (_, info) = subject(&data, &exe, None, |s| {
        DotNet.prepare(s, out.path()).unwrap()
    });
    assert!(info.whole_directory);
    assert!(out.path().join("Tool.Core.dll").is_file());
    assert!(out.path().join("Tool.exe.config").is_file());
}

#[test]
fn framework_app_with_native_dlls_is_declined() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Tool.exe");
    let data = framework_assembly("System.Core", 1);
    fs::write(&exe, &data).unwrap();
    fs::write(
        dir.path().join("SQLite.Interop.dll"),
        PeBuilder::new().dll().build(),
    )
    .unwrap();
    let p = plan_for(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("SQLite.Interop.dll"));
}

#[test]
fn wpf_and_mixed_mode_are_declined() {
    let p = plan_for(
        &framework_assembly("PresentationFramework", 1),
        Path::new("x.exe"),
    );
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert_eq!(p.rejected[0].strategy, "dotnet");
    assert!(p.rejected[0].reason.contains("WPF"));

    let p = plan_for(&framework_assembly("System.Core", 0), Path::new("x.exe"));
    assert!(p.rejected[0].reason.contains("mixed-mode"));
}

const NET8: &str = r#"{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}"#;

fn apphost() -> Vec<u8> {
    let mut marker = "hostfxr.dll\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    marker.extend_from_slice(&[0; 8]);
    marker.extend_from_slice(&molt_testkit::DOTNET_BUNDLE_MARKER);
    PeBuilder::new().subsystem(3).section_bytes(&marker).build()
}

#[test]
fn apphost_runs_on_dotnet() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Svc.exe");
    let data = apphost();
    fs::write(&exe, &data).unwrap();
    fs::write(dir.path().join("Svc.dll"), b"managed").unwrap();
    fs::write(dir.path().join("Svc.runtimeconfig.json"), NET8).unwrap();
    let p = plan_for(&data, &exe);
    let c = p.chosen().unwrap();
    assert_eq!(c.strategy, "dotnet");
    assert!(c.summary.contains(".NET 8"));
    assert_eq!(c.requires[0].tool, "dotnet");

    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, None, |s| {
        DotNet.prepare(s, out.path()).unwrap()
    });
    assert_eq!(
        launch.runner,
        Runner::Dotnet {
            runtime: Some("8".into())
        }
    );
    assert_eq!(launch.program, "Svc.dll");
    assert_eq!(info.exe, "Svc.dll");
    assert!(out.path().join("Svc.runtimeconfig.json").is_file());
}

#[test]
fn apphost_without_published_files_is_declined() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Svc.exe");
    let data = apphost();
    fs::write(&exe, &data).unwrap();
    let p = plan_for(&data, &exe);
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("--app-dir"));
}

#[test]
fn windows_desktop_apphost_is_declined() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Ui.exe");
    let data = apphost();
    fs::write(&exe, &data).unwrap();
    fs::write(
        dir.path().join("Ui.runtimeconfig.json"),
        r#"{"runtimeOptions":{"frameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"},{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}]}}"#,
    )
    .unwrap();
    let p = plan_for(&data, &exe);
    assert!(p.rejected[0].reason.contains("WindowsDesktop"));
}

#[test]
fn framework_dependent_single_file_is_extracted() {
    let data = dotnet_single_file(&[
        ("Cli.dll", 1, b"managed main".as_slice(), true),
        ("Lib.dll", 1, b"managed lib".as_slice(), false),
        ("Cli.runtimeconfig.json", 4, NET8.as_bytes(), false),
    ]);
    let p = plan_for(&data, Path::new("Cli.exe"));
    let c = p.chosen().unwrap();
    assert_eq!(c.strategy, "dotnet");

    let src = tempfile::tempdir().unwrap();
    let exe = src.path().join("Cli.exe");
    fs::write(&exe, &data).unwrap();
    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, None, |s| {
        DotNet.prepare(s, out.path()).unwrap()
    });
    assert_eq!(launch.program, "Cli.dll");
    assert_eq!(info.files, 3);
    assert_eq!(
        fs::read(out.path().join("Cli.dll")).unwrap(),
        b"managed main"
    );
}

#[test]
fn self_contained_single_file_is_rewritten() {
    let config = r#"{"runtimeOptions":{"tfm":"net8.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.4"}]}}"#;
    let deps = r#"{
      "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0/win-x64"},
      "targets": {".NETCoreApp,Version=v8.0/win-x64": {
        "Cli/1.0.0": {"runtime": {"Cli.dll": {}}},
        "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.4": {"runtime": {"System.Private.CoreLib.dll": {}}}
      }},
      "libraries": {
        "Cli/1.0.0": {"type": "project"},
        "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.4": {"type": "runtimepack"}
      }
    }"#;
    let data = dotnet_single_file(&[
        ("Cli.dll", 1, b"main".as_slice(), false),
        (
            "System.Private.CoreLib.dll",
            1,
            b"windows corelib".as_slice(),
            true,
        ),
        ("Cli.runtimeconfig.json", 4, config.as_bytes(), false),
        ("Cli.deps.json", 3, deps.as_bytes(), false),
    ]);
    let p = plan_for(&data, Path::new("Cli.exe"));
    assert!(
        p.chosen()
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("self-contained"))
    );

    let src = tempfile::tempdir().unwrap();
    let exe = src.path().join("Cli.exe");
    fs::write(&exe, &data).unwrap();
    let out = tempfile::tempdir().unwrap();
    let (launch, info) = subject(&data, &exe, None, |s| {
        DotNet.prepare(s, out.path()).unwrap()
    });
    assert_eq!(
        launch.runner,
        Runner::Dotnet {
            runtime: Some("8".into())
        }
    );
    assert!(info.reason.contains("removed 1 Windows runtime files"));
    assert!(!out.path().join("System.Private.CoreLib.dll").exists());
    let cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(out.path().join("Cli.runtimeconfig.json")).unwrap())
            .unwrap();
    assert_eq!(cfg["runtimeOptions"]["frameworks"][0]["version"], "8.0.0");
}

#[test]
fn single_file_with_native_windows_library_is_declined() {
    let data = dotnet_single_file(&[
        ("Cli.dll", 1, b"main".as_slice(), false),
        ("e_sqlite3.dll", 2, b"MZ".as_slice(), false),
        ("Cli.runtimeconfig.json", 4, NET8.as_bytes(), false),
    ]);
    let p = plan_for(&data, Path::new("Cli.exe"));
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("e_sqlite3.dll"));
}

#[test]
fn wine_fallback_installs_the_windows_runtime() {
    use molt_strategy::Wine;

    let wpf = framework_assembly("PresentationFramework", 1);
    let cfg = subject(&wpf, Path::new("x.exe"), None, Wine::config);
    assert_eq!(cfg.verbs, vec!["dotnet48"]);

    let winforms = framework_assembly("System.Windows.Forms", 1);
    let cfg = subject(&winforms, Path::new("x.exe"), None, Wine::config);
    assert_eq!(cfg.verbs, Vec::<&str>::new());

    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("Ui.exe");
    let data = apphost();
    fs::write(&exe, &data).unwrap();
    fs::write(
        dir.path().join("Ui.runtimeconfig.json"),
        r#"{"runtimeOptions":{"frameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"},{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}]}}"#,
    )
    .unwrap();
    let cfg = subject(&data, &exe, None, Wine::config);
    assert_eq!(cfg.verbs, vec!["dotnetdesktop8"]);
}
