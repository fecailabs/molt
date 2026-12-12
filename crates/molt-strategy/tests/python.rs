//! PyInstaller strategy tests.
//!
//! The end-to-end test compiles real code objects with the local `python3`,
//! packs them like PyInstaller does, converts the result and runs it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::Path;
use std::process::Command;

use molt_detect::analyze;
use molt_pe::Image;
use molt_strategy::{Environment, Plan, Python, Runner, Strategy, Subject, Tier, plan};
use molt_testkit::{PeBuilder, pyinstaller_carchive, pyinstaller_pyz};

fn subject<T>(data: &[u8], path: &Path, f: impl FnOnce(&Subject<'_>) -> T) -> T {
    let image = Image::parse(data).unwrap();
    let analysis = analyze(&image);
    let env = Environment::with_tools(&["python3", "wine"]);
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

/// Builds a PyInstaller-style executable.
fn frozen(
    scripts: &[(&str, &[u8])],
    modules: &[(&str, u8, &[u8])],
    extra: &[(&str, u8, &[u8])],
    magic: [u8; 4],
    pyver: u32,
) -> Vec<u8> {
    let pyz = pyinstaller_pyz(modules, magic);
    let mut entries: Vec<(&str, u8, &[u8], bool)> = vec![
        ("pyimod01_archive", b'm', b"bootstrap", true),
        ("pyiboot01_bootstrap", b's', b"bootstrap", true),
        ("pyi_rth_inspect", b's', b"hook", true),
    ];
    for (name, code) in scripts {
        entries.push((name, b's', code, true));
    }
    entries.push(("PYZ-00.pyz", b'z', &pyz, false));
    for (name, kind, data) in extra {
        entries.push((name, *kind, data, true));
    }
    PeBuilder::new()
        .subsystem(3)
        .section_bytes(b"_MEIPASS2\0")
        .overlay(&pyinstaller_carchive(&entries, pyver))
        .build()
}

const MAGIC311: [u8; 4] = [0xa7, 0x0d, 0x0d, 0x0a];

#[test]
fn plain_app_runs_on_matching_python() {
    let data = frozen(
        &[("app", b"code")],
        &[("helper", 0, b"code")],
        &[],
        MAGIC311,
        311,
    );
    let p = plan_at(&data, Path::new("app.exe"));
    let c = p.chosen().unwrap();
    assert_eq!((c.strategy, c.tier), ("python", Tier::Runtime));
    assert!(c.requires[0].purpose.contains("Python 3.11 exactly"));
    assert!(c.notes.iter().any(|n| n.contains("entry script app")));
}

#[test]
fn compiled_packages_are_pinned_and_left_to_the_system() {
    let data = frozen(
        &[("app", b"code")],
        &[
            ("numpy", 1, b"code"),
            ("numpy.core", 1, b"code"),
            ("mylib", 0, b"code"),
        ],
        &[
            (
                "numpy/core/_multiarray_umath.cp311-win_amd64.pyd",
                b'b',
                b"MZ",
            ),
            ("python311.dll", b'b', b"MZ"),
            ("_ssl.pyd", b'b', b"MZ"),
            ("numpy-1.26.4.dist-info/METADATA", b'x', b"Name: numpy"),
            ("assets\\logo.png", b'x', b"png"),
        ],
        MAGIC311,
        311,
    );
    let p = plan_at(&data, Path::new("app.exe"));
    let c = p.chosen().unwrap();
    assert!(
        c.notes.iter().any(|n| n.contains("numpy==1.26.4")),
        "{:?}",
        c.notes
    );

    let out = tempfile::tempdir().unwrap();
    let (launch, _) = subject(&data, Path::new("app.exe"), |s| {
        Python.prepare(s, out.path()).unwrap()
    });
    assert_eq!(
        launch.runner,
        Runner::Python {
            version: Some("3.11".into())
        }
    );
    assert_eq!(
        fs::read_to_string(out.path().join("requirements.txt")).unwrap(),
        "numpy==1.26.4\n"
    );
    assert!(out.path().join("lib/mylib.pyc").is_file());
    assert!(!out.path().join("lib/numpy").exists());
    assert!(out.path().join("assets/logo.png").is_file());
    assert!(out.path().join("numpy-1.26.4.dist-info/METADATA").is_file());
    let pyc = fs::read(out.path().join("lib/mylib.pyc")).unwrap();
    assert_eq!(&pyc[..4], &MAGIC311);
    assert_eq!(&pyc[16..], b"code");
}

#[test]
fn windows_only_and_encrypted_apps_are_declined() {
    let data = frozen(
        &[("app", b"code")],
        &[("win32api", 0, b"x")],
        &[],
        MAGIC311,
        311,
    );
    let p = plan_at(&data, Path::new("app.exe"));
    assert_eq!(p.chosen().unwrap().strategy, "wine");
    assert!(p.rejected[0].reason.contains("pywin32"));

    let data = frozen(
        &[("app", b"code")],
        &[("pyimod00_crypto_key", 0, b"x")],
        &[],
        MAGIC311,
        311,
    );
    let p = plan_at(&data, Path::new("app.exe"));
    assert!(p.rejected[0].reason.contains("encrypted"));
}

#[test]
fn nuitka_is_explained() {
    let data = PeBuilder::new()
        .section_bytes(b"NUITKA_ONEFILE_PARENT\0")
        .build();
    let p = plan_at(&data, Path::new("n.exe"));
    assert!(p.rejected[0].reason.contains("Nuitka"));
}

/// Asks the local interpreter for its version, pyc magic and the marshalled
/// code of each source.
fn compile(sources: &[&str]) -> Option<(u32, [u8; 4], Vec<Vec<u8>>)> {
    let script = r#"
import importlib.util, marshal, sys
print(f"{sys.version_info[0]}{sys.version_info[1]:02d}" if sys.version_info[1] >= 10 else f"{sys.version_info[0]}{sys.version_info[1]}")
print(importlib.util.MAGIC_NUMBER.hex())
for src in sys.argv[1:]:
    print(marshal.dumps(compile(src, "<frozen>", "exec")).hex())
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .args(sources)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut lines = text.lines();
    let pyver: u32 = lines.next()?.parse().ok()?;
    let magic: [u8; 4] = hex(lines.next()?).try_into().ok()?;
    Some((pyver, magic, lines.map(hex).collect()))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn extracted_bytecode_runs_on_real_python() {
    let Some((pyver, magic, codes)) = compile(&[
        "import sys, os\nimport greet\nfrom pkg import sub\nprint(greet.hello(sys.argv[1]), sub.VALUE, sys.frozen, open(os.path.join(sys._MEIPASS, 'data', 'msg.txt')).read())",
        "def hello(who):\n    return 'hello ' + who",
        "",
        "VALUE = 42",
    ]) else {
        eprintln!("python3 not available; skipping");
        return;
    };
    let data = frozen(
        &[("main", &codes[0])],
        &[
            ("greet", 0, &codes[1]),
            ("pkg", 1, &codes[2]),
            ("pkg.sub", 0, &codes[3]),
        ],
        &[("data\\msg.txt", b'x', b"from bundle")],
        magic,
        pyver,
    );
    let out = tempfile::tempdir().unwrap();
    subject(&data, Path::new("tool.exe"), |s| {
        Python.prepare(s, out.path()).unwrap()
    });
    let run = Command::new("python3")
        .arg(out.path().join("molt_main.py"))
        .arg("molt")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "hello molt 42 True from bundle"
    );
}
