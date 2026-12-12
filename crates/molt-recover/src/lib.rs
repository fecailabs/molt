//! Reconstruction dossiers.
//!
//! A dossier is the starting point for rewriting a Windows program as a
//! native Linux program. It gathers, without running the program:
//!
//! - the program's own code in its most source-like recoverable form
//!   (JavaScript, Lua, Python bytecode, JVM bytecode, CIL, Godot packs), or
//!   the native binaries to decompile with REA;
//! - its interface: dialogs, menus, string tables and icon;
//! - every imported Windows API function with its Linux replacement;
//! - services, settings and file types it refers to;
//! - a recommended Linux stack and a feature ledger to rewrite against.

pub mod asar;
pub mod assemble;
pub mod bun;
pub mod js;
mod ledger;
pub mod recover;
pub mod strings;
pub mod winapi;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use molt_detect::{Analysis, Family, analyze};
use molt_pe::{Exports, Image};
use molt_strategy::{AppMeta, Environment, Subject};
use serde::Serialize;
use thiserror::Error;

pub use recover::{NativeModule, Recovery, Step};
pub use strings::Strings;
pub use winapi::ApiUse;

/// Dossier format version.
pub const SCHEMA: u32 = 1;

/// Errors raised while building a dossier.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A strategy helper failed.
    #[error(transparent)]
    Strategy(#[from] molt_strategy::Error),
    /// Malformed input.
    #[error("malformed input: {0}")]
    Malformed(String),
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Malformed(e.to_string())
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// A Linux technology choice for the rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stack {
    /// What to build with.
    pub stack: &'static str,
    /// Why it fits this program.
    pub why: &'static str,
}

/// Another executable or library shipped with the program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Component {
    /// Path relative to the application folder.
    pub path: String,
    /// Detected family and variant.
    pub class: String,
    /// Whether it is a DLL.
    pub dll: bool,
}

/// The full reconstruction dossier.
#[derive(Debug, Clone, Serialize)]
pub struct Dossier {
    /// Format version.
    pub schema: u32,
    /// molt version.
    pub molt: &'static str,
    /// Application identity.
    pub app: AppMeta,
    /// Input file name.
    pub input: String,
    /// Installer variant the program was unpacked from, if any.
    pub installer: Option<String>,
    /// Classification.
    pub analysis: Analysis,
    /// Recovered code.
    pub recovery: Recovery,
    /// Imported functions per functional area.
    pub api_areas: BTreeMap<&'static str, usize>,
    /// Number of imported functions with a specific mapping.
    pub api_mapped: usize,
    /// Exports of the main program (rare for executables).
    pub exports: Option<Exports>,
    /// Counts of UI resources found.
    pub ui_counts: BTreeMap<&'static str, usize>,
    /// Interesting strings.
    pub strings: Strings,
    /// Other binaries in the application folder.
    pub components: Vec<Component>,
    /// Recommended Linux stacks, best first.
    pub stacks: Vec<Stack>,
    /// Runtime the recovered code was built for, e.g. Electron 43.6.0.
    pub runtime: Option<Runtime>,
}

/// A JavaScript runtime and the version the program shipped with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Runtime {
    /// `electron` or `bun`.
    pub name: String,
    /// Version, e.g. `43.6.0`.
    pub version: String,
    /// Arguments baked into the original executable.
    pub args: Option<String>,
}

fn runtime_of(analysis: &Analysis, image: &Image<'_>) -> Option<Runtime> {
    let variant = analysis
        .detections
        .iter()
        .find(|d| d.family == Family::WebRuntime)?
        .variant;
    match variant {
        "electron" => molt_strategy::web::electron_version(image.data()).map(|version| Runtime {
            name: "electron".into(),
            version,
            args: None,
        }),
        "bun" => {
            // The version resource of a Bun executable is Bun's own.
            let info = image.version_info().ok().flatten()?;
            let v = info
                .get("FileVersion")
                .or_else(|| info.get("ProductVersion"))?;
            let v = v.split('.').take(3).collect::<Vec<_>>().join(".");
            Some(Runtime {
                name: "bun".into(),
                version: v,
                args: crate::bun::parse(image)
                    .ok()
                    .map(|(g, _)| g.exec_argv)
                    .filter(|a| !a.is_empty()),
            })
        }
        _ => None,
    }
}

fn stacks(analysis: &Analysis) -> Vec<Stack> {
    let primary = analysis
        .detections
        .iter()
        .find(|d| d.family != Family::Native)
        .or_else(|| analysis.primary());
    let detail = |k: &str| {
        primary
            .and_then(|d| d.details.get(k))
            .map_or("", String::as_str)
    };
    match primary.map(|d| (d.family, d.variant)) {
        Some((Family::WebRuntime, "electron")) => vec![
            Stack {
                stack: "Electron for Linux (electron-builder --linux AppImage)",
                why: "the application is JavaScript; only the runtime and native modules are Windows-specific",
            },
            Stack {
                stack: "Tauri 2 (Rust + WebView)",
                why: "smaller footprint if the main-process code is rewritten in Rust",
            },
        ],
        Some((Family::WebRuntime, "bun")) => vec![Stack {
            stack: "Bun for Linux running the recovered JavaScript (bun build --compile --target=bun-linux-x64 for a single binary)",
            why: "the program is JavaScript; only Windows native modules and bundled .exe/.dll helpers need Linux builds",
        }],
        Some((Family::WebRuntime, "deno" | "node-sea" | "pkg")) => vec![Stack {
            stack: "the same JavaScript on the Linux runtime (Deno, Node.js)",
            why: "the program is JavaScript bundled into a runtime executable",
        }],
        Some((Family::WebRuntime, "nwjs")) => vec![Stack {
            stack: "NW.js for Linux, or Electron",
            why: "the application is JavaScript",
        }],
        Some((Family::WebRuntime, "tauri")) => vec![Stack {
            stack: "Tauri 2 (Rust + WebKitGTK)",
            why: "same framework on Linux; recover the web assets and rewrite the Rust commands",
        }],
        Some((Family::DotNet, _)) => {
            let ui = detail("ui");
            if ui == "wpf" || ui == "winforms" {
                vec![
                    Stack {
                        stack: ".NET 8 + Avalonia UI",
                        why: "keeps C# and the view-model code; XAML/WinForms layouts map to Avalonia controls",
                    },
                    Stack {
                        stack: ".NET 8 + GtkSharp/Gir.Core",
                        why: "native GTK 4 look with C#",
                    },
                ]
            } else {
                vec![Stack {
                    stack: ".NET 8 (retargeted project)",
                    why: "console and library code runs unchanged once Windows-only APIs are replaced",
                }]
            }
        }
        Some((Family::Java, _)) => vec![Stack {
            stack: "the same JAR on a Linux JDK",
            why: "JVM bytecode is portable; only JNI libraries need Linux builds",
        }],
        Some((Family::Python, _)) => vec![Stack {
            stack: "Python with the recovered modules and Linux wheels",
            why: "the program is Python; reinstall its dependencies for Linux",
        }],
        Some((Family::GameEngine, "godot")) => vec![Stack {
            stack: "Godot (same version), Linux export",
            why: "the recovered project exports to Linux directly",
        }],
        Some((Family::GameEngine, "love2d")) => vec![Stack {
            stack: "LÖVE for Linux",
            why: "the game is Lua and runs unchanged",
        }],
        Some((Family::GameEngine, _)) => vec![Stack {
            stack: "rebuild from the original project",
            why: "engine games compile engine code into the player; behaviour can be studied, not recovered as a project",
        }],
        _ => native_stacks(analysis),
    }
}

fn native_stacks(analysis: &Analysis) -> Vec<Stack> {
    let tool = |n: &str| analysis.toolchains.iter().any(|t| t.name == n);
    match () {
        () if tool("delphi") => vec![Stack {
            stack: "Free Pascal + Lazarus (LCL with GTK or Qt)",
            why: "Delphi forms and Object Pascal map closely to LCL",
        }],
        () if tool("vb6") => vec![Stack {
            stack: "C# .NET 8 + Avalonia",
            why: "closest modern equivalent of VB6 forms and events",
        }],
        () if tool("go") => vec![Stack {
            stack: "Go (rebuilt for linux/amd64)",
            why: "recover the logic and module list, then build natively",
        }],
        () if tool("rust") => vec![Stack {
            stack: "Rust + GTK 4 (gtk4-rs/relm4) or egui",
            why: "same language; replace the Windows crates",
        }],
        () if tool("qt5") || tool("qt6") => vec![Stack {
            stack: "C++ with Qt 6",
            why: "the program already uses Qt; most of it ports unchanged",
        }],
        () => {
            vec![
                Stack {
                    stack: "C++ with Qt 6",
                    why: "closest match for C/C++ Win32 programs; dialogs and menus map to QWidget/QMenu",
                },
                Stack {
                    stack: "Rust + GTK 4 (gtk4-rs/relm4)",
                    why: "memory-safe rewrite with a native GNOME look",
                },
            ]
        }
    }
}

/// Inputs to [`build`].
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// The executable.
    pub input: &'a Path,
    /// Application folder, if the program needs files next to it.
    pub app_dir: Option<&'a Path>,
    /// Workspace to write.
    pub workspace: &'a Path,
    /// Host tools.
    pub env: &'a Environment,
}

/// Paths written by [`build`].
#[derive(Debug, Clone, Serialize)]
pub struct Written {
    /// Workspace root.
    pub workspace: PathBuf,
    /// `DOSSIER.md`.
    pub summary: PathBuf,
    /// `LEDGER.md`.
    pub ledger: PathBuf,
    /// `dossier.json`.
    pub dossier: PathBuf,
}

/// Builds a dossier for `opts.input` in `opts.workspace`.
///
/// # Errors
///
/// Returns an error if the input cannot be read or parsed, or the workspace
/// cannot be written.
pub fn build(opts: &Options<'_>) -> Result<(Dossier, Written)> {
    let data = fs::read(opts.input)?;
    let image = Image::parse(&data).map_err(|e| Error::Malformed(e.to_string()))?;
    let analysis = analyze(&image);
    fs::create_dir_all(opts.workspace)?;

    if analysis
        .primary()
        .is_some_and(|d| d.family == Family::Installer)
    {
        let subject = Subject {
            path: opts.input,
            image: &image,
            analysis: &analysis,
            env: opts.env,
            app_dir: opts.app_dir,
        };
        let work = opts.workspace.join(".unpack");
        if work.exists() {
            fs::remove_dir_all(&work)?;
        }
        let (root, main) = molt_strategy::installer::unpack_installed(&subject, &work)?;
        let variant = analysis.primary().map(|d| d.variant.to_owned());
        let inner_dir = main
            .parent()
            .map_or_else(|| root.clone(), Path::to_path_buf);
        let result = build_program(opts, &main, Some(&inner_dir), variant);
        let _ = fs::remove_dir_all(&work);
        return result;
    }
    build_program(opts, opts.input, opts.app_dir, None)
}

fn build_program(
    opts: &Options<'_>,
    exe: &Path,
    app_dir: Option<&Path>,
    installer: Option<String>,
) -> Result<(Dossier, Written)> {
    let ws = opts.workspace;
    let data = fs::read(exe)?;
    let image = Image::parse(&data).map_err(|e| Error::Malformed(e.to_string()))?;
    let analysis = analyze(&image);
    let subject = Subject {
        path: exe,
        image: &image,
        analysis: &analysis,
        env: opts.env,
        app_dir,
    };

    // Keep the binaries REA needs: the program and the PE files beside it.
    let original = ws.join("original");
    fs::create_dir_all(&original)?;
    let exe_name = exe.file_name().map_or_else(
        || "program.exe".into(),
        |n| n.to_string_lossy().into_owned(),
    );
    fs::write(original.join(&exe_name), &data)?;
    let dir = molt_strategy::payload::app_dir(&subject);
    let components = components(&dir, &exe_name, &original)?;

    let recovery = recover::recover(&subject, ws, &format!("<workspace>/original/{exe_name}"))?;
    let imports = image.imports().unwrap_or_default();
    let api = winapi::map_imports(&imports);
    let ui = image.ui_resources().unwrap_or_default();
    let strings = strings::scan(&data);
    let mut app = AppMeta::from_image(exe, &image);
    // A name in another script and no ASCII file name: fall back to the
    // name of the file the user supplied (often the installer).
    if app.id == "app" {
        if let Some(id) = opts
            .input
            .file_stem()
            .and_then(|s| molt_strategy::slug(&s.to_string_lossy()))
        {
            app.id = id;
        }
    }

    let mut ui_counts = BTreeMap::new();
    ui_counts.insert("dialogs", ui.dialogs.len());
    ui_counts.insert("menus", ui.menus.len());
    ui_counts.insert("strings", ui.strings.len());

    let resources = ws.join("resources");
    fs::create_dir_all(&resources)?;
    if let Some(ico) = image.icon().ok().flatten() {
        fs::write(resources.join("icon.ico"), &ico)?;
        if let Some(png) = molt_pack::icon::best_png(&ico) {
            fs::write(resources.join("icon.png"), png)?;
        }
    }
    if let Some(m) = image.manifest().ok().flatten() {
        fs::write(resources.join("manifest.xml"), m)?;
    }

    let dossier = Dossier {
        schema: SCHEMA,
        molt: env!("CARGO_PKG_VERSION"),
        app,
        input: opts
            .input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        installer,
        stacks: stacks(&analysis),
        runtime: runtime_of(&analysis, &image),
        api_areas: winapi::areas(&api),
        api_mapped: api.iter().filter(|u| u.exact).count(),
        exports: image.exports().ok().flatten(),
        ui_counts,
        strings,
        components,
        recovery,
        analysis,
    };

    write_json(&ws.join("api.json"), &api)?;
    write_json(&ws.join("ui.json"), &ui)?;
    write_json(&ws.join("dossier.json"), &dossier)?;
    let summary = ws.join("DOSSIER.md");
    fs::write(&summary, ledger::summary(&dossier, &api))?;
    let ledger_path = ws.join("LEDGER.md");
    fs::write(&ledger_path, ledger::ledger(&dossier, &ui))?;
    Ok((
        dossier,
        Written {
            workspace: ws.to_path_buf(),
            summary,
            ledger: ledger_path,
            dossier: ws.join("dossier.json"),
        },
    ))
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<()> {
    let mut text = serde_json::to_string_pretty(v)?;
    text.push('\n');
    fs::write(path, text)?;
    Ok(())
}

/// Lists other PE files in the application folder and copies them next to
/// the program for decompilation.
fn components(dir: &Path, exe_name: &str, original: &Path) -> Result<Vec<Component>> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(out);
    };
    let mut names: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    names.sort();
    for path in names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let _ = &lower;
        if name == exe_name
            || !(molt_strategy::payload::ext_is(&name, "exe")
                || molt_strategy::payload::ext_is(&name, "dll"))
        {
            continue;
        }
        let Ok(data) = fs::read(&path) else { continue };
        let Ok(image) = Image::parse(&data) else {
            continue;
        };
        let a = analyze(&image);
        let class = a
            .primary()
            .map(|d| format!("{}/{}", d.family, d.variant))
            .unwrap_or_default();
        let dll = image
            .coff()
            .characteristics
            .has(molt_pe::FileCharacteristics::DLL);
        // Large runtime DLLs (Chromium, ICU, ffmpeg) are listed, not copied.
        if data.len() < 32 << 20 {
            fs::write(original.join(&name), &data)?;
        }
        out.push(Component {
            path: name,
            class,
            dll,
        });
        if out.len() >= 500 {
            break;
        }
    }
    Ok(out)
}
