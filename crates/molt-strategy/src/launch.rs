//! What a converted program needs at run time.

use std::collections::BTreeMap;
use std::path::Path;

use molt_pe::Image;
use serde::Serialize;

/// Identity of the converted application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppMeta {
    /// Lowercase identifier: `[a-z0-9-]`, used for paths and file names.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Version string, if the image carries one.
    pub version: Option<String>,
    /// One-line description.
    pub comment: Option<String>,
    /// Publisher.
    pub publisher: Option<String>,
    /// Whether the program has a GUI.
    pub gui: bool,
}

impl AppMeta {
    /// Derives metadata from the version resource, falling back to the file
    /// name.
    #[must_use]
    pub fn from_image(path: &Path, image: &Image<'_>) -> Self {
        let info = image.version_info().ok().flatten();
        let get = |key: &str| {
            info.as_ref()
                .and_then(|i| i.get(key))
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Single-file JavaScript executables keep the runtime's own version
        // resource; its product name says nothing about the program.
        let runtime_names = ["Bun", "Deno", "Node.js", "node"];
        let get = |key: &str| get(key).filter(|v| !runtime_names.contains(&v.as_str()));
        let name = get("ProductName")
            .or_else(|| get("FileDescription"))
            .unwrap_or_else(|| stem.clone());
        // Names in other scripts have no ASCII slug; the original file name
        // in the version resource usually does.
        let file_stem_of = |key: &str| {
            get(key).map(|f| f.rsplit_once('.').map_or(f.clone(), |(s, _)| s.to_owned()))
        };
        let id = slug(&name)
            .or_else(|| slug(&stem))
            .or_else(|| file_stem_of("OriginalFilename").and_then(|s| slug(&s)))
            .or_else(|| file_stem_of("InternalName").and_then(|s| slug(&s)))
            .unwrap_or_else(|| "app".to_owned());
        Self {
            id,
            name,
            version: get("ProductVersion")
                .or_else(|| get("FileVersion"))
                .or_else(|| info.as_ref().and_then(|i| i.product_version.clone()))
                .filter(|v| v.chars().any(|c| c.is_ascii_digit() && c != '0')),
            comment: get("FileDescription"),
            publisher: get("CompanyName"),
            gui: image.optional().subsystem == molt_pe::Subsystem::WindowsGui,
        }
    }
}

/// Turns a display name into `[a-z0-9-]+`, at most 48 characters.
#[must_use]
pub fn slug(name: &str) -> Option<String> {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// How the converted program is started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Launch {
    /// Runtime that executes the program.
    pub runner: Runner,
    /// Working directory, relative to the payload directory.
    pub workdir: String,
    /// Program or entry file, relative to `workdir`.
    pub program: String,
    /// Fixed arguments placed before the user's arguments.
    pub args: Vec<String>,
    /// Extra environment variables.
    pub env: BTreeMap<String, String>,
}

/// Runtime that executes a converted program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Runner {
    /// Wine or Proton with a dedicated prefix.
    Wine(WineConfig),
    /// `dotnet <app.dll>`.
    Dotnet {
        /// Major runtime version required, e.g. `8`.
        runtime: Option<String>,
    },
    /// `mono <app.exe>`.
    Mono,
    /// Linux Electron running an extracted app directory or asar.
    Electron {
        /// Electron version the app was built against.
        version: Option<String>,
        /// Electron binary relative to the payload, if bundled.
        bundled: Option<String>,
    },
    /// `python3` running an extracted entry script.
    Python {
        /// Python version the app was frozen with.
        version: Option<String>,
    },
    /// `java -jar`.
    Java,
    /// A Linux build of the engine or runtime runs the game data.
    Engine {
        /// Engine binary, e.g. `godot` or `love`.
        binary: String,
        /// Arguments placed before the program, e.g. `--main-pack`.
        pre_args: Vec<String>,
    },
    /// The program is already a Linux executable.
    Native,
}

/// Wine prefix configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WineConfig {
    /// Prefix architecture: `win64` or `win32`.
    pub arch: &'static str,
    /// Use Proton through `umu-run` instead of plain Wine.
    pub proton: bool,
    /// `winetricks` verbs installed into a fresh prefix.
    pub verbs: Vec<&'static str>,
    /// Translate Direct3D 9-11 to Vulkan with DXVK.
    pub dxvk: bool,
    /// Translate Direct3D 12 to Vulkan with VKD3D-Proton.
    pub vkd3d: bool,
    /// `WINEDLLOVERRIDES` entries.
    pub dll_overrides: Vec<String>,
}
