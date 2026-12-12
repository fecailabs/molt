//! Host environment probing.

use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};

/// Tools that strategies may need, probed on `PATH`.
pub const KNOWN_TOOLS: &[&str] = &[
    "wine",
    "wine64",
    "wineboot",
    "winetricks",
    "umu-run",
    "dotnet",
    "mono",
    "java",
    "electron",
    "node",
    "npx",
    "python3",
    "7z",
    "innoextract",
    "msiextract",
    "cabextract",
    "godot",
    "love",
    "nw",
    "appimagetool",
    "flatpak-builder",
    "xvfb-run",
];

/// What the host can run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    tools: BTreeSet<String>,
}

impl Environment {
    /// Looks every [`KNOWN_TOOLS`] entry up on `PATH`.
    #[must_use]
    pub fn probe() -> Self {
        let path = env::var_os("PATH").unwrap_or_default();
        let dirs: Vec<PathBuf> = env::split_paths(&path).collect();
        let tools = KNOWN_TOOLS
            .iter()
            .filter(|tool| dirs.iter().any(|d| is_executable(&d.join(tool))))
            .map(|t| (*t).to_owned())
            .collect();
        Self { tools }
    }

    /// An environment with exactly these tools. Intended for tests.
    #[must_use]
    pub fn with_tools(tools: &[&str]) -> Self {
        Self {
            tools: tools.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    /// Whether `tool` is available.
    #[must_use]
    pub fn has(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    /// Every available tool.
    pub fn tools(&self) -> impl Iterator<Item = &str> {
        self.tools.iter().map(String::as_str)
    }
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
