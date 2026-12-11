//! Executable classification.
//!
//! Each detector looks at a parsed PE image and reports whether it recognises
//! the program family (.NET, Electron, `PyInstaller`, Java wrappers, installers,
//! game engines, plain Win32) together with the evidence it used and a
//! confidence level. Detectors never execute the input.

use std::fmt;

/// Program family a detector can recognise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Family {
    /// .NET Framework, .NET (Core) or a single-file .NET bundle.
    DotNet,
    /// Electron application.
    Electron,
    /// `PyInstaller` or Nuitka bundle.
    Python,
    /// Java application behind a native launcher.
    Java,
    /// Inno Setup, NSIS or MSI installer.
    Installer,
    /// Unity or Godot game.
    GameEngine,
    /// Native Win32 program with no more specific match.
    Native,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DotNet => "dotnet",
            Self::Electron => "electron",
            Self::Python => "python",
            Self::Java => "java",
            Self::Installer => "installer",
            Self::GameEngine => "game-engine",
            Self::Native => "native",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Family;

    #[test]
    fn family_names_are_stable() {
        assert_eq!(Family::DotNet.to_string(), "dotnet");
        assert_eq!(Family::GameEngine.to_string(), "game-engine");
    }
}
