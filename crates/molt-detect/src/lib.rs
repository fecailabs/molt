//! Executable classification.
//!
//! [`analyze`] looks at a parsed PE image and reports which program family it
//! belongs to (.NET, Electron, `PyInstaller`, Java launchers, installers, game
//! engines, plain native code), which toolchain built it, what graphics APIs
//! it uses and anything that would stop it from running on Linux. Every
//! finding carries the evidence it was based on. Nothing here executes the
//! input.

mod context;
mod markers;
mod rules;

use std::collections::BTreeMap;
use std::fmt;

use molt_pe::{Image, Machine};
use serde::Serialize;

use context::Context;

/// Program family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Family {
    /// Installer or self-extracting archive. Unpack first, then classify
    /// the payload.
    Installer,
    /// .NET Framework, .NET (Core) apphost or single-file bundle.
    DotNet,
    /// Electron or NW.js application.
    WebRuntime,
    /// Java application behind a native launcher.
    Java,
    /// Frozen Python application.
    Python,
    /// Game built on a known engine.
    GameEngine,
    /// Native Windows program.
    Native,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Installer => "installer",
            Self::DotNet => "dotnet",
            Self::WebRuntime => "web-runtime",
            Self::Java => "java",
            Self::Python => "python",
            Self::GameEngine => "game-engine",
            Self::Native => "native",
        })
    }
}

/// How sure a detector is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    /// One weak signal.
    Low,
    /// A specific signal, or several weak ones.
    Medium,
    /// A structural signature that is very unlikely to occur by chance.
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// One classification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detection {
    /// Program family.
    pub family: Family,
    /// Specific packager, runtime or engine, e.g. `pyinstaller` or `unity`.
    pub variant: &'static str,
    /// How sure the detector is.
    pub confidence: Confidence,
    /// Human-readable reasons.
    pub evidence: Vec<String>,
    /// Extra facts such as a runtime version.
    pub details: BTreeMap<&'static str, String>,
}

impl Detection {
    pub(crate) fn new(family: Family, variant: &'static str, confidence: Confidence) -> Self {
        Self {
            family,
            variant,
            confidence,
            evidence: Vec::new(),
            details: BTreeMap::new(),
        }
    }

    pub(crate) fn because(mut self, why: impl Into<String>) -> Self {
        self.evidence.push(why.into());
        self
    }

    pub(crate) fn detail(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.details.insert(key, value.into());
        self
    }
}

/// Compiler or language that produced native code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Toolchain {
    /// Toolchain name, e.g. `msvc`, `mingw`, `go`, `rust`.
    pub name: &'static str,
    /// Version, when it can be read.
    pub version: Option<String>,
    /// Human-readable reason.
    pub evidence: String,
}

/// Graphics or media API the program depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GraphicsApi {
    /// Direct3D 8 or earlier.
    D3d8,
    /// Direct3D 9.
    D3d9,
    /// Direct3D 10 or 11.
    D3d11,
    /// Direct3D 12.
    D3d12,
    /// OpenGL.
    OpenGl,
    /// Vulkan.
    Vulkan,
}

/// Something that prevents or complicates running the program on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable identifier, e.g. `kernel-driver` or `anti-cheat`.
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl Finding {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Everything [`analyze`] learned about an image.
#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    /// CPU architecture.
    pub machine: Machine,
    /// Whether the program opens windows (as opposed to a console).
    pub gui: bool,
    /// All matching families, most specific first.
    pub detections: Vec<Detection>,
    /// Toolchains that produced native code.
    pub toolchains: Vec<Toolchain>,
    /// Graphics APIs in use.
    pub graphics: Vec<GraphicsApi>,
    /// Executable packer, e.g. `upx`.
    pub packer: Option<&'static str>,
    /// Conditions that make conversion impossible.
    pub blockers: Vec<Finding>,
    /// Conditions that may cause problems.
    pub warnings: Vec<Finding>,
}

impl Analysis {
    /// The most specific detection. There is always at least one, because
    /// every image falls back to [`Family::Native`].
    #[must_use]
    pub fn primary(&self) -> Option<&Detection> {
        self.detections.first()
    }

    /// Whether any detection belongs to `family`.
    #[must_use]
    pub fn is(&self, family: Family) -> bool {
        self.detections.iter().any(|d| d.family == family)
    }

    /// Whether the program can be converted at all.
    #[must_use]
    pub fn is_convertible(&self) -> bool {
        self.blockers.is_empty()
    }
}

/// Classifies an image.
#[must_use]
pub fn analyze(image: &Image<'_>) -> Analysis {
    let ctx = Context::new(image);
    let mut detections = rules::families(&ctx);
    // Most specific family first; within a family, highest confidence.
    detections.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| b.confidence.cmp(&a.confidence))
    });
    Analysis {
        machine: image.coff().machine,
        gui: image.optional().subsystem == molt_pe::Subsystem::WindowsGui,
        detections,
        toolchains: rules::toolchains(&ctx),
        graphics: rules::graphics(&ctx),
        packer: rules::packer(&ctx),
        blockers: rules::blockers(&ctx),
        warnings: rules::warnings(&ctx),
    }
}
