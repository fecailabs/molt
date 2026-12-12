//! Conversion strategies.
//!
//! A strategy takes a classified executable and produces a Linux artifact:
//! the extracted payload running on a Linux runtime, a Linux build of the
//! same engine, or the original program in a Wine/Proton prefix. Every
//! strategy states what it needs before anything is written to disk, and
//! [`plan`] ranks all applicable strategies from most to least native.

pub mod dotnet;
pub mod engine;
mod env;
pub mod fetch;
pub mod installer;
pub mod java;
mod launch;
pub mod payload;
pub mod python;
pub mod web;
mod wine;
pub mod zip;

use std::path::Path;

use molt_detect::Analysis;
use molt_pe::Image;
use serde::Serialize;
use thiserror::Error;

pub use dotnet::DotNet;
pub use engine::Engine;
pub use env::{Environment, KNOWN_TOOLS};
pub use installer::Installer;
pub use java::Java;
pub use launch::{AppMeta, Launch, Runner, WineConfig, slug};
pub use payload::PayloadInfo;
pub use python::Python;
pub use web::Web;
pub use wine::Wine;

/// Errors raised while preparing a payload.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The input cannot be handled by this strategy.
    #[error("{0}")]
    Unsupported(String),
    /// An external tool failed.
    #[error("{tool} failed: {message}")]
    Tool {
        /// Tool name.
        tool: &'static str,
        /// What went wrong.
        message: String,
    },
    /// The input is malformed in a way the strategy cannot work around.
    #[error("malformed input: {0}")]
    Malformed(String),
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything a strategy may look at.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// Path to the executable.
    pub path: &'a Path,
    /// Parsed image.
    pub image: &'a Image<'a>,
    /// Classification.
    pub analysis: &'a Analysis,
    /// Host tools.
    pub env: &'a Environment,
    /// Application directory to copy instead of guessing.
    pub app_dir: Option<&'a Path>,
}

/// How native the result is. Lower is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// The program's own code runs on a Linux runtime or engine build.
    Runtime,
    /// The original Windows code runs under a compatibility layer.
    Compatibility,
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Runtime => "runtime",
            Self::Compatibility => "compatibility",
        })
    }
}

/// When a tool is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// During `molt convert`.
    Convert,
    /// Every time the program starts.
    Run,
}

/// A host tool a strategy depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Requirement {
    /// Executable name.
    pub tool: &'static str,
    /// What it is used for.
    pub purpose: String,
    /// When it is needed.
    pub phase: Phase,
    /// Whether it was found on `PATH`.
    pub available: bool,
}

impl Requirement {
    /// A tool needed at run time.
    pub fn run(tool: &'static str, purpose: impl Into<String>, env: &Environment) -> Self {
        Self {
            tool,
            purpose: purpose.into(),
            phase: Phase::Run,
            available: env.has(tool),
        }
    }

    /// A tool needed during conversion.
    pub fn convert(tool: &'static str, purpose: impl Into<String>, env: &Environment) -> Self {
        Self {
            tool,
            purpose: purpose.into(),
            phase: Phase::Convert,
            available: env.has(tool),
        }
    }
}

/// One way to convert the subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// Strategy identifier.
    pub strategy: &'static str,
    /// How native the result is.
    pub tier: Tier,
    /// One-line description of what will happen.
    pub summary: String,
    /// Tools the strategy depends on.
    pub requires: Vec<Requirement>,
    /// Extra remarks.
    pub notes: Vec<String>,
}

impl Candidate {
    /// Whether every tool needed during conversion is present.
    #[must_use]
    pub fn can_convert(&self) -> bool {
        self.requires
            .iter()
            .filter(|r| r.phase == Phase::Convert)
            .all(|r| r.available)
    }
}

/// Result of [`Strategy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The strategy can convert the subject.
    Candidate(Candidate),
    /// The strategy recognises the subject but cannot convert it.
    Rejected(String),
}

/// A strategy that recognised the subject but declined it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rejection {
    /// Strategy identifier.
    pub strategy: &'static str,
    /// Why it declined.
    pub reason: String,
}

/// A conversion strategy.
pub trait Strategy: Sync {
    /// Stable identifier.
    fn id(&self) -> &'static str;

    /// Decides whether this strategy can handle the subject.
    ///
    /// Returns `None` when the strategy is unrelated to the subject (a .NET
    /// strategy looking at a C program), and [`Verdict::Rejected`] when it
    /// is related but cannot work, so the reason can be reported.
    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict>;

    /// Copies or extracts the program into `payload` and describes how to
    /// start it.
    ///
    /// # Errors
    ///
    /// Returns an error if extraction fails or the input turns out to be
    /// unsupported.
    fn prepare(&self, subject: &Subject<'_>, payload: &Path) -> Result<(Launch, PayloadInfo)>;
}

/// Every built-in strategy, most specific first.
#[must_use]
pub fn registry() -> Vec<&'static dyn Strategy> {
    vec![&Installer, &DotNet, &Web, &Java, &Python, &Engine, &Wine]
}

/// Looks a strategy up by identifier.
#[must_use]
pub fn by_id(id: &str) -> Option<&'static dyn Strategy> {
    registry().into_iter().find(|s| s.id() == id)
}

/// The ranked result of evaluating every strategy.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// Application identity.
    pub app: AppMeta,
    /// Ranked candidates; the first one is used by `convert`.
    pub candidates: Vec<Candidate>,
    /// Strategies that recognised the program but declined it.
    pub rejected: Vec<Rejection>,
}

impl Plan {
    /// The chosen candidate.
    #[must_use]
    pub fn chosen(&self) -> Option<&Candidate> {
        self.candidates.first()
    }
}

/// Evaluates every strategy and ranks the candidates.
///
/// Candidates whose conversion-time tools are present come first; within
/// that, the more native [`Tier`] wins, then registry order. A blocked
/// subject produces no candidates.
#[must_use]
pub fn plan(subject: &Subject<'_>) -> Plan {
    let app = AppMeta::from_image(subject.path, subject.image);
    if !subject.analysis.is_convertible() {
        return Plan {
            app,
            candidates: Vec::new(),
            rejected: Vec::new(),
        };
    }
    let mut candidates = Vec::new();
    let mut rejected = Vec::new();
    for strategy in registry() {
        match strategy.evaluate(subject) {
            Some(Verdict::Candidate(c)) => candidates.push(c),
            Some(Verdict::Rejected(reason)) => rejected.push(Rejection {
                strategy: strategy.id(),
                reason,
            }),
            None => {}
        }
    }
    // Stable sort keeps registry order for ties.
    candidates.sort_by_key(|c| (!c.can_convert(), c.tier));
    Plan {
        app,
        candidates,
        rejected,
    }
}
