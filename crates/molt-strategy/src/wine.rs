//! Wine and Proton.

use std::collections::BTreeSet;
use std::path::Path;

use molt_detect::{Family, GraphicsApi};
use molt_pe::{Import, PeKind};

use crate::launch::{Launch, Runner, WineConfig};
use crate::payload;
use crate::{Candidate, Requirement, Result, Strategy, Subject, Tier, Verdict};

/// Runs the original executable under Wine, or Proton through `umu-run`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Wine;

impl Wine {
    fn wants_proton(subject: &Subject<'_>) -> bool {
        let a = subject.analysis;
        subject.env.has("umu-run")
            && !is_chromium(subject)
            && (a.is(Family::GameEngine)
                || a.graphics.iter().any(|g| {
                    matches!(
                        g,
                        GraphicsApi::D3d9 | GraphicsApi::D3d11 | GraphicsApi::D3d12
                    )
                }))
    }

    /// Builds the prefix configuration for a subject.
    #[must_use]
    pub fn config(subject: &Subject<'_>) -> WineConfig {
        let imports = subject.image.imports().unwrap_or_default();
        let graphics = &subject.analysis.graphics;
        let proton = Self::wants_proton(subject);
        let mut verbs: BTreeSet<&'static str> = verbs_for(&imports);
        // Chromium-based programs import Direct3D for ANGLE but render fine
        // with Wine's own implementation; DXVK/VKD3D are for games.
        let chromium = is_chromium(subject);
        // Proton ships DXVK and VKD3D-Proton; plain Wine needs them installed.
        let dxvk = !chromium
            && graphics
                .iter()
                .any(|g| matches!(g, GraphicsApi::D3d9 | GraphicsApi::D3d11));
        let vkd3d = !chromium && graphics.contains(&GraphicsApi::D3d12);
        if !proton {
            if dxvk {
                verbs.insert("dxvk");
            }
            if vkd3d {
                verbs.insert("vkd3d");
            }
        }
        if subject.analysis.toolchains.iter().any(|t| t.name == "vb6") {
            verbs.insert("vb6run");
        }
        if let Some(v) = dotnet_verb(subject) {
            verbs.insert(v);
        }
        WineConfig {
            arch: "win64",
            proton,
            verbs: verbs.into_iter().collect(),
            dxvk,
            vkd3d,
            // Keep Wine from writing menu entries and file associations for
            // the bundled program into the user's desktop.
            dll_overrides: vec!["winemenubuilder.exe=d".to_owned()],
        }
    }
}

/// Whether the program embeds Chromium: Electron, NW.js or CEF.
fn is_chromium(subject: &Subject<'_>) -> bool {
    subject.analysis.is(Family::WebRuntime)
        || subject.image.imports().is_ok_and(|imports| {
            imports
                .iter()
                .any(|i| i.dll.eq_ignore_ascii_case("libcef.dll"))
        })
}

/// The Windows .NET runtime a managed program needs inside the prefix.
///
/// Wine ships Wine Mono, which covers most .NET Framework programs; WPF and
/// mixed-mode assemblies need the real framework. .NET (Core) programs that
/// are not self-contained need the matching Windows runtime.
fn dotnet_verb(subject: &Subject<'_>) -> Option<&'static str> {
    let d = subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family == Family::DotNet)?;
    if d.variant == "assembly" {
        let get = |k: &str| d.details.get(k).map_or("", String::as_str);
        let needs_framework =
            get("target") != "core" && (get("ui") == "wpf" || get("mixed_mode") == "true");
        return needs_framework.then_some("dotnet48");
    }
    let config = crate::dotnet::runtime_config(subject)?;
    if config.self_contained {
        return None;
    }
    let desktop = config.needs_windows_desktop();
    match (config.runtime_major()?.as_str(), desktop) {
        ("6", false) => Some("dotnet6"),
        ("6", true) => Some("dotnetdesktop6"),
        ("7", false) => Some("dotnet7"),
        ("7", true) => Some("dotnetdesktop7"),
        ("8", false) => Some("dotnet8"),
        ("8", true) => Some("dotnetdesktop8"),
        ("9", false) => Some("dotnet9"),
        ("9", true) => Some("dotnetdesktop9"),
        _ => None,
    }
}

/// `winetricks` verbs implied by the import table.
fn verbs_for(imports: &[Import]) -> BTreeSet<&'static str> {
    let mut verbs = BTreeSet::new();
    for dll in imports.iter().map(Import::dll_lower) {
        let stem = dll.strip_suffix(".dll").unwrap_or(&dll);
        let verb = match stem {
            "msvcp140" | "msvcp140_1" | "msvcp140_2" | "vcruntime140" | "vcruntime140_1"
            | "concrt140" | "vcomp140" => Some("vcrun2022"),
            "mfc140" | "mfc140u" => Some("mfc140"),
            "msvcp120" | "msvcr120" | "vcomp120" => Some("vcrun2013"),
            "msvcp110" | "msvcr110" => Some("vcrun2012"),
            "msvcp100" | "msvcr100" | "mfc100" | "mfc100u" => Some("vcrun2010"),
            "msvcp90" | "msvcr90" => Some("vcrun2008"),
            "msvcp80" | "msvcr80" => Some("vcrun2005"),
            "mfc42" | "mfc42u" => Some("mfc42"),
            "msvbvm60" => Some("vb6run"),
            "d3dcompiler_43" => Some("d3dcompiler_43"),
            "d3dcompiler_47" => Some("d3dcompiler_47"),
            "d3dx11_42" | "d3dx11_43" => Some("d3dx11_43"),
            "xactengine3_7" | "x3daudio1_7" => Some("xact"),
            "physxloader" => Some("physx"),
            "msxml6" => Some("msxml6"),
            "msxml3" => Some("msxml3"),
            "riched20" => Some("riched20"),
            "quartz" => Some("quartz"),
            s if s.starts_with("d3dx9_") => Some("d3dx9"),
            s if s.starts_with("d3dx10") => Some("d3dx10"),
            _ => None,
        };
        if let Some(v) = verb {
            verbs.insert(v);
        }
    }
    verbs
}

impl Strategy for Wine {
    fn id(&self) -> &'static str {
        "wine"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let config = Self::config(subject);
        let runner = if config.proton { "umu-run" } else { "wine" };
        let mut requires = vec![Requirement::run(
            runner,
            if config.proton {
                "runs the program with Proton outside Steam"
            } else {
                "runs the program"
            },
            subject.env,
        )];
        if !config.verbs.is_empty() {
            requires.push(Requirement::run(
                "winetricks",
                format!("installs {} into the prefix", config.verbs.join(", ")),
                subject.env,
            ));
        }
        let mut notes = Vec::new();
        if subject.image.optional().kind == PeKind::Pe32 {
            notes.push("32-bit program; runs in a 64-bit prefix through WoW64".to_owned());
        }
        if config.dxvk {
            notes.push("Direct3D 9-11 is translated to Vulkan by DXVK".to_owned());
        }
        if config.vkd3d {
            notes.push("Direct3D 12 is translated to Vulkan by VKD3D-Proton".to_owned());
        }
        Some(Verdict::Candidate(Candidate {
            strategy: self.id(),
            tier: Tier::Compatibility,
            summary: if config.proton {
                "run the original executable with Proton (umu-run) in a dedicated prefix".into()
            } else {
                "run the original executable with Wine in a dedicated prefix".into()
            },
            requires,
            notes,
        }))
    }

    fn prepare(
        &self,
        subject: &Subject<'_>,
        payload_dir: &Path,
    ) -> Result<(Launch, payload::PayloadInfo)> {
        let info = payload::copy(subject, payload_dir)?;
        let (workdir, program) = payload::split_exe(&info.exe);
        let launch = Launch {
            runner: Runner::Wine(Self::config(subject)),
            workdir,
            program,
            args: Vec::new(),
            env: [
                ("WINEDEBUG".to_owned(), "-all".to_owned()),
                ("DXVK_LOG_LEVEL".to_owned(), "none".to_owned()),
            ]
            .into_iter()
            .collect(),
        };
        Ok((launch, info))
    }
}

#[cfg(test)]
mod tests {
    use molt_pe::{Import, ImportedSymbol};

    use super::verbs_for;

    fn imp(dll: &str) -> Import {
        Import {
            dll: dll.into(),
            delayed: false,
            symbols: vec![ImportedSymbol::Ordinal(1)],
        }
    }

    #[test]
    fn maps_runtime_dlls_to_verbs() {
        let verbs = verbs_for(&[
            imp("MSVCP140.dll"),
            imp("VCRUNTIME140_1.dll"),
            imp("d3dx9_43.dll"),
            imp("MSVCR100.dll"),
            imp("KERNEL32.dll"),
        ]);
        assert_eq!(
            verbs.into_iter().collect::<Vec<_>>(),
            vec!["d3dx9", "vcrun2010", "vcrun2022"]
        );
    }
}
