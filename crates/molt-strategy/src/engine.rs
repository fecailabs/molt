//! Game engines whose game data runs unchanged on the Linux engine build.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use molt_detect::{Detection, Family};

use crate::launch::{Launch, Runner};
use crate::payload::{PayloadInfo, app_dir, ext_is, overlay_zip};
use crate::{Candidate, Error, Requirement, Result, Strategy, Subject, Tier, Verdict};

/// DLLs that ship with every LÖVE build for Windows.
const LOVE_RUNTIME: &[&str] = &[
    "love.dll",
    "lua51.dll",
    "sdl2.dll",
    "openal32.dll",
    "mpg123.dll",
    "https.dll",
    "msvcp120.dll",
    "msvcr120.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
];

/// Runs Godot packs with Linux Godot and LÖVE games with Linux LÖVE.
#[derive(Debug, Clone, Copy, Default)]
pub struct Engine;

fn detection<'a>(subject: &'a Subject<'_>) -> Option<&'a Detection> {
    subject
        .analysis
        .detections
        .iter()
        .find(|d| d.family == Family::GameEngine)
}

/// Where the Godot pack lives.
enum Pack {
    /// Appended to the executable: `(start, end)` file offsets.
    Embedded(usize, usize),
    /// Separate `.pck` file.
    File(std::path::PathBuf),
}

/// Godot pack header: format and engine version.
fn pck_version(header: &[u8]) -> Option<(u32, String)> {
    if header.get(..4)? != b"GDPC" {
        return None;
    }
    let field = |i: usize| -> Option<u32> {
        let at = i.checked_mul(4)?.checked_add(4)?;
        Some(u32::from_le_bytes(
            header.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    Some((
        field(0)?,
        format!("{}.{}.{}", field(1)?, field(2)?, field(3)?),
    ))
}

fn godot_pack(subject: &Subject<'_>) -> std::result::Result<(Pack, String), String> {
    let data = subject.image.data();
    if let Some(overlay) = subject.image.overlay() {
        // Trailer: ... pck ... | u64 pck size | "GDPC"
        let end = overlay.end;
        let trailer = end.checked_sub(12).and_then(|t| data.get(t..end));
        if let Some(t) = trailer.filter(|t| t.get(8..) == Some(b"GDPC".as_slice())) {
            let size = t
                .get(..8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_le_bytes)
                .and_then(|s| usize::try_from(s).ok())
                .ok_or("bad embedded pack size")?;
            let start = end
                .checked_sub(12)
                .and_then(|e| e.checked_sub(size))
                .filter(|s| *s >= overlay.start)
                .ok_or("embedded pack size points outside the overlay")?;
            let version = data
                .get(start..)
                .and_then(pck_version)
                .ok_or("embedded pack has no GDPC header")?;
            return Ok((Pack::Embedded(start, end.saturating_sub(12)), version.1));
        }
    }
    let dir = app_dir(subject);
    let stem = subject
        .path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path = dir.join(format!("{stem}.pck"));
    let header = fs::read(&path)
        .map_err(|_| format!("no embedded pack and no {stem}.pck next to the executable"))?;
    let version = pck_version(&header).ok_or_else(|| format!("{stem}.pck is not a Godot pack"))?;
    Ok((Pack::File(path), version.1))
}

/// DLLs next to the executable that are not part of `allowed`.
fn foreign_dlls(dir: &Path, allowed: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| ext_is(n, "dll") && !allowed.contains(&n.to_ascii_lowercase().as_str()))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn evaluate_godot(subject: &Subject<'_>) -> Verdict {
    let (pack, version) = match godot_pack(subject) {
        Ok(v) => v,
        Err(reason) => return Verdict::Rejected(reason),
    };
    let dir = app_dir(subject);
    let natives = foreign_dlls(&dir, &[]);
    if !natives.is_empty() {
        return Verdict::Rejected(format!(
            "ships native Windows libraries (GDExtension, C# or plugins): {}",
            natives.join(", ")
        ));
    }
    let has_mono = fs::read_dir(&dir).is_ok_and(|entries| {
        entries
            .filter_map(std::result::Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with("data_"))
    });
    if has_mono {
        return Verdict::Rejected(
            "C# (Mono/.NET) Godot export; the data folder is Windows-specific".into(),
        );
    }
    Verdict::Candidate(Candidate {
        strategy: "engine",
        tier: Tier::Runtime,
        summary: format!("run the game pack with Linux Godot {version}"),
        requires: vec![Requirement::run(
            "godot",
            format!("runs the pack; use Godot {version} to match the export"),
            subject.env,
        )],
        notes: vec![match pack {
            Pack::Embedded(..) => "pack is embedded in the executable".into(),
            Pack::File(p) => format!("pack is {}", p.display()),
        }],
    })
}

fn love_game(subject: &Subject<'_>) -> std::result::Result<(), String> {
    let (_, archive) = overlay_zip(subject.image).ok_or("no game archive appended to love.exe")?;
    if archive.find("main.lua").is_none() && archive.find("conf.lua").is_none() {
        return Err("appended archive has no main.lua".into());
    }
    Ok(())
}

fn evaluate_love(subject: &Subject<'_>) -> Verdict {
    if let Err(reason) = love_game(subject) {
        return Verdict::Rejected(reason);
    }
    let natives = foreign_dlls(&app_dir(subject), LOVE_RUNTIME);
    if !natives.is_empty() {
        return Verdict::Rejected(format!(
            "ships native Lua modules for Windows: {}",
            natives.join(", ")
        ));
    }
    let version = subject
        .image
        .version_info()
        .ok()
        .flatten()
        .and_then(|v| v.get("ProductVersion").map(str::to_owned));
    let mut notes = Vec::new();
    if let Some(v) = &version {
        notes.push(format!("built with LÖVE {v}"));
    }
    Verdict::Candidate(Candidate {
        strategy: "engine",
        tier: Tier::Runtime,
        summary: "run the game archive with Linux LÖVE".into(),
        requires: vec![Requirement::run(
            "love",
            "runs the .love archive",
            subject.env,
        )],
        notes,
    })
}

impl Strategy for Engine {
    fn id(&self) -> &'static str {
        "engine"
    }

    fn evaluate(&self, subject: &Subject<'_>) -> Option<Verdict> {
        let d = detection(subject)?;
        Some(match d.variant {
            "godot" => evaluate_godot(subject),
            "love2d" => evaluate_love(subject),
            "unity" => Verdict::Rejected(
                "Unity players are built per platform; the Windows player cannot be swapped without the project".into(),
            ),
            "unreal" => Verdict::Rejected(
                "Unreal Engine games are compiled for Windows; only a Linux build from the project runs natively".into(),
            ),
            "gamemaker" => Verdict::Rejected(
                "GameMaker games embed the Windows runner".into(),
            ),
            _ => return None,
        })
    }

    fn prepare(&self, subject: &Subject<'_>, dest: &Path) -> Result<(Launch, PayloadInfo)> {
        let d = detection(subject).ok_or_else(|| Error::Unsupported("not a game".into()))?;
        fs::create_dir_all(dest)?;
        let (runner, program, reason) = match d.variant {
            "godot" => {
                let (pack, version) = godot_pack(subject).map_err(Error::Unsupported)?;
                let name = "game.pck".to_owned();
                match pack {
                    Pack::Embedded(start, end) => {
                        let bytes = subject
                            .image
                            .data()
                            .get(start..end)
                            .ok_or_else(|| Error::Malformed("pack outside the file".into()))?;
                        fs::write(dest.join(&name), bytes)?;
                    }
                    Pack::File(path) => {
                        fs::copy(path, dest.join(&name))?;
                    }
                }
                (
                    Runner::Engine {
                        binary: "godot".into(),
                        pre_args: vec!["--main-pack".into()],
                    },
                    name,
                    format!("Godot {version} pack written to game.pck"),
                )
            }
            "love2d" => {
                let (start, _) = overlay_zip(subject.image)
                    .ok_or_else(|| Error::Unsupported("no game archive".into()))?;
                let end = subject.image.overlay().map_or(0, |o| o.end);
                let bytes = subject
                    .image
                    .data()
                    .get(start..end)
                    .ok_or_else(|| Error::Malformed("archive outside the file".into()))?;
                fs::write(dest.join("game.love"), bytes)?;
                (
                    Runner::Engine {
                        binary: "love".into(),
                        pre_args: Vec::new(),
                    },
                    "game.love".to_owned(),
                    "game archive written to game.love".to_owned(),
                )
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "{other} games cannot run on a Linux engine build"
                )));
            }
        };
        let info = PayloadInfo {
            whole_directory: false,
            reason,
            exe: program.clone(),
            files: 1,
            skipped_links: Vec::new(),
            nested: None,
            icon: None,
        };
        let launch = Launch {
            runner,
            workdir: String::new(),
            program,
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        Ok((launch, info))
    }
}
