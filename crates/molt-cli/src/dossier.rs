//! `molt dossier`.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use molt_recover::{Options, build};
use molt_strategy::Environment;
use serde::Serialize;

use crate::input::Input;
use crate::report;

#[derive(Serialize)]
struct DossierReport<'a> {
    written: &'a molt_recover::Written,
    dossier: &'a molt_recover::Dossier,
}

pub(crate) fn run(
    input: &Path,
    app_dir: Option<&Path>,
    workspace: &Path,
    overwrite: bool,
    json: bool,
    out: &mut impl Write,
) -> Result<()> {
    if workspace.exists() && workspace.read_dir()?.next().is_some() {
        if !overwrite {
            bail!(
                "{} is not empty; pass --overwrite to rebuild the dossier",
                workspace.display()
            );
        }
        if !workspace.join("dossier.json").is_file() {
            bail!(
                "{} exists and is not a dossier workspace; refusing to replace it",
                workspace.display()
            );
        }
        std::fs::remove_dir_all(workspace)?;
    }
    let source = Input::load(input)?;
    let env = Environment::probe();
    let (dossier, written) = build(&Options {
        input,
        app_dir,
        workspace,
        env: &env,
    })
    .with_context(|| format!("cannot build a dossier for {}", input.display()))?;

    if json {
        return report::json(
            out,
            "dossier",
            &source.info(),
            &DossierReport {
                written: &written,
                dossier: &dossier,
            },
        );
    }
    let r = &dossier.recovery;
    writeln!(out, "dossier     {}", written.workspace.display())?;
    writeln!(out, "program     {} ({})", dossier.app.name, dossier.app.id)?;
    if let Some(i) = &dossier.installer {
        writeln!(out, "installer   {i}, unpacked")?;
    }
    if let Some(d) = dossier.analysis.detections.first() {
        writeln!(out, "class       {}/{}", d.family, d.variant)?;
    }
    writeln!(
        out,
        "recovered   {} ({} files){}",
        r.kind,
        r.files,
        r.source_dir
            .as_deref()
            .map(|p| format!(" in {p}"))
            .unwrap_or_default()
    )?;
    let windows = r
        .native_modules
        .iter()
        .filter(|m| m.platform == "windows" && !m.linux_build_present)
        .count();
    if windows > 0 {
        writeln!(
            out,
            "native      {windows} Windows-only native module(s) to replace"
        )?;
    }
    writeln!(
        out,
        "interface   {} dialogs, {} menus, {} strings",
        dossier.ui_counts.get("dialogs").copied().unwrap_or(0),
        dossier.ui_counts.get("menus").copied().unwrap_or(0),
        dossier.ui_counts.get("strings").copied().unwrap_or(0)
    )?;
    if let Some(s) = dossier.stacks.first() {
        writeln!(out, "stack       {}", s.stack)?;
    }
    writeln!(out, "read        {}", written.summary.display())?;
    writeln!(out, "ledger      {}", written.ledger.display())?;
    Ok(())
}
