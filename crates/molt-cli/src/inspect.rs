//! `molt inspect`.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use molt_pe::{Image, ImportedSymbol, Summary};

use crate::input::Input;
use crate::report;

pub(crate) fn run(path: &Path, json: bool, out: &mut impl Write) -> Result<()> {
    let input = Input::load(path)?;
    let image = Image::parse(&input.data)
        .with_context(|| format!("{} is not a valid PE image", path.display()))?;
    let summary = image.summary();
    if json {
        report::json(out, "inspect", &input.info(), &summary)
    } else {
        text(out, &input, &summary)
    }
}

fn text(out: &mut impl Write, input: &Input, s: &Summary) -> Result<()> {
    let info = input.info();
    writeln!(out, "file        {}", info.path)?;
    writeln!(out, "sha256      {}", info.sha256)?;
    writeln!(out, "size        {} bytes", s.size)?;
    writeln!(
        out,
        "type        {} {} {}{}",
        s.format,
        s.machine,
        s.subsystem,
        if s.is_dll { " dll" } else { "" }
    )?;
    writeln!(out, "linker      {}", s.linker_version)?;
    writeln!(out, "min os      {}", s.os_version)?;
    if !s.security_features.is_empty() {
        writeln!(out, "hardening   {}", s.security_features.join(", "))?;
    }
    if let Some(v) = &s.version {
        for key in [
            "ProductName",
            "CompanyName",
            "FileDescription",
            "FileVersion",
        ] {
            if let Some(value) = v.get(key).filter(|v| !v.is_empty()) {
                writeln!(out, "{:<12}{value}", key_label(key))?;
            }
        }
    }
    if let Some(clr) = &s.clr {
        writeln!(
            out,
            ".net        {} (cor {}.{}){}",
            clr.metadata_version,
            clr.runtime_version.0,
            clr.runtime_version.1,
            if clr.is_mixed_mode() {
                " mixed-mode"
            } else {
                ""
            }
        )?;
    }
    if let Some(m) = &s.manifest {
        if let Some(level) = &m.execution_level {
            writeln!(out, "elevation   {level}")?;
        }
    }
    if let Some(pdb) = &s.pdb_path {
        writeln!(out, "pdb         {pdb}")?;
    }
    if s.rich_header {
        writeln!(out, "rich header yes")?;
    }
    tables(out, s)
}

fn tables(out: &mut impl Write, s: &Summary) -> Result<()> {
    writeln!(out, "\nsections")?;
    for sec in &s.sections {
        writeln!(
            out,
            "  {:<16} {} rva {:#010x} vsize {:>9} raw {:>9} entropy {:.2}",
            sec.name,
            sec.permissions,
            sec.virtual_address,
            sec.virtual_size,
            sec.raw_size,
            sec.entropy
        )?;
    }

    if !s.imports.is_empty() {
        writeln!(out, "\nimports")?;
        for imp in &s.imports {
            let names = imp
                .symbols
                .iter()
                .filter(|s| matches!(s, ImportedSymbol::Name(_)))
                .count();
            let ords = imp.symbols.len().saturating_sub(names);
            writeln!(
                out,
                "  {:<40} {:>4} by name {:>4} by ordinal{}",
                imp.dll,
                names,
                ords,
                if imp.delayed { "  (delay-load)" } else { "" }
            )?;
        }
    }

    if !s.resources.is_empty() {
        writeln!(out, "\nresources")?;
        for (kind, count) in &s.resources {
            writeln!(out, "  {kind:<14} {count}")?;
        }
    }

    if let Some(o) = &s.overlay {
        writeln!(
            out,
            "\noverlay     {} bytes at {:#x}, entropy {:.2}",
            o.size, o.offset, o.entropy
        )?;
    }
    if let Some(sig) = &s.signature {
        writeln!(out, "signature   {} bytes at {:#x}", sig.size, sig.offset)?;
    }
    for w in &s.warnings {
        writeln!(out, "warning     {w}")?;
    }
    Ok(())
}

fn key_label(key: &str) -> &'static str {
    match key {
        "ProductName" => "product",
        "CompanyName" => "company",
        "FileDescription" => "description",
        _ => "version",
    }
}
