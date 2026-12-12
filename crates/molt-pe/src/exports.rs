//! Export directory.

use serde::Serialize;

use crate::read::{Bytes, index, to_usize};
use crate::{DirectoryEntry, Error, Image, Result};

/// Upper bound on exported functions.
const MAX_EXPORTS: u32 = 65_536;
/// Longest export or forwarder name accepted.
const MAX_NAME: usize = 4096;

/// The export table of a DLL (or of an executable that exports symbols).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Exports {
    /// Name the module was linked as.
    pub module: Option<String>,
    /// Exported functions, by ordinal.
    pub functions: Vec<Export>,
}

/// One exported function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Export {
    /// Ordinal (base-adjusted).
    pub ordinal: u32,
    /// Name, when exported by name.
    pub name: Option<String>,
    /// RVA of the code, or 0 for a forwarder.
    pub rva: u32,
    /// `OTHERDLL.Function` when the export forwards to another module.
    pub forwarder: Option<String>,
}

pub(crate) fn parse(image: &Image<'_>) -> Result<Option<Exports>> {
    let Some(dir) = image.directory(DirectoryEntry::Export) else {
        return Ok(None);
    };
    let header = Bytes::new(image.read_rva("export directory", dir.rva, 40)?);
    let module_name_rva = header.u32("export directory", 12)?;
    let base = header.u32("export directory", 16)?;
    let function_count = header.u32("export directory", 20)?;
    let name_count = header.u32("export directory", 24)?;
    let functions_rva = header.u32("export directory", 28)?;
    let name_table_rva = header.u32("export directory", 32)?;
    let ordinals_rva = header.u32("export directory", 36)?;
    if function_count > MAX_EXPORTS || name_count > function_count.max(MAX_EXPORTS) {
        return Err(Error::Malformed {
            what: "export directory",
            reason: "too many exports",
        });
    }
    let module = if module_name_rva == 0 {
        None
    } else {
        image
            .cstr_at_rva("export module name", module_name_rva, MAX_NAME)
            .ok()
    };

    let n_functions = to_usize(function_count);
    let n_names = to_usize(name_count);
    let table = |rva: u32, len: usize, what: &'static str| -> Result<Bytes<'_>> {
        if len == 0 {
            return Ok(Bytes::new(&[]));
        }
        Ok(Bytes::new(image.read_rva(what, rva, len)?))
    };
    let functions = table(
        functions_rva,
        n_functions.saturating_mul(4),
        "export functions",
    )?;
    let names = table(name_table_rva, n_names.saturating_mul(4), "export names")?;
    let ordinals = table(ordinals_rva, n_names.saturating_mul(2), "export ordinals")?;

    let mut by_index: Vec<Option<String>> = vec![None; n_functions];
    for i in 0..n_names {
        let slot = usize::from(ordinals.u16("export ordinal", index("export ordinal", 0, i, 2)?)?);
        let name_at = names.u32("export name", index("export name", 0, i, 4)?)?;
        let name = image.cstr_at_rva("export name", name_at, MAX_NAME)?;
        if let Some(entry) = by_index.get_mut(slot) {
            *entry = Some(name);
        }
    }

    let dir_end = dir.rva.saturating_add(dir.size);
    let mut out = Vec::new();
    for (i, name) in by_index.into_iter().enumerate() {
        let rva = functions.u32("export function", index("export function", 0, i, 4)?)?;
        if rva == 0 {
            continue;
        }
        // An address inside the export directory is a forwarder string.
        let forwarder = (rva >= dir.rva && rva < dir_end)
            .then(|| image.cstr_at_rva("export forwarder", rva, MAX_NAME).ok())
            .flatten();
        out.push(Export {
            ordinal: base.saturating_add(u32::try_from(i).unwrap_or(u32::MAX)),
            name,
            rva: if forwarder.is_some() { 0 } else { rva },
            forwarder,
        });
    }
    Ok(Some(Exports {
        module,
        functions: out,
    }))
}
