//! Import and delay-import tables.

use serde::Serialize;

use crate::headers::PeKind;
use crate::read::index;
use crate::{DirectoryEntry, Error, Image, Result};

/// Upper bound on import descriptors per table.
const MAX_DESCRIPTORS: usize = 4096;
/// Upper bound on imported symbols per DLL.
const MAX_THUNKS: usize = 65_536;
/// Longest DLL or symbol name accepted.
const MAX_NAME: usize = 4096;

/// Symbols imported from one DLL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Import {
    /// DLL name as written in the image (case preserved).
    pub dll: String,
    /// Whether this DLL is delay-loaded.
    pub delayed: bool,
    /// Imported symbols.
    pub symbols: Vec<ImportedSymbol>,
}

impl Import {
    /// DLL name lowercased, for case-insensitive comparisons.
    #[must_use]
    pub fn dll_lower(&self) -> String {
        self.dll.to_ascii_lowercase()
    }
}

/// One imported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportedSymbol {
    /// Imported by name.
    Name(String),
    /// Imported by ordinal.
    Ordinal(u16),
}

pub(crate) fn parse(image: &Image<'_>) -> Result<Vec<Import>> {
    let mut out = Vec::new();
    if let Some(dir) = image.directory(DirectoryEntry::Import) {
        parse_regular(image, dir.rva, &mut out)?;
    }
    if let Some(dir) = image.directory(DirectoryEntry::DelayImport) {
        parse_delayed(image, dir.rva, &mut out)?;
    }
    Ok(out)
}

fn parse_regular(image: &Image<'_>, table: u32, out: &mut Vec<Import>) -> Result<()> {
    let b = image.bytes();
    let start = image.rva_to_offset(table).ok_or(Error::UnmappedRva {
        what: "import table",
        rva: table,
    })?;
    for i in 0..MAX_DESCRIPTORS {
        let at = index("import descriptor", start, i, 20)?;
        let desc = b.slice("import descriptor", at, 20)?;
        if desc.iter().all(|&x| x == 0) {
            return Ok(());
        }
        let field = |o: usize| b.u32("import descriptor", at.saturating_add(o));
        let lookup = field(0)?;
        let name_rva = field(12)?;
        let iat = field(16)?;
        let dll = image.cstr_at_rva("import DLL name", name_rva, MAX_NAME)?;
        let thunks = if lookup != 0 { lookup } else { iat };
        let symbols = parse_thunks(image, thunks)?;
        out.push(Import {
            dll,
            delayed: false,
            symbols,
        });
    }
    Err(Error::Malformed {
        what: "import table",
        reason: "too many descriptors",
    })
}

fn parse_delayed(image: &Image<'_>, table: u32, out: &mut Vec<Import>) -> Result<()> {
    let b = image.bytes();
    let start = image.rva_to_offset(table).ok_or(Error::UnmappedRva {
        what: "delay import table",
        rva: table,
    })?;
    for i in 0..MAX_DESCRIPTORS {
        let at = index("delay import descriptor", start, i, 32)?;
        let desc = b.slice("delay import descriptor", at, 32)?;
        if desc.iter().all(|&x| x == 0) {
            return Ok(());
        }
        let field = |o: usize| b.u32("delay import descriptor", at.saturating_add(o));
        let attributes = field(0)?;
        // Attribute bit 0 clear means the fields are VAs (Visual C++ 6 era).
        let to_rva = |v: u32| -> Result<u32> {
            if attributes & 1 != 0 {
                return Ok(v);
            }
            let base =
                u32::try_from(image.optional().image_base).map_err(|_| Error::Malformed {
                    what: "delay import descriptor",
                    reason: "VA-based descriptor with a 64-bit image base",
                })?;
            v.checked_sub(base).ok_or(Error::Malformed {
                what: "delay import descriptor",
                reason: "VA below the image base",
            })
        };
        let dll = image.cstr_at_rva("delay import DLL name", to_rva(field(4)?)?, MAX_NAME)?;
        let names = field(16)?;
        let symbols = if names == 0 {
            Vec::new()
        } else {
            parse_thunks(image, to_rva(names)?)?
        };
        out.push(Import {
            dll,
            delayed: true,
            symbols,
        });
    }
    Err(Error::Malformed {
        what: "delay import table",
        reason: "too many descriptors",
    })
}

fn parse_thunks(image: &Image<'_>, rva: u32) -> Result<Vec<ImportedSymbol>> {
    if rva == 0 {
        return Ok(Vec::new());
    }
    let b = image.bytes();
    let start = image.rva_to_offset(rva).ok_or(Error::UnmappedRva {
        what: "import lookup table",
        rva,
    })?;
    let wide = image.optional().kind == PeKind::Pe32Plus;
    let stride = if wide { 8 } else { 4 };
    let mut symbols = Vec::new();
    for i in 0..MAX_THUNKS {
        let at = index("import thunk", start, i, stride)?;
        let (value, by_ordinal) = if wide {
            let v = b.u64("import thunk", at)?;
            (v, v & (1 << 63) != 0)
        } else {
            let v = u64::from(b.u32("import thunk", at)?);
            (v, v & (1 << 31) != 0)
        };
        if value == 0 {
            return Ok(symbols);
        }
        if by_ordinal {
            symbols.push(ImportedSymbol::Ordinal((value & 0xffff) as u16));
        } else {
            let hint_name = u32::try_from(value & 0x7fff_ffff).unwrap_or(u32::MAX);
            // Skip the two-byte hint.
            let name = image.cstr_at_rva("import name", hint_name.saturating_add(2), MAX_NAME)?;
            symbols.push(ImportedSymbol::Name(name));
        }
    }
    Err(Error::Malformed {
        what: "import lookup table",
        reason: "too many entries",
    })
}
