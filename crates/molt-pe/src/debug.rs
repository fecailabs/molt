//! Debug directory.

use crate::read::{Bytes, index, to_usize};
use crate::{DirectoryEntry, Image, Result};

const ENTRY_SIZE: usize = 28;
const MAX_ENTRIES: usize = 64;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;

pub(crate) fn pdb_path(image: &Image<'_>) -> Result<Option<String>> {
    let Some(dir) = image.directory(DirectoryEntry::Debug) else {
        return Ok(None);
    };
    let count = (to_usize(dir.size) / ENTRY_SIZE).min(MAX_ENTRIES);
    let table =
        Bytes::new(image.read_rva("debug directory", dir.rva, count.saturating_mul(ENTRY_SIZE))?);
    let b = image.bytes();
    for i in 0..count {
        let at = index("debug entry", 0, i, ENTRY_SIZE)?;
        if table.u32("debug entry", at.saturating_add(12))? != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let size = to_usize(table.u32("debug entry", at.saturating_add(16))?);
        let file_offset = to_usize(table.u32("debug entry", at.saturating_add(24))?);
        let Ok(data) = b.slice("CodeView record", file_offset, size) else {
            continue;
        };
        // RSDS: signature, 16-byte GUID, 4-byte age, NUL-terminated path.
        if data.get(..4) == Some(b"RSDS".as_slice()) && size > 24 {
            let cv = Bytes::new(data);
            return cv.cstr("PDB path", 24, size.saturating_sub(24)).map(Some);
        }
    }
    Ok(None)
}
