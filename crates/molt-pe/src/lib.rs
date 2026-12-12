//! Portable Executable (PE/COFF) parsing.
//!
//! This crate reads Windows executables without running them and exposes the
//! facts the rest of molt builds on: machine type, subsystem, imports, the CLR
//! header, resources, overlay data and the Authenticode signature.
//!
//! Parsing is bounds-checked throughout. Malformed input produces an
//! [`Error`], never a panic, and every table walk has a hard upper limit so
//! hostile files cannot cause unbounded work.

mod clr;
mod debug;
mod exports;
mod headers;
mod imports;
mod read;
mod resources;
mod summary;
mod ui;
mod version;

use std::ops::Range;

use serde::Serialize;
use thiserror::Error;

pub use clr::{ClrFlags, ClrInfo};
pub use exports::{Export, Exports};
pub use headers::{
    CoffHeader, DataDirectory, DirectoryEntry, DllCharacteristics, FileCharacteristics, Machine,
    OptionalHeader, PeKind, Section, Subsystem,
};
pub use imports::{Import, ImportedSymbol};
pub use resources::{Resource, ResourceId, ResourceType};
pub use summary::{ManifestSummary, OverlaySummary, SectionSummary, Summary, entropy};
pub use ui::{Control, Dialog, Menu, MenuItem, UiResources, UiString};
pub use version::VersionInfo;

use read::{Bytes, to_usize};

/// Errors returned while reading a PE image.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input does not start with an `MZ` DOS header.
    #[error("not a PE image: missing MZ signature")]
    NotMz,
    /// The DOS header points at something that is not a `PE\0\0` signature.
    #[error("not a PE image: missing PE signature at offset {0:#x}")]
    NotPe(usize),
    /// A structure extends past the end of the input.
    #[error("truncated image: {what} needs {needed} bytes at offset {offset:#x}")]
    Truncated {
        /// Name of the structure being read.
        what: &'static str,
        /// File offset of the structure.
        offset: usize,
        /// Number of bytes the structure needs.
        needed: usize,
    },
    /// A structure is present but its contents are invalid.
    #[error("malformed {what}: {reason}")]
    Malformed {
        /// Name of the structure being read.
        what: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A relative virtual address does not map to any data in the file.
    #[error("{what} at RVA {rva:#x} is not backed by file data")]
    UnmappedRva {
        /// Name of the structure being read.
        what: &'static str,
        /// The address that could not be mapped.
        rva: u32,
    },
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// A parsed PE image borrowing the input bytes.
#[derive(Debug, Clone)]
pub struct Image<'a> {
    bytes: Bytes<'a>,
    raw: &'a [u8],
    pe_offset: usize,
    coff: CoffHeader,
    optional: OptionalHeader,
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    /// Parses the headers and section table of `data`.
    ///
    /// Directory contents (imports, resources, CLR metadata) are parsed lazily
    /// by the accessor methods, so a damaged directory does not prevent the
    /// headers from being read.
    ///
    /// # Errors
    ///
    /// Returns an error if `data` is not a PE image or its headers are
    /// truncated or inconsistent.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let bytes = Bytes::new(data);
        let parsed = headers::parse(bytes)?;
        Ok(Self {
            bytes,
            raw: data,
            pe_offset: parsed.pe_offset,
            coff: parsed.coff,
            optional: parsed.optional,
            sections: parsed.sections,
        })
    }

    /// The raw input bytes.
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.raw
    }

    /// File offset of the `PE\0\0` signature.
    #[must_use]
    pub const fn pe_offset(&self) -> usize {
        self.pe_offset
    }

    /// The COFF file header.
    #[must_use]
    pub const fn coff(&self) -> &CoffHeader {
        &self.coff
    }

    /// The optional header.
    #[must_use]
    pub const fn optional(&self) -> &OptionalHeader {
        &self.optional
    }

    /// The section table.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Finds a section by its (possibly truncated) name.
    #[must_use]
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Returns the bytes of a section as stored in the file.
    ///
    /// # Errors
    ///
    /// Returns an error if the section's raw data lies outside the file.
    pub fn section_data(&self, section: &Section) -> Result<&'a [u8]> {
        let start = section.loader_raw_offset();
        let len = to_usize(section.raw_size).min(self.bytes.len().saturating_sub(start));
        self.bytes.slice("section data", start, len)
    }

    /// Returns a data directory if it is present and non-empty.
    #[must_use]
    pub fn directory(&self, entry: DirectoryEntry) -> Option<DataDirectory> {
        self.optional
            .data_directories
            .get(entry as usize)
            .copied()
            .filter(|d| d.rva != 0 && d.size != 0)
    }

    /// Maps a relative virtual address to a file offset.
    #[must_use]
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.optional.size_of_headers {
            let offset = to_usize(rva);
            return (offset < self.bytes.len()).then_some(offset);
        }
        self.sections.iter().find_map(|s| {
            let delta = rva.checked_sub(s.virtual_address)?;
            if delta >= s.raw_size || delta >= s.virtual_size.max(s.raw_size) {
                return None;
            }
            let offset = s.loader_raw_offset().checked_add(to_usize(delta))?;
            (offset < self.bytes.len()).then_some(offset)
        })
    }

    /// Returns `len` bytes of file data starting at `rva`.
    ///
    /// # Errors
    ///
    /// Returns an error if the range is not backed by file data.
    pub fn read_rva(&self, what: &'static str, rva: u32, len: usize) -> Result<&'a [u8]> {
        let offset = self
            .rva_to_offset(rva)
            .ok_or(Error::UnmappedRva { what, rva })?;
        self.bytes.slice(what, offset, len)
    }

    /// Reads a NUL-terminated ASCII string at `rva`.
    pub(crate) fn cstr_at_rva(&self, what: &'static str, rva: u32, max: usize) -> Result<String> {
        let offset = self
            .rva_to_offset(rva)
            .ok_or(Error::UnmappedRva { what, rva })?;
        self.bytes.cstr(what, offset, max)
    }

    pub(crate) const fn bytes(&self) -> Bytes<'a> {
        self.bytes
    }

    /// Parses the import and delay-import tables.
    ///
    /// # Errors
    ///
    /// Returns an error if either table is malformed.
    pub fn imports(&self) -> Result<Vec<Import>> {
        imports::parse(self)
    }

    /// Parses the export table, if the image has one.
    ///
    /// # Errors
    ///
    /// Returns an error if the export directory is malformed.
    pub fn exports(&self) -> Result<Option<Exports>> {
        exports::parse(self)
    }

    /// Parses string tables, menus and dialog templates.
    ///
    /// # Errors
    ///
    /// Returns an error if the resource tree is malformed. Individual
    /// malformed menus or dialogs are skipped.
    pub fn ui_resources(&self) -> Result<UiResources> {
        ui::parse(self)
    }

    /// Parses the CLR (.NET) header, if the image has one.
    ///
    /// # Errors
    ///
    /// Returns an error if the CLR directory is present but malformed.
    pub fn clr(&self) -> Result<Option<ClrInfo>> {
        clr::parse(self)
    }

    /// Walks the resource tree.
    ///
    /// # Errors
    ///
    /// Returns an error if the resource directory is malformed.
    pub fn resources(&self) -> Result<Vec<Resource>> {
        resources::parse(self)
    }

    /// Returns the bytes of a resource.
    ///
    /// # Errors
    ///
    /// Returns an error if the resource data lies outside the file.
    pub fn resource_data(&self, resource: &Resource) -> Result<&'a [u8]> {
        self.read_rva("resource data", resource.rva, to_usize(resource.size))
    }

    /// Parses the `VS_VERSIONINFO` resource, if present.
    ///
    /// # Errors
    ///
    /// Returns an error if the resource tree or version block is malformed.
    pub fn version_info(&self) -> Result<Option<VersionInfo>> {
        version::parse(self)
    }

    /// Returns the embedded application manifest as text, if present.
    ///
    /// # Errors
    ///
    /// Returns an error if the resource tree is malformed.
    pub fn manifest(&self) -> Result<Option<String>> {
        resources::manifest(self)
    }

    /// Rebuilds the first icon group as a standalone `.ico` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the icon resources are malformed.
    pub fn icon(&self) -> Result<Option<Vec<u8>>> {
        resources::icon(self)
    }

    /// Returns the PDB path recorded in the `CodeView` debug entry, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the debug directory is malformed.
    pub fn pdb_path(&self) -> Result<Option<String>> {
        debug::pdb_path(self)
    }

    /// File range of the Authenticode signature, if present.
    #[must_use]
    pub fn signature(&self) -> Option<Range<usize>> {
        // The security directory holds a file offset, not an RVA.
        let dir = self.directory(DirectoryEntry::Security)?;
        let start = to_usize(dir.rva);
        let end = start.checked_add(to_usize(dir.size))?;
        (end <= self.bytes.len()).then_some(start..end)
    }

    /// File offset where the loader-mapped part of the image ends.
    #[must_use]
    pub fn mapped_end(&self) -> usize {
        self.sections
            .iter()
            .filter(|s| s.raw_size != 0)
            .filter_map(|s| s.loader_raw_offset().checked_add(to_usize(s.raw_size)))
            .fold(to_usize(self.optional.size_of_headers), usize::max)
            .min(self.bytes.len())
    }

    /// File range of data appended after the last section, excluding the
    /// Authenticode signature.
    #[must_use]
    pub fn overlay(&self) -> Option<Range<usize>> {
        let mut start = self.mapped_end();
        // GNU toolchains append the COFF symbol and string tables right
        // after the last section; they are not overlay data.
        if let Some(sym) = self.symbol_table() {
            if sym.start >= start && sym.start <= start.saturating_add(0x200) {
                start = sym.end;
            }
        }
        let mut end = self.bytes.len();
        if let Some(sig) = self.signature() {
            if sig.end == end && sig.start >= start {
                end = sig.start;
            }
        }
        (end > start).then_some(start..end)
    }

    /// File range of the COFF symbol and string tables, if present.
    #[must_use]
    pub fn symbol_table(&self) -> Option<Range<usize>> {
        headers::symbol_table(self.bytes, &self.coff)
    }

    /// Whether the DOS stub carries an MSVC `Rich` header.
    #[must_use]
    pub fn has_rich_header(&self) -> bool {
        self.raw
            .get(0x40..self.pe_offset)
            .is_some_and(|stub| stub.windows(4).any(|w| w == b"Rich"))
    }

    /// Searches the whole file for `needle`.
    #[must_use]
    pub fn contains(&self, needle: &[u8]) -> bool {
        memchr::memmem::find(self.raw, needle).is_some()
    }

    /// Searches the whole file for `needle` and returns the first offset.
    #[must_use]
    pub fn find(&self, needle: &[u8]) -> Option<usize> {
        memchr::memmem::find(self.raw, needle)
    }
}

/// A file range in a serialisable form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FileRange {
    /// Offset of the first byte.
    pub offset: usize,
    /// Number of bytes.
    pub size: usize,
}

impl From<Range<usize>> for FileRange {
    fn from(r: Range<usize>) -> Self {
        Self {
            offset: r.start,
            size: r.end.saturating_sub(r.start),
        }
    }
}
