//! Portable Executable (PE/COFF) parsing.
//!
//! This crate reads Windows executables without running them and exposes the
//! facts the rest of molt builds on: machine type, subsystem, imports, the CLR
//! header, resources, overlay data and the Authenticode signature.
//!
//! Parsing is bounds-checked throughout. Malformed input produces an
//! [`Error`], never a panic.

use thiserror::Error;

/// Errors returned while reading a PE image.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The input does not start with an `MZ` DOS header.
    #[error("not a PE image: missing MZ signature")]
    NotMz,
    /// The DOS header points at something that is not a `PE\0\0` signature.
    #[error("not a PE image: missing PE signature at offset {0:#x}")]
    NotPe(u32),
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
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
