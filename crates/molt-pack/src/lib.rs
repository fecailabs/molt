//! Output packaging.
//!
//! A strategy fills `payload/`; this crate writes everything around it (the
//! launcher, desktop integration, icon and conversion record) and can turn
//! the finished bundle into a distributable archive.

pub mod bundle;
pub mod icon;
pub mod launcher;
pub mod shell;

pub use bundle::{Bundle, BundleSpec, Source, payload_dir, write};
