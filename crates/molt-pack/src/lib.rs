//! Output packaging.
//!
//! A strategy fills `payload/`; this crate writes everything around it (the
//! launcher, desktop integration, icon and conversion record) and can turn
//! the finished bundle into a tarball, an `AppImage` or a Flatpak.

pub mod appimage;
pub mod bundle;
pub mod flatpak;
pub mod icon;
pub mod launcher;
pub mod meta;
pub mod shell;
pub mod tarball;

pub use bundle::{Bundle, BundleSpec, Source, payload_dir, write};
pub use meta::BundleMeta;
