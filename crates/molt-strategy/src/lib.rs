//! Conversion strategies.
//!
//! A strategy takes a classified executable and produces a Linux artifact:
//! a native rebuild, an extracted payload running on a Linux runtime, or a
//! Wine/Proton prefix with a launcher. Every strategy states its
//! preconditions up front and ships a verification step, so a plan can be
//! checked before anything is written to disk.
