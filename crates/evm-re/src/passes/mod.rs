//! Zero-touch analysis pass registry.
//!
//! Every file or directory member of `src/passes/` is discovered by `build.rs` and must export
//! `pub(crate) const ENTRY: Entry` describing its stable id, version, and factory.

use crate::pipeline::Pass;

/// Registry metadata for one analysis pass.
#[derive(Clone, Copy)]
pub struct Entry {
    /// Stable pass id; must equal the module/directory name.
    pub id: &'static str,
    /// Pass implementation version folded into the engine fingerprint.
    pub version: u32,
    /// Factory creating a fresh pass instance.
    pub create: fn() -> Box<dyn Pass>,
}

include!(concat!(env!("OUT_DIR"), "/registry__passes.rs"));
