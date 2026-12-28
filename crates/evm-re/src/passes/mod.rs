//! Built-in analysis passes, one directory each, discovered by `build.rs`.
//! See `crates/evm-re/PASSES.md` for adding one.

use crate::pipeline::Pass;

/// A registered pass: each `passes/<id>/mod.rs` exports `pub(crate) const ENTRY: Entry`.
pub(crate) type Entry = &'static dyn Pass;

include!(concat!(env!("OUT_DIR"), "/registry__passes.rs"));
