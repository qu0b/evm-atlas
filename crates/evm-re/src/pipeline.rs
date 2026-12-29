//! The analysis pass pipeline.
//!
//! Passes live in `src/passes/<id>/mod.rs` and are discovered by `build.rs`. The pipeline runs
//! them in a deterministic dependency order. A pass that returns an error or panics has its
//! changes rolled back and a [`Diagnostic`] recorded, and every pass that requires it is skipped.

use crate::analysis::{
    ANALYSIS_VERSION, ContractAnalysis, Diagnostic, DiagnosticKind, EngineStamp, Section,
};
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Everything a pass can read, plus the analysis it writes into.
pub struct Cx<'a> {
    pub raw_bytecode: &'a [u8],
    /// The listing: all bytes, including data that the contract stores or that lies behind its code.
    pub insns: &'a [Instruction],
    pub cfg: &'a ControlFlowGraph,
    /// The blocks of `cfg` that a call can run. Findings come from these. The rest is data, which a pass may read
    /// if the code does, but not take for code.
    pub runnable: &'a ControlFlowGraph,
    pub analysis: &'a mut ContractAnalysis,
}

impl Cx<'_> {
    /// Store `data` as the section of `pass`.
    pub fn write_section(
        &mut self,
        pass: &dyn Pass,
        data: &impl Serialize,
    ) -> Result<(), PassError> {
        let data = serde_json::to_value(data).map_err(|e| PassError(e.to_string()))?;
        let version = pass.version();
        let section = Section { version, data };
        self.analysis.sections.insert(pass.id().into(), section);
        Ok(())
    }
}

/// The passes that fill the fields of [`ContractAnalysis`] itself. The others write sections.
pub(crate) const CORE_PASSES: [&str; 3] = ["dispatch", "proxy", "symbolic"];

/// Panics if a pass has failed that `analysis` cannot do without. A section that is missing shows it, but the fields of
/// the report have no value for "unknown". With `any`, panics if any pass has failed.
pub(crate) fn assert_usable(analysis: &ContractAnalysis, any: bool) {
    for failure in &analysis.diagnostics {
        let Diagnostic {
            pass,
            kind,
            message,
        } = failure;
        let has_result = matches!(
            kind,
            DiagnosticKind::ExplorationCap | DiagnosticKind::UndefinedOpcode
        );
        let is_optional = !any && !CORE_PASSES.contains(&pass.as_str());
        assert!(has_result || is_optional, "pass `{pass}`: {message}");
    }
}

/// A pass failure that is reported as a diagnostic instead of aborting the analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassError(pub String);

pub trait Pass: Sync {
    /// Unique id; must equal the pass's directory name under `src/passes/`.
    fn id(&self) -> &'static str;
    /// Bump when the pass's output changes for the same input; feeds the engine fingerprint.
    fn version(&self) -> u32;
    /// Ids of passes that must succeed before this one runs.
    fn requires(&self) -> &'static [&'static str] {
        &[]
    }
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    DuplicateId(&'static str),
    UnknownDependency {
        pass: &'static str,
        requires: &'static str,
    },
    Cycle(Vec<&'static str>),
}

/// A validated set of passes in execution order.
pub struct Pipeline {
    passes: Vec<&'static dyn Pass>,
    stamp: EngineStamp,
}

impl Pipeline {
    /// All passes in `src/passes/`.
    pub fn standard() -> Self {
        Self::new(crate::passes::all()).expect("the built-in pass registry is a valid DAG")
    }

    /// Order `passes` topologically, breaking ties by id so the order is deterministic.
    pub fn new(passes: Vec<&'static dyn Pass>) -> Result<Self, PipelineError> {
        let mut by_id: BTreeMap<&'static str, &'static dyn Pass> = BTreeMap::new();
        for p in passes {
            if by_id.insert(p.id(), p).is_some() {
                return Err(PipelineError::DuplicateId(p.id()));
            }
        }
        for p in by_id.values() {
            if let Some(&missing) = p.requires().iter().find(|r| !by_id.contains_key(*r)) {
                return Err(PipelineError::UnknownDependency {
                    pass: p.id(),
                    requires: missing,
                });
            }
        }
        let mut done: BTreeSet<&'static str> = BTreeSet::new();
        let mut order = Vec::with_capacity(by_id.len());
        while order.len() < by_id.len() {
            let next = by_id
                .values()
                .find(|p| !done.contains(p.id()) && p.requires().iter().all(|r| done.contains(r)));
            let Some(&next) = next else {
                let stuck = by_id
                    .keys()
                    .filter(|id| !done.contains(*id))
                    .copied()
                    .collect();
                return Err(PipelineError::Cycle(stuck));
            };
            done.insert(next.id());
            order.push(next);
        }
        let stamp = stamp_of(&order, env!("EVM_RE_SOURCE_DIGEST"));
        Ok(Self {
            passes: order,
            stamp,
        })
    }

    /// Pass ids in execution order.
    pub fn ids(&self) -> Vec<&'static str> {
        self.passes.iter().map(|p| p.id()).collect()
    }

    /// Identifies this engine build and pass set.
    ///
    /// The source of the crate is part of it. Most changes to a report come from code that several
    /// passes share, where nobody thinks of raising the version of a pass. A stored report with an
    /// unchanged fingerprint is therefore up to date; one with another fingerprint may still be.
    pub fn stamp(&self) -> &EngineStamp {
        &self.stamp
    }

    /// Run every pass over `cx`, then stamp the analysis.
    pub fn run(&self, cx: &mut Cx<'_>) {
        let mut failed: BTreeSet<&'static str> = BTreeSet::new();
        for pass in &self.passes {
            let id = pass.id();
            if let Some(dep) = pass.requires().iter().find(|r| failed.contains(*r)) {
                failed.insert(id);
                cx.analysis.diagnostics.push(Diagnostic {
                    pass: id.into(),
                    kind: DiagnosticKind::SkippedDependency,
                    message: format!("skipped because `{dep}` did not complete"),
                });
                continue;
            }
            let snapshot = cx.analysis.clone();
            let outcome = catch_unwind(AssertUnwindSafe(|| pass.run(cx)));
            let (kind, message) = match outcome {
                Ok(Ok(())) => continue,
                Ok(Err(PassError(msg))) => (DiagnosticKind::Error, msg),
                Err(payload) => (DiagnosticKind::Panic, panic_message(payload.as_ref())),
            };
            *cx.analysis = snapshot;
            failed.insert(id);
            cx.analysis.diagnostics.push(Diagnostic {
                pass: id.into(),
                kind,
                message,
            });
        }
        cx.analysis.engine = Some(self.stamp.clone());
    }
}

fn stamp_of(passes: &[&dyn Pass], source: &str) -> EngineStamp {
    let mut desc = format!("analysis={ANALYSIS_VERSION};source={source}");
    let mut versions: Vec<_> = passes.iter().map(|p| (p.id(), p.version())).collect();
    versions.sort();
    for (id, version) in versions {
        desc.push_str(&format!(";{id}@{version}"));
    }
    let digest = crate::keccak256_hex(desc.as_bytes());
    EngineStamp {
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        fingerprint: digest[2..18].to_string(),
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic with a non-string payload".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::DiagnosticKind;

    const PROBE: &str =
        "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

    struct Boom;
    impl Pass for Boom {
        fn id(&self) -> &'static str {
            "boom"
        }
        fn version(&self) -> u32 {
            1
        }
        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.codehash = "corrupted".into();
            cx.analysis.dispatch.functions.clear();
            panic!("boom pass exploded");
        }
    }

    struct NeedsBoom;
    impl Pass for NeedsBoom {
        fn id(&self) -> &'static str {
            "needs_boom"
        }
        fn version(&self) -> u32 {
            1
        }
        fn requires(&self) -> &'static [&'static str] {
            &["boom"]
        }
        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.codehash = "should not run".into();
            Ok(())
        }
    }

    struct Fails;
    impl Pass for Fails {
        fn id(&self) -> &'static str {
            "fails"
        }
        fn version(&self) -> u32 {
            1
        }
        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.raw_len = 0;
            Err(PassError("no luck".into()))
        }
    }

    /// A pass named `name` requiring `deps`, for ordering tests.
    struct Node(&'static str, &'static [&'static str]);
    impl Pass for Node {
        fn id(&self) -> &'static str {
            self.0
        }
        fn version(&self) -> u32 {
            1
        }
        fn requires(&self) -> &'static [&'static str] {
            self.1
        }
        fn run(&self, _: &mut Cx<'_>) -> Result<(), PassError> {
            Ok(())
        }
    }

    /// Writes how many functions `dispatch` has found, and ends with the given result.
    struct Counts(&'static str, Result<(), &'static str>);
    impl Pass for Counts {
        fn id(&self) -> &'static str {
            self.0
        }
        fn version(&self) -> u32 {
            7
        }
        fn requires(&self) -> &'static [&'static str] {
            &["dispatch"]
        }
        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            let functions = cx.analysis.dispatch.functions.len();
            cx.write_section(self, &BTreeMap::from([("functions", functions)]))?;
            self.1.map_err(|message| PassError(message.into()))
        }
    }

    fn analyze_with(pipeline: &Pipeline) -> ContractAnalysis {
        let raw = crate::decode_hex_bytecode(PROBE).unwrap();
        crate::analyze_with_pipeline(&raw, pipeline).0
    }

    #[test]
    fn registry_ids_are_unique_and_match_directories() {
        let ids: Vec<_> = crate::passes::all().iter().map(|p| p.id()).collect();
        assert_eq!(ids, crate::passes::NAMES);
        let unique: BTreeSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
        assert!(CORE_PASSES.iter().all(|id| ids.contains(id)));
    }

    #[test]
    fn topological_order_is_deterministic() {
        static C: Node = Node("c", &["a"]);
        static A: Node = Node("a", &[]);
        static B: Node = Node("b", &["c", "a"]);
        static D: Node = Node("d", &[]);
        let want = ["a", "c", "b", "d"];
        let perms: [Vec<&'static dyn Pass>; 3] = [
            vec![&C, &A, &B, &D],
            vec![&D, &B, &C, &A],
            vec![&A, &B, &C, &D],
        ];
        for passes in perms {
            assert_eq!(Pipeline::new(passes).unwrap().ids(), want);
        }
    }

    #[test]
    fn invalid_graphs_are_rejected() {
        static X: Node = Node("x", &["y"]);
        static Y: Node = Node("y", &["x"]);
        static Z: Node = Node("z", &["missing"]);
        assert_eq!(
            Pipeline::new(vec![&X, &Y]).err(),
            Some(PipelineError::Cycle(vec!["x", "y"]))
        );
        assert_eq!(
            Pipeline::new(vec![&Z]).err(),
            Some(PipelineError::UnknownDependency {
                pass: "z",
                requires: "missing"
            })
        );
        assert_eq!(
            Pipeline::new(vec![&X, &X]).err(),
            Some(PipelineError::DuplicateId("x"))
        );
    }

    #[test]
    fn panicking_pass_is_rolled_back_and_skips_dependents() {
        let mut passes = crate::passes::all();
        passes.extend([&Boom as &dyn Pass, &NeedsBoom, &Fails]);
        let got = analyze_with(&Pipeline::new(passes).unwrap());
        let clean = analyze_with(&Pipeline::standard());

        let diag: Vec<_> = got
            .diagnostics
            .iter()
            .map(|d| (d.pass.as_str(), d.kind.clone()))
            .collect();
        assert_eq!(
            diag,
            [
                ("boom", DiagnosticKind::Panic),
                ("fails", DiagnosticKind::Error),
                ("needs_boom", DiagnosticKind::SkippedDependency),
            ]
        );
        assert_eq!(got.diagnostics[0].message, "boom pass exploded");
        assert_eq!(got.diagnostics[1].message, "no luck");

        // Every core field matches a clean run.
        let strip = |a: &ContractAnalysis| {
            let mut v = serde_json::to_value(a).unwrap();
            let o = v.as_object_mut().unwrap();
            o.remove("diagnostics");
            o.remove("engine");
            v
        };
        assert_eq!(strip(&got), strip(&clean));
        assert_eq!(got.dispatch.functions[0].selector, "0x18160ddd");
    }

    #[test]
    fn only_a_section_can_be_left_out() {
        let is_usable = |pass: &str, kind: &DiagnosticKind, any| {
            let mut analysis = analyze_with(&Pipeline::standard());
            analysis.diagnostics.push(Diagnostic {
                pass: pass.into(),
                kind: kind.clone(),
                message: "no luck".into(),
            });
            catch_unwind(|| assert_usable(&analysis, any)).is_ok()
        };
        for kind in [
            DiagnosticKind::Error,
            DiagnosticKind::Panic,
            DiagnosticKind::SkippedDependency,
        ] {
            for core in CORE_PASSES {
                assert!(!is_usable(core, &kind, false), "{core} {kind:?}");
            }
            assert!(is_usable("ssa", &kind, false), "{kind:?}");
            assert!(!is_usable("ssa", &kind, true), "{kind:?}");
        }
        for kind in [
            DiagnosticKind::ExplorationCap,
            DiagnosticKind::UndefinedOpcode,
        ] {
            assert!(is_usable("symbolic", &kind, true), "{kind:?}");
        }
    }

    #[test]
    fn a_section_has_the_id_and_version_of_its_pass() {
        let mut passes = crate::passes::all();
        passes.extend([
            &Counts("kept", Ok(())) as &dyn Pass,
            &Counts("dropped", Err("no luck")),
        ]);
        let got = analyze_with(&Pipeline::new(passes).unwrap());

        let sections = serde_json::to_value(&got.sections).unwrap();
        let kept = serde_json::json!({"kept": {"version": 7, "data": {"functions": 1}}});
        assert_eq!(sections, kept);
        assert_eq!(got.diagnostics.len(), 1);
        assert_eq!(got.diagnostics[0].pass, "dropped");

        let json = serde_json::to_string(&got).unwrap();
        let read = ContractAnalysis::from_json(&json).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), json);
    }

    #[test]
    fn fingerprint_is_16_lowercase_hex_and_tracks_the_pass_set() {
        let standard = Pipeline::standard().stamp;
        assert_eq!(standard.fingerprint.len(), 16);
        assert!(
            standard
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert_eq!(standard.crate_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(standard, Pipeline::standard().stamp);

        let mut passes = crate::passes::all();
        passes.push(&Fails);
        let extended = Pipeline::new(passes).unwrap().stamp;
        assert_ne!(extended.fingerprint, standard.fingerprint);
    }

    #[test]
    fn fingerprint_tracks_the_source_of_the_engine() {
        let digest = env!("EVM_RE_SOURCE_DIGEST");
        assert!(digest.len() == 16 && u64::from_str_radix(digest, 16).is_ok());

        let pipeline = Pipeline::standard();
        assert_eq!(*pipeline.stamp(), stamp_of(&pipeline.passes, digest));
        let other = stamp_of(&pipeline.passes, "0123456789abcdef");
        assert_ne!(pipeline.stamp().fingerprint, other.fingerprint);
    }
}
