//! Deterministic analysis pass pipeline.
//!
//! Passes are discovered from `crates/evm-re/src/passes/` by `build.rs` (zero-touch registry).
//! [`Pipeline::standard`] executes the built-in passes in deterministic topological order,
//! catches panics and rolls back partial pass output, and records structured diagnostics.

use crate::analysis::{ContractAnalysis, Diagnostic, DiagnosticKind, Section};
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use crate::keccak256_hex;
use serde::Serialize;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Version of the integrated compiler-idiom catalog folded into the engine fingerprint.
const IDIOM_CATALOG_VERSION: u32 = 1;

/// Structured non-panic failure returned by a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassError {
    message: String,
}

impl PassError {
    /// Create a pass error with a short, hygiene-safe description.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Error message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for PassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PassError {}

/// A single analysis pass.
///
/// Passes read immutable inputs from [`Cx`] and write typed outputs into
/// `cx.analysis` (`sections["<id>"]` for Stage 3/4 passes, or promoted core fields for built-in
/// adapter passes).
pub trait Pass {
    /// Stable pass identifier; must match the registry directory/file name.
    fn id(&self) -> &'static str;

    /// Ids of passes that must run before this pass.
    fn requires(&self) -> &'static [&'static str] {
        &[]
    }

    /// Execute the pass.
    fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError>;
}

/// Execution context handed to every pass.
pub struct Cx<'a> {
    pub raw_bytecode: &'a [u8],
    pub exec_slice: &'a [u8],
    pub insns: &'a [Instruction],
    pub cfg: &'a ControlFlowGraph,
    pub analysis: ContractAnalysis,
}

impl<'a> Cx<'a> {
    /// Construct a fresh pass context around the immutable Stage 1 inputs and output envelope.
    pub fn new(
        raw_bytecode: &'a [u8],
        exec_slice: &'a [u8],
        insns: &'a [Instruction],
        cfg: &'a ControlFlowGraph,
        analysis: ContractAnalysis,
    ) -> Self {
        Self {
            raw_bytecode,
            exec_slice,
            insns,
            cfg,
            analysis,
        }
    }

    /// Encode `data` and store it as `analysis.sections[id]`.
    pub fn set_section<T: Serialize>(
        &mut self,
        id: &str,
        version: u32,
        data: &T,
    ) -> Result<(), PassError> {
        let section = Section::new(version, data)
            .map_err(|err| PassError::new(format!("failed to encode section `{id}`: {err}")))?;
        self.analysis.sections.insert(id.to_string(), section);
        Ok(())
    }

    /// Append a diagnostic to the output envelope.
    pub fn push_diagnostic(
        &mut self,
        pass: &str,
        kind: DiagnosticKind,
        message: impl Into<String>,
    ) {
        self.analysis
            .diagnostics
            .push(Diagnostic::new(pass, kind, message));
    }
}

/// Error constructing a pipeline graph (invalid ids, dependencies, or cycles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    EmptyId,
    DuplicateId(&'static str),
    MissingDependency {
        pass: &'static str,
        dependency: &'static str,
    },
    Cycle,
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::EmptyId => f.write_str("pass id must not be empty"),
            PipelineError::DuplicateId(id) => write!(f, "duplicate pass id `{id}`"),
            PipelineError::MissingDependency { pass, dependency } => {
                write!(f, "pass `{pass}` requires unknown pass `{dependency}`")
            }
            PipelineError::Cycle => f.write_str("pass dependency graph contains a cycle"),
        }
    }
}

impl std::error::Error for PipelineError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassStatus {
    Ok,
    Failed,
    Skipped,
}

/// A validated, topologically ordered pass pipeline.
pub struct Pipeline {
    passes: Vec<Box<dyn Pass>>,
}

impl Pipeline {
    /// Build a pipeline from an arbitrary pass list, validating ids/dependencies and sorting
    /// passes into deterministic topological order (lexicographically smallest ready pass first).
    pub fn new(passes: Vec<Box<dyn Pass>>) -> Result<Self, PipelineError> {
        let mut by_id: BTreeMap<&'static str, Box<dyn Pass>> = BTreeMap::new();
        for pass in passes {
            let id = pass.id();
            if id.is_empty() {
                return Err(PipelineError::EmptyId);
            }
            if by_id.insert(id, pass).is_some() {
                return Err(PipelineError::DuplicateId(id));
            }
        }

        let mut indegree: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&'static str, BTreeSet<&'static str>> = BTreeMap::new();

        for (&id, pass) in &by_id {
            let mut unique_deps = BTreeSet::new();
            for &dep in pass.requires() {
                if !by_id.contains_key(dep) {
                    return Err(PipelineError::MissingDependency {
                        pass: id,
                        dependency: dep,
                    });
                }
                if unique_deps.insert(dep) {
                    dependents.entry(dep).or_default().insert(id);
                }
            }
            indegree.insert(id, unique_deps.len());
        }

        let mut ready: BTreeSet<&'static str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let mut order: Vec<&'static str> = Vec::with_capacity(by_id.len());

        while let Some(id) = ready.pop_first() {
            order.push(id);
            if let Some(children) = dependents.get(id) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }

        if order.len() != by_id.len() {
            return Err(PipelineError::Cycle);
        }

        let ordered = order
            .into_iter()
            .map(|id| {
                by_id
                    .remove(id)
                    .expect("topological order contains every pass exactly once")
            })
            .collect();
        Ok(Self { passes: ordered })
    }

    /// Standard pipeline backed by the zero-touch `src/passes/` registry.
    pub fn standard() -> Self {
        let passes: Vec<Box<dyn Pass>> = crate::passes::all()
            .into_iter()
            .map(|entry| (entry.create)())
            .collect();
        Self::new(passes).expect("built-in pass registry must form a valid acyclic pipeline")
    }

    /// Pass ids in deterministic execution order.
    pub fn order(&self) -> Vec<&'static str> {
        self.passes.iter().map(|pass| pass.id()).collect()
    }

    /// Execute every pass in topological order.
    ///
    /// A pass that returns `Err` or panics has its partial output rolled back and a diagnostic
    /// recorded. Passes depending (directly or transitively) on an unsuccessful pass are not run
    /// and receive a `skipped_dependency` diagnostic.
    pub fn run(&self, cx: &mut Cx<'_>) {
        let mut statuses: BTreeMap<&'static str, PassStatus> = BTreeMap::new();

        for pass in &self.passes {
            let id = pass.id();
            if let Some(&failed_dep) = pass
                .requires()
                .iter()
                .find(|dep| statuses.get(**dep).is_some_and(|s| *s != PassStatus::Ok))
            {
                cx.analysis.diagnostics.push(Diagnostic::new(
                    id,
                    DiagnosticKind::SkippedDependency,
                    format!("skipped: dependency `{failed_dep}` did not complete"),
                ));
                statuses.insert(id, PassStatus::Skipped);
                continue;
            }

            let snapshot = cx.analysis.clone();
            let outcome = catch_unwind(AssertUnwindSafe(|| pass.run(cx)));
            match outcome {
                Ok(Ok(())) => {
                    statuses.insert(id, PassStatus::Ok);
                }
                Ok(Err(err)) => {
                    cx.analysis = snapshot;
                    cx.analysis.diagnostics.push(Diagnostic::new(
                        id,
                        DiagnosticKind::Error,
                        err.message(),
                    ));
                    statuses.insert(id, PassStatus::Failed);
                }
                Err(payload) => {
                    cx.analysis = snapshot;
                    cx.analysis.diagnostics.push(Diagnostic::new(
                        id,
                        DiagnosticKind::Panic,
                        panic_message(payload.as_ref()),
                    ));
                    statuses.insert(id, PassStatus::Failed);
                }
            }
        }
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        format!("pass panicked: {msg}")
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        format!("pass panicked: {msg}")
    } else {
        "pass panicked".to_string()
    }
}

/// Deterministic 16 lowercase hex character fingerprint over the given `(name, version)` pairs.
///
/// The input order does not matter: entries are sorted before hashing.
pub fn fingerprint_from_versions<'a>(versions: impl IntoIterator<Item = (&'a str, u32)>) -> String {
    let mut parts: Vec<(String, u32)> = versions
        .into_iter()
        .map(|(name, version)| (name.to_string(), version))
        .collect();
    parts.sort();
    parts.dedup();

    let mut canonical = String::new();
    for (name, version) in parts {
        // Length-prefix names so arbitrary pass ids cannot collide by embedding separators.
        canonical.push_str(&name.len().to_string());
        canonical.push(':');
        canonical.push_str(&name);
        canonical.push('@');
        canonical.push_str(&version.to_string());
        canonical.push(';');
    }
    let hash = keccak256_hex(canonical.as_bytes());
    hash.trim_start_matches("0x").chars().take(16).collect()
}

/// Fingerprint of the currently compiled engine's pass and idiom versions.
pub fn engine_fingerprint() -> String {
    let entries = crate::passes::all();
    let mut parts: Vec<(String, u32)> = entries
        .iter()
        .map(|entry| (format!("pass:{}", entry.id), entry.version))
        .collect();
    parts.push(("idioms".to_string(), IDIOM_CATALOG_VERSION));
    fingerprint_from_versions(
        parts
            .iter()
            .map(|(name, version)| (name.as_str(), *version)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    struct NamedPass {
        id: &'static str,
        deps: &'static [&'static str],
    }

    impl Pass for NamedPass {
        fn id(&self) -> &'static str {
            self.id
        }

        fn requires(&self) -> &'static [&'static str] {
            self.deps
        }

        fn run(&self, _cx: &mut Cx<'_>) -> Result<(), PassError> {
            Ok(())
        }
    }

    fn pass(id: &'static str, deps: &'static [&'static str]) -> Box<dyn Pass> {
        Box::new(NamedPass { id, deps })
    }

    struct PanickingPass;

    impl Pass for PanickingPass {
        fn id(&self) -> &'static str {
            "panic_test"
        }

        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.codehash = "corrupted".to_string();
            cx.analysis.sections.insert(
                "panic_test".to_string(),
                Section::new(1, &"partial").unwrap(),
            );
            panic!("deliberate test panic");
        }
    }

    struct DependentPass {
        ran: &'static std::sync::atomic::AtomicBool,
    }

    impl Pass for DependentPass {
        fn id(&self) -> &'static str {
            "dependent"
        }

        fn requires(&self) -> &'static [&'static str] {
            &["panic_test"]
        }

        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            self.ran.store(true, std::sync::atomic::Ordering::SeqCst);
            cx.analysis.codehash = "dependent".to_string();
            Ok(())
        }
    }

    struct FailingPass;

    impl Pass for FailingPass {
        fn id(&self) -> &'static str {
            "failing"
        }

        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.codehash = "broken".to_string();
            Err(PassError::new("expected failure"))
        }
    }

    fn test_cx() -> (
        Vec<u8>,
        Vec<Instruction>,
        ControlFlowGraph,
        ContractAnalysis,
    ) {
        let raw = vec![0x00u8];
        let (analysis, insns, cfg) = crate::analyze_bytecode(&raw);
        (raw, insns, cfg, analysis)
    }

    #[test]
    fn registry_ids_are_unique_and_match_directory_names() {
        let entries = crate::passes::all();
        let names = crate::passes::NAMES;
        assert!(!entries.is_empty());
        assert_eq!(entries.len(), names.len());

        let mut seen = BTreeSet::new();
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("passes");
        let mut expected_names = names.to_vec();
        expected_names.sort_unstable();

        for (entry, expected) in entries.iter().zip(names.iter()) {
            assert_eq!(entry.id, *expected);
            assert!(seen.insert(entry.id), "duplicate registry id {}", entry.id);
            let built = (entry.create)();
            assert_eq!(built.id(), entry.id);
            let dir = base.join(entry.id);
            assert!(
                dir.join("mod.rs").is_file() || dir.with_extension("rs").is_file(),
                "registry id {} has no matching file/directory",
                entry.id
            );
        }

        let actual_names: Vec<&str> = entries.iter().map(|e| e.id).collect();
        assert_eq!(actual_names, expected_names);
    }

    #[test]
    fn topological_ordering_is_deterministic() {
        let make = |order: u8| -> Pipeline {
            let passes = match order {
                0 => vec![
                    pass("delta", &["bravo", "charlie"]),
                    pass("charlie", &["alpha"]),
                    pass("bravo", &["alpha"]),
                    pass("alpha", &[]),
                ],
                _ => vec![
                    pass("alpha", &[]),
                    pass("bravo", &["alpha"]),
                    pass("delta", &["bravo", "charlie"]),
                    pass("charlie", &["alpha"]),
                ],
            };
            Pipeline::new(passes).unwrap()
        };
        let a = make(0);
        let b = make(1);
        assert_eq!(a.order(), vec!["alpha", "bravo", "charlie", "delta"]);
        assert_eq!(a.order(), b.order());
    }

    #[test]
    fn pipeline_rejects_bad_graphs() {
        assert!(matches!(
            Pipeline::new(vec![pass("dup", &[]), pass("dup", &[])]),
            Err(PipelineError::DuplicateId("dup"))
        ));
        assert!(matches!(
            Pipeline::new(vec![pass("a", &["missing"])]),
            Err(PipelineError::MissingDependency {
                pass: "a",
                dependency: "missing"
            })
        ));
        assert!(matches!(
            Pipeline::new(vec![pass("a", &["b"]), pass("b", &["a"])]),
            Err(PipelineError::Cycle)
        ));
    }

    #[test]
    fn panicking_pass_is_rolled_back_and_dependents_are_skipped() {
        let (raw, insns, cfg, analysis) = test_cx();
        let original_codehash = analysis.codehash.clone();
        let mut cx = Cx::new(&raw, &raw, &insns, &cfg, analysis);

        let ran = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
        let pipeline = Pipeline::new(vec![
            Box::new(DependentPass { ran }),
            Box::new(PanickingPass),
        ])
        .unwrap();
        assert_eq!(pipeline.order(), vec!["panic_test", "dependent"]);

        pipeline.run(&mut cx);

        assert_eq!(cx.analysis.codehash, original_codehash);
        assert!(!cx.analysis.sections.contains_key("panic_test"));
        assert!(!cx.analysis.sections.contains_key("dependent"));
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));

        assert_eq!(cx.analysis.diagnostics.len(), 2);
        let panic_diag = &cx.analysis.diagnostics[0];
        assert_eq!(panic_diag.pass, "panic_test");
        assert_eq!(panic_diag.kind, DiagnosticKind::Panic);
        assert_eq!(panic_diag.kind.as_str(), "panic");
        assert!(panic_diag.message.contains("deliberate test panic"));

        let skipped = &cx.analysis.diagnostics[1];
        assert_eq!(skipped.pass, "dependent");
        assert_eq!(skipped.kind, DiagnosticKind::SkippedDependency);
        assert_eq!(skipped.kind.as_str(), "skipped_dependency");
        assert_eq!(
            cx.analysis.analysis_version,
            crate::analysis::ANALYSIS_VERSION
        );
    }

    #[test]
    fn error_pass_is_rolled_back_and_records_error_diagnostic() {
        let (raw, insns, cfg, analysis) = test_cx();
        let original_codehash = analysis.codehash.clone();
        let mut cx = Cx::new(&raw, &raw, &insns, &cfg, analysis);
        let pipeline = Pipeline::new(vec![Box::new(FailingPass)]).unwrap();
        pipeline.run(&mut cx);
        assert_eq!(cx.analysis.codehash, original_codehash);
        assert_eq!(cx.analysis.diagnostics.len(), 1);
        assert_eq!(cx.analysis.diagnostics[0].pass, "failing");
        assert_eq!(cx.analysis.diagnostics[0].kind, DiagnosticKind::Error);
        assert_eq!(cx.analysis.diagnostics[0].message, "expected failure");
    }

    #[test]
    fn fingerprint_is_16_lowercase_hex_and_deterministic() {
        let fp = engine_fingerprint();
        assert_eq!(fp.len(), 16);
        assert!(
            fp.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(fp, engine_fingerprint());

        let forward = fingerprint_from_versions([("alpha", 1), ("beta", 2)]);
        let reversed = fingerprint_from_versions([("beta", 2), ("alpha", 1)]);
        assert_eq!(forward, reversed);
        assert_eq!(forward.len(), 16);
        assert_ne!(
            forward,
            fingerprint_from_versions([("alpha", 2), ("beta", 2)])
        );
    }

    #[test]
    fn standard_pipeline_populates_core_sections() {
        let raw = [0x00u8];
        let (analysis, _, _) = crate::analyze_bytecode(&raw);
        assert_eq!(analysis.diagnostics, Vec::new());
        assert!(analysis.sections.is_empty());
        assert_eq!(analysis.analysis_version, 2);
        assert_eq!(analysis.engine.crate_version, env!("CARGO_PKG_VERSION"));
        let order = Pipeline::standard().order();
        assert_eq!(order, vec!["dispatch", "proxy", "symbolic"]);
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let head = rest.remove(i);
            for mut tail in permutations(&rest) {
                let mut perm = Vec::with_capacity(items.len());
                perm.push(head.clone());
                perm.append(&mut tail);
                out.push(perm);
            }
        }
        out
    }

    #[test]
    fn topological_order_is_invariant_across_all_input_permutations() {
        let specs: &[(&'static str, &'static [&'static str])] = &[
            ("a", &[]),
            ("b", &["a"]),
            ("c", &["a"]),
            ("d", &["b", "c"]),
            ("e", &["a", "c"]),
        ];
        let expected = vec!["a", "b", "c", "d", "e"];
        for perm in permutations(specs) {
            let passes = perm
                .iter()
                .map(|(id, deps)| pass(id, deps))
                .collect::<Vec<_>>();
            let pipeline = Pipeline::new(passes).unwrap();
            assert_eq!(pipeline.order(), expected);
        }
    }

    #[test]
    fn rejects_self_and_multi_node_cycles() {
        assert!(matches!(
            Pipeline::new(vec![pass("a", &["a"])]),
            Err(PipelineError::Cycle)
        ));
        assert!(matches!(
            Pipeline::new(vec![
                pass("a", &["c"]),
                pass("b", &["a"]),
                pass("c", &["b"]),
            ]),
            Err(PipelineError::Cycle)
        ));
    }

    #[test]
    fn duplicate_dependencies_are_deduped_and_do_not_fake_a_cycle() {
        let pipeline = Pipeline::new(vec![pass("a", &[]), pass("b", &["a", "a", "a"])]).unwrap();
        assert_eq!(pipeline.order(), vec!["a", "b"]);
    }

    #[derive(Clone, Copy)]
    enum FailureMode {
        Error,
        Panic,
    }

    struct CorruptingFailurePass {
        id: &'static str,
        deps: &'static [&'static str],
        mode: FailureMode,
    }

    impl Pass for CorruptingFailurePass {
        fn id(&self) -> &'static str {
            self.id
        }

        fn requires(&self) -> &'static [&'static str] {
            self.deps
        }

        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            cx.analysis.codehash = "0xdeadbeef".to_string();
            cx.analysis.raw_len = 9999;
            cx.analysis.exec_len = 8888;
            cx.analysis.instruction_count = 777;
            cx.analysis.block_count = 666;
            cx.analysis.valid_jumpdest_count = 555;
            cx.analysis.dynamic_jump_block_count = 444;
            cx.analysis.engine.crate_version = "corrupted-version".to_string();
            cx.analysis.engine.fingerprint = "0000000000000000".to_string();
            cx.analysis.metadata = Some(crate::metadata::ContractMetadata {
                offset: 1,
                tail_len: 2,
                compiler: Some("bogus".to_string()),
                compiler_version: None,
                ipfs_hex: None,
                swarm_hex: None,
                experimental: true,
                keys: vec!["bogus".to_string()],
            });
            cx.analysis.proxy.kind = crate::proxy::ProxyKind::CustomDelegatecallProxy;
            cx.analysis.proxy.static_target =
                Some("0x0000000000000000000000000000000000000001".to_string());
            cx.analysis.proxy.has_delegatecall = true;
            cx.analysis.dispatch.has_fallback_or_receive = true;
            cx.analysis.dispatch.dispatcher_blocks.push(123);
            cx.analysis.symbolic.external_call_count = 42;
            cx.analysis.symbolic.selfdestruct_count = 7;
            cx.analysis
                .sections
                .insert("corrupt".to_string(), Section::new(1, &"bad").unwrap());
            cx.analysis.diagnostics.push(Diagnostic::new(
                self.id,
                DiagnosticKind::ExplorationCap,
                "should be rolled back",
            ));
            match self.mode {
                FailureMode::Error => Err(PassError::new("deliberate corruption error")),
                FailureMode::Panic => panic!("deliberate corruption panic"),
            }
        }
    }

    struct RecordingPass {
        id: &'static str,
        deps: &'static [&'static str],
        ran: &'static std::sync::atomic::AtomicBool,
        section: &'static str,
    }

    impl Pass for RecordingPass {
        fn id(&self) -> &'static str {
            self.id
        }

        fn requires(&self) -> &'static [&'static str] {
            self.deps
        }

        fn run(&self, cx: &mut Cx<'_>) -> Result<(), PassError> {
            self.ran.store(true, std::sync::atomic::Ordering::SeqCst);
            cx.set_section(self.section, 1, &"ok")?;
            Ok(())
        }
    }

    fn assert_failure_rollback(mode: FailureMode) {
        let (raw, insns, cfg, analysis) = test_cx();
        let original = analysis.clone();
        let mut cx = Cx::new(&raw, &raw, &insns, &cfg, analysis);

        let direct_ran = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
        let transitive_ran = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
        let independent_ran = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));

        let (expected_msg, diag_kind) = match mode {
            FailureMode::Error => ("deliberate corruption error", DiagnosticKind::Error),
            FailureMode::Panic => ("deliberate corruption panic", DiagnosticKind::Panic),
        };
        let pipeline = Pipeline::new(vec![
            Box::new(CorruptingFailurePass {
                id: "root_fail",
                deps: &[],
                mode,
            }),
            Box::new(RecordingPass {
                id: "direct",
                deps: &["root_fail"],
                ran: direct_ran,
                section: "direct",
            }),
            Box::new(RecordingPass {
                id: "transitive",
                deps: &["direct"],
                ran: transitive_ran,
                section: "transitive",
            }),
            Box::new(RecordingPass {
                id: "independent",
                deps: &[],
                ran: independent_ran,
                section: "independent",
            }),
        ])
        .unwrap();
        assert_eq!(
            pipeline.order(),
            vec!["independent", "root_fail", "direct", "transitive"]
        );

        pipeline.run(&mut cx);

        // Only the independent pass may have mutated output.
        assert!(independent_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!direct_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!transitive_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            cx.analysis
                .sections
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["independent"]
        );

        let mut expected = original;
        expected.diagnostics.push(Diagnostic::new(
            "root_fail",
            diag_kind,
            format!("pass panicked: {expected_msg}"),
        ));
        // Error diagnostics carry the raw message; panic diagnostics are prefixed.
        if matches!(diag_kind, DiagnosticKind::Error) {
            expected.diagnostics[0].message = expected_msg.to_string();
        }
        expected.diagnostics.push(Diagnostic::new(
            "direct",
            DiagnosticKind::SkippedDependency,
            "skipped: dependency `root_fail` did not complete",
        ));
        expected.diagnostics.push(Diagnostic::new(
            "transitive",
            DiagnosticKind::SkippedDependency,
            "skipped: dependency `direct` did not complete",
        ));
        expected
            .sections
            .insert("independent".to_string(), Section::new(1, &"ok").unwrap());

        assert_eq!(
            serde_json::to_value(&cx.analysis).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
    }

    #[test]
    fn error_rolls_back_all_core_and_section_mutations_and_skips_transitive_dependents() {
        assert_failure_rollback(FailureMode::Error);
    }

    #[test]
    fn panic_rolls_back_all_core_and_section_mutations_and_skips_transitive_dependents() {
        assert_failure_rollback(FailureMode::Panic);
    }

    #[test]
    fn fingerprint_changes_with_pass_list_and_has_no_separator_collisions() {
        let base = fingerprint_from_versions([("alpha", 1), ("beta", 2)]);
        let added = fingerprint_from_versions([("alpha", 1), ("beta", 2), ("gamma", 1)]);
        let removed = fingerprint_from_versions([("alpha", 1)]);
        assert_ne!(base, added);
        assert_ne!(base, removed);
        assert_eq!(
            added,
            fingerprint_from_versions([("gamma", 1), ("beta", 2), ("alpha", 1)])
        );
        assert_eq!(
            added,
            fingerprint_from_versions([("alpha", 1), ("beta", 2), ("alpha", 1), ("gamma", 1)])
        );
        // Names containing separators must not collide with multiple shorter names.
        assert_ne!(
            fingerprint_from_versions([("a@1;b", 1)]),
            fingerprint_from_versions([("a", 1), ("b", 1)])
        );
    }

    #[test]
    fn engine_fingerprint_covers_registry_entries_and_idioms() {
        let mut parts: Vec<(String, u32)> = crate::passes::all()
            .iter()
            .map(|entry| (format!("pass:{}", entry.id), entry.version))
            .collect();
        parts.push(("idioms".to_string(), IDIOM_CATALOG_VERSION));
        let expected = fingerprint_from_versions(
            parts
                .iter()
                .map(|(name, version)| (name.as_str(), *version)),
        );
        assert_eq!(engine_fingerprint(), expected);

        let ids = crate::passes::all()
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>();
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "registry ids sorted");
        let mut bumped = parts.clone();
        bumped[0].1 += 1;
        assert_ne!(
            engine_fingerprint(),
            fingerprint_from_versions(
                bumped
                    .iter()
                    .map(|(name, version)| (name.as_str(), *version))
            )
        );
    }
}
