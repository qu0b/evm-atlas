//! Compares the control flow that `evm-re` recovers with jumps that executions took.
//!
//! A mutability, a storage slot, or an event can only be right if the code behind it was explored. A
//! traced call shows blocks that certainly belong to a function, so each one that the analysis does
//! not reach from the function's entry is an engine error, whatever the source code declares. The
//! reverse does not hold: code that no traced call ran is not proof of anything.

use evm_re::analyze_bytecode;
use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::selector::FunctionEntry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
/// States that `evm-re` spends on a function whose paths it cannot follow one by one, and on all of these together.
const MAX_FUNCTION_STATES: usize = 16_384;
const MAX_CONTRACT_STATES: usize = 1 << 19;
/// Factor on that budget which tells code that is out of reach from code that comes too late.
const LARGER_BUDGET: usize = 8;

/// One call to a contract, as recorded by a tracer.
#[derive(Debug, Clone, Deserialize)]
pub struct TracedCall {
    /// First four bytes of the calldata as `0x` + 8 hex digits, or empty if there were fewer.
    pub selector: String,
    /// `<pc of the JUMP or JUMPI>:<next pc>`, separated by spaces. Each pair occurs once, in the order
    /// in which the pairs were last seen.
    pub jumps: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TracedContract {
    pub codehash: String,
    pub bytecode: String,
    pub calls: Vec<TracedCall>,
}

/// Why a block that ran was not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissKind {
    /// The jump takes its target from the stack, and this one was not derived.
    UnknownTarget,
    /// The target is a literal, but the condition is constant on every path that was followed. Either it
    /// was evaluated wrongly, or a path that reaches this jump with another value was lost: look for a
    /// jump of the function in `unresolved_jumps` first.
    ExcludedBranch,
    /// A larger budget of states reaches it.
    OutOfStates,
    /// The disassembly has no block there.
    NotDecoded,
}

/// A jump that was taken from a reached block to one that is not reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Miss {
    pub selector: String,
    pub kind: MissKind,
    pub from_block: usize,
    pub to_block: usize,
    /// The analysis says that it knows every jump target of the function.
    pub claimed_complete: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FlowCounts {
    /// Recovered functions that a traced call selected.
    pub functions: usize,
    /// Those whose reported entry was executed by a call that selected them.
    pub entered: usize,
    /// Entered functions of which nobody knows here what the report is about: the exploration finds more or fewer
    /// blocks than it counts. The numbers below leave them out.
    pub not_judged: usize,
    /// Entered functions of which every executed block is reached.
    pub covered: usize,
    /// Entered functions without a reported unknown jump, and those of them that are not covered.
    pub claimed_complete: usize,
    pub claimed_complete_wrongly: usize,
    /// Blocks that ran after a function's entry, summed over functions.
    pub blocks: usize,
    pub blocks_reached: usize,
    /// Distinct jumps with a computed target, in any part of the contract.
    pub computed_jumps: usize,
    pub computed_jumps_resolved: usize,
    /// 1 if the exploration of the whole contract ran out of states.
    pub out_of_states: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlowReport {
    pub codehash: String,
    pub counts: FlowCounts,
    pub misses: Vec<Miss>,
    /// Jumps with a computed target that were taken but not resolved, as `(from block, to block)`.
    pub unresolved_jumps: Vec<(usize, usize)>,
    /// Selectors whose reported entry no call that selected them has executed.
    pub not_entered: Vec<String>,
}

/// Control passed from one block to the next; `to` need not be a block that the disassembly knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Step {
    from: usize,
    to: usize,
}

struct Code<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
}

impl Code<'_> {
    fn last_opcode(&self, block: usize) -> Option<u8> {
        let block = self.cfg.blocks.get(&block)?;
        Some(self.insns[..block.insn_end].last()?.opcode.byte)
    }

    fn has_edge(&self, step: Step) -> bool {
        (self.cfg.blocks.get(&step.from))
            .is_some_and(|b| b.edges.iter().any(|e| e.target_pc == step.to))
    }

    /// The steps of a call, including those from a block that runs into the next one.
    fn steps(&self, call: &TracedCall) -> Result<Vec<Step>, String> {
        let mut steps = Vec::new();
        for pair in call.jumps.split_ascii_whitespace() {
            let parsed = pair
                .split_once(':')
                .and_then(|(pc, to)| Some((pc.parse().ok()?, to.parse().ok()?)));
            let Some((pc, mut to)) = parsed else {
                return Err(format!("malformed jump {pair:?}"));
            };
            let from = self.cfg.blocks.range(..=pc).next_back();
            steps.push(Step {
                from: from.map_or(pc, |(start, _)| *start),
                to,
            });
            while let Some(block) = self.cfg.blocks.get(&to)
                && !matches!(self.last_opcode(to), Some(JUMP | JUMPI))
                && let [next] = &block.edges[..]
            {
                steps.push(Step {
                    from: to,
                    to: next.target_pc,
                });
                to = next.target_pc;
            }
        }
        Ok(steps)
    }
}

/// Compare one contract with the calls to it. Fails only on malformed input.
pub fn score_flow(contract: &TracedContract) -> Result<FlowReport, String> {
    let raw = evm_re::decode_hex_bytecode(&contract.bytecode)
        .map_err(|err| format!("{}: {err}", contract.codehash))?;
    let (analysis, insns, cfg) = analyze_bytecode(&raw);
    let code = Code {
        insns: &insns,
        cfg: &cfg,
    };
    let mut calls: BTreeMap<String, Vec<Vec<Step>>> = BTreeMap::new();
    for call in &contract.calls {
        let steps = (code.steps(call)).map_err(|err| format!("{}: {err}", contract.codehash))?;
        let selector = call.selector.to_ascii_lowercase();
        calls.entry(selector).or_default().push(steps);
    }

    let mut report = FlowReport {
        codehash: contract.codehash.clone(),
        counts: FlowCounts::default(),
        misses: Vec::new(),
        unresolved_jumps: Vec::new(),
        not_entered: Vec::new(),
    };
    score_computed_jumps(&code, &analysis.dispatch.functions, &calls, &mut report);
    let functions = analysis.dispatch.functions.len();
    for function in &analysis.dispatch.functions {
        if let Some(calls) = calls.get(&function.selector) {
            score_function(&code, function, functions, calls, &mut report);
        }
    }
    Ok(report)
}

fn score_computed_jumps(
    code: &Code<'_>,
    functions: &[FunctionEntry],
    calls: &BTreeMap<String, Vec<Vec<Step>>>,
    report: &mut FlowReport,
) {
    let entries: Vec<usize> = functions.iter().map(|f| f.entry_pc).collect();
    let cfa = run_rc_cfa(code.insns, code.cfg, &entries);
    let computed: BTreeSet<Step> = (calls.values().flatten().flatten())
        .filter(|step| {
            (code.cfg.blocks.get(&step.from)).is_some_and(|b| b.has_dynamic_jump)
                && !code.has_edge(**step)
        })
        .copied()
        .collect();
    let resolved = |step: &Step| {
        (cfa.resolved_dynamic_edges.get(&step.from)).is_some_and(|to| to.contains(&step.to))
    };
    report.unresolved_jumps = (computed.iter().filter(|step| !resolved(step)))
        .map(|step| (step.from, step.to))
        .collect();
    report.counts.computed_jumps = computed.len();
    report.counts.computed_jumps_resolved = computed.len() - report.unresolved_jumps.len();
    report.counts.out_of_states = usize::from(cfa.hit_state_cap);
}

/// The blocks that the report of `evm-re` is about, and the budget that finds them. The report only counts them. Mostly
/// they come from a walk of its own that follows every path, which can find others than this exploration.
fn reached_blocks(
    code: &Code<'_>,
    function: &FunctionEntry,
    functions: usize,
) -> Option<(BTreeSet<usize>, usize)> {
    // The report does not say how many functions share the budget of the contract.
    let least = (MAX_CONTRACT_STATES / functions.max(1)).min(MAX_FUNCTION_STATES);
    let budgets = BTreeSet::from([least, MAX_FUNCTION_STATES]);
    budgets.into_iter().rev().find_map(|budget| {
        let (insns, cfg, entry) = (code.insns, code.cfg, function.entry_pc);
        let (blocks, _) = CfaResult::reachable_from_context_sensitive(insns, cfg, entry, budget);
        (blocks.len() == function.reachable_blocks).then_some((blocks, budget))
    })
}

fn score_function(
    code: &Code<'_>,
    function: &FunctionEntry,
    functions: usize,
    calls: &[Vec<Step>],
    report: &mut FlowReport,
) {
    let entry = function.entry_pc;
    report.counts.functions += 1;
    // What ran before the entry is the dispatcher, which can share helpers with the body.
    let steps: BTreeSet<Step> = calls
        .iter()
        .filter_map(|steps| {
            let at = steps.iter().position(|step| step.to == entry)?;
            Some(steps[at + 1..].iter().copied())
        })
        .flatten()
        .collect();
    if !calls.iter().flatten().any(|step| step.to == entry) {
        report.not_entered.push(function.selector.clone());
        return;
    }

    let counts = &mut report.counts;
    counts.entered += 1;
    let Some((reached, budget)) = reached_blocks(code, function, functions) else {
        counts.not_judged += 1;
        return;
    };
    let mut executed: BTreeSet<usize> = steps.iter().map(|step| step.to).collect();
    executed.insert(entry);
    let claimed_complete = !function.has_dynamic_jumps;
    let missed = executed.difference(&reached).count();
    counts.blocks += executed.len();
    counts.blocks_reached += executed.len() - missed;
    counts.covered += usize::from(missed == 0);
    counts.claimed_complete += usize::from(claimed_complete);
    counts.claimed_complete_wrongly += usize::from(claimed_complete && missed > 0);
    if missed == 0 {
        return;
    }

    let more = CfaResult::reachable_from_context_sensitive(
        code.insns,
        code.cfg,
        entry,
        budget * LARGER_BUDGET,
    )
    .0;
    // Only where the analysis loses the path. Everything behind that is a consequence.
    let first_missed = steps
        .iter()
        .filter(|step| reached.contains(&step.from) && !reached.contains(&step.to));
    for &step in first_missed {
        let kind = if !code.cfg.blocks.contains_key(&step.to) {
            MissKind::NotDecoded
        } else if more.contains(&step.to) {
            MissKind::OutOfStates
        } else if code.has_edge(step) {
            MissKind::ExcludedBranch
        } else {
            MissKind::UnknownTarget
        };
        report.misses.push(Miss {
            selector: function.selector.clone(),
            kind,
            from_block: step.from,
            to_block: step.to,
            claimed_complete,
        });
    }
}

/// Score one JSON-encoded [`TracedContract`] per line, in order, on `jobs` threads.
pub fn score_lines(input: &str, jobs: usize) -> Result<Vec<FlowReport>, String> {
    let lines: Vec<&str> = input.lines().filter(|l| !l.trim().is_empty()).collect();
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some(line) = lines.get(next.fetch_add(1, Ordering::Relaxed)) {
            let contract = serde_json::from_str(line).map_err(|err| err.to_string());
            done.push(contract.and_then(|c: TracedContract| score_flow(&c)));
        }
        done
    };
    let reports: Result<Vec<FlowReport>, String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs.max(1)).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .flat_map(|worker| match worker.join() {
                Ok(done) => done,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect()
    });
    let mut reports = reports?;
    reports.sort_by(|a, b| a.codehash.cmp(&b.codehash));
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The function at 0x14 calls a helper at 0x1c, which returns to 0x1a.
    const CODE: &str = "60003560e01c8063aabbccdd14601457600080fd5b601a601c565b005b56";

    #[test]
    fn a_function_is_judged_by_the_blocks_of_its_report_only() {
        let raw = evm_re::decode_hex_bytecode(CODE).unwrap();
        let (analysis, insns, cfg) = analyze_bytecode(&raw);
        let (insns, cfg) = (&insns[..], &cfg);
        let code = Code { insns, cfg };
        let selector = "0xaabbccdd".to_string();
        let jumps = "15:20 25:28 29:26".to_string();
        let calls = [code.steps(&TracedCall { selector, jumps }).unwrap()];
        let judge = |function: &FunctionEntry| {
            let mut report = FlowReport {
                codehash: String::new(),
                counts: FlowCounts::default(),
                misses: Vec::new(),
                unresolved_jumps: Vec::new(),
                not_entered: Vec::new(),
            };
            score_function(&code, function, 1, &calls, &mut report);
            assert!(report.misses.is_empty() && report.not_entered.is_empty());
            report.counts
        };
        let [function] = &analysis.dispatch.functions[..] else {
            panic!("{:?}", analysis.dispatch.functions);
        };
        let entered = FlowCounts {
            functions: 1,
            entered: 1,
            ..FlowCounts::default()
        };
        let judged = FlowCounts {
            covered: 1,
            claimed_complete: 1,
            blocks: 3,
            blocks_reached: 3,
            ..entered.clone()
        };
        assert_eq!(judge(function), judged);
        // Another walk found more or fewer blocks, so nothing is known about those that ran.
        for reachable_blocks in [function.reachable_blocks - 1, function.reachable_blocks + 1] {
            let other = FunctionEntry {
                reachable_blocks,
                ..function.clone()
            };
            let not_judged = FlowCounts {
                not_judged: 1,
                ..entered.clone()
            };
            assert_eq!(judge(&other), not_judged);
        }
    }

    #[test]
    fn a_smaller_budget_is_tried_if_many_functions_share_it() {
        // Each of these blocks is a state of its own.
        let long = "5b".repeat(9_000) + "00";
        let raw = evm_re::decode_hex_bytecode(&long).unwrap();
        let (_, insns, cfg) = analyze_bytecode(&raw);
        let (insns, cfg) = (&insns[..], &cfg);
        let explore = |budget| {
            CfaResult::reachable_from_context_sensitive(insns, cfg, 0, budget)
                .0
                .len()
        };
        let (all, some) = (explore(MAX_FUNCTION_STATES), explore(4_096));
        assert!(all > some, "{all} {some}");
        let function = |reachable_blocks| FunctionEntry {
            selector: "0xaabbccdd".into(),
            entry_pc: 0,
            mutability: evm_re::selector::Mutability::Pure,
            has_nonpayable_guard: true,
            reachable_blocks,
            has_dynamic_jumps: false,
        };
        let budget = |reachable_blocks, functions| {
            let code = Code { insns, cfg };
            reached_blocks(&code, &function(reachable_blocks), functions).map(|(_, budget)| budget)
        };
        assert_eq!(budget(all, 128), Some(MAX_FUNCTION_STATES));
        assert_eq!(budget(some, 128), Some(4_096));
        assert_eq!(budget(some, 1), None);
    }
}
