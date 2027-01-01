use crate::cfa::{CfaResult, run_rc_cfa};
use crate::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod dispatcher;
mod events;
pub(crate) mod word;
pub(crate) use events::data_start_pc;

use dispatcher::{Blocks, Body, Dispatcher, Entry, Unfollowed};

/// CFA states explored per function whose paths could not all be followed. These functions share the
/// budget of the contract evenly, so the work stays bounded however many there are.
const MAX_FUNCTION_STATES: usize = 16_384;
const MAX_CONTRACT_STATES: usize = 1 << 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mutability {
    Pure,
    View,
    Nonpayable,
    Payable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionEntry {
    /// 4-byte function selector formatted as lowercase `0x` + 8 hex chars.
    pub selector: String,
    /// Byte offset (`JUMPDEST` or fallthrough PC) of the function's entry block.
    pub entry_pc: usize,
    /// Inferred state mutability: what a call with this selector can do, also where code in front of the function ends
    /// it, or sends it somewhere else.
    pub mutability: Mutability,
    /// True if a `CALLVALUE` non-zero revert guard was detected at the function prologue.
    pub has_nonpayable_guard: bool,
    /// Number of statically reachable basic blocks from `entry_pc`.
    pub reachable_blocks: usize,
    /// True if reachable body hits an unresolved dynamic jump (e.g. internal function return).
    pub has_dynamic_jumps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTopic {
    /// 32-byte topic0 formatted as lowercase `0x` + 64 hex chars.
    pub topic0: String,
    /// Number of indexed+non-indexed log opcode variant (LOG1..LOG4 -> 1..4).
    pub log_arity: u8,
    /// PC of the LOG instruction.
    pub pc: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchAnalysis {
    pub functions: Vec<FunctionEntry>,
    pub events: Vec<EventTopic>,
    /// True if a call matching no recovered selector can do something other than revert.
    pub has_fallback_or_receive: bool,
    /// Blocks whose outgoing edge depends on the selector.
    pub dispatcher_blocks: Vec<usize>,
    #[serde(default)]
    pub resolved_dynamic_jump_blocks: usize,
    #[serde(default)]
    pub cfa_states_explored: usize,
}

/// Evaluate the dispatcher from PC 0 to recover function selectors, entry PCs, and mutability, and
/// collect the constant topic0 of every `LOG1`..`LOG4` the contract may execute.
pub fn analyze_dispatch_and_events(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> DispatchAnalysis {
    analyze(insns, cfg).0
}

/// As [`analyze_dispatch_and_events`], and whether functions may be missing because the evaluation of the dispatcher
/// ended at a limit. A fallback that takes too long to follow hides none. `false` is no proof that all are there: in code
/// that was not run, not every form of a comparison is recognized.
pub(crate) fn analyze(insns: &[Instruction], cfg: &ControlFlowGraph) -> (DispatchAnalysis, bool) {
    let code = dispatcher::assemble(insns);
    let dispatcher = dispatcher::walk(&code, insns, cfg);

    // Run Stage 3A RC-CFA to resolve dynamic jumps, global/dominating CALLVALUE guards,
    // and cross-block LOG1..LOG4 topic0 values!
    let entry_pcs: Vec<usize> = dispatcher.entries.values().map(|e| e.pc).collect();
    let runnable = events::runnable_blocks(insns, cfg, &entry_pcs);
    let roots: Vec<usize> = entry_pcs.iter().chain(&runnable).copied().collect();
    let cfa = run_rc_cfa(insns, cfg, &roots);

    let functions = describe_functions(&code, insns, cfg, &cfa, &dispatcher);

    // RC-CFA follows topics across blocks. If it ran out of states, the rest is read block by block.
    let mut seen_topics = BTreeSet::new();
    let mut events = Vec::new();
    for ev in &cfa.resolved_log_topics {
        if seen_topics.insert(ev.topic0.clone()) {
            events.push(EventTopic {
                topic0: ev.topic0.clone(),
                log_arity: ev.log_arity,
                pc: ev.pc,
            });
        }
    }
    for ev in events::topics_within_blocks(insns, cfg, &runnable) {
        if seen_topics.insert(ev.topic0.clone()) {
            events.push(ev);
        }
    }

    let analysis = DispatchAnalysis {
        functions,
        events,
        has_fallback_or_receive: dispatcher.accepts_unmatched_calls,
        dispatcher_blocks: (dispatcher.blocks.union(&dispatcher.source_blocks))
            .copied()
            .collect(),
        resolved_dynamic_jump_blocks: cfa.resolved_dynamic_edges.len(),
        cfa_states_explored: cfa.states_explored,
    };
    (analysis, dispatcher.is_cut)
}

/// How the contract accepts calls that match none of `functions`. `None` if that cannot be followed.
pub(crate) fn unmatched_calls(
    code: &[u8],
    functions: &[FunctionEntry],
) -> Option<dispatcher::UnmatchedCalls> {
    let insns = crate::disasm::disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let selectors = (functions.iter())
        .filter_map(|f| u32::from_str_radix(f.selector.trim_start_matches("0x"), 16).ok())
        .collect();
    dispatcher::unmatched_calls(code, &insns, &cfg, &selectors)
}

/// Infer the mutability of every function from the call-value check seen while dispatching (decisive
/// for jump tables), RC-CFA global/dominating `CALLVALUE == 0` guards, evaluation of the function with
/// a nonzero call value, and everything that the function can run.
fn describe_functions(
    code: &[u8],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    cfa: &CfaResult,
    dispatcher: &Dispatcher,
) -> Vec<FunctionEntry> {
    let vyper = compares_selectors_like_vyper(insns, cfg, &dispatcher.blocks);
    let library = dispatcher::is_solidity_library(insns, cfg);
    let effects_of = |blk: &BasicBlock, builtin_calls: &BTreeSet<usize>| {
        let block = &insns[blk.insn_start..blk.insn_end];
        let (writes, reads) = dispatcher::state_access(block, builtin_calls);
        Effects {
            writes,
            reads: reads || reads_immutable(block, code.len(), vyper),
        }
    };
    let effects: BTreeMap<usize, Effects> = (cfg.blocks.iter())
        .map(|(pc, blk)| (*pc, effects_of(blk, &BTreeSet::new())))
        .collect();

    let mut limits = dispatcher::Limits::default();
    let guards: Vec<bool> = (dispatcher.entries.values())
        .map(|entry| {
            entry.value_rejected
                || !entry.from_table
                    && (cfa.callvalue_guarded_blocks.contains(&entry.pc)
                        || dispatcher::rejects_value(code, insns, cfg, entry.pc, &mut limits))
        })
        .collect();

    let explored = |body: Body| Explored {
        effects: (body.blocks.iter().filter_map(|pc| cfg.blocks.get(pc)))
            .map(|blk| {
                let mut calls = body.builtin_calls.range(blk.start_pc..blk.end_pc);
                match calls.next() {
                    Some(_) => effects_of(blk, &body.builtin_calls),
                    None => effects[&blk.start_pc],
                }
            })
            .fold(Effects::default(), Effects::or),
        blocks: body.blocks.len(),
        has_unresolved_jumps: false,
    };
    let mut bodies: Vec<Result<Explored, Unfollowed>> = (0..dispatcher.entries.len())
        .map(|_| Err(Unfollowed::OutOfWork))
        .collect();
    let blocks = Blocks::new(insns, cfg);
    for max_work in dispatcher::BODY_WORK_LIMITS {
        for ((selector, entry), body) in dispatcher.entries.iter().zip(&mut bodies) {
            if matches!(body, Err(Unfollowed::OutOfWork)) {
                let (from, limits) = ((*selector, entry.pc), &mut limits);
                *body = dispatcher::follow_all_paths(insns, cfg, &blocks, from, max_work, limits)
                    .map(explored);
            }
        }
    }

    let unfinished = bodies.iter().filter(|body| body.is_err()).count();
    let behind = if unfinished > 0 {
        effects_behind(insns, cfg, &effects)
    } else {
        BTreeMap::new()
    };
    let max_states = (MAX_CONTRACT_STATES / unfinished.max(1)).min(MAX_FUNCTION_STATES);

    (dispatcher.entries.iter().zip(guards).zip(bodies))
        .map(|(((selector, entry), has_nonpayable_guard), body)| {
            let body = body.unwrap_or_else(|unfollowed| {
                explore(insns, cfg, entry, unfollowed, max_states, &behind)
            });
            let effects = body.effects.or(entry.before);
            // A library cannot declare `payable`, so solc emits no call-value check for it.
            let takes_value = !has_nonpayable_guard || entry.takes_value_elsewhere;
            let mutability = if takes_value && !library {
                Mutability::Payable
            } else if effects.writes {
                Mutability::Nonpayable
            } else if effects.reads {
                Mutability::View
            } else {
                Mutability::Pure
            };
            FunctionEntry {
                selector: format!("0x{}", hex::encode(selector)),
                entry_pc: entry.pc,
                mutability,
                has_nonpayable_guard,
                reachable_blocks: body.blocks,
                has_dynamic_jumps: body.has_unresolved_jumps,
            }
        })
        .collect()
}

/// What some code does with chain state. Reading an immutable counts, because it requires `view`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
struct Effects {
    writes: bool,
    reads: bool,
}

impl Effects {
    const ANY: Self = Self {
        writes: true,
        reads: true,
    };

    fn or(self, other: Self) -> Self {
        Self {
            writes: self.writes || other.writes,
            reads: self.reads || other.reads,
        }
    }
}

/// What a function can run.
struct Explored {
    effects: Effects,
    blocks: usize,
    has_unresolved_jumps: bool,
}

/// Explore a function whose paths cannot all be followed.
fn explore(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry: &Entry,
    unfollowed: Unfollowed,
    max_states: usize,
    behind: &BTreeMap<usize, Effects>,
) -> Explored {
    let (reachable, unresolved) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry.pc, max_states);
    let effects_of = |blocks: &BTreeSet<usize>| {
        (blocks.iter())
            .filter_map(|pc| behind.get(pc).copied())
            .fold(Effects::default(), Effects::or)
    };
    let mut effects = effects_of(&reachable);
    // `behind` knows where a return may lead, because compilers write the address of a block as a literal. Other
    // code does not have to, so a jump that nobody could follow can land at any `JUMPDEST`. This exploration knows
    // where the jump leads that `follow_all_paths` could not follow, if it got there and has no such jump itself.
    let is_known = |jump| reachable.contains(&jump) && !unresolved;
    if !matches!(unfollowed, Unfollowed::UnknownJump(jump) if is_known(jump)) {
        effects = effects.or(effects_of(&cfg.valid_jumpdests));
    }
    // Unexplored code may write, so `view` would be a claim without evidence.
    effects.writes |= reachable.len() >= max_states
        || stopped_early(cfg, &reachable)
        || entry.in_source && unresolved;
    effects.reads |= unresolved;
    Explored {
        effects,
        blocks: reachable.len(),
        has_unresolved_jumps: unresolved,
    }
}

/// The effects of each block and of everything that may run after it, whether or not exploration
/// enters it: the side of a branch or the target of a jump that is dropped when the states run out,
/// and what the literals in the code show behind a jump with an unknown target.
///
/// Where such a jump can go to an address that no literal shows, the caller has to count more.
fn effects_behind(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    effects: &BTreeMap<usize, Effects>,
) -> BTreeMap<usize, Effects> {
    let mut before: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (pc, blk) in &cfg.blocks {
        for next in may_run_next(insns, cfg, blk) {
            before.entry(next).or_default().push(*pc);
        }
    }
    let mut behind = effects.clone();
    let mut work: Vec<usize> = effects.keys().copied().collect();
    while let Some(pc) = work.pop() {
        let Some(after) = behind.get(&pc).copied() else {
            continue;
        };
        for previous in before.get(&pc).into_iter().flatten() {
            let known = behind.entry(*previous).or_default();
            let joined = known.or(after);
            if *known != joined {
                *known = joined;
                work.push(*previous);
            }
        }
    }
    behind
}

/// Where the jumps of a block lead, and where a later one may go because of it.
///
/// A computed jump can only land where some code pointed it. Compilers write a return address in the
/// caller, as a literal as wide as code addresses are, in the low bytes of a solc function pointer,
/// or as `n + PC` in Vyper before 0.3.
fn may_run_next(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blk: &BasicBlock,
) -> impl Iterator<Item = usize> {
    let written = written_in(insns, blk).filter(|pc| cfg.valid_jumpdests.contains(pc));
    blk.edges.iter().map(|e| e.target_pc).chain(written)
}

/// Constants in `blk` that can be the target of a later jump.
fn written_in(insns: &[Instruction], blk: &BasicBlock) -> impl Iterator<Item = usize> {
    let block = &insns[blk.insn_start..blk.insn_end];
    written_addresses(block, address_width(insns))
}

/// The number of bytes that compilers push for an address in this code.
fn address_width(insns: &[Instruction]) -> usize {
    1 + usize::from(insns.last().is_some_and(|i| i.pc > 0xff))
}

/// Constants in `block` that can be the target of a later jump.
fn written_addresses(
    block: &[Instruction],
    address_width: usize,
) -> impl Iterator<Item = usize> + '_ {
    // The next instruction uses these up, as an address in calldata, memory, or storage.
    let used_up = |next: &Instruction| matches!(next.opcode.byte, 0x35 | 0x50..=0x55);
    let literals = (0..block.len())
        .filter(move |&at| block[at].opcode.is_push())
        .filter(move |&at| block[at].immediate.len() >= address_width)
        .filter(move |&at| !block.get(at + 1).is_some_and(used_up))
        .map(move |at| low_bytes(&block[at]));
    literals.chain(relative_addresses(block))
}

/// The results of `PUSH n; PC; ADD`, which is how Vyper before 0.3 writes a return address.
fn relative_addresses(insns: &[Instruction]) -> impl Iterator<Item = usize> + '_ {
    let is_sum = |w: &&[Instruction]| {
        w[0].opcode.is_push() && w[1].opcode.byte == 0x58 && w[2].opcode.byte == 0x01
    };
    (insns.windows(3))
        .filter(is_sum)
        .map(|w| low_bytes(&w[0]) + w[1].pc)
}

/// The low 32 bits of the word that `insn` pushes.
fn low_bytes(insn: &Instruction) -> usize {
    let low = &insn.immediate[insn.immediate.len().saturating_sub(4)..];
    low.iter().fold(0, |n, b| n << 8 | usize::from(*b))
}

/// Whether exploration ran out of states: it entered a block but none of its successors, although
/// one of them must run next.
fn stopped_early(cfg: &ControlFlowGraph, reachable: &BTreeSet<usize>) -> bool {
    reachable
        .iter()
        .filter_map(|pc| cfg.blocks.get(pc))
        .any(|block| {
            // A `JUMPI` left with only its fallthrough edge jumps to an invalid destination, which
            // halts. A dynamic jump is reported as unresolved instead.
            let must_continue = !block.has_dynamic_jump
                && (block.edges.iter()).any(|e| e.kind != EdgeKind::ConditionalJumpFalse);
            must_continue && !(block.edges.iter()).any(|e| reachable.contains(&e.target_pc))
        })
}

/// Whether a function body reads a value fixed at deployment. solc and Vyper >=0.4 require `view` for
/// that. solc exempts immutables declared with a number literal, which look the same here, and older
/// Vyper accepted `@pure`.
///
/// - solc patches immutables into the code. Literals are pushed at their minimal width, so a
///   `PUSH32` with a leading zero byte is one. An immutable that fills the word is missed.
/// - Vyper appends immutables to the runtime, behind any metadata, and reads them with `CODECOPY`.
///   Its function bodies copy nothing else from code, while solc also keeps long constants there.
fn reads_immutable(block: &[Instruction], code_len: usize, vyper: bool) -> bool {
    let past_the_code = |src: &Instruction| {
        let offset = src.imm_as_u64().and_then(|n| usize::try_from(n).ok());
        src.opcode.is_push() && offset.is_some_and(|n| n >= code_len)
    };
    block.iter().any(dispatcher::is_patched_immutable)
        || vyper && block.iter().any(|i| i.opcode.byte == 0x39)
        || block.windows(3).any(|w| {
            // PUSH source; PUSH or DUP destination; CODECOPY
            w[2].opcode.byte == 0x39
                && (w[1].opcode.is_push() || w[1].opcode.is_dup())
                && past_the_code(&w[0])
        })
}

/// Vyper tests `selector ^ constant`, unless its optimizer is off; solc uses `EQ` or `SUB`.
fn compares_selectors_like_vyper(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    dispatcher: &BTreeSet<usize>,
) -> bool {
    dispatcher.iter().any(|pc| {
        cfg.blocks.get(pc).is_some_and(|blk| {
            insns[blk.insn_start..blk.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x18)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    /// Code in pieces. In each of them, `0xffNN` stands for the address of a label: piece `NN`, which starts with a
    /// `JUMPDEST`.
    fn joined(pieces: &[Vec<u8>]) -> Vec<u8> {
        let mut end = 0;
        let mut starts = Vec::new();
        for piece in pieces {
            starts.push(end);
            end += piece.len();
        }
        let mut code = pieces.concat();
        for at in 0..code.len().saturating_sub(2) {
            if code[at..at + 2] == [0x61, 0xff] {
                let address = starts[usize::from(code[at + 2])] as u16;
                code[at + 1..at + 3].copy_from_slice(&address.to_be_bytes());
            }
        }
        code
    }

    /// `forks` decisions about the time, each of which leaves another number on the stack.
    fn costly(forks: usize) -> Vec<u8> {
        // `TIMESTAMP`, and a jump over `PUSH1 1` to the next decision, or not.
        let fork = |i: usize| [0x42, 0x58, 0x60, 7, 0x01, 0x57, 0x60, i as u8, 0x5b];
        (0..forks).flat_map(fork).collect()
    }

    /// Comparisons of the selector with `count` numbers. All functions are in piece 1.
    fn chain(count: u32) -> Vec<u8> {
        let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
        for i in 0..count {
            code.extend([0x80, 0x63]);
            code.extend((0x1000_0000 + i).to_be_bytes());
            code.extend([0x14, 0x61, 0xff, 1, 0x57]);
        }
        code
    }

    /// The report says that functions may be missing if and only if some are.
    #[test]
    fn a_walk_that_ends_early_says_if_functions_may_be_missing() {
        let function = vec![0x5b, 0x5f, 0x54, 0x00];
        let refuse = [0x5f, 0x5f, 0xfd];
        for (what, start, expected, is_cut) in [
            (
                "a short chain",
                [chain(80), refuse.to_vec()].concat(),
                80,
                false,
            ),
            (
                "a costly fallback",
                [chain(80), costly(14), vec![0x00]].concat(),
                80,
                false,
            ),
            ("no dispatcher", [costly(14), vec![0x00]].concat(), 0, false),
            // One path gets through in time, and others run the same comparisons again until the budget ends.
            (
                "a way to it that costs less",
                [costly(12), chain(80), refuse.to_vec()].concat(),
                80,
                false,
            ),
            (
                "a costly way to it",
                [costly(20), chain(80), refuse.to_vec()].concat(),
                0,
                true,
            ),
        ] {
            let code = joined(&[start, function.clone()]);
            let insns = disassemble(&code);
            let (found, cut) = analyze(&insns, &ControlFlowGraph::build(&insns));
            assert_eq!((found.functions.len(), cut), (expected, is_cut), "{what}");
        }
        let code = joined(&[[chain(5_000), refuse.to_vec()].concat(), function]);
        let insns = disassemble(&code);
        let (found, cut) = analyze(&insns, &ControlFlowGraph::build(&insns));
        assert!((1_000..5_000).contains(&found.functions.len()) && cut);
    }

    #[test]
    fn extracts_selector_and_nonpayable_guard() {
        // Minimal hand-crafted Solidity-style dispatcher:
        // 00: CALLDATASIZE
        // 01: PUSH1 0x04
        // 03: LT
        // 04: PUSH1 0x2a (revert)
        // 06: JUMPI
        // 07: PUSH0
        // 08: CALLDATALOAD
        // 09: PUSH1 0xe0
        // 0b: SHR
        // 0c: DUP1
        // 0d: PUSH4 0x18160ddd (totalSupply())
        // 12: EQ
        // 13: PUSH1 0x18
        // 15: JUMPI
        // 16: PUSH1 0x2a
        // 18: JUMP  <-- wait let's compute exact offsets!
        let mut code = Vec::new();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0..7
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 7..12
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x18, 0x57, // 12..22 (0x0c..0x16)
            0x60, 0x26, // 22..24 (0x16..0x18) -> wait, 22=0x16, 23=0x17, 24=0x18
        ]);
        // Fix jump target to 0x19 (25) and revert at 0x27 (39)
        code.clear();
        code.extend_from_slice(&[
            0x36, 0x60, 0x04, 0x10, 0x60, 0x26, 0x57, // 0x00..0x07
            0x5f, 0x35, 0x60, 0xe0, 0x1c, // 0x07..0x0c
            0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x19, 0x57, // 0x0c..0x16
            0x60, 0x26, 0x56, // 0x16..0x19
            // 0x19: JUMPDEST, CALLVALUE, ISZERO, PUSH1 0x22, JUMPI, PUSH0, PUSH0, REVERT
            0x5b, 0x34, 0x15, 0x60, 0x22, 0x57, 0x5f, 0x5f, 0xfd, // 0x19..0x22
            // 0x22: JUMPDEST, PUSH0, SLOAD, STOP
            0x5b, 0x5f, 0x54, 0x00, // 0x22..0x26
            // 0x26: JUMPDEST, PUSH0, PUSH0, REVERT
            0x5b, 0x5f, 0x5f, 0xfd, // 0x26..0x2a
        ]);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let dispatch = analyze_dispatch_and_events(&insns, &cfg);

        assert_eq!(dispatch.functions.len(), 1);
        assert_eq!(dispatch.functions[0].selector, "0x18160ddd");
        assert_eq!(dispatch.functions[0].entry_pc, 0x19);
        assert!(dispatch.functions[0].has_nonpayable_guard);
        assert_eq!(dispatch.functions[0].mutability, Mutability::View);
    }

    #[test]
    fn the_depth_of_a_stack_instruction_is_no_address() {
        // PUSH1 0x21; DUPN 17; SWAPN 17; EXCHANGE 1 2; STOP
        let insns = disassemble(&[0x60, 0x21, 0xe6, 0x80, 0xe7, 0x80, 0xe8, 0x8e, 0x00]);
        assert_eq!(insns.len(), 5);
        let written: Vec<usize> = written_addresses(&insns, address_width(&insns)).collect();
        assert_eq!(written, [0x21]);
    }
}
