use super::bounds::{StoredBounds, always_reverts, assume};
use super::domain::{
    AbsState, AbsVal, CfaResult, EntryConstants, Frontier, HashOrder, InPlace, OrderEvidence,
    ResolvedLogTopic, StorageAccess, is_likely_bitmask,
};
use super::step::{Exit, Facts, Program, private_memory, step_insn};
use super::word::Word;
use crate::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

const MAX_STATES_TOTAL: usize = 24_000;
/// Storage accesses and custom errors come from one exploration per contract, so it may be longer.
const MAX_STATES_FOR_FACTS: usize = 5 * MAX_STATES_TOTAL;
/// So many of them tell external functions apart. That takes more states, so functions share what is new behind this
/// limit: it is better to join them than to miss some.
const MAX_STATES_BY_FUNCTION: usize = 2 * MAX_STATES_TOTAL;
/// Blocks of compiled contracts have about ten instructions. Hostile ones have thousands, so a limit on
/// states alone would allow seconds.
const MAX_STEPS_PER_STATE: usize = 64;
const PRECISE_VISITS_PER_KEY: usize = 3;
const PRECISE_VISITS_PER_FUNCTION_KEY: usize = 2;
/// For a function that has a jump with an unknown target otherwise. Not for facts: a loop over the slots of
/// an array would be followed for as many turns, and each of its elements would look like a variable.
const PRECISE_VISITS_ON_RETRY: usize = 8;

/// How much of its limit on states an exploration has used.
#[derive(Debug, Clone, Copy, Default)]
struct Effort {
    states: usize,
    steps: usize,
}

impl Effort {
    fn add_block(&mut self, instructions: usize) {
        self.states += 1;
        self.steps += instructions;
    }

    /// One of the many blocks that a jump through a table enters. Each may make a state of its own, which
    /// stays in memory, so it counts as one here already.
    fn add_successor(&mut self) {
        self.steps += MAX_STEPS_PER_STATE;
    }

    /// In states. One with more instructions than allowed counts as several.
    fn total(self) -> usize {
        self.states.max(self.steps / MAX_STEPS_PER_STATE)
    }
}

impl CfaResult {
    /// Context-sensitive reachability starting from a single function `entry_pc`.
    /// Because return-PC continuations are tracked strictly along `entry_pc`'s own stack and
    /// static memory frame, shared ABI/math helpers return ONLY to `entry_pc`'s caller sites
    /// (zero cross-function bleeding into other selectors' `SSTORE` bodies!).
    ///
    /// The flag tells that nobody knows where a jump leads. When `max_states` cuts the exploration
    /// short, the remaining blocks are added without regard to contexts, but never more than
    /// `max_states` blocks in total. A computed jump may then lead elsewhere in a context that was
    /// not explored, so each of them counts as unknown.
    pub fn reachable_from_context_sensitive(
        insns: &[Instruction],
        cfg: &ControlFlowGraph,
        entry_pc: usize,
        max_states: usize,
    ) -> (BTreeSet<usize>, bool) {
        Functions::new(insns, cfg).reachable_from(entry_pc, max_states)
    }
}

/// Explores the functions of one contract, each on its own. What is worked out about the code serves all of them,
/// because it takes a look at the whole code, and hostile code has thousands of functions.
pub struct Functions<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    program: Program<'a>,
}

impl<'a> Functions<'a> {
    pub fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph) -> Self {
        let program = Program::new(insns, HashOrder::default());
        Self {
            insns,
            cfg,
            program,
        }
    }

    /// See [`CfaResult::reachable_from_context_sensitive`].
    pub fn reachable_from(&self, entry_pc: usize, max_states: usize) -> (BTreeSet<usize>, bool) {
        let Self {
            insns,
            cfg,
            program,
        } = self;
        let explore = |max_states, visits| {
            explore_function(insns, cfg, program, entry_pc, max_states, visits, None)
        };
        let mut explored = explore(max_states, PRECISE_VISITS_PER_FUNCTION_KEY);
        if explored.unresolved_jump {
            let left = max_states.saturating_sub(explored.effort.total());
            let retried = explore(left, PRECISE_VISITS_ON_RETRY);
            if !retried.unresolved_jump && retried.waiting.is_empty() {
                explored = retried;
            }
        }
        let mut blocks = explored.blocks;
        let mut unresolved_jump = explored.unresolved_jump;
        if !explored.waiting.is_empty() {
            close_over_written_targets(insns, cfg, &mut blocks, explored.waiting, max_states);
            let is_computed = |pc| cfg.blocks.get(pc).is_some_and(|blk| blk.has_dynamic_jump);
            unresolved_jump |= blocks.iter().any(is_computed);
        }
        (blocks, unresolved_jump)
    }
}

#[derive(Default)]
struct FunctionExploration {
    /// Blocks that were stepped through.
    blocks: BTreeSet<usize>,
    /// Blocks that were still to be explored when the budget ended.
    waiting: Vec<usize>,
    /// Some path ended at a jump whose target is unknown.
    unresolved_jump: bool,
    effort: Effort,
}

fn explore_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    program: &Program<'_>,
    entry_pc: usize,
    max_states: usize,
    precise_visits: usize,
    mut facts: Option<&mut Facts>,
) -> FunctionExploration {
    let mut out = FunctionExploration::default();
    if !cfg.blocks.contains_key(&entry_pc) {
        return out;
    }

    let mut frontier = Frontier::new(
        max_states,
        precise_visits,
        program.return_pcs(&cfg.valid_jumpdests),
        BTreeSet::new(),
    );
    frontier.push(entry_pc, entry_pc, AbsState::new());

    while let Some((block_pc, mut state)) = frontier.pop() {
        if out.effort.total() >= max_states {
            let waiting = std::iter::from_fn(|| frontier.pop()).map(|(pc, _)| pc);
            out.waiting = std::iter::once(block_pc).chain(waiting).collect();
            break;
        }
        let Some(blk) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let b_insns = &insns[blk.insn_start..blk.insn_end];
        out.effort.add_block(b_insns.len());
        out.blocks.insert(block_pc);

        let mut exit = Exit::default();

        for insn in b_insns {
            let (values, facts) = (&mut frontier.values, facts.as_deref_mut());
            step_insn(&mut state, insn, program, values, &mut exit, facts);
        }
        program.leave((blk.insn_start, blk.insn_end), &mut state, &mut exit);

        let Some(last_insn) = b_insns.last() else {
            continue;
        };
        match last_insn.opcode.byte {
            0x56 => {
                if let Some(target_pc) = exit
                    .target
                    .as_ref()
                    .and_then(AbsVal::as_usize)
                    .filter(|pc| cfg.valid_jumpdests.contains(pc))
                {
                    frontier.push(block_pc, target_pc, state);
                } else if let Some(AbsVal::TableEntry(entry)) = exit.target {
                    for target_pc in program.numbers(entry) {
                        out.effort.add_successor();
                        if cfg.valid_jumpdests.contains(&target_pc) {
                            frontier.push(block_pc, target_pc, state.fork());
                        }
                    }
                } else if blk.has_dynamic_jump {
                    // Also behind a table, because the bound of a number may rest on the assumed
                    // length of an array.
                    out.unresolved_jump = true;
                    let table = exit.target.and_then(|t| t.jump_table());
                    for &target_pc in table.into_iter().flat_map(|t| cfg.valid_jumpdests.range(t)) {
                        out.effort.add_successor();
                        frontier.push(block_pc, target_pc, state.fork());
                    }
                } else {
                    frontier.follow(block_pc, &blk.edges, state);
                }
            }
            0x57 => {
                let resolved_true = exit
                    .target
                    .as_ref()
                    .and_then(AbsVal::as_usize)
                    .filter(|pc| cfg.valid_jumpdests.contains(pc));
                let true_pc = resolved_true.or_else(|| {
                    blk.edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc)
                });
                let false_pc = blk
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                    .map(|e| e.target_pc);
                let const_cond = exit.condition.as_ref().and_then(AbsVal::as_branch_cond);
                if blk.has_dynamic_jump && resolved_true.is_none() && const_cond != Some(false) {
                    out.unresolved_jump = true;
                }
                let test = program.block_test(blk.insn_start, blk.insn_end);
                let compared = (&exit, program.stored_bounds);
                let reverts = |pc: Option<usize>| pc.is_some_and(|pc| always_reverts(cfg, pc));
                if const_cond != Some(false)
                    && let Some(tpc) = true_pc
                {
                    let mut state = state.fork();
                    let (is_required, values) = (|| reverts(false_pc), &mut frontier.values);
                    if assume(&mut state, &test, compared, true, is_required, values) {
                        frontier.push(block_pc, tpc, state);
                    }
                }
                if const_cond != Some(true)
                    && let Some(fpc) = false_pc
                {
                    let (is_required, values) = (|| reverts(true_pc), &mut frontier.values);
                    if assume(&mut state, &test, compared, false, is_required, values) {
                        frontier.push(block_pc, fpc, state);
                    }
                }
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                frontier.follow(block_pc, &blk.edges, state);
            }
        }
    }
    out
}

/// Add the `waiting` blocks and every block that they or the `reached` ones can lead to, until there
/// are `max_blocks`. Takes time linear in the code size.
///
/// A return address is written by the caller, so a helper can only come back to an address that
/// occurs in reached code. Compilers write them in three ways: as a literal, which has the width that
/// the largest code address needs (narrower ones are data); in the low 32 bits of a solc function
/// pointer, next to the one for creation code; and as `n + PC` in Vyper before 0.3.
fn close_over_written_targets(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    reached: &mut BTreeSet<usize>,
    waiting: Vec<usize>,
    max_blocks: usize,
) {
    let code_len = insns.last().map_or(0, |insn| insn.pc);
    let address_width = if code_len > 0xff { 2 } else { 1 };
    let low_bits = |insn: &Instruction| {
        let low = *insn.imm_as_word32()?.last_chunk()?;
        usize::try_from(u32::from_be_bytes(low)).ok()
    };
    let mut work: Vec<usize> = reached.iter().copied().collect();
    let mut found = waiting;
    loop {
        for pc in found.drain(..) {
            if reached.len() < max_blocks && reached.insert(pc) {
                work.push(pc);
            }
        }
        let Some(blk) = work.pop().and_then(|pc| cfg.blocks.get(&pc)) else {
            return;
        };
        let body = &insns[blk.insn_start..blk.insn_end];
        let literals = body.iter().filter(|i| i.immediate.len() >= address_width);
        let relative = body.windows(3).filter_map(|w| match w {
            [n, pc, add] if (pc.opcode.byte, add.opcode.byte) == (0x58, 0x01) => {
                low_bits(n)?.checked_add(pc.pc)
            }
            _ => None,
        });
        let written = literals.filter_map(low_bits).chain(relative);
        found.extend(written.filter(|pc| cfg.valid_jumpdests.contains(pc)));
        found.extend(blk.edges.iter().map(|e| e.target_pc));
    }
}

/// The blocks that `next` and the states left in `frontier` can still lead to without a test of `CALLVALUE`,
/// when there is no budget to follow them.
fn unguarded_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    next: (usize, AbsState),
    frontier: &mut Frontier,
) -> BTreeSet<usize> {
    let mut found = BTreeSet::new();
    let mut next = Some(next);
    while let Some((pc, state)) = next {
        if !state.callvalue_guarded {
            found.insert(pc);
            // The code that wrote these addresses was explored already.
            let words = state.const_mem.iter().map(|(_, word)| word);
            let kept = state.stack.iter().copied().chain(words);
            let kept = kept.filter_map(|v| frontier.values.get(v).as_usize());
            found.extend(kept.filter(|pc| cfg.valid_jumpdests.contains(pc)));
        }
        next = frontier.pop();
    }
    let mut blocks = BTreeSet::new();
    let found = found.into_iter().collect();
    close_over_written_targets(insns, cfg, &mut blocks, found, usize::MAX);
    blocks
}

/// Run bounded Return-Continuation CFA (`RC-CFA`) over the bytecode CFG.
pub fn run_rc_cfa(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    extra_roots: &[usize],
) -> CfaResult {
    let program = Program::new(insns, HashOrder::default());
    let facts = Facts::default();
    explore(
        insns,
        cfg,
        &program,
        extra_roots,
        MAX_STATES_TOTAL,
        0,
        facts,
    )
    .result
}

/// What is known at the start of each block.
pub(crate) struct Constants {
    /// `None` when the exploration was cut short, because a missed path could disagree.
    pub(crate) at_entry: Option<EntryConstants>,
    /// Memory that was assumed to be out of reach of computed addresses, see [`private_memory`].
    pub(crate) private_memory: Range<u64>,
}

/// What is known about a contract over every path from PC 0.
pub(crate) struct ContractFacts {
    /// Whether the states ran out before every way was followed. Blocks that were not reached are still read, but
    /// without what the code in front of them knows, so facts may be missing.
    pub(crate) is_cut_off: bool,
    /// Those that hold for any code, and for a contract with private memory those that rest on it.
    pub(crate) constants: Vec<Constants>,
    pub(crate) storage: BTreeSet<StorageAccess>,
    /// Addresses of the `SSTORE`s that may write to a slot which is not known, without any assumption.
    pub(crate) unknown_writes: BTreeSet<usize>,
    /// As in [`Facts`].
    in_place: BTreeMap<InPlace, BTreeSet<usize>>,
    /// Addresses of the `LOG`s that some way reaches without a constant as their first topic, and of each `LOG0`.
    pub(crate) unlisted_logs: BTreeSet<usize>,
    /// Whether somebody can store a number that is no length where the length of a list is expected.
    has_broken_length: bool,
    /// Literals that are not in a `PUSH`.
    pub(crate) data_words: BTreeSet<Word>,
    /// Like those of [`run_rc_cfa`], which has a lower limit on states and misses events of large contracts.
    /// Each with the block from which its `LOG` was reached: PC 0, one that no known path leads to, or a caller
    /// of such a block.
    pub(crate) log_topics: Vec<(usize, ResolvedLogTopic)>,
    /// Where call data behind the selector is read, as far as the place is a constant.
    pub(crate) calldata_offsets: BTreeSet<u64>,
    /// Constants that are stored where solc keeps the pointer to free memory.
    pub(crate) free_pointers: BTreeSet<u64>,
    /// Where jumps to computed addresses lead, by the block that ends with one.
    pub(crate) jump_targets: BTreeMap<usize, BTreeSet<usize>>,
}

pub(crate) fn contract_facts(insns: &[Instruction], cfg: &ControlFlowGraph) -> ContractFacts {
    let explore = |order, private, stored| facts_in_order(insns, cfg, order, private, stored);
    let checked = StoredBounds::Checked;
    let (mut facts, evidence) = explore(HashOrder::default(), 0..0, checked);
    // Which order the contract uses is only known after all of it was explored.
    let order = evidence.conclusion();
    if let Some(order) = order {
        facts = explore(order, 0..0, checked).0;
    }
    if facts.has_broken_length {
        // Only this one question depends on it.
        let unknown = explore(order.unwrap_or_default(), 0..0, StoredBounds::Unknown).0;
        facts.unknown_writes = unknown.unknown_writes;
        // An array in place may reach more variables then.
        facts.add_writes(unknown.storage, unknown.in_place);
    }
    let private = private_memory(insns);
    // Without constants, the budget was used up, and hostile code should not get another one.
    if !private.is_empty() && facts.constants.iter().any(|c| c.at_entry.is_some()) {
        facts.extend(explore(order.unwrap_or_default(), private, StoredBounds::Assumed).0);
    }
    // One exploration may find a variable, and another one the write that reaches it.
    let mut all = Facts::of_writes(
        std::mem::take(&mut facts.storage),
        std::mem::take(&mut facts.unknown_writes),
        std::mem::take(&mut facts.in_place),
    );
    all.settle_writes_to_arrays();
    all.settle_writes_with_seeds();
    (facts.storage, facts.unknown_writes) = (all.storage, all.unknown_writes);
    facts
}

impl ContractFacts {
    /// Add findings that rest on an assumption. Where jumps lead does not, and data is copied from literal
    /// addresses, which both explorations know.
    fn extend(&mut self, assumed: Self) {
        self.is_cut_off |= assumed.is_cut_off;
        self.constants.extend(assumed.constants);
        self.storage.extend(assumed.storage);
        self.add_writes(BTreeSet::new(), assumed.in_place);
        self.calldata_offsets.extend(assumed.calldata_offsets);
        self.log_topics.extend(assumed.log_topics);
    }

    /// Add the variables and the arrays in place that another exploration has seen written.
    fn add_writes(
        &mut self,
        storage: BTreeSet<StorageAccess>,
        in_place: BTreeMap<InPlace, BTreeSet<usize>>,
    ) {
        (self.storage).extend(storage.into_iter().filter(|a| a.is_write));
        for (array, writes) in in_place {
            self.in_place.entry(array).or_default().extend(writes);
        }
    }
}

fn facts_in_order(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    order: HashOrder,
    private_memory: Range<u64>,
    stored_bounds: StoredBounds,
) -> (ContractFacts, OrderEvidence) {
    let program = Program::new(insns, order)
        .assuming_private(private_memory.clone())
        .with_stored_bounds(stored_bounds);
    let exploration = explore(
        insns,
        cfg,
        &program,
        &[],
        MAX_STATES_FOR_FACTS,
        MAX_STATES_BY_FUNCTION,
        Facts::default(),
    );
    let Exploration {
        result,
        frontier,
        mut facts,
        mut explored,
        unresolved_jump,
    } = exploration;
    // Before the states below, so that only one set of them is in memory.
    let at_entry = if result.hit_state_cap {
        drop(frontier);
        None
    } else {
        Some(frontier.entry_constants())
    };
    let mut log_topics: Vec<_> = (result.resolved_log_topics.into_iter())
        .map(|topic| (0, topic))
        .collect();
    if unresolved_jump || result.hit_state_cap {
        // Code that was not reached may still be live, so enter it with an unknown state. After a
        // complete exploration it is dead, or creation code of another contract.
        let callers = callers_without_return(insns, cfg, &explored);
        let mut enter = |pc, budget: &mut usize| {
            // Without budget left, every block is still read on its own.
            let states = (*budget).max(1);
            let visits = PRECISE_VISITS_PER_FUNCTION_KEY;
            let found =
                explore_function(insns, cfg, &program, pc, states, visits, Some(&mut facts));
            log_topics.extend(facts.log_topics.drain(..).map(|topic| (pc, topic)));
            *budget = budget.saturating_sub(found.effort.total());
            found.blocks
        };
        let mut budget = MAX_STATES_TOTAL;
        for &pc in cfg.blocks.keys() {
            if !explored.contains(&pc) {
                explored.extend(enter(pc, &mut budget));
            }
        }
        // Behind a call, the caller's values are on the stack, for example the topic of an event. After the
        // blocks themselves, because a caller that loses its way would keep them from being entered.
        let mut budget = MAX_STATES_TOTAL;
        for pc in callers {
            enter(pc, &mut budget);
        }
        let anywhere = writes_from_anywhere(insns, cfg, &program);
        facts.unknown_writes.extend(anywhere.unknown_writes);
        facts.large_numbers.extend(anywhere.large_numbers);
        // A write with a limit reaches more of an array in place than on the paths that are known.
        (facts.storage).extend(anywhere.storage.into_iter().filter(|a| a.is_write));
        for (array, writes) in anywhere.in_place {
            facts.in_place.entry(array).or_default().extend(writes);
        }
    }
    let has_broken_length = facts.has_broken_length();
    let known = ContractFacts {
        is_cut_off: result.hit_state_cap,
        has_broken_length,
        constants: vec![Constants {
            at_entry,
            private_memory,
        }],
        storage: facts.storage,
        unknown_writes: facts.unknown_writes,
        in_place: facts.in_place,
        unlisted_logs: facts.unlisted_logs,
        data_words: facts.data_words,
        log_topics,
        calldata_offsets: facts.calldata_offsets,
        free_pointers: facts.free_pointers,
        jump_targets: result.resolved_dynamic_edges,
    };
    (known, facts.hash_order)
}

/// What the `SSTORE`s do if their block is entered with any state, as it may be after a jump that nobody could follow. Then
/// it does not matter which slots were seen on the paths that are known.
fn writes_from_anywhere(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    program: &Program<'_>,
) -> Facts {
    let mut facts = Facts::default();
    let writes = |blk: &BasicBlock| {
        let insns = &insns[blk.insn_start..blk.insn_end];
        insns.iter().any(|insn| insn.opcode.byte == 0x55)
    };
    for (&pc, _) in cfg.blocks.iter().filter(|(_, blk)| writes(blk)) {
        // One state is the block alone.
        explore_function(insns, cfg, program, pc, 1, 0, Some(&mut facts));
    }
    facts
}

/// Explored blocks that push the address of a block that was not explored. That is where a call should have
/// returned to, or the block would have been reached.
fn callers_without_return(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    explored: &BTreeSet<usize>,
) -> Vec<usize> {
    let is_missed = |insn: &Instruction| {
        let pushed = insn.imm_as_word32().map(AbsVal::Const);
        let pc = pushed.and_then(|word| word.as_usize());
        pc.is_some_and(|pc| cfg.valid_jumpdests.contains(&pc) && !explored.contains(&pc))
    };
    let callers = cfg.blocks.iter().filter(|(pc, blk)| {
        explored.contains(pc) && insns[blk.insn_start..blk.insn_end].iter().any(is_missed)
    });
    callers.map(|(&pc, _)| pc).collect()
}

struct Exploration {
    result: CfaResult,
    frontier: Frontier,
    facts: Facts,
    explored: BTreeSet<usize>,
    /// Some path ended at a jump whose target is unknown.
    unresolved_jump: bool,
}

/// What [`explore`] asks about an address of the code. It does so for every state, so there is a table.
#[derive(Clone, Copy, Default)]
struct Place<'a> {
    /// The block that starts here.
    block: Option<&'a BasicBlock>,
    is_jumpdest: bool,
    is_explored: bool,
    /// Whether every path from PC 0 that got here so far had checked the call value, if there was one.
    is_guarded: Option<bool>,
}

impl<'a> Place<'a> {
    fn all(cfg: &'a ControlFlowGraph) -> Vec<Self> {
        let last_block = cfg.blocks.last_key_value().map(|(pc, _)| *pc);
        let last = last_block.max(cfg.valid_jumpdests.last().copied());
        let mut places = vec![Self::default(); last.map_or(0, |last| last + 1)];
        for (&pc, block) in &cfg.blocks {
            places[pc].block = Some(block);
        }
        for &pc in &cfg.valid_jumpdests {
            places[pc].is_jumpdest = true;
        }
        places
    }
}

fn explore(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    program: &Program<'_>,
    extra_roots: &[usize],
    max_states: usize,
    states_by_function: usize,
    mut facts: Facts,
) -> Exploration {
    let mut result = CfaResult::default();
    // solc merges the `LOG` of several events into one block, which they enter with different topics.
    // There are only as many contexts as literals in the code, so loops cannot add any.
    let topics = insns
        .iter()
        .filter(|insn| insn.opcode.byte == 0x7f)
        .filter_map(Instruction::imm_as_word32)
        .filter(|word| !is_likely_bitmask(word))
        .collect();
    let mut frontier = Frontier::new(
        max_states,
        PRECISE_VISITS_PER_KEY,
        program.return_pcs(&cfg.valid_jumpdests),
        topics,
    );
    frontier.tell_functions_apart(states_by_function);
    let mut effort = Effort::default();
    let mut explored = BTreeSet::new();
    let mut places = Place::all(cfg);
    let mut unresolved_jump = false;
    let mut unguarded_later = BTreeSet::new();
    // Whether a call that has not checked its value may jump to any `JUMPDEST`.
    let mut goes_anywhere_unguarded = false;

    // Seed PC 0 (captures global pre-dispatch CALLVALUE guards & full dispatcher -> body flow).
    frontier.push(0, 0, AbsState::at_start());

    // Also seed recovered external entrypoints with an empty stack so functions behind complex
    // dispatchers still get their internal ABI-decoder dynamic jumps & LOG topics resolved.
    // (Guard status is only tracked accurately from PC=0 reachability.)
    let mut seeded_from_zero = true;
    let mut pending_extra: VecDeque<usize> = extra_roots.iter().copied().collect();

    loop {
        while let Some((block_pc, mut state)) = frontier.pop() {
            if effort.total() >= max_states {
                result.hit_state_cap = true;
                if seeded_from_zero {
                    let next = (block_pc, state);
                    unguarded_later = unguarded_blocks(insns, cfg, next, &mut frontier);
                }
                break;
            }
            let Some(place) = places.get_mut(block_pc) else {
                continue;
            };
            let Some(blk) = place.block else {
                continue;
            };

            let b_insns = &insns[blk.insn_start..blk.insn_end];
            effort.add_block(b_insns.len());
            if !std::mem::replace(&mut place.is_explored, true) {
                explored.insert(block_pc);
            }
            if seeded_from_zero {
                let so_far = place.is_guarded.unwrap_or(true);
                place.is_guarded = Some(so_far && state.callvalue_guarded);
            }
            let is_jumpdest = |pc: &usize| places.get(*pc).is_some_and(|to| to.is_jumpdest);

            let mut exit = Exit::default();

            for insn in b_insns {
                let (values, facts) = (&mut frontier.values, Some(&mut facts));
                step_insn(&mut state, insn, program, values, &mut exit, facts);
            }
            program.leave((blk.insn_start, blk.insn_end), &mut state, &mut exit);
            // Enqueue successor states
            let Some(last_insn) = b_insns.last() else {
                continue;
            };
            // Every number in a table is known, and a jump to one that is no `JUMPDEST` fails.
            let is_listed =
                |target| matches!(target, AbsVal::TableEntry(_)) && last_insn.opcode.byte == 0x56;
            let is_open = exit
                .target
                .is_some_and(|target| target.as_word32().is_none() && !is_listed(target));
            unresolved_jump |= is_open;
            goes_anywhere_unguarded |= is_open && seeded_from_zero && !state.callvalue_guarded;
            match last_insn.opcode.byte {
                0x56 => {
                    // JUMP
                    if let Some(target_pc) = exit
                        .target
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(is_jumpdest)
                    {
                        if blk.has_dynamic_jump {
                            result
                                .resolved_dynamic_edges
                                .entry(block_pc)
                                .or_default()
                                .insert(target_pc);
                        }
                        frontier.push(block_pc, target_pc, state);
                    } else if let Some(AbsVal::TableEntry(entry)) = exit.target {
                        facts.hash_order.has_table = true;
                        for target_pc in program.numbers(entry) {
                            effort.add_successor();
                            if is_jumpdest(&target_pc) {
                                let targets = result.resolved_dynamic_edges.entry(block_pc);
                                targets.or_default().insert(target_pc);
                                frontier.push(block_pc, target_pc, state.fork());
                            }
                        }
                    } else if let Some(table) = exit.target.and_then(|t| t.jump_table()) {
                        // Still an unknown target, see `explore_function`.
                        for &target_pc in cfg.valid_jumpdests.range(table) {
                            effort.add_successor();
                            frontier.push(block_pc, target_pc, state.fork());
                        }
                    } else {
                        frontier.follow(block_pc, &blk.edges, state);
                    }
                }
                0x57 => {
                    // JUMPI: propagate CALLVALUE == 0 guard onto the non-reverting branch!
                    let true_pc = exit
                        .target
                        .as_ref()
                        .and_then(AbsVal::as_usize)
                        .filter(is_jumpdest)
                        .or_else(|| {
                            blk.edges
                                .iter()
                                .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                                .map(|e| e.target_pc)
                        });
                    let false_pc = blk
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);

                    if blk.has_dynamic_jump
                        && let Some(tpc) = true_pc
                    {
                        result
                            .resolved_dynamic_edges
                            .entry(block_pc)
                            .or_default()
                            .insert(tpc);
                    }

                    // Constant-fold condition if known!
                    let const_cond = exit.condition.as_ref().and_then(AbsVal::as_branch_cond);
                    let take_true = const_cond != Some(false);
                    let take_false = const_cond != Some(true);

                    let mut true_state = state.fork();
                    let mut false_state = state;

                    let test = program.block_test(blk.insn_start, blk.insn_end);
                    let compared = (&exit, program.stored_bounds);
                    let values = &mut frontier.values;
                    let reverts = |pc: Option<usize>| pc.is_some_and(|pc| always_reverts(cfg, pc));
                    let is_required = || reverts(false_pc);
                    let take_true = take_true
                        & assume(&mut true_state, &test, compared, true, is_required, values);
                    let is_required = || reverts(true_pc);
                    let state = &mut false_state;
                    let take_false =
                        take_false & assume(state, &test, compared, false, is_required, values);
                    let function_side = test.function_side().filter(|_| states_by_function > 0);
                    match (function_side, true_pc, false_pc) {
                        (Some(true), Some(pc), _) => true_state.enter_function(pc),
                        (Some(false), _, Some(pc)) => false_state.enter_function(pc),
                        _ => {}
                    }
                    match exit.condition {
                        Some(AbsVal::CallValueIsZero) => {
                            // `CALLVALUE; ISZERO; PUSH <ok>; JUMPI` -> true branch has msg.value == 0!
                            true_state.reject_call_value();
                        }
                        Some(AbsVal::CallValue) => {
                            // `CALLVALUE; PUSH <revert>; JUMPI` (Vyper style!) -> false (fallthrough) has msg.value == 0!
                            false_state.reject_call_value();
                        }
                        _ => {}
                    }

                    if take_true && let Some(tpc) = true_pc {
                        frontier.push(block_pc, tpc, true_state);
                    }
                    if take_false && let Some(fpc) = false_pc {
                        frontier.push(block_pc, fpc, false_state);
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    frontier.follow(block_pc, &blk.edges, state);
                }
            }
        }

        // After PC=0 phase completes, seed any unvisited external entrypoints (for LOG/dyn-jump recovery).
        if seeded_from_zero {
            seeded_from_zero = false;
        }
        let mut pushed_any = false;
        while let Some(root) = pending_extra.pop_front() {
            let is_open = |place: &Place| place.block.is_some() && place.is_guarded.is_none();
            if places.get(root).is_some_and(is_open) {
                frontier.push(root, root, AbsState::new());
                pushed_any = true;
                break;
            }
        }
        if !pushed_any || result.hit_state_cap {
            break;
        }
    }

    if !goes_anywhere_unguarded {
        let guarded = (cfg.blocks.keys()).filter(|&&pc| places[pc].is_guarded == Some(true));
        let guarded = guarded.filter(|pc| !unguarded_later.contains(pc));
        result.callvalue_guarded_blocks = guarded.copied().collect();
    }

    result.states_explored = effort.states;
    result.resolved_log_topics = std::mem::take(&mut facts.log_topics);
    Exploration {
        result,
        frontier,
        facts,
        explored,
        unresolved_jump,
    }
}
