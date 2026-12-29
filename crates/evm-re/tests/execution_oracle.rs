//! Differential test: run bytecode on concrete inputs and compare every static claim with what
//! happened. An execution can only refute a claim, so each violation is a real defect, and coverage
//! is asserted so that the test cannot pass by executing nothing.
//!
//! `ORACLE_CORPUS=<file> cargo test -p evm-re --release --test execution_oracle -- --ignored
//! --nocapture` checks other contracts; every line of the file is `<label> <runtime hex>`.

#[path = "oracle/lifted.rs"]
mod lifted;
mod oracle;

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::Instruction;
use evm_re::ir::{StorageAccessKind, StorageSlotSummary};
use evm_re::selector::{FunctionEntry, Mutability};
use evm_re::{analyze_bytecode, keccak256_hex};
use oracle::constants::Constants;
use oracle::generate::{Rng, interesting_words, program, program_behind};
use oracle::{Halt, Input, Machine, U256};
use std::collections::{BTreeMap, BTreeSet};

/// Enough for compiled contracts, which rarely loop for long.
const CONTRACT_STEPS: usize = 20_000;
const GENERATED_STEPS: usize = 400;
const FUNCTION_STATES: usize = 2_048;

/// One flag for each byte of the code. An execution asks for every instruction, and a contract is executed
/// thousands of times.
type Flags = Vec<bool>;

/// Blocks reached from an entry point, and whether some of them may be missing: a jump target is
/// unknown, or there are as many blocks as the budget allows.
type Reach = (Flags, bool);

/// What the analysis says about a contract.
struct Claims {
    insns: Vec<Instruction>,
    cfg: ControlFlowGraph,
    /// Where blocks start, and which of them end with a jump to a computed address.
    is_block: Flags,
    jumps_anywhere: Flags,
    cfa: CfaResult,
    from_start: Reach,
    /// Per function, with the full state budget and with one that hardly exceeds the block count, so
    /// that most explorations are cut short.
    functions: Vec<(FunctionEntry, Reach, Reach)>,
    events: BTreeSet<String>,
    errors: BTreeSet<String>,
    storage: Vec<StorageSlotSummary>,
}

impl Claims {
    fn new(code: &[u8]) -> Self {
        let (analysis, insns, cfg) = analyze_bytecode(code);
        let flags = |pcs: &mut dyn Iterator<Item = usize>| {
            let mut flags = vec![false; code.len()];
            pcs.for_each(|pc| flags[pc] = true);
            flags
        };
        let reach =
            |pc, states| CfaResult::reachable_from_context_sensitive(&insns, &cfg, pc, states);
        let with_flags =
            |(blocks, partial): (BTreeSet<usize>, bool)| (flags(&mut blocks.into_iter()), partial);
        let functions = analysis.dispatch.functions.into_iter().map(|f| {
            let full = reach(f.entry_pc, FUNCTION_STATES);
            let budget = full.0.len() * 5 / 4;
            let mut cut = reach(f.entry_pc, budget);
            cut.1 |= full.1 || cut.0.len() == budget;
            (f, with_flags(full), with_flags(cut))
        });
        let events = analysis.dispatch.events.into_iter().map(|e| e.topic0);
        Self {
            functions: functions.collect(),
            events: events.collect(),
            errors: analysis.symbolic.revert_selectors.into_iter().collect(),
            storage: analysis.symbolic.storage_slots,
            cfa: run_rc_cfa(&insns, &cfg, &[]),
            from_start: with_flags(reach(0, 24_000)),
            is_block: flags(&mut cfg.blocks.keys().copied()),
            jumps_anywhere: flags(&mut cfg.dynamic_jump_blocks.iter().copied()),
            insns,
            cfg,
        }
    }

    /// Whatever the dispatcher may compare with, whether the analysis recognized it or not.
    fn selectors(&self) -> Vec<[u8; 4]> {
        let literals = self.insns.iter();
        let literals = literals.filter(|insn| matches!(insn.immediate.len(), 3 | 4));
        let selectors: BTreeSet<_> = literals.filter_map(Instruction::imm_as_selector4).collect();
        selectors.into_iter().collect()
    }

    /// Edge values, and the constants the contract itself compares with.
    fn pool(&self) -> Vec<U256> {
        let mut pool = interesting_words();
        let literals = self.insns.iter().filter(|insn| insn.immediate.len() > 1);
        let mut literals: Vec<U256> = literals.map(|i| U256::from_be(&i.immediate)).collect();
        literals.retain(|w| {
            let jumpdest = |pc| self.cfg.valid_jumpdests.contains(&pc);
            !w.as_usize().is_some_and(jumpdest)
        });
        literals.sort();
        literals.dedup();
        pool.extend(literals.into_iter().take(40));
        pool
    }
}

/// What one execution did.
struct Run {
    /// Executed `(pc, opcode)`, without the implicit `STOP` behind the code.
    path: Vec<(usize, u8)>,
    /// `topic0` by the PC of the `LOG`.
    logs: Vec<(usize, U256)>,
    /// Every access to persistent storage.
    storage: Vec<Access>,
    /// Input of every hash.
    preimages: BTreeMap<U256, Vec<u8>>,
    /// Words written to memory that are the sum of a constant and an index from the input, with that
    /// constant. For a mapping in an array in place, it is the slot of the array.
    elements: BTreeSet<(U256, U256)>,
    halt: Halt,
}

struct Access {
    pc: usize,
    address: U256,
    /// The address without the terms that depend on the input, such as an index.
    constant_part: U256,
    is_write: bool,
}

fn execute(code: &[u8], input: &Input, max_steps: usize) -> Run {
    let mut machine = Machine::new(code, input);
    let mut constants = Constants::default();
    let mut run = Run {
        path: Vec::new(),
        logs: Vec::new(),
        storage: Vec::new(),
        preimages: BTreeMap::new(),
        elements: BTreeSet::new(),
        halt: Halt::StepLimit,
    };
    for _ in 0..max_steps {
        let op = machine.opcode();
        if machine.pc < code.len() {
            run.path.push((machine.pc, op));
        }
        match op {
            0xa1..=0xa4 => run
                .logs
                .extend(machine.peek(2).map(|topic| (machine.pc, topic))),
            0x54 | 0x55 => run.storage.extend(machine.peek(0).map(|slot| Access {
                pc: machine.pc,
                address: slot,
                constant_part: constants.peek(0).unwrap_or_default(),
                is_write: op == 0x55,
            })),
            0x52 => {
                if let (Some(word), Some(first)) = (machine.peek(1), constants.peek(1))
                    && !first.is_zero()
                    && first < word
                    && word.sub(first) < U256::from(1024)
                {
                    run.elements.insert((word, first));
                }
            }
            _ => {}
        }
        if let Some(halt) = constants.step(&mut machine) {
            run.halt = halt;
            break;
        }
    }
    run.preimages = machine.preimages;
    run
}

/// The declared slots that `address` may belong to, and whether each is a mapping. solc hashes
/// `key . slot` and Vyper `slot . key`, so a pair of words has two candidates. The slot alone is an
/// array, or a mapping with an empty string as key. Elements and members follow the hash at a small
/// distance.
fn variables(address: U256, preimages: &BTreeMap<U256, Vec<u8>>) -> Vec<(U256, bool)> {
    let hash = preimages.range(..=address).next_back();
    let Some((_, input)) = hash.filter(|(h, _)| address.sub(**h) < U256::from(1 << 32)) else {
        return vec![(address, false)];
    };
    let Some(last) = input.len().checked_sub(32) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for at in BTreeSet::from([if last == 32 { 0 } else { last }, last]) {
        let slot = U256::from_be(&input[at..at + 32]);
        if slot >= U256::from(1).shl(64) {
            // The outermost hash tells what the variable is.
            out.extend(variables(slot, preimages));
        } else {
            out.push((slot, true));
            out.extend((last == 0).then_some((slot, false)));
        }
    }
    out
}

fn modifies_state(op: u8) -> bool {
    matches!(op, 0x55 | 0x5d | 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xff)
}

fn reads_state(op: u8) -> bool {
    matches!(op, 0x30..=0x33 | 0x3a..=0x3c | 0x3f..=0x4a | 0x54 | 0x5c | 0xfa)
}

/// Every claim that `run` contradicts.
fn violations(claims: &Claims, input: &Input, run: &Run) -> Vec<String> {
    let mut out = Vec::new();
    let pays = !input.value.is_zero();
    // Blocks in the order of their execution, each with its position in the path.
    let mut executed: Vec<(usize, usize)> = Vec::new();
    for (at, &(pc, _)) in run.path.iter().enumerate() {
        if claims.is_block[pc] {
            executed.push((at, pc));
        }
    }
    let missed = |reachable: &Flags, from: usize| {
        let later = executed.iter().filter(|(at, _)| *at >= from);
        later.map(|&(_, pc)| pc).find(|&pc| !reachable[pc])
    };

    let (reachable, partial) = &claims.from_start;
    if !partial && !claims.cfa.hit_state_cap {
        let missed = missed(reachable, 0);
        out.extend(missed.map(|pc| format!("reachability: block {pc:#x}")));
        for step in executed.windows(2) {
            let step = [step[0].1, step[1].1];
            if !claims.jumps_anywhere[step[0]] {
                continue;
            }
            let from = &claims.cfg.blocks[&step[0]];
            let known = claims.cfa.resolved_dynamic_edges.get(&step[0]);
            if !from.edges.iter().any(|e| e.target_pc == step[1])
                && !known.is_some_and(|targets| targets.contains(&step[1]))
            {
                out.push(format!("edge: {:#x} -> {:#x}", step[0], step[1]));
            }
        }
    }
    if !partial && pays {
        let guarded = |(_, pc): &&(usize, usize)| claims.cfa.callvalue_guarded_blocks.contains(pc);
        let entered = executed.iter().find(guarded);
        out.extend(entered.map(|(_, pc)| format!("callvalue guard: block {pc:#x}")));
    }

    for (function, full, cut) in &claims.functions {
        let entry = function.entry_pc;
        assert!(claims.is_block[entry], "{entry:#x} starts no block");
        let (name, mutability) = (&function.selector, function.mutability);
        let Some(&(start, _)) = executed.iter().find(|&&(_, pc)| pc == entry) else {
            // Something in front of the function has ended the call. Its label is about all calls of it.
            let is_called = hex::encode(input.calldata.get(..4).unwrap_or_default()) == name[2..];
            let is_reader = matches!(mutability, Mutability::Pure | Mutability::View);
            let write = run.path.iter().find(|&&(_, op)| modifies_state(op));
            if is_called
                && is_reader
                && run.halt == Halt::Success
                && let Some((pc, _)) = write
            {
                out.push(format!(
                    "{mutability:?} {name} modifies state in front of it, at {pc:#x}"
                ));
            }
            continue;
        };
        for (label, (reachable, partial)) in [("full", full), ("cut", cut)] {
            if !partial && let Some(pc) = missed(reachable, start) {
                out.push(format!("function reachability ({label}): {name} {pc:#x}"));
            }
        }
        let path = &run.path[start..];
        let first = |effect: fn(u8) -> bool| path.iter().find(|&&(_, op)| effect(op));
        if matches!(mutability, Mutability::Pure | Mutability::View)
            && let Some((pc, _)) = first(modifies_state)
        {
            out.push(format!("{mutability:?} {name} modifies state at {pc:#x}"));
        }
        if mutability == Mutability::Pure
            && let Some((pc, _)) = first(reads_state)
        {
            out.push(format!("{mutability:?} {name} reads state at {pc:#x}"));
        }
        if pays && run.halt == Halt::Success && mutability != Mutability::Payable {
            out.push(format!("{mutability:?} {name} accepts value"));
        }
    }

    for (pc, topic) in &run.logs {
        // `LogNote` of ds-note uses `msg.sig`, which is input and not a constant.
        if topic.to_be()[..4] == input.calldata[..4] && topic.shl(32).is_zero() {
            continue;
        }
        let topic = format!("0x{}", hex::encode(topic.to_be()));
        if !claims.events.contains(&topic) {
            out.push(format!("event: {topic} at {pc:#x}"));
        }
    }

    if let Halt::Revert(data) = &run.halt
        && let Some(selector) = data.first_chunk::<4>().filter(|s| **s != [0; 4])
    {
        // Revert data may also be passed on from a call, or be built from the input.
        let drawn = input.pool.iter().any(|w| w.to_be().starts_with(selector));
        let passed_on = drawn || input.calldata.windows(4).any(|w| w == selector);
        let selector = format!("0x{}", hex::encode(selector));
        if !passed_on && !claims.errors.contains(&selector) {
            out.push(format!("error: {selector}"));
        }
    }
    out
}

/// Storage accesses that are not listed: the slot that should be, or an element of an array that
/// should have its first slot listed, and a description.
fn unlisted_storage(claims: &Claims, input: &Input, run: &Run) -> Vec<(U256, String)> {
    let mut out = Vec::new();
    for access in &run.storage {
        let undone = if access.is_write {
            StorageAccessKind::Read
        } else {
            StorageAccessKind::Write
        };
        let listed = |(slot, is_mapping): &(U256, bool)| {
            let name = slot.as_usize().map(|slot| format!("{slot:#x}"));
            // Only a declared slot is small; what solc hashed in advance has no preimage here.
            name.is_none_or(|name| {
                let mut slots = claims.storage.iter();
                slots.any(|s| s.slot == name && s.is_mapping == *is_mapping && s.access != undone)
            })
        };
        let mut candidates = variables(access.address, &run.preimages);
        if candidates == [(access.address, false)] && access.address < U256::from(1).shl(128) {
            // An array in place is declared where its first element is.
            candidates = vec![(access.constant_part, false)];
        }
        let declared = candidates.len();
        // An array of mappings in place is declared where its first element is, too.
        let of_array = |(slot, is_mapping): (U256, bool)| {
            let elements = run
                .elements
                .iter()
                .filter(move |e| is_mapping && e.0 == slot);
            elements.map(|&(_, first)| (first, true))
        };
        let arrays: Vec<_> = candidates.iter().copied().flat_map(of_array).collect();
        candidates.extend(arrays);
        if candidates.is_empty() || candidates.iter().any(listed) {
            continue;
        }
        // A slot that occurs in the input may have been chosen by the caller, or belong to the key.
        let given = |(slot, _): &(U256, bool)| {
            let word = slot.to_be();
            input.calldata.windows(32).any(|w| w == word)
        };
        if !given(&(access.address, false)) && !candidates[..declared].iter().any(given) {
            let slots: Vec<_> = candidates.iter().map(|(s, m)| (s.as_usize(), *m)).collect();
            let description = format!("storage: {slots:x?} at {:#x}", access.pc);
            out.push((candidates[0].0, description));
        }
    }
    out
}

/// First and last slots of arrays, as executions show them.
#[derive(Default)]
struct Arrays {
    /// A small index led from one to the other. Anything further apart may be unrelated.
    indexed: BTreeMap<U256, U256>,
    /// One instruction went from one to the other in small steps.
    looped: BTreeSet<(U256, U256)>,
}

impl Arrays {
    fn observe(&mut self, run: &Run) {
        let mut loops: BTreeMap<usize, (U256, U256)> = BTreeMap::new();
        for access in &run.storage {
            let (first, last) = (access.constant_part, access.address);
            if first < last && last.sub(first) < U256::from(1024) {
                let known = self.indexed.entry(first).or_insert(last);
                *known = last.max(*known);
            }
            let (first, last) = loops.entry(access.pc).or_insert((last, last));
            if access.address.sub(*last) > U256::from(32) {
                *first = access.address;
            }
            *last = access.address;
        }
        self.looped.extend(loops.into_values());
    }

    /// Whether `slot` is an element of an array that starts at one of the `listed` slots. With an
    /// index, no other listed slot may be in between.
    fn contain(&self, slot: U256, listed: &BTreeSet<U256>) -> bool {
        let before = listed.range(..slot).next_back();
        let reached = before.and_then(|first| self.indexed.get(first));
        let mut loops = self.looped.iter();
        reached.is_some_and(|last| slot <= *last)
            || loops.any(|(first, last)| listed.contains(first) && *first < slot && slot <= *last)
    }
}

/// Distinct violations over `runs` executions, and the share of reachable blocks that were executed.
fn check(code: &[u8], runs: usize) -> (BTreeSet<String>, f64) {
    let claims = Claims::new(code);
    let (selectors, pool) = (claims.selectors(), claims.pool());
    let mut rng = Rng(code.len() as u64);
    let mut covered = vec![false; code.len()];
    // Inputs that reached new code, to be varied further.
    let mut useful: Vec<Input> = Vec::new();
    let mut found = BTreeSet::new();
    let mut unlisted: BTreeSet<(U256, String)> = BTreeSet::new();
    let mut arrays = Arrays::default();
    for n in 0..runs {
        let mut input = Input::random(&mut rng, &selectors, &pool);
        if n % 2 == 1 && !useful.is_empty() {
            input = useful[rng.below(useful.len())].clone();
            input.mutate(&mut rng);
        }
        let run = execute(code, &input, CONTRACT_STEPS);
        found.extend(violations(&claims, &input, &run));
        unlisted.extend(unlisted_storage(&claims, &input, &run));
        arrays.observe(&run);
        let mut is_useful = false;
        for &(pc, _) in &run.path {
            if claims.from_start.0[pc] && !covered[pc] {
                covered[pc] = true;
                is_useful = true;
            }
        }
        if is_useful {
            useful.push(input);
        }
    }
    let slots = claims.storage.iter().filter(|s| !s.is_mapping);
    let slots = slots.filter_map(|s| usize::from_str_radix(&s.slot[2..], 16).ok());
    let listed: BTreeSet<U256> = slots.map(|slot| U256::from(slot as u64)).collect();
    let unlisted = unlisted.into_iter();
    let unlisted = unlisted.filter(|(slot, _)| !arrays.contain(*slot, &listed));
    found.extend(unlisted.map(|(_, description)| description));
    let count = |flags: &Flags| flags.iter().filter(|&&flag| flag).count();
    let coverage = count(&covered) as f64 / count(&claims.from_start.0).max(1) as f64;
    (found, coverage)
}

/// `(label, runtime)` for every contract of the checked-in compiler matrix.
fn compiled() -> Vec<(String, Vec<u8>)> {
    let matrices = [
        include_str!("fixtures/conditions/matrix.txt"),
        include_str!("fixtures/const_prop/matrix.txt"),
        include_str!("fixtures/internal_functions/matrix.txt"),
        include_str!("fixtures/revert_errors/matrix.txt"),
        include_str!("fixtures/storage/matrix.txt"),
    ];
    let rows = matrices.iter().flat_map(|m| m.lines());
    parse(rows.filter(|row| !row.starts_with('#')))
}

fn parse<'a>(rows: impl Iterator<Item = &'a str>) -> Vec<(String, Vec<u8>)> {
    let row = |row: &str| {
        let (label, code) = row.rsplit_once(' ').expect("<label> <hex>");
        (label.to_string(), hex::decode(code).expect("runtime hex"))
    };
    rows.map(row).collect()
}

/// `work` for every item, on all cores. The results are in no particular order.
fn in_parallel<'a, T: Sync, R: Send>(items: &'a [T], work: impl Fn(&'a T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let work = &work;
    std::thread::scope(|scope| {
        let spawn = |t| {
            let mine = items.iter().skip(t).step_by(threads);
            scope.spawn(move || mine.map(work).collect::<Vec<_>>())
        };
        let workers: Vec<_> = (0..threads).map(spawn).collect();
        let joined = workers.into_iter().map(|w| w.join().expect("worker"));
        joined.flatten().collect()
    })
}

#[test]
fn compiled_contracts_do_what_the_analysis_says() {
    in_parallel(&compiled(), |(label, code)| {
        let (found, coverage) = check(code, 4000);
        assert!(found.is_empty(), "{label}: {found:?}");
        assert!(coverage > 0.6, "{label}: only {coverage:.2} executed");
    });
}

/// Runs programs of `generate` with words from `pool` as input, and returns how many had a known reachable
/// set and how often they jumped.
fn check_generated(
    seeds: u64,
    pool: &[U256],
    generate: impl Fn(&mut Rng) -> Vec<u8> + Sync,
) -> (usize, usize) {
    let seeds: Vec<u64> = (0..seeds).collect();
    let checked = in_parallel(&seeds, |&seed| {
        let mut rng = Rng(seed);
        let code = generate(&mut rng);
        let claims = Claims::new(&code);
        if claims.from_start.1 {
            return None;
        }
        let mut jumps = 0;
        for _ in 0..8 {
            let input = Input::random(&mut rng, &[], pool);
            let run = execute(&code, &input, GENERATED_STEPS);
            jumps += run.path.iter().filter(|(_, op)| *op == 0x56).count();
            let found = violations(&claims, &input, &run);
            // Topics of generated programs may depend on the input.
            let computed = |v: &&String| v.starts_with("event");
            let found: Vec<_> = found.iter().filter(|v| !computed(v)).collect();
            assert!(
                found.is_empty(),
                "seed {seed}: {found:?}\n{}",
                hex::encode(&code)
            );
        }
        Some(jumps)
    });
    (
        checked.iter().flatten().count(),
        checked.iter().flatten().sum(),
    )
}

#[test]
fn generated_programs_stay_within_the_reachable_set() {
    let (complete, jumps) = check_generated(3_000, &interesting_words(), program);
    assert!(complete > 800 && jumps > 8_000, "{complete}, {jumps}");
}

/// Behind `mstore(0x40, 0xe0)` and the question for a selector, solc keeps variables between `0x80` and `0xe0`
/// and reaches them by literals only. These programs also write there with addresses from the call data.
#[test]
fn generated_programs_may_write_to_memory_that_looks_private() {
    let prologue = [
        0x60, 0xe0, 0x60, 0x40, 0x52, 0x60, 4, 0x36, 0x10, 0x60, 12, 0x57, 0x5b,
    ];
    let offsets = [0x80, 0x80, 0xa0, 0x20, 0x60];
    let generate = |rng: &mut Rng| program_behind(rng, &prologue, &offsets);
    let mut pool = interesting_words();
    pool.extend([0x80, 0xa0].repeat(10).into_iter().map(U256::from));
    let (complete, jumps) = check_generated(1_500, &pool, generate);
    assert!(complete > 200 && jumps > 1_000, "{complete}, {jumps}");
}

#[test]
fn false_claims_are_detected() {
    let kinds = |code: &[u8], claims: &Claims| -> BTreeSet<String> {
        let mut rng = Rng(7);
        let (selectors, pool) = (claims.selectors(), claims.pool());
        let found = (0..300).flat_map(|_| {
            let input = Input::random(&mut rng, &selectors, &pool);
            let run = execute(code, &input, CONTRACT_STEPS);
            let storage = unlisted_storage(claims, &input, &run);
            let storage = storage.into_iter().map(|(_, description)| description);
            violations(claims, &input, &run).into_iter().chain(storage)
        });
        let kind = |v: String| v.split([':', ' ']).next().map(String::from);
        found.filter_map(kind).collect()
    };
    let mut detected = BTreeSet::new();
    for label in ["FlowProbe 0.8.28 legacy", "ErrorProbe 0.8.28 legacy"] {
        let mut contracts = compiled().into_iter();
        let (_, code) = contracts.find(|(l, _)| l == label).expect("matrix row");
        let mut claims = Claims::new(&code);
        assert!(kinds(&code, &claims).is_empty());
        let entry = claims.functions[0].0.entry_pc;
        claims.from_start.0[entry] = false;
        claims.functions[0].1.0[entry] = false;
        claims.cfa.resolved_dynamic_edges.clear();
        claims.cfa.callvalue_guarded_blocks.insert(0);
        claims.events.clear();
        claims.errors.clear();
        claims.storage.clear();
        for (function, ..) in &mut claims.functions {
            function.mutability = Mutability::Pure;
        }
        detected.extend(kinds(&code, &claims));
    }
    let expected = [
        "Pure",
        "callvalue",
        "edge",
        "error",
        "event",
        "function",
        "reachability",
        "storage",
    ];
    assert_eq!(detected, expected.map(String::from).into());
}

/// A label is about every call of the function, also about one that something in front of it ends.
#[test]
fn a_false_label_is_detected_in_front_of_the_function() {
    // if (calldataload(4) != 0) { sstore(0, caller()); stop() } and a dispatcher with one function that returns 1.
    let front = "60043515600b57335f5500";
    let dispatcher = "5b5f3560e01c631122334414601d575f5ffd";
    let function = "5b60015f5260205ff3";
    let code = hex::decode([front, dispatcher, function].concat()).expect("hex");
    let mut claims = Claims::new(&code);
    let (selectors, pool) = (claims.selectors(), claims.pool());
    let found = |claims: &Claims| -> BTreeSet<String> {
        let mut rng = Rng(7);
        let inputs = (0..100).map(|_| Input::random(&mut rng, &selectors, &pool));
        inputs
            .flat_map(|input| violations(claims, &input, &execute(&code, &input, CONTRACT_STEPS)))
            .collect()
    };
    assert_eq!(found(&claims), BTreeSet::new());
    claims.functions[0].0.mutability = Mutability::View;
    let expected = [
        "View 0x11223344 modifies state in front of it, at 0x9",
        // Nothing in this program refuses a value.
        "View 0x11223344 accepts value",
    ];
    assert_eq!(found(&claims), expected.map(String::from).into());
}

/// The interpreter divides limb by limb where it can, and leaves out rounds that find nothing.
#[test]
fn quotients_and_remainders_are_exact() {
    let long_division = |a: U256, b: U256| {
        let (mut quotient, mut rest) = (U256::ZERO, U256::ZERO);
        for i in (0..256).rev() {
            let overflow = rest.bit(255);
            rest = rest.add(rest);
            rest.0[0] |= u64::from(a.bit(i));
            if overflow || rest >= b {
                rest = rest.sub(b);
                quotient.0[i / 64] |= 1 << (i % 64);
            }
        }
        (quotient, rest)
    };
    let mut rng = Rng(11);
    let mut words = interesting_words();
    for n in [1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255] {
        let power = U256::from(1).shl(n);
        words.extend([power, power.sub(U256::from(1)), power.add(U256::from(1))]);
        words.push(U256(std::array::from_fn(|_| rng.next())).shr(n));
    }
    words.retain(|word| !word.is_zero());
    for &a in &words {
        for &b in &words {
            assert_eq!(a.div_rem(b), long_division(a, b), "{a:x?} by {b:x?}");
        }
    }
}

#[test]
fn interpreter_matches_the_yellow_paper() {
    // Each program leaves its result on the stack; `m` is -1 and `min` is -2^255.
    let run = |code: &[u8]| {
        let input = Input::random(&mut Rng(1), &[], &interesting_words());
        let mut machine = Machine::new(code, &input);
        while machine.step().is_none() {}
        machine.peek(0)
    };
    let m = [0x5f, 0x19];
    let min = [0x60, 1, 0x60, 255, 0x1b];
    let binary = |b: &[u8], a: &[u8], op: u8| run(&[b, a, &[op]].concat());
    let word = |v: u64| Some(U256::from(v));
    let negative = |v: u64| Some(U256::from(v).neg());
    let n = |v: u8| [0x60, v];
    assert_eq!(binary(&m, &min, 0x05), run(&min), "MIN / -1 overflows");
    assert_eq!(
        binary(&n(2), &[&n(7)[..], &[0x5f, 0x03]].concat(), 0x05),
        negative(3)
    );
    assert_eq!(
        binary(&n(4), &[&n(7)[..], &[0x5f, 0x03]].concat(), 0x07),
        negative(3)
    );
    assert_eq!(binary(&n(0), &n(7), 0x04), word(0));
    assert_eq!(binary(&n(10), &m, 0x06), word(5), "2^256 - 1 mod 10");
    assert_eq!(
        run(&[0x60, 10, 0x5f, 0x19, 0x80, 0x08]),
        word(0),
        "ADDMOD carries"
    );
    assert_eq!(
        run(&[0x60, 10, 0x5f, 0x19, 0x80, 0x09]),
        word(5),
        "MULMOD is wide"
    );
    assert_eq!(binary(&n(5), &n(3), 0x0a), word(243));
    assert_eq!(binary(&n(0x80), &n(0), 0x0b), negative(128));
    assert_eq!(binary(&n(0x7f), &n(0), 0x0b), word(127));
    assert_eq!(binary(&m, &n(31), 0x1a), word(255));
    assert_eq!(binary(&min, &n(255), 0x1d), run(&m));
    assert_eq!(binary(&n(0), &m, 0x12), word(1), "-1 < 0");
    assert_eq!(run(&[0x60, 1, 0x1e]), word(255));
    let hash = run(&[0x5f, 0x5f, 0x20]).map(|h| hex::encode(h.to_be()));
    assert_eq!(hash.map(|h| format!("0x{h}")), Some(keccak256_hex(&[])));
    // A target inside push data is no jump destination.
    let input = Input::random(&mut Rng(1), &[], &interesting_words());
    let into_data = [0x60, 4, 0x56, 0x60, 0x5b, 0x00];
    assert_eq!(execute(&into_data, &input, 10).halt, Halt::Exception);
}

#[test]
#[ignore = "needs ORACLE_CORPUS"]
fn corpus() {
    let path = std::env::var("ORACLE_CORPUS").expect("ORACLE_CORPUS");
    let text = std::fs::read_to_string(path).expect("corpus file");
    // Without labels, only totals are printed, as required for held-out sets.
    let totals_only = std::env::var_os("ORACLE_TOTALS_ONLY").is_some();
    let contracts = parse(text.lines());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let mut coverage = 0.0;
    let results = in_parallel(&contracts, |(label, code)| (label, check(code, 1_000)));
    for (label, (found, covered)) in &results {
        coverage += covered;
        let kind = |v: &String| v.split([':', ' ']).next().unwrap_or_default().to_string();
        for kind in found.iter().map(kind).collect::<BTreeSet<_>>() {
            *kinds.entry(kind).or_default() += 1;
        }
        for violation in found.iter().filter(|_| !totals_only) {
            println!("{label}: {violation}");
        }
    }
    let mean = coverage / results.len().max(1) as f64;
    println!("{} contracts, mean coverage {mean:.2}", results.len());
    println!("contracts with violations, by kind: {kinds:?}");
}
