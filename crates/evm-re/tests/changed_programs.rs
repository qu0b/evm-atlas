//! Compiled programs with random changes must neither end an analysis nor take much of the machine: no panic, no recursion
//! as deep as the code asks for, no memory for a length that the code names, and the same output every time.
//!
//! If single bytes change, most jumps behind them lead nowhere, and little of the engine has anything to do. Here the
//! programs of `fixtures/` are changed, and the jumps stay right: a target is a label until the program is put together
//! again. Most of what is put in leaves the stack as it was.
//!
//! The programs are the same on every machine, and a new row in a fixture adds some and changes at most one of the others. If
//! one panics, it is printed. If the process ends, the last program of each thread is in `changed_programs.*.hex` in
//! `target/tmp`. For a longer search, for example with a new pass:
//! `CHANGES_PER_PROGRAM=100 cargo test --release -p evm-re --test changed_programs`.

mod peak;
mod timing;

use evm_re::analysis::DiagnosticKind;
use evm_re::disasm::disassemble;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::ir::parameter_types;
use evm_re::opcode::{OpcodeInfo, decode_opcode};
use evm_re::{ContractAnalysis, analyze_bytecode, keccak256_hex, split_executable};
use peak::peak_mib;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use timing::timed;

/// What a thread has if nobody asks for more, as the workers of a batch do.
const STACK: usize = 2 << 20;
const MAX_SEED_LEN: usize = 1_024;
const MAX_LEN: usize = 4_096;
const MAX_PEAK_MIB: usize = 128;
/// CPU time for one program, in a build without optimizations.
const MAX_SECONDS: u64 = 10;

const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH2: u8 = 0x61;

/// An instruction. The operand of a `PUSH` can be a label instead of a number.
#[derive(Clone, Default)]
struct Item {
    opcode: u8,
    operand: Vec<u8>,
    target: Option<usize>,
    label: Option<usize>,
}

fn push(number: &[u8]) -> Item {
    let (opcode, operand) = (PUSH0 + number.len() as u8, number.to_vec());
    Item {
        opcode,
        operand,
        ..Item::default()
    }
}

/// Pieces of code that leave the stack as it was. `n` pushes a number, `v` any value, and `*` is another piece. `1` to `3`
/// are operations with so many operands and one result. `name:` is a `JUMPDEST` and `@name` pushes its address.
const PIECES: [&str; 32] = [
    "v n 55",
    "n 54 50",
    "v n 5d",
    // The value of a mapping, read and written, and an element of an array.
    "v 5f 52 n 6020 52 6040 5f 20 54 50",
    "v 5f 52 n 6020 52 v 6040 5f 20 55",
    "n 5f 52 v 6020 5f 20 01 54 50",
    // A part of a variable, read and written.
    "n 54 n 1c n 16 50",
    "n 80 54 n 19 16 v 17 90 55",
    "v n 52",
    "v n 53",
    "n 51 50",
    "n n 20 50",
    // From calldata, code, returned data, and memory to memory.
    "n v n 37",
    "n v n 39",
    "n v n 3e",
    "n v n 5e",
    // Memory behind the free memory pointer, for one word and for a list from calldata.
    "6040 51 v 81 52 6020 01 6040 52",
    "n 35 80 6024 01 6005 1b 6040 51 01 6040 52 50",
    "v v 6040 51 a2",
    "v v v n n a3",
    "v 1 50",
    "v v 2 50",
    "v v v 3 50",
    // A condition, a loop, a loop that counts, and a function of its own.
    "v @end 57 * end:",
    "again: * v @again 57",
    "5f again: * 6001 01 80 n 11 @again 57 50",
    "@back @function 56 function: * 56 back:",
    // An error, a result, and calls.
    "v @end 57 n 5f 52 6004 5f fd end:",
    "v @end 57 v 5f 52 n n f3 end:",
    "n n n n v v 5a f1 50",
    "n n n n v 5a f4 50",
    "* * *",
];

/// One word: a number, what is in calldata, storage, or memory, the first two arguments, what the environment says, and
/// what an operation makes of one of these.
const VALUES: [&str; 13] = [
    "n", "n 35", "n 54", "n 51", "6004 35", "6024 35", "33", "34", "36", "3d", "42", "v 1", "v n 2",
];

struct Changer {
    random: u64,
    labels: usize,
}

impl Changer {
    fn below(&mut self, limit: usize) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 16) as usize % limit
    }

    fn byte(&mut self) -> u8 {
        self.below(256) as u8
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }

    /// Mostly numbers at which something changes: offsets, sizes, masks, and the ends of ranges.
    fn number(&mut self) -> Vec<u8> {
        let small = [
            0, 1, 2, 3, 4, 5, 31, 32, 33, 36, 63, 64, 65, 68, 96, 128, 160, 224, 255,
        ];
        // The widths of the types that an engine or a contract may keep a number in.
        let len = self.one_of(&[1, 2, 3, 4, 8, 16, 20, 31, 32]);
        let mut word = vec![0; len];
        match self.below(8) {
            0..=2 => word = vec![self.one_of(&small)],
            3 => word.fill(0xff),
            4 => word[0] = 0x80,
            5 => {
                word.fill(0xff);
                word[len - 1] = self.one_of(&[0, 0xe0, 0xfe]);
            }
            6 => word[self.below(len)] = 1 << self.below(8),
            _ => word.fill_with(|| self.byte()),
        }
        word
    }

    fn piece(&mut self, source: &str, depth: usize) -> Vec<Item> {
        let mut names = BTreeMap::new();
        let mut items = Vec::new();
        for word in source.split(' ') {
            let mut label = |name| {
                *names.entry(name).or_insert_with(|| {
                    self.labels += 1;
                    self.labels
                })
            };
            if let Some(name) = word.strip_suffix(':') {
                items.push(Item {
                    opcode: JUMPDEST,
                    label: Some(label(name)),
                    ..Item::default()
                });
                continue;
            }
            if let Some(name) = word.strip_prefix('@') {
                let target = Some(label(name));
                items.push(Item {
                    target,
                    ..push(&[0; 2])
                });
                continue;
            }
            match word {
                "n" => items.push(push(&self.number())),
                "v" => {
                    let value = self.one_of(&VALUES);
                    items.extend(self.piece(value, depth));
                }
                "*" if depth > 0 => {
                    let inner = self.one_of(&PIECES);
                    items.extend(self.piece(inner, depth - 1));
                }
                "*" => {}
                "1" | "2" | "3" => {
                    let inputs = word.parse().expect("a digit");
                    items.push(self.operation(inputs, 1));
                }
                _ => items.extend(lift(&hex::decode(word).expect("hex"), &mut self.labels)),
            }
        }
        items
    }

    /// Any instruction that does nothing but take and leave so many words.
    fn operation(&mut self, inputs: u8, outputs: u8) -> Item {
        loop {
            let info = decode_opcode(self.byte());
            if is_plain(&info) && (info.inputs, info.outputs) == (inputs, outputs) {
                let opcode = info.byte;
                return Item {
                    opcode,
                    ..Item::default()
                };
            }
        }
    }

    /// The items in `run`, whose labels are new ones, so that both copies work on their own.
    fn copy(&mut self, run: &[Item]) -> Vec<Item> {
        let labels = run.iter().filter_map(|item| item.label);
        let new: BTreeMap<_, _> = labels.zip(self.labels + 1..).collect();
        self.labels += new.len();
        let renamed = |label: &usize| *new.get(label).unwrap_or(label);
        let copied = run.iter().map(|item| Item {
            target: item.target.as_ref().map(renamed),
            label: item.label.as_ref().map(renamed),
            ..item.clone()
        });
        copied.collect()
    }

    /// A few changes to `program`. Some of them take code from `other`.
    fn change(&mut self, program: &mut Vec<Item>, other: &[Item]) {
        for _ in 0..1 + self.below(10) {
            let at = self.below(program.len());
            let len = program.len();
            let to = |further: usize| (at + 1 + further).min(len);
            match self.below(12) {
                0 | 1 => {
                    let info = decode_opcode(program[at].opcode);
                    if is_plain(&info) {
                        program[at] = self.operation(info.inputs, info.outputs);
                    }
                }
                2 | 3 => {
                    let is_number = |item: &&mut Item| {
                        item.target.is_none() && decode_opcode(item.opcode).is_push()
                    };
                    if let Some(item) = program[at..].iter_mut().find(is_number) {
                        *item = push(&self.number());
                    }
                }
                4 | 5 => {
                    let source = self.one_of(&PIECES);
                    let piece = self.piece(source, 3);
                    program.splice(at..at, piece);
                }
                6 => {
                    let end = to(self.below(4));
                    program.drain(at..end);
                }
                7 => {
                    // Elsewhere, or several times in a row, as in a table.
                    let end = to(self.below(100));
                    let times = self.one_of(&[1, 1, 2, 30]);
                    let anywhere = self.below(len);
                    let place = self.one_of(&[at, end, anywhere]);
                    let run = program[at..end].to_vec();
                    let copies: Vec<_> = (0..times).flat_map(|_| self.copy(&run)).collect();
                    program.splice(place..place, copies);
                }
                8 => {
                    let labels: Vec<_> = program.iter().filter_map(|item| item.label).collect();
                    let is_target = |item: &&mut Item| item.target.is_some();
                    if let Some(item) = program[at..].iter_mut().find(is_target)
                        && !labels.is_empty()
                    {
                        item.target = Some(self.one_of(&labels));
                    }
                }
                9 => {
                    let start = self.below(other.len());
                    let end = (start + 1 + self.below(200)).min(other.len());
                    let run = self.copy(&other[start..end]);
                    program.splice(at..at, run);
                }
                10 => {
                    // A loop around what is there.
                    let end = to(self.below(60));
                    let around = self.piece("again: v @again 57", 0);
                    program.splice(end..end, around[1..].iter().cloned());
                    program.insert(at, around[0].clone());
                }
                _ => {
                    let other = self.below(len);
                    program.swap(at, other);
                }
            }
            if program.is_empty() {
                program.push(Item::default());
            }
        }
    }
}

/// Whether nothing but its numbers of operands and results matters for the code around it.
fn is_plain(info: &OpcodeInfo) -> bool {
    let moves = info.is_dup() || info.is_swap() || matches!(info.byte, JUMP | JUMPI | JUMPDEST);
    !(moves || info.is_push() || info.is_terminator || info.is_unknown() || info.immediate_len > 0)
}

/// The instructions of `code`. Whatever is the address of a `JUMPDEST` and looks like a jump target becomes a label.
fn lift(code: &[u8], labels: &mut usize) -> Vec<Item> {
    let insns = disassemble(code);
    let mut label_at = BTreeMap::new();
    for insn in insns.iter().filter(|insn| insn.opcode.byte == JUMPDEST) {
        *labels += 1;
        label_at.insert(insn.pc, *labels);
    }
    let items = insns.iter().enumerate().map(|(i, insn)| {
        let opcode = insn.opcode.byte;
        let next = insns.get(i + 1).map(|next| next.opcode.byte);
        let is_target = opcode == PUSH2 || matches!(next, Some(JUMP | JUMPI));
        let number = insn.imm_as_u64().filter(|_| is_target);
        Item {
            opcode,
            operand: insn.immediate.to_vec(),
            target: number.and_then(|pc| label_at.get(&(pc as usize)).copied()),
            label: label_at.get(&insn.pc).copied(),
        }
    });
    items.collect()
}

/// The bytes of `program`, without what lies behind the first [`MAX_LEN`] of them.
///
/// The address of a label takes as many bytes as before, or more if it does not fit. The code of Solar has short ones,
/// and with others, the engine does not take it for code of Solar.
fn assemble(program: &[Item]) -> Vec<u8> {
    let mut widths: Vec<usize> = program.iter().map(|item| item.operand.len()).collect();
    loop {
        let mut address = BTreeMap::new();
        let mut pc = 0;
        let mut items = 0;
        for (item, width) in program.iter().zip(&widths) {
            let end = pc + 1 + width;
            if end > MAX_LEN {
                break;
            }
            if let Some(label) = item.label {
                address.insert(label, pc);
            }
            pc = end;
            items += 1;
        }
        let mut code = Vec::with_capacity(pc);
        let mut do_all_fit = true;
        for (item, width) in program[..items].iter().zip(&mut widths) {
            let Some(label) = item.target else {
                code.push(item.opcode);
                code.extend(&item.operand);
                continue;
            };
            // If the label is gone, because of a change or because it lies too far behind, the jump goes to another one.
            let label = address.range(..=label).next_back();
            let pc = label.map_or(0, |(_, &pc)| pc).to_be_bytes();
            let (above, address) = pc.split_at(pc.len() - *width);
            code.push(PUSH0 + *width as u8);
            code.extend(address);
            if above.iter().any(|&byte| byte != 0) {
                do_all_fit = false;
                *width += 1;
            }
        }
        if do_all_fit {
            return code;
        }
    }
}

/// The short programs of all fixtures, each with the one in the row before.
fn seeds() -> Vec<[Vec<u8>; 2]> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let list = |dir: &Path| {
        let entries = std::fs::read_dir(dir).expect("a directory");
        let mut paths: Vec<_> = entries.map(|entry| entry.expect("a file").path()).collect();
        paths.sort();
        paths
    };
    let mut seeds = Vec::new();
    let dirs = list(&fixtures).into_iter().filter(|path| path.is_dir());
    for file in dirs.flat_map(|dir| list(&dir)) {
        if file.extension().is_none_or(|kind| kind != "txt") {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("text");
        let codes = text.lines().filter_map(|row| {
            let code = row.rsplit(['|', ' ']).next()?;
            let code = hex::decode(code.trim_start_matches("0x")).ok()?;
            (20..=MAX_SEED_LEN).contains(&code.len()).then_some(code)
        });
        let codes: Vec<_> = codes.collect();
        let before = codes.iter().cycle().skip(codes.len().saturating_sub(1));
        seeds.extend(
            codes
                .iter()
                .zip(before)
                .map(|(code, before)| [code.clone(), before.clone()]),
        );
    }
    seeds
}

/// All that the engine says about `code`.
fn output(code: &[u8]) -> String {
    const PARAMETERS: [&str; 8] = [
        "",
        "uint256",
        "address,uint256",
        "bytes",
        "uint256[],string",
        "(address,uint256[])[]",
        "uint8,bool,int128",
        "bytes4,uint256[3]",
    ];
    let analysis = analyze_bytecode(code).0;
    // If a pass that only adds a section fails, a release build notes that in the report and goes on.
    let failed = analysis.diagnostics.iter().find(|note| {
        use DiagnosticKind::{Error, Panic, SkippedDependency};
        matches!(note.kind, Error | Panic | SkippedDependency)
    });
    assert!(failed.is_none(), "{failed:?}");
    let functions = analysis.dispatch.functions.iter().enumerate();
    let signatures = functions.map(|(i, function)| {
        let signature = format!("f{i}({})", PARAMETERS[i % PARAMETERS.len()]);
        (function.selector.clone(), vec![signature])
    });
    let events = analysis.dispatch.events.iter().enumerate();
    let events = events.map(|(i, event)| {
        let signature = ["E(address,address,uint256)", "E(bytes32,string)"][i % 2];
        (event.topic0.clone(), vec![signature.to_string()])
    });
    let (signatures, events) = (signatures.collect(), events.collect());
    let skeleton = emit_solidity_skeleton_with_code(code, &analysis, &signatures, &events);
    let types = parameter_types(code, &analysis);
    let report = serde_json::to_string(&analysis).expect("a report is JSON");
    let read = ContractAnalysis::from_json(&report).expect("a report can be read");
    let again = serde_json::to_string(&read).expect("a report is JSON");
    assert_eq!(again, report, "reading a report changes it");
    format!("{report}\n{types:?}\n{skeleton}")
}

fn check(code: &[u8], twice: bool) {
    let ((first, mib), time) = timed(|| peak_mib(|| output(code)));
    assert!(mib <= MAX_PEAK_MIB, "{mib} MiB");
    assert!(time.as_secs() < MAX_SECONDS, "{time:?}");
    if twice {
        assert_eq!(output(code), first, "another output for the same code");
    }
}

/// If this fails, the other test changes more than it says.
#[test]
fn a_program_that_nobody_changes_stays_the_same() {
    for [seed, _] in seeds() {
        let code = split_executable(&seed).0;
        let again = assemble(&lift(code, &mut 0));
        // A last `PUSH` that the end of the code cuts off gets the zeros that it reads there.
        let (start, rest) = again.split_at(code.len());
        assert_eq!(hex::encode(start), hex::encode(code));
        assert!(rest.iter().all(|&byte| byte == 0));
    }
}

#[test]
fn changed_programs_are_analyzed_within_limits() {
    const LANES: usize = 4;
    let per_program = std::env::var("CHANGES_PER_PROGRAM");
    let per_program: u64 = per_program.map_or(1, |n| n.parse().expect("a number"));
    let seeds = seeds();
    assert!(seeds.len() >= 1_000, "{} programs", seeds.len());
    let lane = |lane: usize| {
        let place = format!(
            "{}/changed_programs.{lane}.hex",
            env!("CARGO_TARGET_TMPDIR")
        );
        for (i, [seed, other]) in seeds.iter().enumerate().skip(lane).step_by(LANES) {
            let hash = keccak256_hex(seed);
            let hash = u64::from_str_radix(&hash[2..18], 16).expect("hex");
            for round in 0..per_program {
                // Rounds that follow each other start far apart.
                let random = hash.wrapping_add(round).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                let mut changer = Changer { random, labels: 0 };
                let [mut program, other] =
                    [seed, other].map(|code| lift(split_executable(code).0, &mut changer.labels));
                changer.change(&mut program, &other);
                let mut code = assemble(&program);
                // A few of them are broken as bytes.
                if changer.below(16) == 0 {
                    let at = changer.below(code.len());
                    code[at] = changer.byte();
                    code.truncate(changer.below(8 * code.len()) + 1);
                }
                std::fs::write(&place, hex::encode(&code)).expect("a place for the program");
                let checked = catch_unwind(AssertUnwindSafe(|| check(&code, random % 16 == 1)));
                assert!(
                    checked.is_ok(),
                    "seed {i}, round {round}: {}",
                    hex::encode(&code)
                );
            }
        }
    };
    std::thread::scope(|scope| {
        for i in 0..LANES {
            let thread = std::thread::Builder::new().stack_size(STACK);
            thread
                .spawn_scoped(scope, move || lane(i))
                .expect("a thread");
        }
    });
}
