//! Event topics of `LOG`s that RC-CFA does not reach from PC 0.
//!
//! A constant is a topic only if the `LOG` consumes it as one. String literals and addresses are
//! pushed next to `LOG`s too, so being close says nothing.

use super::EventTopic;
use super::dispatcher;
use crate::cfg::{BasicBlock, ControlFlowGraph};
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet};

fn body<'a>(insns: &'a [Instruction], block: &BasicBlock) -> &'a [Instruction] {
    &insns[block.insn_start..block.insn_end]
}

/// Blocks that may run in a call to this contract, which excludes the creation code of contracts that
/// it deploys. Compilers append that and other data to the code.
///
/// A constant in the contract can equal the address of a `JUMPDEST` in that creation code by chance,
/// so nothing behind the start of the data counts. If the contract does jump there, RC-CFA follows.
///
/// Code that is never mentioned counts as long as it lies before that data. An internal function
/// pointer set by the constructor can lead there. solc also leaves functions there that only the
/// constructor calls, so their events are logged once, at deployment.
pub(crate) fn data_start_pc(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pcs: &[usize],
) -> usize {
    let mentioned = mentioned_blocks(insns, cfg, entry_pcs);
    data_start(insns, cfg, &mentioned).unwrap_or(usize::MAX)
}

pub(super) fn runnable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pcs: &[usize],
) -> BTreeSet<usize> {
    let data_start = data_start_pc(insns, cfg, entry_pcs);
    cfg.blocks.range(..data_start).map(|(pc, _)| *pc).collect()
}

/// The lowest address that running code may copy from although nothing can run there: it is no
/// `JUMPDEST`, and the instruction before it does not continue. It must be where data begins.
///
/// Data can begin with the byte of a `JUMPDEST` too, such as a text with `[`. Then the constant names a
/// block as well. It is data if a `CODECOPY` is known to read there and all code that is sure to be code
/// lies before it.
///
/// `CODECOPY` is the only way to read data from the code, so any other number that equals such an
/// address, such as an amount, says nothing. Compilers can push the source blocks earlier, for example
/// in front of a loop. If one source is not known, every constant may be it.
///
/// Data lies behind the code that names it. That also discounts creation code that is taken for
/// running code here: whatever it names further on lies behind the start of the data as well.
fn data_start(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    running: &BTreeSet<usize>,
) -> Option<usize> {
    let last_jump = last_block_by_jumps(cfg);
    // This asks the instructions, because `cfg` may leave out blocks that cannot run.
    let nothing_runs_at =
        |pc: usize, is_read: bool| match insns.binary_search_by_key(&pc, |insn| insn.pc) {
            Ok(at) if at > 0 => {
                let before = insns[at - 1].opcode;
                (is_read && pc > last_jump || insns[at].opcode.byte != 0x5b)
                    && before.is_terminator
                    && before.byte != 0x57
            }
            _ => false,
        };
    let blocks = || running.iter().filter_map(|pc| cfg.blocks.get(pc));
    let sources: Option<Vec<(usize, usize)>> = blocks()
        .flat_map(|block| {
            let tables = table_starts(body(insns, block));
            (dispatcher::copied_code(body(insns, block)).into_iter()).map(move |(at, source)| {
                let source = source.or_else(|| tables.get(&at).copied());
                Some((block.start_pc, source?))
            })
        })
        .collect();
    let is_read = sources.is_some();
    let sources = sources.unwrap_or_else(|| {
        let read = |insn: &Instruction| usize::try_from(insn.imm_as_u64()?).ok();
        blocks()
            .flat_map(|block| {
                let written = written_addresses(body(insns, block), read);
                written.map(|address| (block.start_pc, address))
            })
            .collect()
    });
    (sources.into_iter())
        .filter(|&(named_at, pc)| pc > named_at && nothing_runs_at(pc, is_read))
        .map(|(_, pc)| pc)
        .min()
}

/// The last block that the code gets to from its start by jumps with a known target.
fn last_block_by_jumps(cfg: &ControlFlowGraph) -> usize {
    let mut reached = BTreeSet::from([0]);
    let mut work = vec![0];
    while let Some(block) = work.pop().map(|pc| cfg.blocks.get(&pc)) {
        for edge in block.iter().flat_map(|block| &block.edges) {
            if reached.insert(edge.target_pc) {
                work.push(edge.target_pc);
            }
        }
    }
    reached.last().copied().unwrap_or(0)
}

/// What a block shows about a value: an address, and whether something is added to it that the call
/// decides, such as an index.
#[derive(Clone, Copy)]
struct Sum {
    base: usize,
    is_moved: bool,
}

/// For each `CODECOPY` in `block` that reads an entry of a table, where the table starts. Vyper computes
/// `table + 2 * index` from the selector. A value from before the block or from memory can be an address
/// itself, so a sum with one says nothing.
fn table_starts(block: &[Instruction]) -> BTreeMap<usize, usize> {
    let mut starts = BTreeMap::new();
    // Few blocks copy code, and nothing behind the last copy of one matters.
    let Some(last) = block.iter().rposition(|insn| insn.opcode.byte == 0x39) else {
        return starts;
    };
    let mut stack: Vec<Option<Sum>> = Vec::new();
    for insn in &block[..=last] {
        let op = insn.opcode;
        let depth = op.dup_depth().or(op.swap_depth().map(|depth| depth + 1));
        let needed = depth.unwrap_or(op.inputs).into();
        if stack.len() < needed {
            stack.splice(0..0, vec![None; needed - stack.len()]);
        }
        let top = stack.len();
        if op.dup_depth().is_some() {
            stack.push(stack[top - needed]);
            continue;
        }
        if op.swap_depth().is_some() {
            stack.swap(top - 1, top - needed);
            continue;
        }
        let inputs = stack.split_off(top - needed);
        let known: Option<Vec<Sum>> = inputs.iter().rev().copied().collect();
        let index = Sum {
            base: 0,
            is_moved: true,
        };
        let result = match (op.byte, known.as_deref()) {
            _ if op.is_push() => (insn.imm_as_u64())
                .and_then(|n| usize::try_from(n).ok())
                .map(|base| Sum {
                    base,
                    is_moved: false,
                }),
            (0x39, _) => {
                // Operands: destination, source, size.
                if let Some(source) = inputs[1] {
                    starts.insert(insn.pc, source.base);
                }
                None
            }
            (0x35 | 0x36, _) => Some(index),
            (0x01, Some(&[a, b])) => a.base.checked_add(b.base).map(|base| Sum {
                base,
                is_moved: a.is_moved || b.is_moved,
            }),
            // What is computed from an index and constants is an index as well.
            (0x02 | 0x04 | 0x06 | 0x16 | 0x1b | 0x1c, Some(&[a, b]))
                if (a.is_moved || b.is_moved)
                    && [a, b].iter().all(|sum| !sum.is_moved || sum.base == 0) =>
            {
                Some(index)
            }
            _ => None,
        };
        stack.extend(std::iter::repeat_n(result, op.outputs.into()));
    }
    starts
}

/// Blocks that the contract can get to through addresses written in its code.
///
/// Compilers write an address as a literal, in the low 32 bits of a solc function pointer (next to
/// the one for creation code), or as `n + PC` in Vyper before 0.3. Jump tables hold addresses as
/// data; their targets are the `entry_pcs`. Creation code uses addresses relative to its own start,
/// and the contract refers only to that start, which is no `JUMPDEST`.
fn mentioned_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pcs: &[usize],
) -> BTreeSet<usize> {
    let mut found: Vec<usize> = entry_pcs.iter().copied().chain([0]).collect();
    let mut reached = BTreeSet::new();
    while let Some(pc) = found.pop() {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if !reached.insert(pc) {
            continue;
        }
        let written = written_addresses(body(insns, block), low_bits);
        found.extend(written.filter(|pc| cfg.valid_jumpdests.contains(pc)));
        found.extend(block.edges.iter().map(|edge| edge.target_pc));
    }
    reached
}

/// Every constant in `body` read as an address. `n` in `PUSH n; PC; ADD` is only an offset.
fn written_addresses<'a>(
    body: &'a [Instruction],
    read: impl Fn(&Instruction) -> Option<usize> + 'a,
) -> impl Iterator<Item = usize> + 'a {
    body.iter().enumerate().filter_map(move |(at, insn)| {
        let written = read(insn)?;
        match body.get(at + 1..at + 3) {
            Some([pc, add]) if (pc.opcode.byte, add.opcode.byte) == (0x58, 0x01) => {
                written.checked_add(pc.pc)
            }
            _ => Some(written),
        }
    })
}

/// The low 32 bits of the word that `insn` pushes.
fn low_bits(insn: &Instruction) -> Option<usize> {
    let low = *insn.imm_as_word32()?.last_chunk()?;
    usize::try_from(u32::from_be_bytes(low)).ok()
}

/// Topics that the block of a `LOG` determines on its own, whatever the state it is entered with.
/// This is all that is known when RC-CFA runs out of states.
pub(super) fn topics_within_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blocks: &BTreeSet<usize>,
) -> Vec<EventTopic> {
    (blocks.iter())
        .filter_map(|pc| cfg.blocks.get(pc))
        .flat_map(|block| dispatcher::logged_topics(body(insns, block)))
        .filter(|(_, topic)| !is_likely_bitmask(topic))
        .map(|(insn, topic)| EventTopic {
            topic0: format!("0x{}", hex::encode(topic)),
            log_arity: insn.opcode.byte - 0xa0,
            pc: insn.pc,
        })
        .collect()
}

fn is_likely_bitmask(bytes: &[u8]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    /// Data starts where nothing can run. A graph of only what can run has no block there, and that
    /// must not hide the data.
    #[test]
    fn data_starts_where_the_graph_has_no_block() {
        // PUSH1 5, PUSH1 15, PUSH0, CODECOPY, PUSH0, SLOAD, PUSH1 13, JUMPI, PUSH0, STOP, JUMPDEST, JUMP
        let code = [
            0x60, 5, 0x60, 15, 0x5f, 0x39, 0x5f, 0x54, 0x60, 13, 0x57, 0x5f, 0x00, 0x5b, 0x56,
            // The data. INVALID, JUMPDEST, STOP
            0xfe, 0x5b, 0x00,
        ];
        let insns = disassemble(&code);
        let whole = ControlFlowGraph::build(&insns);
        let mut running = whole.clone();
        assert!(running.blocks.remove(&15).is_some());
        for cfg in [&whole, &running] {
            let found = runnable_blocks(&insns, cfg, &[]);
            assert_eq!(found, [0, 11, 13].into());
        }
    }

    #[test]
    fn data_can_begin_with_the_byte_of_a_jumpdest() {
        let program = |operands: [u8; 5], data: &[u8]| {
            // CODECOPY, PUSH0, SLOAD, PUSH1 13, JUMPI, PUSH0, STOP, JUMPDEST, JUMP
            let rest = [0x39, 0x5f, 0x54, 0x60, 13, 0x57, 0x5f, 0x00, 0x5b, 0x56];
            [&operands[..], &rest, data].concat()
        };
        let found = |code: &[u8]| {
            let insns = disassemble(code);
            runnable_blocks(&insns, &ControlFlowGraph::build(&insns), &[])
        };
        // JUMPDEST, PUSH0, PUSH0, LOG0
        let data = [0x5b, 0x5f, 0x5f, 0xa0];
        // PUSH1 4, PUSH1 15, PUSH0
        assert_eq!(
            found(&program([0x60, 4, 0x60, 15, 0x5f], &data)),
            [0, 11, 13].into()
        );
        // The first block jumps to 16, which is behind the bytes that are read.
        let mut jumps = program([0x60, 4, 0x60, 15, 0x5f], &[0x5b, 0x5b, 0x00]);
        jumps[9] = 16;
        assert_eq!(found(&jumps), [0, 11, 13, 15, 16].into());
        // PUSH1 4, CALLVALUE, PUSH1 15: this only copies to 15, so 15 may be a function.
        assert_eq!(
            found(&program([0x60, 4, 0x34, 0x60, 15], &data)),
            [0, 11, 13, 15].into()
        );
        // PUSH1 14 reads from the last byte of a block that runs.
        assert_eq!(
            found(&program([0x60, 4, 0x60, 14, 0x5f], &data)),
            [0, 11, 13, 15].into()
        );
    }

    /// `PUSH2 0x0400; <index>; ADD; PUSH0; CODECOPY`, with the size below.
    #[test]
    fn a_table_starts_at_the_constant_that_an_index_is_added_to() {
        let start = |index: &[u8]| {
            let mut code = vec![0x60, 2, 0x61, 4, 0];
            code.extend(index);
            code.extend([0x01, 0x5f, 0x39]);
            let starts = table_starts(&disassemble(&code));
            assert!(starts.len() < 2);
            starts.into_values().next()
        };
        // 2 * ((calldata[0] >> 224) % 5)
        let selector = [0x5f, 0x35, 0x60, 0xe0, 0x1c];
        let index = [&[0x60, 5][..], &selector, &[0x06, 0x60, 1, 0x1b]].concat();
        assert_eq!(start(&index), Some(0x400));
        // Two constants
        assert_eq!(start(&[&index[..], &[0x60, 6, 0x01]].concat()), Some(0x406));
        // A value from below the size, from memory, from storage, and their sums with an index
        for unknown in [&[0x8f][..], &[0x5f, 0x51], &[0x5f, 0x54]] {
            assert_eq!(start(unknown), None);
            assert_eq!(start(&[&index[..], unknown, &[0x01]].concat()), None);
        }
        // An address with an index is no index.
        let masked = [&index[..], &[0x60, 6, 0x01, 0x60, 0xff, 0x16]].concat();
        assert_eq!(start(&masked), None);
    }
}
