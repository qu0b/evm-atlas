//! Event topics of `LOG`s that RC-CFA does not reach from PC 0.
//!
//! A constant is a topic only if the `LOG` consumes it as one. String literals and addresses are
//! pushed next to `LOG`s too, so being close says nothing.

use super::EventTopic;
use super::dispatcher;
use crate::cfg::{BasicBlock, ControlFlowGraph};
use crate::disasm::Instruction;
use std::collections::BTreeSet;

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
pub(super) fn runnable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pcs: &[usize],
) -> BTreeSet<usize> {
    let mentioned = mentioned_blocks(insns, cfg, entry_pcs);
    let data_start = data_start(insns, cfg, &mentioned).unwrap_or(usize::MAX);
    cfg.blocks.range(..data_start).map(|(pc, _)| *pc).collect()
}

/// The lowest address that running code may copy from although nothing can run there: it is no
/// `JUMPDEST`, and the instruction before it does not continue. It must be where data begins.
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
    let continued: BTreeSet<usize> = (cfg.blocks.values())
        .flat_map(|block| block.edges.iter().map(|edge| edge.target_pc))
        .collect();
    let can_run =
        |pc: &usize| *pc == 0 || cfg.valid_jumpdests.contains(pc) || continued.contains(pc);
    let blocks = || running.iter().filter_map(|pc| cfg.blocks.get(pc));
    let sources: Option<Vec<(usize, usize)>> = blocks()
        .flat_map(|block| {
            let copied = dispatcher::copied_code(body(insns, block));
            (copied.into_iter()).map(|source| Some((block.start_pc, source?)))
        })
        .collect();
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
        .filter(|(named_at, pc)| pc > named_at && cfg.blocks.contains_key(pc) && !can_run(pc))
        .map(|(_, pc)| pc)
        .min()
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
