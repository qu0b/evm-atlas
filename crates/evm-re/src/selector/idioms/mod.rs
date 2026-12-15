//! Dispatcher idioms: each member file recognizes one way a compiler ends a dispatcher block in
//! `JUMPI`, and is auto-registered by `build.rs`. Idioms must be mutually exclusive, so the
//! registry order never changes a result (checked by `tests::idioms_are_mutually_exclusive`).

use crate::cfg::{BasicBlock, EdgeKind};
use crate::disasm::Instruction;

include!(concat!(env!("OUT_DIR"), "/registry__selector__idioms.rs"));

/// One dispatcher idiom.
pub(crate) struct Entry {
    pub classify: fn(&Ctx) -> Option<DispatcherBranch>,
}

/// A dispatcher block that ends in `PUSH <dst>; JUMPI` with at least four instructions.
pub(crate) struct Ctx<'a> {
    pub insns: &'a [Instruction],
    pub true_pc: Option<usize>,
    pub false_pc: Option<usize>,
    /// Whether the walk has already passed a `CALLDATALOAD` (selector extraction).
    pub saw_selector_extract: bool,
}

impl Ctx<'_> {
    /// The instruction `back` places before the final `JUMPI` (`back == 0` is the `JUMPI`).
    pub fn tail(&self, back: usize) -> &Instruction {
        &self.insns[self.insns.len() - 1 - back]
    }
}

pub(crate) enum DispatcherBranch {
    /// A constant-true jump over helper code; the walker follows only `target`.
    ConstTrueSkip { target: Option<usize> },
    SelectorEq {
        selector: [u8; 4],
        body_pc: usize,
        next_dispatch_pc: Option<usize>,
    },
    BinaryPivot {
        true_pc: Option<usize>,
        false_pc: Option<usize>,
    },
}

/// Classify a dispatcher block ending in `JUMPI`, or `None` if no idiom matches.
pub(crate) fn classify(
    b_insns: &[Instruction],
    block: &BasicBlock,
    saw_selector_extract: bool,
) -> Option<DispatcherBranch> {
    let n = b_insns.len();
    if n < 4 || b_insns[n - 1].opcode.byte != 0x57 || !b_insns[n - 2].opcode.is_push() {
        return None;
    }
    let edge = |kind: EdgeKind| {
        block
            .edges
            .iter()
            .find(|e| e.kind == kind)
            .map(|e| e.target_pc)
    };
    let ctx = Ctx {
        insns: b_insns,
        true_pc: edge(EdgeKind::ConditionalJumpTrue),
        false_pc: edge(EdgeKind::ConditionalJumpFalse),
        saw_selector_extract,
    };
    all().iter().find_map(|idiom| (idiom.classify)(&ctx))
}

/// Find the selector constant compared at `cmp_idx`, looking back at most four instructions.
pub(crate) fn find_nearby_selector_push(
    b_insns: &[Instruction],
    cmp_idx: usize,
) -> Option<[u8; 4]> {
    let start = cmp_idx.saturating_sub(4);
    // Avoid mistaking `CALLDATASIZE < 4` (`PUSH1 0x04; CALLDATASIZE; LT`) for a selector pivot.
    if b_insns[start..cmp_idx]
        .iter()
        .any(|i| i.opcode.byte == 0x36)
    {
        return None;
    }

    let mut idx = cmp_idx;
    while idx > start {
        idx -= 1;
        let insn = &b_insns[idx];
        // Skip Vyper's `PUSH1 0x00 / PUSH0; MLOAD` (loads the 4-byte selector from scratch memory 0x00).
        if insn.opcode.byte == 0x51 && idx > start && b_insns[idx - 1].opcode.is_push() {
            idx -= 1;
            continue;
        }
        if (0x60..=0x63).contains(&insn.opcode.byte) {
            return insn.imm_as_selector4();
        }
        if insn.opcode.byte == 0x5f {
            return Some([0, 0, 0, 0]);
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::Ctx;
    use crate::disasm::{Instruction, disassemble};

    /// Disassemble `code` followed by `PUSH2 0x0100; JUMPI`.
    pub fn block(code: &[u8]) -> Vec<Instruction> {
        disassemble(&[code, &[0x61, 0x01, 0x00, 0x57]].concat())
    }

    pub fn ctx(insns: &[Instruction], saw_selector_extract: bool) -> Ctx<'_> {
        Ctx {
            insns,
            true_pc: Some(0x100),
            false_pc: Some(0x200),
            saw_selector_extract,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::{block, ctx};
    use super::*;

    /// Every block tail of up to four body instructions drawn from the opcodes these idioms
    /// inspect, followed by `PUSH2 <dst>; JUMPI`, matches at most one idiom.
    #[test]
    fn idioms_are_mutually_exclusive() {
        let pieces: &[&[u8]] = &[
            &[0x5f],                         // PUSH0
            &[0x60, 0x00],                   // PUSH1 0x00
            &[0x63, 0x18, 0x16, 0x0d, 0xdd], // PUSH4 selector
            &[0x80],                         // DUP1
            &[0x15],                         // ISZERO
            &[0x14],                         // EQ
            &[0x18],                         // XOR
            &[0x03],                         // SUB
            &[0x10],                         // LT
            &[0x11],                         // GT
            &[0x36],                         // CALLDATASIZE
            &[0x51],                         // MLOAD
        ];
        let k = pieces.len();
        let mut checked = 0;
        for len in 2..=4u32 {
            for mut code_idx in 0..k.pow(len) {
                let mut code = Vec::new();
                for _ in 0..len {
                    code.extend_from_slice(pieces[code_idx % k]);
                    code_idx /= k;
                }
                let insns = block(&code);
                for extract in [false, true] {
                    let c = ctx(&insns, extract);
                    let matched: Vec<&str> = all()
                        .iter()
                        .zip(NAMES)
                        .filter(|(idiom, _)| (idiom.classify)(&c).is_some())
                        .map(|(_, name)| *name)
                        .collect();
                    assert!(matched.len() <= 1, "{code:02x?} matched {matched:?}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 40_000);
    }

    #[test]
    fn registry_lists_every_dispatcher_idiom() {
        assert_eq!(
            NAMES,
            [
                "binary_pivot",
                "mined_zero_selector",
                "selector_eq",
                "selector_eq_inverted",
                "selector_xor_sub",
                "vyper_const_true_skip",
            ]
        );
    }
}
