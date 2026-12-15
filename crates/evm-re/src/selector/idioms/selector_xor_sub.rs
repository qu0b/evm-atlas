//! Selector compared by `XOR` or `SUB`: a zero difference means a match. With a trailing `ISZERO`
//! the jump goes to the body; without it the jump goes to the next case.

use super::{Ctx, DispatcherBranch, Entry, find_nearby_selector_push};

pub(crate) const ENTRY: Entry = Entry { classify };

fn is_xor_or_sub(byte: u8) -> bool {
    byte == 0x18 || byte == 0x03
}

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    let n = c.insns.len();
    if is_xor_or_sub(c.tail(2).opcode.byte) {
        Some(DispatcherBranch::SelectorEq {
            selector: find_nearby_selector_push(c.insns, n - 3)?,
            body_pc: c.false_pc?,
            next_dispatch_pc: c.true_pc,
        })
    } else if c.tail(2).opcode.byte == 0x15 && is_xor_or_sub(c.tail(3).opcode.byte) {
        Some(DispatcherBranch::SelectorEq {
            selector: find_nearby_selector_push(c.insns, n - 4)?,
            body_pc: c.true_pc?,
            next_dispatch_pc: c.false_pc,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn xor_falls_through_to_body() {
        let insns = block(&[0x63, 0x70, 0xa0, 0x82, 0x31, 0x18]);
        assert!(matches!(
            classify(&ctx(&insns, true)),
            Some(DispatcherBranch::SelectorEq {
                selector: [0x70, 0xa0, 0x82, 0x31],
                body_pc: 0x200,
                next_dispatch_pc: Some(0x100),
            })
        ));
    }

    #[test]
    fn sub_iszero_jumps_to_body() {
        let insns = block(&[0x63, 0x70, 0xa0, 0x82, 0x31, 0x03, 0x15]);
        assert!(matches!(
            classify(&ctx(&insns, true)),
            Some(DispatcherBranch::SelectorEq {
                selector: [0x70, 0xa0, 0x82, 0x31],
                body_pc: 0x100,
                next_dispatch_pc: Some(0x200),
            })
        ));
    }

    #[test]
    fn rejects_xor_without_selector_constant() {
        let insns = block(&[0x80, 0x80, 0x18]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }
}
