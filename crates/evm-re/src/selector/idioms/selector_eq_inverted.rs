//! `PUSH <sel>; EQ; ISZERO; PUSH <next>; JUMPI` (via-ir / Vyper): jump away on mismatch and fall
//! through into the body.

use super::{Ctx, DispatcherBranch, Entry, find_nearby_selector_push};

pub(crate) const ENTRY: Entry = Entry { classify };

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    if !(c.tail(2).opcode.byte == 0x15 && c.tail(3).opcode.byte == 0x14) {
        return None;
    }
    Some(DispatcherBranch::SelectorEq {
        selector: find_nearby_selector_push(c.insns, c.insns.len() - 4)?,
        body_pc: c.false_pc?,
        next_dispatch_pc: c.true_pc,
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn matches_eq_iszero_with_vyper_mload() {
        // PUSH4 sel; PUSH0; MLOAD; EQ; ISZERO
        let insns = block(&[0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x5f, 0x51, 0x14, 0x15]);
        let got = classify(&ctx(&insns, true));
        assert!(matches!(
            got,
            Some(DispatcherBranch::SelectorEq {
                selector: [0xa9, 0x05, 0x9c, 0xbb],
                body_pc: 0x200,
                next_dispatch_pc: Some(0x100),
            })
        ));
    }

    #[test]
    fn rejects_plain_eq() {
        let insns = block(&[0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }
}
