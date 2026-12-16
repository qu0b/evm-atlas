//! `PUSH1..4 <sel>; EQ; PUSH <body>; JUMPI`: jump to the body when the selector matches.

use super::{Ctx, DispatcherBranch, Entry, find_nearby_selector_push};

pub(crate) const ENTRY: Entry = Entry { classify };

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    if c.tail(2).opcode.byte != 0x14 {
        return None;
    }
    Some(DispatcherBranch::SelectorEq {
        selector: find_nearby_selector_push(c.insns, c.insns.len() - 3)?,
        body_pc: c.true_pc?,
        next_dispatch_pc: c.false_pc,
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn matches_dup1_push4_eq() {
        let insns = block(&[0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14]);
        let got = classify(&ctx(&insns, true));
        assert!(matches!(
            got,
            Some(DispatcherBranch::SelectorEq {
                selector: [0x18, 0x16, 0x0d, 0xdd],
                body_pc: 0x100,
                next_dispatch_pc: Some(0x200),
            })
        ));
    }

    #[test]
    fn rejects_eq_without_selector_constant() {
        let insns = block(&[0x80, 0x80, 0x14]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }

    #[test]
    fn rejects_calldatasize_comparison() {
        let insns = block(&[0x60, 0x04, 0x36, 0x14]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }
}
