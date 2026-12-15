//! Mined `0x00000000` selector, compared by `DUP1; ISZERO; PUSH <body>; JUMPI` after extraction.

use super::{Ctx, DispatcherBranch, Entry};

pub(crate) const ENTRY: Entry = Entry { classify };

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    if !(c.saw_selector_extract && c.tail(2).opcode.byte == 0x15 && c.tail(3).opcode.byte == 0x80) {
        return None;
    }
    Some(DispatcherBranch::SelectorEq {
        selector: [0, 0, 0, 0],
        body_pc: c.true_pc?,
        next_dispatch_pc: c.false_pc,
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn matches_dup1_iszero_after_extraction() {
        let insns = block(&[0x80, 0x15]);
        let got = classify(&ctx(&insns, true));
        assert!(matches!(
            got,
            Some(DispatcherBranch::SelectorEq {
                selector: [0, 0, 0, 0],
                body_pc: 0x100,
                next_dispatch_pc: Some(0x200),
            })
        ));
    }

    #[test]
    fn rejects_before_selector_extraction() {
        let insns = block(&[0x80, 0x15]);
        assert!(classify(&ctx(&insns, false)).is_none());
    }
}
