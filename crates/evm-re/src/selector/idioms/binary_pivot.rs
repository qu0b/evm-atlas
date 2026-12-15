//! Binary-search pivot in large dispatchers: `PUSH <pivot>; GT|LT; [ISZERO]; PUSH <dst>; JUMPI`.
//! Both branches continue the dispatcher walk.

use super::{Ctx, DispatcherBranch, Entry, find_nearby_selector_push};

pub(crate) const ENTRY: Entry = Entry { classify };

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    let mut cmp_idx = c.insns.len() - 3;
    if c.insns[cmp_idx].opcode.byte == 0x15 {
        cmp_idx -= 1;
    }
    let is_pivot = matches!(c.insns[cmp_idx].opcode.byte, 0x10 | 0x11)
        && find_nearby_selector_push(c.insns, cmp_idx).is_some();
    is_pivot.then_some(DispatcherBranch::BinaryPivot {
        true_pc: c.true_pc,
        false_pc: c.false_pc,
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn matches_gt_pivot() {
        let insns = block(&[0x80, 0x63, 0x70, 0xa0, 0x82, 0x31, 0x11]);
        assert!(matches!(
            classify(&ctx(&insns, true)),
            Some(DispatcherBranch::BinaryPivot {
                true_pc: Some(0x100),
                false_pc: Some(0x200),
            })
        ));
    }

    #[test]
    fn rejects_calldatasize_lt_4() {
        let insns = block(&[0x60, 0x04, 0x36, 0x10]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }
}
