//! Vyper 0.2.x constant-true jump over internal helpers: `PUSH 0; ISZERO; PUSH <dst>; JUMPI`.

use super::{Ctx, DispatcherBranch, Entry};

pub(crate) const ENTRY: Entry = Entry { classify };

fn classify(c: &Ctx) -> Option<DispatcherBranch> {
    (c.tail(2).opcode.byte == 0x15 && c.tail(3).opcode.is_push() && c.tail(3).imm_as_u64() == Some(0))
        .then_some(DispatcherBranch::ConstTrueSkip { target: c.true_pc })
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{block, ctx};
    use super::*;

    #[test]
    fn matches_push_zero_iszero() {
        for code in [&[0x5f, 0x15][..], &[0x60, 0x00, 0x15]] {
            let insns = block(code);
            let got = classify(&ctx(&insns, true));
            assert!(matches!(got, Some(DispatcherBranch::ConstTrueSkip { target: Some(0x100) })));
        }
    }

    #[test]
    fn rejects_nonzero_constant() {
        let insns = block(&[0x60, 0x01, 0x15]);
        assert!(classify(&ctx(&insns, true)).is_none());
    }
}
