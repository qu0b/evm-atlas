use super::domain::{AbsState, AbsVal, ResolvedLogTopic, is_likely_bitmask};
use super::word::{fold_binary, fold_unary};
use crate::disasm::Instruction;
use std::collections::BTreeSet;

pub(super) type LogSink<'a> = Option<(
    &'a mut BTreeSet<(String, u8)>,
    &'a mut Vec<ResolvedLogTopic>,
)>;

pub(super) fn step_insn(
    state: &mut AbsState,
    insn: &Instruction,
    valid_jumpdests: &BTreeSet<usize>,
    jump_target_val: &mut Option<AbsVal>,
    jump_cond_val: &mut Option<AbsVal>,
    log_sink: LogSink<'_>,
) {
    let b = insn.opcode.byte;
    match b {
        0x5f => state.stack.push(AbsVal::from_u64(0)),
        // solc emits literals at minimal width, so a `PUSH32` with a leading zero byte is a patched
        // `immutable` placeholder.
        0x7f if insn.immediate.len() == 32 && insn.immediate[0] == 0 => {
            let w = insn
                .imm_as_word32()
                .map_or(AbsVal::Top, AbsVal::DeployConst);
            state.stack.push(w);
        }
        0x60..=0x7f => {
            if let Some(w) = insn.imm_as_word32() {
                state.stack.push(AbsVal::Const(w));
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            if state.stack.len() > depth {
                let v = state.stack[state.stack.len() - 1 - depth];
                state.stack.push(v);
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            state.stack.pop();
        }
        0x34 => state.stack.push(AbsVal::CallValue),
        0x15 | 0x19 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            state.stack.push(match a {
                AbsVal::CallValue if b == 0x15 => AbsVal::CallValueIsZero,
                AbsVal::CallValueIsZero if b == 0x15 => AbsVal::CallValue,
                AbsVal::Const(w) => fold_unary(b, &w).map_or(AbsVal::Top, AbsVal::Const),
                AbsVal::DeployConst(w) => {
                    fold_unary(b, &w).map_or(AbsVal::Top, AbsVal::DeployConst)
                }
                _ => AbsVal::Top,
            });
        }
        0x01..=0x04 | 0x06 | 0x10..=0x14 | 0x16..=0x18 | 0x1b..=0x1d => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            state.stack.push(match (&a, &c) {
                (AbsVal::CallValue, AbsVal::Const(w)) | (AbsVal::Const(w), AbsVal::CallValue)
                    if b == 0x14 && w.iter().all(|&x| x == 0) =>
                {
                    AbsVal::CallValueIsZero
                }
                (AbsVal::Const(x), AbsVal::Const(y)) => {
                    fold_binary(b, x, y).map_or(AbsVal::Top, AbsVal::Const)
                }
                _ => match (a.as_word32(), c.as_word32()) {
                    (Some(x), Some(y)) => {
                        fold_binary(b, &x, &y).map_or(AbsVal::Top, AbsVal::DeployConst)
                    }
                    _ => AbsVal::Top,
                },
            });
        }
        0x58 => state.stack.push(AbsVal::from_u64(insn.pc as u64)),
        0x52 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let val = state.stack.pop().unwrap_or(AbsVal::Top);
            state.store_word(off, val, valid_jumpdests);
        }
        0x53 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            state.stack.pop();
            state.clobber_memory(off, AbsVal::from_u64(1));
        }
        0x51 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let word = off.as_u64().and_then(|o| state.const_mem.get(o));
            state.stack.push(word.unwrap_or(AbsVal::Top));
        }
        0xa1..=0xa4 => {
            let arity = b - 0xa0;
            let _off = state.stack.pop();
            let _sz = state.stack.pop();
            let topic0_val = state.stack.pop().unwrap_or(AbsVal::Top);
            for _ in 1..arity {
                state.stack.pop();
            }
            if let Some((seen, out)) = log_sink
                && let Some(w) = topic0_val.as_word32()
                && !is_likely_bitmask(&w)
            {
                let topic0 = format!("0x{}", hex::encode(w));
                if seen.insert((topic0.clone(), arity)) {
                    out.push(ResolvedLogTopic {
                        topic0,
                        log_arity: arity,
                        pc: insn.pc,
                    });
                }
            }
        }
        0x56 => *jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top)),
        0x57 => {
            *jump_target_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
            *jump_cond_val = Some(state.stack.pop().unwrap_or(AbsVal::Top));
        }
        _ => {
            // Operand positions (from the top) of the written memory range `(offset, length)`.
            let written = match b {
                0x37 | 0x39 | 0x3e | 0x5e => Some((0, 2)), // *COPY(dst, src, len)
                0x3c => Some((1, 3)),                      // EXTCODECOPY(addr, dst, src, len)
                0xf1 | 0xf2 => Some((5, 6)),               // CALL/CALLCODE(.., out, out_len)
                0xf4 | 0xfa => Some((4, 5)),               // DELEGATECALL/STATICCALL
                _ => None,
            };
            if let Some((offset, len)) = written {
                let arg = |i: usize| {
                    let idx = state.stack.len().checked_sub(i + 1);
                    idx.map_or(AbsVal::Top, |idx| state.stack[idx])
                };
                state.clobber_memory(arg(offset), arg(len));
            }
            for _ in 0..insn.opcode.inputs {
                state.stack.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.stack.push(AbsVal::Top);
            }
        }
    }
    if state.stack.len() > 128 {
        let drop_n = state.stack.len() - 128;
        state.stack.drain(0..drop_n);
    }
}
