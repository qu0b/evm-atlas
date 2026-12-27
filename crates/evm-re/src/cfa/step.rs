use super::bounds::Comparison;
use super::domain::{
    AbsState, AbsVal, HashOrder, Layout, OrderEvidence, ResolvedLogTopic, StorageAccess,
    is_likely_bitmask,
};
use super::word::{Word, fold_binary, fold_unary, is_namespace};
use crate::disasm::Instruction;
use std::cell::OnceCell;
use std::collections::BTreeSet;

/// What a whole-contract exploration observes along the way.
#[derive(Default)]
pub(super) struct Facts {
    seen_topics: BTreeSet<(String, u8)>,
    pub(super) log_topics: Vec<ResolvedLogTopic>,
    pub(super) storage: BTreeSet<StorageAccess>,
    /// Words loaded from the code: literals that solc keeps behind it.
    pub(super) data_words: BTreeSet<Word>,
    pub(super) hash_order: OrderEvidence,
}

/// The parts of a contract that instructions refer to by address.
pub(super) struct Program<'a> {
    jumpdests: &'a BTreeSet<usize>,
    code: Vec<u8>,
    namespaces: OnceCell<BTreeSet<Word>>,
    hash_order: HashOrder,
}

impl<'a> Program<'a> {
    pub(super) fn new(
        insns: &[Instruction],
        jumpdests: &'a BTreeSet<usize>,
        hash_order: HashOrder,
    ) -> Self {
        let bytes = insns.iter().flat_map(|insn| {
            let opcode = std::iter::once(insn.opcode.byte);
            opcode.chain(insn.immediate.iter().copied())
        });
        let mut code: Vec<u8> = bytes.collect();
        // The disassembler pads a truncated last `PUSH` with zeros. Data behind the code decodes as one
        // too, and its last word is often an ERC-7201 base, so one zero may be real. More of them would
        // claim to know bytes of metadata that was cut off.
        let last_operand = insns.last().map_or(&[][..], |insn| &insn.immediate);
        let zeros = last_operand.iter().rev().take_while(|&&b| b == 0).count();
        code.truncate(code.len() - zeros.saturating_sub(1));
        Self {
            jumpdests,
            code,
            namespaces: OnceCell::new(),
            hash_order,
        }
    }

    /// Whether `slot` belongs to a struct at an ERC-7201 namespace that occurs in the code, in a
    /// `PUSH32` or behind it.
    fn is_namespaced(&self, slot: &Word) -> bool {
        let words = || self.code.array_windows().filter(|w| is_namespace(w));
        let namespaces = self.namespaces.get_or_init(|| words().copied().collect());
        let mut base = *slot;
        base[31] = 0;
        namespaces.contains(&base)
    }

    /// The word a `CODECOPY` of one word loads. solc stores long constants it needs repeatedly behind
    /// the code, and Vyper its immutables, so the value may be specific to this deployment. Bytes past
    /// the analyzed code are unknown, because metadata was cut off there.
    fn data_word(&self, at: AbsVal, len: AbsVal) -> Option<AbsVal> {
        let at = at.as_usize().filter(|_| len.as_u64() == Some(32))?;
        let word = self.code.get(at..at.checked_add(32)?)?;
        word.try_into().ok().map(AbsVal::DeployConst)
    }
}

/// What a block computed to leave it.
#[derive(Default)]
pub(super) struct Exit {
    pub(super) target: Option<AbsVal>,
    pub(super) condition: Option<AbsVal>,
    /// The last `LT` or `GT`.
    pub(super) compared: Option<Comparison>,
}

pub(super) fn step_insn(
    state: &mut AbsState,
    insn: &Instruction,
    program: &Program<'_>,
    exit: &mut Exit,
    facts: Option<&mut Facts>,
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
            // Items below the known stack are unknown, and one of them moves to the top.
            let missing = (depth + 1).saturating_sub(state.stack.len());
            state
                .stack
                .splice(..0, std::iter::repeat_n(AbsVal::Top, missing));
            let top = state.stack.len() - 1;
            state.stack.swap(top, top - depth);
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
        0x01..=0x04 | 0x06 | 0x0a | 0x10..=0x14 | 0x16..=0x18 | 0x1b..=0x1d => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            if matches!(b, 0x10 | 0x11) {
                exit.compared = Some(Comparison {
                    pc: insn.pc,
                    operands: [a, c],
                });
            }
            state.stack.push(match (&a, &c) {
                (AbsVal::CallValue, AbsVal::Const(w)) | (AbsVal::Const(w), AbsVal::CallValue)
                    if b == 0x14 && w.iter().all(|&x| x == 0) =>
                {
                    AbsVal::CallValueIsZero
                }
                _ if b == 0x01
                    && let Some(element) = AbsVal::fold_element(a, c) =>
                {
                    element
                }
                (AbsVal::Region(_), AbsVal::Region(_)) => AbsVal::Top,
                (AbsVal::Region(r), _) | (_, AbsVal::Region(r)) if r.layout == Layout::InPlace => {
                    AbsVal::Top
                }
                // A struct member or array element stays within its variable.
                (AbsVal::Region(r), _) | (_, AbsVal::Region(r)) if b == 0x01 => AbsVal::Region(*r),
                (AbsVal::Const(x), AbsVal::Const(y)) => {
                    fold_binary(b, x, y).map_or(AbsVal::Top, AbsVal::Const)
                }
                _ => match (a.as_word32(), c.as_word32()) {
                    (Some(x), Some(y)) => {
                        fold_binary(b, &x, &y).map_or(AbsVal::Top, AbsVal::DeployConst)
                    }
                    _ => {
                        AbsVal::fold_range(b, a, c).unwrap_or(if a.is_varying() || c.is_varying() {
                            AbsVal::Varying
                        } else {
                            AbsVal::Top
                        })
                    }
                },
            });
        }
        0x58 => state.stack.push(AbsVal::from_u64(insn.pc as u64)),
        0x52 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let val = state.stack.pop().unwrap_or(AbsVal::Top);
            state.store_word(off, val, program.jumpdests);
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
        0x20 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let len = state.stack.pop().unwrap_or(AbsVal::Top);
            let is_namespaced = |slot: &Word| program.is_namespaced(slot);
            let region = state.hash_region(off, len, program.hash_order, is_namespaced);
            state.stack.push(region.map_or(AbsVal::Top, AbsVal::Region));
        }
        0x54 | 0x55 => {
            let slot = state.stack.pop().unwrap_or(AbsVal::Top);
            if b == 0x54 {
                state.stack.push(AbsVal::Top);
            } else {
                state.stack.pop();
            }
            if let Some(facts) = facts {
                facts.storage.extend(StorageAccess::new(slot, b == 0x55));
                facts.hash_order.observe(slot);
            }
        }
        0xa1..=0xa4 => {
            let arity = b - 0xa0;
            let _off = state.stack.pop();
            let _sz = state.stack.pop();
            let topic0_val = state.stack.pop().unwrap_or(AbsVal::Top);
            for _ in 1..arity {
                state.stack.pop();
            }
            if let Some(facts) = facts
                && let Some(w) = topic0_val.as_word32()
                && !is_likely_bitmask(&w)
            {
                let topic0 = format!("0x{}", hex::encode(w));
                if facts.seen_topics.insert((topic0.clone(), arity)) {
                    facts.log_topics.push(ResolvedLogTopic {
                        topic0,
                        log_arity: arity,
                        pc: insn.pc,
                    });
                }
            }
        }
        0x56 => exit.target = Some(state.stack.pop().unwrap_or(AbsVal::Top)),
        0x57 => {
            exit.target = Some(state.stack.pop().unwrap_or(AbsVal::Top));
            exit.condition = Some(state.stack.pop().unwrap_or(AbsVal::Top));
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
                let (offset, len) = (arg(offset), arg(len));
                match program.data_word(arg(1), len).filter(|_| b == 0x39) {
                    Some(word) => {
                        if let Some(facts) = facts {
                            facts.data_words.extend(word.as_word32());
                        }
                        state.store_word(offset, word, program.jumpdests);
                    }
                    None => state.clobber_memory(offset, len),
                }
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
