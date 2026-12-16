use super::domain::{
    AbsState, AbsVal, MAX_CONST_MEM_ENTRIES, ResolvedLogTopic, is_likely_bitmask, mem_return_pc,
};
use crate::disasm::Instruction;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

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
                let v = state.stack[state.stack.len() - 1 - depth].clone();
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
        0x15 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            match a {
                AbsVal::CallValue => state.stack.push(AbsVal::CallValueIsZero),
                AbsVal::CallValueIsZero => state.stack.push(AbsVal::CallValue),
                AbsVal::Const(w) => {
                    let is_z = w.iter().all(|&x| x == 0);
                    state.stack.push(AbsVal::from_u64(if is_z { 1 } else { 0 }));
                }
                AbsVal::Top => state.stack.push(AbsVal::Top),
            }
        }
        0x14 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            match (&a, &c) {
                (AbsVal::CallValue, AbsVal::Const(w)) | (AbsVal::Const(w), AbsVal::CallValue)
                    if w.iter().all(|&x| x == 0) =>
                {
                    state.stack.push(AbsVal::CallValueIsZero);
                }
                (AbsVal::Const(x), AbsVal::Const(y)) => {
                    state
                        .stack
                        .push(AbsVal::from_u64(if x == y { 1 } else { 0 }));
                }
                _ => state.stack.push(AbsVal::Top),
            }
        }
        0x01 => {
            let a = state.stack.pop().unwrap_or(AbsVal::Top);
            let c = state.stack.pop().unwrap_or(AbsVal::Top);
            if let (Some(x), Some(y)) = (a.as_u64(), c.as_u64()) {
                state.stack.push(AbsVal::from_u64(x.wrapping_add(y)));
            } else {
                state.stack.push(AbsVal::Top);
            }
        }
        0x58 => state.stack.push(AbsVal::from_u64(insn.pc as u64)),
        0x52 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            let val = state.stack.pop().unwrap_or(AbsVal::Top);
            if let Some(o) = off.as_u64() {
                if o <= 0x4000
                    && (state.const_mem.contains_key(&o)
                        || state.const_mem.len() < MAX_CONST_MEM_ENTRIES)
                {
                    let ret_pc = mem_return_pc(&val, valid_jumpdests);
                    Rc::make_mut(&mut state.const_mem).insert(o, val);
                    match ret_pc {
                        Some(pc) => {
                            Rc::make_mut(&mut state.mem_returns).insert(o, pc);
                        }
                        None => {
                            if state.mem_returns.contains_key(&o) {
                                Rc::make_mut(&mut state.mem_returns).remove(&o);
                            }
                        }
                    }
                }
            } else {
                state.const_mem = Rc::new(HashMap::new());
                state.mem_returns = Rc::new(BTreeMap::new());
            }
        }
        0x51 => {
            let off = state.stack.pop().unwrap_or(AbsVal::Top);
            if let Some(o) = off.as_u64()
                && let Some(v) = state.const_mem.get(&o)
            {
                state.stack.push(v.clone());
            } else {
                state.stack.push(AbsVal::Top);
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
