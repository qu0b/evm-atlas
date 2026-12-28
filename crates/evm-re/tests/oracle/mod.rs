//! Reference interpreter: executes runtime bytecode on concrete inputs, so that static claims can be
//! checked against what the code does.
//!
//! It decodes and evaluates everything itself and shares no code with `evm_re`. Whatever a contract
//! cannot decide on its own (storage, environment, call results) is drawn deterministically from
//! `Input::pool`, so any choice is a state some deployment could be in. Gas is not modeled; a step
//! limit and a memory limit end runaway programs instead.

pub mod constants;
pub mod generate;
mod u256;

use std::collections::{BTreeMap, HashMap};
use tiny_keccak::{Hasher, Keccak};
pub use u256::U256;

const MAX_MEMORY: usize = 1 << 18;

/// Everything outside the code that influences an execution.
#[derive(Debug, Clone)]
pub struct Input {
    pub calldata: Vec<u8>,
    pub value: U256,
    pub caller: U256,
    /// Values that storage, environment, and call results are drawn from; must not be empty.
    pub pool: Vec<U256>,
    pub seed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// `STOP`, `RETURN`, or `SELFDESTRUCT`.
    Success,
    Revert(Vec<u8>),
    /// Invalid opcode or jump, stack error, or out of memory.
    Exception,
    StepLimit,
}

pub struct Machine<'a> {
    code: &'a [u8],
    input: &'a Input,
    /// By PC, whether a jump may land there.
    jumpdests: Vec<bool>,
    pub pc: usize,
    /// Bottom to top.
    pub stack: Vec<U256>,
    pub memory: Vec<u8>,
    storage: HashMap<(bool, U256), U256>,
    /// Whether slots that nobody has written are 0. Otherwise they are drawn, like everything from outside.
    starts_empty: bool,
    returndata: Vec<u8>,
    /// Number of external calls so far, so that repeated calls may differ.
    calls: u64,
    /// Input of every 256-bit hash computed so far.
    pub preimages: BTreeMap<U256, Vec<u8>>,
}

/// SplitMix64 finalizer.
pub fn mix(v: u64) -> u64 {
    let v = v.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let v = (v ^ (v >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let v = (v ^ (v >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    v ^ (v >> 31)
}

/// `[at, at + len)` of `data`, zero-padded.
fn padded(data: &[u8], at: U256, len: usize) -> Vec<u8> {
    let rest = at.as_usize().and_then(|at| data.get(at..));
    let rest = rest.unwrap_or_default();
    let mut out = rest[..len.min(rest.len())].to_vec();
    out.resize(len, 0);
    out
}

pub fn keccak(data: &[u8]) -> U256 {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0; 32];
    hasher.finalize(&mut out);
    U256::from_be(&out)
}

impl<'a> Machine<'a> {
    pub fn new(code: &'a [u8], input: &'a Input) -> Self {
        let mut jumpdests = vec![false; code.len()];
        let mut pc = 0;
        while pc < code.len() {
            match code[pc] {
                0x5b => jumpdests[pc] = true,
                op @ 0x60..=0x7f => pc += usize::from(op - 0x5f),
                _ => {}
            }
            pc += 1;
        }
        Self {
            code,
            input,
            jumpdests,
            pc: 0,
            stack: Vec::new(),
            memory: Vec::new(),
            storage: HashMap::new(),
            starts_empty: false,
            returndata: Vec::new(),
            calls: 0,
            preimages: BTreeMap::new(),
        }
    }

    /// The next call of a contract that was deployed with empty storage, which has `storage` now.
    #[allow(dead_code, reason = "only `list_lengths` makes several calls")]
    pub fn with_storage(self, storage: HashMap<(bool, U256), U256>) -> Self {
        Self {
            storage,
            starts_empty: true,
            ..self
        }
    }

    /// What is in storage now, by whether it is transient, and by slot.
    #[allow(dead_code, reason = "only `list_lengths` makes several calls")]
    pub fn into_storage(self) -> HashMap<(bool, U256), U256> {
        self.storage
    }

    /// The opcode about to execute; running off the end is `STOP`.
    pub fn opcode(&self) -> u8 {
        self.code.get(self.pc).copied().unwrap_or(0)
    }

    /// Item `depth` below the top of the stack.
    pub fn peek(&self, depth: usize) -> Option<U256> {
        let idx = self.stack.len().checked_sub(depth + 1)?;
        Some(self.stack[idx])
    }

    fn draw(&self, tag: u8, key: U256) -> U256 {
        let limbs = key.0.iter().fold(mix(self.input.seed), |h, &l| mix(h ^ l));
        let hash = mix(limbs ^ u64::from(tag));
        // Contracts often compare a stored address with the caller.
        if tag == 0x54 && hash >> 62 == 0 {
            return self.input.caller;
        }
        self.input.pool[(hash % self.input.pool.len() as u64) as usize]
    }

    /// The byte range as `usize`s after growing memory over it; `None` is out of gas.
    fn range(&mut self, at: U256, len: U256) -> Option<std::ops::Range<usize>> {
        if len.is_zero() {
            return Some(0..0);
        }
        let end = at.as_usize()?.checked_add(len.as_usize()?)?;
        if end > MAX_MEMORY {
            return None;
        }
        if self.memory.len() < end {
            self.memory.resize(end.next_multiple_of(32), 0);
        }
        Some(at.as_usize()?..end)
    }

    fn copy(&mut self, source: &[u8], dst: U256, src: U256, len: U256) -> Option<()> {
        let range = self.range(dst, len)?;
        let data = padded(source, src, range.len());
        self.memory[range].copy_from_slice(&data);
        Some(())
    }

    /// Execute one instruction. `Some` ends the execution.
    pub fn step(&mut self) -> Option<Halt> {
        let op = self.opcode();
        self.execute(op).unwrap_or(Some(Halt::Exception))
    }

    /// Execute `op` with these operands, wherever it comes from. The first one is the top of the stack.
    #[allow(dead_code, reason = "only `execution_oracle` runs lifted functions")]
    pub fn apply(&mut self, op: u8, args: &[U256]) -> Result<Option<U256>, Halt> {
        self.stack = args.iter().rev().copied().collect();
        match self.execute(op).unwrap_or(Some(Halt::Exception)) {
            Some(halt) => Err(halt),
            None => Ok(self.stack.pop()),
        }
    }

    /// `None` is an exceptional halt.
    fn execute(&mut self, op: u8) -> Option<Option<Halt>> {
        let mut next = self.pc + 1;
        match op {
            0x00 => return Some(Some(Halt::Success)),
            0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
                let (a, b) = (self.stack.pop()?, self.stack.pop()?);
                self.stack.push(binary(op, a, b));
            }
            0x08 | 0x09 => {
                let (a, b, m) = (self.stack.pop()?, self.stack.pop()?, self.stack.pop()?);
                let f = if op == 0x08 {
                    U256::add_mod
                } else {
                    U256::mul_mod
                };
                self.stack.push(f(a, b, m));
            }
            0x15 => {
                let a = self.stack.pop()?;
                self.stack.push(a.is_zero().into());
            }
            0x19 => {
                let a = self.stack.pop()?;
                self.stack.push(a.not());
            }
            0x1e => {
                let a = self.stack.pop()?;
                self.stack.push((a.leading_zeros() as u64).into());
            }
            0x20 => {
                let (at, len) = (self.stack.pop()?, self.stack.pop()?);
                let range = self.range(at, len)?;
                let data = self.memory[range].to_vec();
                let hash = keccak(&data);
                self.preimages.insert(hash, data);
                self.stack.push(hash);
            }
            0x30 | 0x32 | 0x3a | 0x41..=0x48 | 0x4a | 0x5a => {
                self.stack.push(self.draw(op, U256::ZERO));
            }
            0x31 | 0x3b | 0x3f | 0x40 | 0x49 => {
                let key = self.stack.pop()?;
                self.stack.push(self.draw(op, key));
            }
            0x33 => self.stack.push(self.input.caller),
            0x34 => self.stack.push(self.input.value),
            0x35 => {
                let at = self.stack.pop()?;
                let word = U256::from_be(&padded(&self.input.calldata, at, 32));
                self.stack.push(word);
            }
            0x36 => self.stack.push((self.input.calldata.len() as u64).into()),
            0x38 => self.stack.push((self.code.len() as u64).into()),
            0x3d => self.stack.push((self.returndata.len() as u64).into()),
            0x37 | 0x39 | 0x3e => {
                let (dst, src, len) = (self.stack.pop()?, self.stack.pop()?, self.stack.pop()?);
                let source = match op {
                    0x37 => self.input.calldata.clone(),
                    0x39 => self.code.to_vec(),
                    _ => self.returndata.clone(),
                };
                if op == 0x3e {
                    let end = src.as_usize()?.checked_add(len.as_usize()?)?;
                    source.get(..end)?;
                }
                self.copy(&source, dst, src, len)?;
            }
            0x3c => {
                let address = self.stack.pop()?;
                let (dst, src, len) = (self.stack.pop()?, self.stack.pop()?, self.stack.pop()?);
                let source = self.draw(op, address).to_be();
                self.copy(&source, dst, src, len)?;
            }
            0x50 => {
                self.stack.pop()?;
            }
            0x51 => {
                let at = self.stack.pop()?;
                let range = self.range(at, 32.into())?;
                self.stack.push(U256::from_be(&self.memory[range]));
            }
            0x52 | 0x53 => {
                let (at, value) = (self.stack.pop()?, self.stack.pop()?.to_be());
                let bytes = if op == 0x52 { &value } else { &value[31..] };
                let range = self.range(at, (bytes.len() as u64).into())?;
                self.memory[range].copy_from_slice(bytes);
            }
            0x54 | 0x5c => {
                let slot = self.stack.pop()?;
                let transient = op == 0x5c;
                let stored = self.storage.get(&(transient, slot)).copied();
                let initial = || {
                    if transient || self.starts_empty {
                        U256::ZERO
                    } else {
                        self.draw(op, slot)
                    }
                };
                self.stack.push(stored.unwrap_or_else(initial));
            }
            0x55 | 0x5d => {
                let (slot, value) = (self.stack.pop()?, self.stack.pop()?);
                self.storage.insert((op == 0x5d, slot), value);
            }
            0x56 => next = self.jump()?,
            0x57 => {
                let condition = self.peek(1)?;
                if condition.is_zero() {
                    self.stack.pop()?;
                } else {
                    next = self.jump()?;
                }
                self.stack.pop()?;
            }
            0x58 => self.stack.push((self.pc as u64).into()),
            0x59 => self.stack.push((self.memory.len() as u64).into()),
            0x5b => {}
            0x5e => {
                let (dst, src, len) = (self.stack.pop()?, self.stack.pop()?, self.stack.pop()?);
                let from = self.range(src, len)?;
                let data = self.memory[from].to_vec();
                self.copy(&data, dst, U256::ZERO, len)?;
            }
            0x5f..=0x7f => {
                let n = usize::from(op - 0x5f);
                let data = padded(self.code, (next as u64).into(), n);
                self.stack.push(U256::from_be(&data));
                next += n;
            }
            0x80..=0x8f => self.stack.push(self.peek(usize::from(op - 0x80))?),
            0x90..=0x9f => {
                let top = self.stack.len().checked_sub(1)?;
                let other = top.checked_sub(usize::from(op - 0x8f))?;
                self.stack.swap(top, other);
            }
            0xa0..=0xa4 => {
                let (at, len) = (self.stack.pop()?, self.stack.pop()?);
                self.range(at, len)?;
                for _ in 0xa0..op {
                    self.stack.pop()?;
                }
            }
            0xf0 | 0xf5 => {
                let (_, at, len) = (self.stack.pop()?, self.stack.pop()?, self.stack.pop()?);
                if op == 0xf5 {
                    self.stack.pop()?;
                }
                self.range(at, len)?;
                self.call_out(U256::ZERO, U256::ZERO)?;
                // Only a failed creation returns data.
                if self.peek(0) != Some(U256::ZERO) {
                    self.returndata.clear();
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let operands = if op < 0xf4 { 3 } else { 2 };
                for _ in 0..operands {
                    self.stack.pop()?;
                }
                let (at, len) = (self.stack.pop()?, self.stack.pop()?);
                self.range(at, len)?;
                let (out, out_len) = (self.stack.pop()?, self.stack.pop()?);
                self.call_out(out, out_len)?;
            }
            0xf3 | 0xfd => {
                let (at, len) = (self.stack.pop()?, self.stack.pop()?);
                let range = self.range(at, len)?;
                let data = self.memory[range].to_vec();
                return Some(Some(if op == 0xf3 {
                    Halt::Success
                } else {
                    Halt::Revert(data)
                }));
            }
            0xff => {
                self.stack.pop()?;
                return Some(Some(Halt::Success));
            }
            _ => return None,
        }
        if self.stack.len() > 1024 {
            return None;
        }
        self.pc = next;
        Some(None)
    }

    fn jump(&mut self) -> Option<usize> {
        let target = self.stack.pop()?.as_usize()?;
        (self.jumpdests.get(target) == Some(&true)).then_some(target)
    }

    /// Finish a call: up to four words of return data, and a result that is usually nonzero.
    fn call_out(&mut self, out: U256, out_len: U256) -> Option<()> {
        self.calls += 1;
        let call = self.calls;
        let key = |i: u64| U256([call, i, 0, 0]);
        let words = self.draw(0xf1, key(0)).0[0] % 5;
        let data = (1..=words).flat_map(|i| self.draw(0xf1, key(i)).to_be());
        let returndata: Vec<u8> = data.collect();
        let range = self.range(out, out_len)?;
        let written = range.len().min(returndata.len());
        self.memory[range.start..range.start + written].copy_from_slice(&returndata[..written]);
        self.returndata = returndata;
        self.stack.push(self.draw(0xfa, key(0)));
        Some(())
    }
}

fn binary(op: u8, a: U256, b: U256) -> U256 {
    // Shift amounts of 256 or more are all alike.
    let amount = a.as_usize().map_or(256, |n| n.min(256));
    match op {
        0x01 => a.add(b),
        0x02 => a.mul(b),
        0x03 => a.sub(b),
        0x04 => a.div_rem(b).0,
        0x05 => a.signed_div_rem(b).0,
        0x06 => a.div_rem(b).1,
        0x07 => a.signed_div_rem(b).1,
        0x0a => a.pow(b),
        0x0b => b.sign_extend(a.as_usize().unwrap_or(31)),
        0x10 => (a < b).into(),
        0x11 => (a > b).into(),
        0x12 => a.signed_lt(b).into(),
        0x13 => b.signed_lt(a).into(),
        0x14 => (a == b).into(),
        0x16 => a.map2(b, |x, y| x & y),
        0x17 => a.map2(b, |x, y| x | y),
        0x18 => a.map2(b, |x, y| x ^ y),
        0x1a => match a.as_usize() {
            Some(i) if i < 32 => u64::from(b.to_be()[i]).into(),
            _ => U256::ZERO,
        },
        0x1b => b.shl(amount),
        0x1c => b.shr(amount),
        0x1d => b.sar(amount),
        _ => unreachable!("not a binary opcode"),
    }
}
