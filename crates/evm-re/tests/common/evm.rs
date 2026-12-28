//! Runs one contract, to compare what it does with what the engine says about it.
//!
//! Everything outside of the code (storage, results of calls, the environment) is drawn from a pool of
//! likely values, so each run is an execution that some state of the chain allows. A run ends where the
//! interpreter does not know how to go on. It may therefore miss code that can run, but whatever it
//! reports as run can run.

use evm_re::opcode::decode_opcode;
use std::cmp::Ordering;
use std::collections::HashMap;
use tiny_keccak::{Hasher, Keccak};

const MAX_MEMORY: usize = 1 << 16;
const MAX_STACK: usize = 1024;

/// Deterministic pseudo-random numbers.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as usize
    }

    pub fn below(&mut self, n: usize) -> usize {
        self.next() % n
    }

    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

/// 256 bits, lowest limb first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Word([u64; 4]);

impl Word {
    pub const MAX: Self = Self([u64::MAX; 4]);

    /// The last 32 of `bytes`, big-endian.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0; 4];
        for (i, byte) in bytes.iter().rev().take(32).enumerate() {
            limbs[i / 8] |= u64::from(*byte) << (i % 8 * 8);
        }
        Self(limbs)
    }

    pub fn bytes(self) -> [u8; 32] {
        std::array::from_fn(|i| (self.0[3 - i / 8] >> ((7 - i % 8) * 8)) as u8)
    }

    fn small(self) -> Option<usize> {
        let fits = self.0[1..] == [0; 3] && self.0[0] <= u32::MAX.into();
        fits.then_some(self.0[0] as usize)
    }

    fn is_negative(self) -> bool {
        self.0[3] >> 63 == 1
    }

    fn zip(self, other: Self, f: impl Fn(u64, u64) -> u64) -> Self {
        Self(std::array::from_fn(|i| f(self.0[i], other.0[i])))
    }

    fn not(self) -> Self {
        self.zip(self, |limb, _| !limb)
    }

    fn add(self, other: Self) -> Self {
        let mut carry = 0;
        Self(std::array::from_fn(|i| {
            let sum = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            carry = sum >> 64;
            sum as u64
        }))
    }

    fn sub(self, other: Self) -> Self {
        self.add(other.not()).add(1u64.into())
    }

    fn mul(self, other: Self) -> Self {
        let mut out = [0; 4];
        for (i, limb) in self.0.into_iter().enumerate() {
            let mut carry = 0;
            for (sum, by) in out[i..].iter_mut().zip(other.0) {
                let next = u128::from(limb) * u128::from(by) + u128::from(*sum) + carry;
                *sum = next as u64;
                carry = next >> 64;
            }
        }
        Self(out)
    }

    /// The highest bit first.
    fn bits(self) -> impl Iterator<Item = u64> {
        let limbs = self.0.into_iter().rev();
        limbs.flat_map(|limb| (0..64).rev().map(move |i| limb >> i & 1))
    }

    /// Quotient and remainder, both 0 for a divisor of 0.
    fn divide(self, by: Self) -> (Self, Self) {
        let zero = Self::default();
        if by == zero {
            return (zero, zero);
        }
        if by.0[1..] == [0; 3] && self.0[1..] == [0; 3] {
            return ((self.0[0] / by.0[0]).into(), (self.0[0] % by.0[0]).into());
        }
        let leading = self.0.iter().rev().take_while(|&&limb| limb == 0).count();
        (self.bits().skip(64 * leading)).fold((zero, zero), |(quotient, rest), bit| {
            // Doubling loses the highest bit, but then the rest is larger than any divisor.
            let is_long = rest.is_negative();
            let (quotient, rest) = (quotient.add(quotient), rest.add(rest).add(bit.into()));
            if is_long || rest >= by {
                (quotient.add(1.into()), rest.sub(by))
            } else {
                (quotient, rest)
            }
        })
    }

    fn pow(self, exponent: Self) -> Self {
        exponent.bits().fold(1u64.into(), |power: Self, bit| {
            let square = power.mul(power);
            if bit == 1 { square.mul(self) } else { square }
        })
    }

    fn shl(self, by: usize) -> Self {
        let mut out = self;
        for _ in 0..by.min(256) {
            out = out.add(out);
        }
        out
    }

    fn shr(self, by: usize) -> Self {
        let bytes = self.bytes();
        let by = by.min(256);
        let whole = Self::from_bytes(&bytes[..32 - by / 8]);
        (0..by % 8).fold(whole, |word, _| {
            let [a, b, c, d] = word.0;
            Self([a >> 1 | b << 63, b >> 1 | c << 63, c >> 1 | d << 63, d >> 1])
        })
    }

    fn sar(self, by: usize) -> Self {
        if self.is_negative() {
            self.not().shr(by).not()
        } else {
            self.shr(by)
        }
    }

    fn compare_signed(self, other: Self) -> Ordering {
        let sign = other.is_negative().cmp(&self.is_negative());
        sign.then(self.cmp(&other))
    }
}

/// Deriving this would compare the lowest limb first.
impl Ord for Word {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

impl PartialOrd for Word {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<u64> for Word {
    fn from(low: u64) -> Self {
        Self([low, 0, 0, 0])
    }
}

/// The result of an instruction that only computes. `x[0]` is the top of the stack.
pub fn compute(opcode: u8, x: &[Word]) -> Option<Word> {
    let flag = |is_set: bool| Word::from(u64::from(is_set));
    // A shift by more than 32 bits shifts everything out, like one by 256.
    let shift = |by: Word| by.small().unwrap_or(256);
    Some(match opcode {
        0x01 => x[0].add(x[1]),
        0x02 => x[0].mul(x[1]),
        0x03 => x[0].sub(x[1]),
        0x04 => x[0].divide(x[1]).0,
        0x06 => x[0].divide(x[1]).1,
        0x0a => x[0].pow(x[1]),
        0x0b => match x[0].small() {
            Some(bytes) if bytes < 31 => x[1].shl(248 - 8 * bytes).sar(248 - 8 * bytes),
            _ => x[1],
        },
        0x10 => flag(x[0] < x[1]),
        0x11 => flag(x[0] > x[1]),
        0x12 => flag(x[0].compare_signed(x[1]).is_lt()),
        0x13 => flag(x[0].compare_signed(x[1]).is_gt()),
        0x14 => flag(x[0] == x[1]),
        0x15 => flag(x[0] == Word::default()),
        0x16 => x[0].zip(x[1], |a, b| a & b),
        0x17 => x[0].zip(x[1], |a, b| a | b),
        0x18 => x[0].zip(x[1], |a, b| a ^ b),
        0x19 => x[0].not(),
        0x1a => {
            let bytes = x[1].bytes();
            let byte = x[0].small().and_then(|i| bytes.get(i));
            u64::from(byte.copied().unwrap_or(0)).into()
        }
        0x1b => x[1].shl(shift(x[0])),
        0x1c => x[1].shr(shift(x[0])),
        0x1d => x[1].sar(shift(x[0])),
        _ => return None,
    })
}

pub struct Call<'a> {
    pub code: &'a [u8],
    pub input: &'a [u8],
    pub value: Word,
    pub caller: Word,
    /// Never empty.
    pub pool: &'a [Word],
}

/// The addresses of the instructions that ran, in order, at most `max_steps` of them.
pub fn run(call: &Call, rng: &mut Rng, max_steps: usize) -> Vec<usize> {
    let mut frame = Frame {
        call,
        rng,
        jumpdests: jumpdests(call.code),
        pc: 0,
        stack: Vec::new(),
        memory: Vec::new(),
        returned: Vec::new(),
        known: HashMap::new(),
    };
    let mut ran = Vec::new();
    while ran.len() < max_steps && frame.pc < call.code.len() {
        ran.push(frame.pc);
        if frame.step().is_none() {
            break;
        }
    }
    ran
}

fn jumpdests(code: &[u8]) -> Vec<bool> {
    let mut found = vec![false; code.len()];
    let mut pc = 0;
    while let Some(&byte) = code.get(pc) {
        found[pc] = byte == 0x5b;
        pc += match byte {
            0x60..=0x7f => usize::from(byte) - 0x5e,
            _ => 1,
        };
    }
    found
}

struct Frame<'a, 'b> {
    call: &'a Call<'a>,
    rng: &'b mut Rng,
    /// One flag per byte of the code.
    jumpdests: Vec<bool>,
    pc: usize,
    stack: Vec<Word>,
    memory: Vec<u8>,
    returned: Vec<u8>,
    /// What an opcode has returned for its first operand. It returns the same again, unless the
    /// contract stores something else.
    known: HashMap<(u8, Word), Word>,
}

/// `len` bytes from `from` on, with zeros behind the end of `data`.
fn padded(data: &[u8], from: Word, len: usize) -> Vec<u8> {
    let start = from.small().unwrap_or(data.len()).min(data.len());
    let mut bytes = data[start..data.len().min(start + len)].to_vec();
    bytes.resize(len, 0);
    bytes
}

impl Frame<'_, '_> {
    /// Memory of `len` bytes at `at`, or `None` if this is more than the gas would pay for.
    fn memory(&mut self, at: Word, len: Word) -> Option<&mut [u8]> {
        if len == Word::default() {
            return Some(&mut []);
        }
        let (at, len) = (at.small()?, len.small()?);
        let end = (at + len).next_multiple_of(32);
        if end > MAX_MEMORY {
            return None;
        }
        if self.memory.len() < end {
            self.memory.resize(end, 0);
        }
        Some(&mut self.memory[at..at + len])
    }

    fn store(&mut self, at: Word, bytes: &[u8]) -> Option<()> {
        let len = Word::from(bytes.len() as u64);
        self.memory(at, len)?.copy_from_slice(bytes);
        Some(())
    }

    /// Runs the instruction at `pc`. `None` if execution ends there.
    fn step(&mut self) -> Option<()> {
        let Call { code, input, .. } = *self.call;
        if matches!(code[self.pc], 0xe6..=0xe8) {
            return self.reach_deep();
        }
        let op = decode_opcode(code[self.pc]);
        let next = self.pc + 1 + usize::from(op.immediate_len);
        let base = self.stack.len().checked_sub(op.inputs.into())?;
        if base + usize::from(op.outputs) > MAX_STACK {
            return None;
        }
        if op.is_dup() {
            self.stack.push(self.stack[base]);
        } else if op.is_swap() {
            let top = self.stack.len() - 1;
            self.stack.swap(base, top);
        } else {
            let mut x = self.stack.split_off(base);
            x.reverse();
            if matches!(op.byte, 0x56 | 0x57) {
                if op.byte == 0x56 || x[1] != Word::default() {
                    self.pc = x[0].small()?;
                    return (self.jumpdests.get(self.pc) == Some(&true)).then_some(());
                }
            } else {
                let result = match op.byte {
                    0x5f..=0x7f => {
                        let operand =
                            padded(code, Word::from(self.pc as u64 + 1), next - self.pc - 1);
                        Word::from_bytes(&operand)
                    }
                    _ => self.result(op.byte, &x, input)?,
                };
                self.stack.extend((op.outputs > 0).then_some(result));
            }
        }
        self.pc = next;
        Some(())
    }

    /// DUPN, SWAPN, and EXCHANGE, written after the text of EIP-8024 and not with the decoder of the engine.
    fn reach_deep(&mut self) -> Option<()> {
        let code = self.call.code;
        let x = usize::from(code.get(self.pc + 1).copied().unwrap_or(0));
        // Counted from the top, which is 1.
        let item = |n: usize| self.stack.len().checked_sub(n);
        match code[self.pc] {
            0xe6 | 0xe7 if 90 < x && x < 128 => return None,
            0xe6 => {
                let from = item((x + 145) % 256)?;
                if self.stack.len() == MAX_STACK {
                    return None;
                }
                self.stack.push(self.stack[from]);
            }
            0xe7 => {
                let (a, b) = (item((x + 145) % 256 + 1)?, item(1)?);
                self.stack.swap(a, b);
            }
            _ if 81 < x && x < 128 => return None,
            _ => {
                let k = x ^ 143;
                let (q, r) = (k / 16, k % 16);
                let (n, m) = if q < r {
                    (q + 1, r + 1)
                } else {
                    (r + 1, 29 - q)
                };
                let (a, b) = (item(m + 1)?, item(n + 1)?);
                self.stack.swap(a, b);
            }
        }
        self.pc += 2;
        Some(())
    }

    /// What the instruction leaves on the stack, or anything if it leaves nothing there.
    fn result(&mut self, opcode: u8, x: &[Word], input: &[u8]) -> Option<Word> {
        let none = Word::default();
        let code = self.call.code;
        let size = |len: usize| Word::from(len as u64);
        Some(match opcode {
            0x20 => {
                let mut hash = [0; 32];
                let mut hasher = Keccak::v256();
                hasher.update(self.memory(x[0], x[1])?);
                hasher.finalize(&mut hash);
                Word::from_bytes(&hash)
            }
            // ADDRESS, BALANCE, GASPRICE, EXTCODESIZE, EXTCODEHASH, those about the block, SLOAD, TLOAD
            0x30 | 0x31 | 0x3a | 0x3b | 0x3f..=0x4b | 0x54 | 0x5c => {
                let unknown = self.rng.pick(self.call.pool);
                let key = (opcode, x.first().copied().unwrap_or_default());
                *self.known.entry(key).or_insert(unknown)
            }
            0x32 | 0x33 => self.call.caller,
            0x34 => self.call.value,
            0x35 => Word::from_bytes(&padded(input, x[0], 32)),
            0x36 => size(input.len()),
            0x38 => size(code.len()),
            0x37 | 0x39 => {
                let from = if opcode == 0x37 { input } else { code };
                let len = self.memory(x[0], x[2])?.len();
                self.store(x[0], &padded(from, x[1], len))?;
                none
            }
            // The code of another contract is a word.
            0x3c => {
                let len = self.memory(x[1], x[3])?.len();
                let word = self.rng.pick(self.call.pool).bytes();
                self.store(x[1], &padded(&word, x[2], len))?;
                none
            }
            0x3d => size(self.returned.len()),
            0x3e => {
                let start = x[1].small()?;
                let data = self.returned.get(start..start + x[2].small()?)?.to_vec();
                self.store(x[0], &data)?;
                none
            }
            0x50 | 0x5b => none,
            0x51 => Word::from_bytes(self.memory(x[0], size(32))?),
            0x52 => {
                self.store(x[0], &x[1].bytes())?;
                none
            }
            0x53 => {
                self.store(x[0], &x[1].bytes()[31..])?;
                none
            }
            0x55 | 0x5d => {
                self.known.insert((opcode - 1, x[0]), x[1]);
                none
            }
            0x58 => size(self.pc),
            0x59 => size(self.memory.len()),
            // GAS
            0x5a => size(20_000_000),
            0x5e => {
                let data = self.memory(x[1], x[2])?.to_vec();
                self.store(x[0], &data)?;
                none
            }
            0xa0..=0xa4 => {
                self.memory(x[0], x[1])?;
                none
            }
            0xf0 | 0xf5 => {
                self.memory(x[1], x[2])?;
                self.returned.clear();
                self.rng.pick(self.call.pool)
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let [.., input_at, input_len, at, len] = *x else {
                    return None;
                };
                self.memory(input_at, input_len)?;
                let words = self.rng.below(4);
                self.returned = (0..words)
                    .flat_map(|_| self.rng.pick(self.call.pool).bytes())
                    .collect();
                let len = self.memory(at, len)?.len().min(self.returned.len());
                let data = self.returned[..len].to_vec();
                self.store(at, &data)?;
                size(usize::from(self.rng.below(6) > 0))
            }
            _ => compute(opcode, x)?,
        })
    }
}
