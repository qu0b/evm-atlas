//! Deterministic pseudo-random inputs and programs.

use super::{Input, U256, mix};

/// SplitMix64 sequence.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = mix(self.0);
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// Values at the edges of what contracts compare against: flags, small sizes and offsets, addresses,
/// and extreme words.
pub fn interesting_words() -> Vec<U256> {
    let small = [0, 0, 0, 1, 1, 1, 2, 3, 4, 0x20, 0x40, 0x60, 0x80, 0xff];
    let mut words: Vec<U256> = small.map(U256::from).to_vec();
    words.push(U256::from(1).shl(40));
    words.push(U256::from(1).shl(128));
    words.push(U256::from(1).shl(255));
    words.push(U256::MAX);
    words.push(U256::from_be(&[0x11; 20]));
    words.push(U256::from_be(&[0x22; 20]));
    words.push(U256([mix(1), mix(2), mix(3), mix(4)]));
    words
}

impl Input {
    /// A call of one of `selectors` with up to nine argument words.
    pub fn random(rng: &mut Rng, selectors: &[[u8; 4]], pool: &[U256]) -> Self {
        let mut calldata = match selectors {
            [] => vec![0; 4],
            _ => rng.pick(selectors).to_vec(),
        };
        for _ in 0..rng.below(10) {
            calldata.extend(rng.pick(pool).to_be());
        }
        Self {
            calldata,
            value: U256::from([0, 0, 0, 1][rng.below(4)]),
            caller: rng.pick(pool),
            pool: pool.to_vec(),
            seed: rng.next(),
        }
    }

    /// Change one aspect of the input.
    pub fn mutate(&mut self, rng: &mut Rng) {
        let word = rng.pick(&self.pool);
        let args = self.calldata.len().saturating_sub(4) / 32;
        match rng.below(5) {
            0 => self.seed = rng.next(),
            1 | 2 if args > 0 => {
                let at = 4 + 32 * rng.below(args);
                self.calldata[at..at + 32].copy_from_slice(&word.to_be());
            }
            3 => self.calldata.extend(word.to_be()),
            _ => self.caller = word,
        }
    }
}

/// A program of 3 to 14 blocks that call, return, loop, and branch through values on the stack and
/// in memory. Every code address is a `PUSH2`, and block 0 leaves a few items for the others to use.
pub fn program(rng: &mut Rng) -> Vec<u8> {
    program_behind(rng, &[], &[0, 0x01, 0x1f, 0x20, 0x21, 0x40, 0x60])
}

/// The same behind other code, with these memory offsets. If there is such code, it also stores words at
/// addresses from the call data.
#[allow(dead_code)]
pub fn program_behind(rng: &mut Rng, prologue: &[u8], offsets: &[u8]) -> Vec<u8> {
    let blocks = 3 + rng.below(12);
    let kinds = if prologue.is_empty() { 16 } else { 19 };
    let mut code = prologue.to_vec();
    // Positions of `PUSH2` operands, and the block each one refers to.
    let mut labels: Vec<(usize, usize)> = Vec::new();
    let mut starts = Vec::new();
    for block in 0..blocks {
        starts.push(code.len());
        code.push(0x5b);
        let mut push_label = |code: &mut Vec<u8>, rng: &mut Rng| {
            labels.push((code.len() + 1, rng.below(blocks)));
            code.extend([0x61, 0, 0]);
        };
        let ops = if block == 0 { 12 } else { rng.below(12) };
        for _ in 0..ops {
            let offset = rng.pick(offsets);
            match rng.below(kinds) {
                0..=2 => push_label(&mut code, rng),
                3 | 4 => code.extend([0x60, rng.pick(&[0, 1, 2, 0x20, 0x40, 0xff])]),
                5 => code.extend([rng.pick(&[0x34, 0x36, 0x3d, 0x58, 0x59]), 0x80]),
                6 => code.push(0x80 + rng.below(6) as u8),
                7 | 8 => code.push(0x90 + rng.below(5) as u8),
                9 => code.extend([0x60, offset, 0x52]),
                10 | 11 => code.extend([0x60, offset, 0x51]),
                12 => code.push(rng.pick(&[
                    0x01, 0x02, 0x03, 0x04, 0x06, 0x0a, 0x0b, 0x10, 0x12, 0x14, 0x16, 0x17, 0x18,
                    0x1a, 0x1b, 0x1c, 0x1d,
                ])),
                13 => code.push(rng.pick(&[0x15, 0x19, 0x1e, 0x50, 0x35, 0x54])),
                14 => {
                    // CALLDATACOPY, CODECOPY, or MCOPY of a constant or unknown length, or MSTORE8.
                    let len = rng.pick(&[0u8, 1, 0x20, 0x21]);
                    let len_code = if rng.below(4) == 0 {
                        [0x36, 0x5b]
                    } else {
                        [0x60, len]
                    };
                    code.extend(len_code);
                    code.extend([0x60, rng.pick(&[0, 1, 0x20]), 0x60, offset]);
                    code.push(rng.pick(&[0x37, 0x39, 0x5e]));
                    code.extend([0x60, rng.next() as u8, 0x60, offset, 0x53]);
                }
                16..=18 => {
                    // A word, MSTORE at an address from the call data, and often a look at the word.
                    code.extend([0x60, rng.below(2) as u8, 0x60, offset, 0x52]);
                    code.extend([0x60, rng.below(2) as u8]);
                    code.extend([0x60, 4 + 0x20 * rng.below(3) as u8, 0x35, 0x52]);
                    if rng.below(2) == 0 {
                        code.extend([0x60, offset, 0x51]);
                    }
                }
                _ => {
                    // CALL that returns `out_len` bytes to `offset`.
                    code.extend([0x60, rng.pick(&[0, 4, 0x20]), 0x60, offset]);
                    code.extend([0x5f, 0x5f, 0x5f, 0x33, 0x5a, 0xf1]);
                }
            }
        }
        match rng.below(11) {
            // Compare a copy of a stack item with a bound or with another item.
            8..=10 => {
                code.push(0x80 + rng.below(4) as u8);
                match rng.below(4) {
                    0 => code.push(0x80 + rng.below(4) as u8),
                    _ => code.extend([0x60, rng.pick(&[0, 1, 2, 9, 0xff])]),
                }
                code.extend(std::iter::repeat_n(0x90, rng.below(2)));
                code.push(rng.pick(&[0x10, 0x11]));
                code.extend(std::iter::repeat_n(0x15, rng.below(3)));
                push_label(&mut code, rng);
                code.push(0x57);
            }
            0 | 1 => {
                push_label(&mut code, rng);
                code.push(0x56);
            }
            2..=4 => {
                push_label(&mut code, rng);
                code.push(0x57);
            }
            5 | 6 => code.push(0x56),
            _ => code.push(rng.pick(&[0x00, 0x57, 0x5b])),
        }
    }
    for (at, block) in labels {
        code[at..at + 2].copy_from_slice(&(starts[block] as u16).to_be_bytes());
    }
    code
}
