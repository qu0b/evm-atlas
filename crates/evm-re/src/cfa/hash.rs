//! A hash for the tables that every explored state looks up.
//!
//! The standard library's SipHash takes longer than the comparison of the keys. This one multiplies and
//! folds, as `foldhash` and `wyhash` do. Bytecode is hostile input, so every table has its own random
//! seed: without knowing it, nobody can write a contract whose keys collide.

use std::hash::{BuildHasher, Hasher, RandomState};

#[derive(Clone, Copy)]
pub(super) struct Seeded {
    start: u64,
    factor: u64,
}

impl Default for Seeded {
    fn default() -> Self {
        let random = RandomState::new();
        Self {
            start: random.hash_one(0u8),
            factor: random.hash_one(1u8) | 1,
        }
    }
}

impl BuildHasher for Seeded {
    type Hasher = Folded;

    fn build_hasher(&self) -> Folded {
        Folded {
            state: self.start,
            factor: self.factor,
        }
    }
}

pub(super) struct Folded {
    state: u64,
    factor: u64,
}

/// Both halves of the product, because the lower one alone never sees the upper bits.
fn fold(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    (product as u64) ^ (product >> 64) as u64
}

impl Hasher for Folded {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.write_u64(u64::from_le_bytes(*word));
        }
        for &byte in rest {
            self.write_u64(byte.into());
        }
    }

    fn write_u8(&mut self, n: u8) {
        self.write_u64(n.into());
    }

    fn write_u32(&mut self, n: u32) {
        self.write_u64(n.into());
    }

    fn write_u64(&mut self, n: u64) {
        self.state = fold(self.state ^ n, self.factor);
    }

    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }

    /// With one product, a few seeds in a thousand would crowd keys that differ in the last word.
    fn finish(&self) -> u64 {
        fold(self.state, self.factor.rotate_left(32) | 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The table takes a place from the low bits and compares the top seven first.
    #[test]
    fn keys_that_differ_in_few_bits_spread_over_low_and_high_bits() {
        let seeded = Seeded::default();
        // As in the keys of contexts: a block, an entry with its depth in the upper half, the last word.
        let groups: [fn(u64) -> [u64; 4]; 4] = [
            |n| [n << 1, 0, 7, 0],
            |n| [2, 0, n << 32, 0],
            |n| [2, 0, 0, n],
            |n| [2, 0, 0, n << 52],
        ];
        for (i, key) in groups.into_iter().enumerate() {
            let hashes = (0..4096).map(|n| seeded.hash_one(&key(n)[..]));
            let hashes: Vec<u64> = hashes.collect();
            for shift in [0, 64 - 14] {
                let places: HashSet<u64> = hashes.iter().map(|h| h >> shift & 0x3fff).collect();
                // 4,096 keys in 16,384 places at random fill about 3,620 of them.
                assert!(
                    places.len() > 3_300,
                    "{} in group {i} at {shift}",
                    places.len()
                );
            }
        }
    }

    #[test]
    fn every_table_has_its_own_seed_and_every_byte_counts() {
        let (a, b) = (Seeded::default(), Seeded::default());
        assert_eq!(a.hash_one(7u64), a.hash_one(7u64));
        assert_ne!(a.hash_one(7u64), b.hash_one(7u64));
        let word = [0u8; 35];
        let changed = (0..35).map(|at| {
            let mut word = word;
            word[at] = 1;
            a.hash_one(word)
        });
        let all: HashSet<u64> = changed.chain([a.hash_one(word)]).collect();
        assert_eq!(all.len(), 36);
    }
}
