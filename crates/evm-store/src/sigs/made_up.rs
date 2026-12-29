//! Names for functions whose real name nobody knows.
//!
//! The code of a contract has 4 bytes of the hash of each signature and nothing else of the name. A
//! source with another name has other bytes there, so it can never have the same code, unless its name
//! was made up to have the same 4 bytes. About one name in 2^32 does.

use super::{MAX_SIGNATURE_LEN, is_canonical_signature};
use std::ops::Range;
use tiny_keccak::{Hasher, Keccak};

/// Characters that are added to a name. 36^7 is 18 times 2^32, so one search in 80 million finds none.
const ADDED: usize = 7;
const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Everything that is tried for one signature, in this order: `setFee_0000000(uint256)`,
/// `setFee_0000001(uint256)`, up to `setFee_zzzzzzz(uint256)`.
pub struct MadeUpNames {
    name: String,
    types: String,
    /// Has taken in `name`.
    hasher: Keccak,
}

impl MadeUpNames {
    pub const COUNT: u64 = 36u64.pow(ADDED as u32);

    /// `None` if `signature` is not canonical, or too long with a longer name.
    pub fn like(signature: &str) -> Option<Self> {
        let fits = signature.len() + 1 + ADDED <= MAX_SIGNATURE_LEN;
        if !fits || !is_canonical_signature(signature) {
            return None;
        }
        let (name, types) = signature.split_at(signature.find('(')?);
        let name = format!("{name}_");
        let mut hasher = Keccak::v256();
        hasher.update(name.as_bytes());
        Some(Self {
            name,
            types: types.to_string(),
            hasher,
        })
    }

    /// The number of the first one in `range` with this selector.
    pub fn find(&self, selector: [u8; 4], range: Range<u64>) -> Option<u64> {
        (range.start..range.end.min(Self::COUNT)).find(|&n| {
            let mut hasher = self.hasher.clone();
            hasher.update(&added(n));
            hasher.update(self.types.as_bytes());
            let mut hash = [0; 32];
            hasher.finalize(&mut hash);
            hash[..4] == selector
        })
    }

    pub fn signature(&self, n: u64) -> String {
        let added: String = added(n).map(char::from).iter().collect();
        format!("{}{added}{}", self.name, self.types)
    }
}

/// `n` with the digits 0 to z.
fn added(mut n: u64) -> [u8; ADDED] {
    let mut text = [0; ADDED];
    for digit in text.iter_mut().rev() {
        *digit = DIGITS[(n % 36) as usize];
        n /= 36;
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selector(signature: &str) -> [u8; 4] {
        let hash = evm_re::keccak256_hex(signature.as_bytes());
        u32::from_str_radix(&hash[2..10], 16).unwrap().to_be_bytes()
    }

    /// Keccak takes in 136 bytes at a time, so with each of these lengths the end of a piece is somewhere
    /// else in the text.
    #[test]
    fn the_name_that_is_found_has_the_selector_whatever_its_length() {
        for len in 1..=290 {
            let name = "a".repeat(len);
            let names = MadeUpNames::like(&format!("{name}(uint256,(bool,bytes)[])")).unwrap();
            let n = MadeUpNames::COUNT / 291 * len as u64;
            let signature = names.signature(n);
            let added = &signature[len + 1..len + 8];
            assert_eq!(u64::from_str_radix(added, 36), Ok(n));
            assert_eq!(signature, format!("{name}_{added}(uint256,(bool,bytes)[])"));
            assert!(is_canonical_signature(&signature));
            let wanted = selector(&signature);
            assert_eq!(names.find(wanted, n - 20..n + 20), Some(n), "{len}");
            for byte in 0..4 {
                let mut other = wanted;
                other[byte] ^= 1;
                assert_eq!(names.find(other, n..n + 1), None, "{len}");
            }
        }
    }

    #[test]
    fn only_the_given_range_is_searched_and_nothing_behind_the_last_name() {
        let names = MadeUpNames::like("f()").unwrap();
        let wanted = selector("f_00000zz()");
        let n = 36 * 36 - 1;
        assert_eq!(names.find(wanted, 0..n + 1), Some(n));
        assert_eq!(names.find(wanted, n..n + 1), Some(n));
        assert_eq!(names.find(wanted, 0..n), None);
        assert_eq!(names.find(wanted, n + 1..n + 50), None);

        // The number behind the last name has the digits of the first one again.
        let (last, first) = (selector("f_zzzzzzz()"), selector("f_0000000()"));
        let end = MadeUpNames::COUNT - 1..MadeUpNames::COUNT + 5;
        assert_eq!(names.find(last, end.clone()), Some(MadeUpNames::COUNT - 1));
        assert_eq!(names.find(first, end), None);
        assert_eq!(names.find(first, u64::MAX - 5..u64::MAX), None);
    }

    #[test]
    fn a_text_that_no_compiler_hashes_gets_no_names() {
        for text in [
            "",
            "f",
            "f(",
            "(uint256)",
            "2f()",
            "f(uint)",
            "f(uint256 a)",
            "f(a, b)",
            "f()\n",
            "é()",
        ] {
            assert!(MadeUpNames::like(text).is_none(), "{text:?}");
        }
        let longest = |len: usize| format!("{}()", "f".repeat(len - 2));
        assert!(MadeUpNames::like(&longest(MAX_SIGNATURE_LEN - 8)).is_some());
        assert!(is_canonical_signature(&longest(MAX_SIGNATURE_LEN - 7)));
        assert!(MadeUpNames::like(&longest(MAX_SIGNATURE_LEN - 7)).is_none());
    }
}
