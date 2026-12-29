use crate::util::{normalize_selector, print, print_err};
use anyhow::{Context, Result};
use evm_store::sigs::MadeUpNames;
use rayon::prelude::*;
use std::ops::Range;
use std::time::Instant;

#[derive(clap::Args)]
pub struct Args {
    /// The selector that the contract has, such as 0x9a97880c
    pub selector: String,
    /// A name of your choice, and the types of the parameters as in an ABI: `setFee(uint256,address)`.
    /// The result is this name with 7 more characters, or the name as it is if it has the selector
    pub signature: String,
}

/// So many names are tried at a time, by all threads together. Takes about a second.
const BLOCK: u64 = 1 << 24;
/// So many names are tried by one thread at a time.
const PIECE: u64 = 1 << 12;

pub fn run(args: Args) -> Result<()> {
    let selector = normalize_selector(&args.selector)?;
    let names = MadeUpNames::like(&args.signature).with_context(|| {
        format!(
            "{:?} is not a signature as a compiler hashes it, such as `setFee(uint256,address)`: \
             no spaces, no names of parameters, and `uint256` instead of `uint`",
            args.signature
        )
    })?;
    if evm_re::keccak256_hex(args.signature.as_bytes()).starts_with(&selector) {
        return print(&format!("{}\n", args.signature));
    }
    let wanted = u32::from_str_radix(&selector[2..], 16)?.to_be_bytes();
    let started = Instant::now();
    let found = first_match(
        MadeUpNames::COUNT,
        |range| names.find(wanted, range),
        |tried| {
            // Once is enough, and a short search says nothing.
            if tried == BLOCK {
                let rate = tried as f64 / started.elapsed().as_secs_f64();
                let minutes = 2f64.powi(32) / rate / 60.0;
                print_err(format_args!(
                    "{:.0} million names a second, one in 2^32 has the selector: \
                     about {minutes:.0} minutes, three times as long with bad luck",
                    rate / 1e6
                ));
            }
        },
    );
    let n = found.context("no name has this selector; try another one")?;
    print(&format!("{}\n", names.signature(n)))
}

/// The first number below `count` that `find` finds in the range it gets. It does not depend on the
/// number of threads, so everybody gets the same name. `not_yet` gets how many were tried in vain.
fn first_match(
    count: u64,
    find: impl Fn(Range<u64>) -> Option<u64> + Sync,
    mut not_yet: impl FnMut(u64),
) -> Option<u64> {
    (0..count).step_by(BLOCK as usize).find_map(|block| {
        let pieces = (0..BLOCK / PIECE).into_par_iter();
        let found = pieces.find_map_first(|piece| {
            let start = block + piece * PIECE;
            find(start..start + PIECE)
        });
        if found.is_none() {
            not_yet(block + BLOCK);
        }
        found
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_first_match_wins_although_a_later_one_is_found_earlier() {
        for first in [
            0,
            PIECE - 1,
            PIECE,
            5 * PIECE + 7,
            BLOCK - 1,
            BLOCK,
            2 * BLOCK + 9,
        ] {
            let matches = [first, first + 1, first + PIECE, first + 90 * PIECE];
            let mut tried = Vec::new();
            let found = first_match(
                3 * BLOCK,
                |range| {
                    if range.contains(&first) {
                        std::thread::sleep(Duration::from_millis(30));
                    }
                    matches.into_iter().find(|n| range.contains(n))
                },
                |n| tried.push(n),
            );
            assert_eq!(found, Some(first));
            let in_vain: Vec<u64> = (1..=first / BLOCK).map(|n| n * BLOCK).collect();
            assert_eq!(tried, in_vain);
        }
        assert_eq!(first_match(2 * BLOCK, |_| None, |_| ()), None);
    }
}
