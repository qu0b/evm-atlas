//! Tests of the selector that leave out what the comparisons before them have settled.
//!
//! A dispatcher searches in halves. Behind `selector < 0x2f9991e2` the two highest bits are zero, so LLVM's
//! optimizer leaves them out of the next test: `selector & 0x3fffffff == X`. Alone, that lets four selectors
//! through, but only one of them gets that far. What does get there decides, whatever compiler wrote the code.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;
use std::collections::BTreeSet;

#[path = "common/evm.rs"]
#[allow(dead_code)]
mod evm;
use evm::Rng;

/// Code with jumps to places that are not known yet.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    jumps: Vec<(usize, usize)>,
    labels: Vec<Option<usize>>,
}

impl Code {
    fn op(&mut self, hex: &str) {
        self.bytes
            .extend(hex::decode(hex.replace(' ', "")).expect("hex"));
    }

    fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn jump_if(&mut self, label: usize) {
        self.jumps.push((self.bytes.len() + 1, label));
        self.op("610000 57");
    }

    fn place(&mut self, label: usize) {
        self.labels[label] = Some(self.bytes.len());
        self.op("5b");
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, label) in &self.jumps {
            let target = u16::try_from(self.labels[*label].expect("placed")).expect("short code");
            self.bytes[*at..at + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.bytes
    }
}

/// The functions, and whether other calls are accepted.
fn report(code: &[u8]) -> (BTreeSet<u32>, bool) {
    let dispatch = analyze_bytecode(code).0.dispatch;
    let selectors = dispatch.functions.iter().map(|f| {
        let digits = f.selector.trim_start_matches("0x");
        u32::from_str_radix(digits, 16).expect("four bytes")
    });
    (selectors.collect(), dispatch.has_fallback_or_receive)
}

/// Stores something if `test` leaves a number other than zero, and reverts otherwise. Before that, a call has to
/// pass `bounds`, which leave a number that must be zero.
fn guarded(bounds: &[String], test: &str) -> Vec<u8> {
    let mut code = Code::default();
    let (refused, hit) = (code.label(), code.label());
    for bound in bounds {
        code.op(bound);
        code.jump_if(refused);
    }
    code.op(test);
    code.jump_if(hit);
    code.place(refused);
    code.op("5f 5f fd");
    code.place(hit);
    code.op("33 5f 55 00");
    code.finish()
}

/// `msg.sig` as a number.
const SIG: &str = "5f 35 60e0 1c";

/// Not zero if the selector is at least `start`.
fn from(start: u32) -> String {
    format!("63{:08x} {SIG} 11", start - 1)
}

/// Not zero if the selector is below `end`.
fn below(end: u32) -> String {
    format!("63{end:08x} {SIG} 10")
}

/// `selector & mask == wanted`
fn masked(mask: u32, wanted: u32) -> String {
    format!("63{wanted:08x} 63{mask:08x} {SIG} 16 14")
}

#[test]
fn bits_that_are_settled_do_not_have_to_be_tested() {
    let found = |x: u32| (BTreeSet::from([x]), false);
    let low = 0x023f_5097;
    for (name, bounds, test, expected) in [
        (
            "the highest bits are zero",
            vec![from(0x2f99_91e2)],
            masked(0x3fff_ffff, low),
            found(low),
        ),
        (
            "they are one",
            vec![below(0xc000_0000)],
            masked(0x3fff_ffff, low),
            found(low | 0xc000_0000),
        ),
        (
            "between two bounds, which are no powers of two",
            vec![below(0x3000_0000), from(0x6000_0000)],
            masked(0x3fff_ffff, low),
            found(low | 0x4000_0000),
        ),
        (
            "the bound is the selector itself",
            vec![from(low + 1), below(low)],
            masked(0xffff, low & 0xffff),
            found(low),
        ),
        (
            "with a key",
            vec![from(0x1000_0000)],
            format!(
                "63{:08x} 630fffffff 635a5a5a5a {SIG} 18 16 14",
                (low ^ 0x5a5a_5a5a) & 0x0fff_ffff
            ),
            found(low),
        ),
        (
            "twice as much, in 32 bits",
            vec![from(0x8000_0000)],
            format!("63{:08x} 63ffffffff 6002 {SIG} 02 16 14", low * 2),
            found(low),
        ),
    ] {
        assert_eq!(report(&guarded(&bounds, &test)), expected, "{name}");
    }
}

#[test]
fn a_test_that_several_selectors_pass_names_none_of_them() {
    let low = 0x023f_5097;
    let second = 0x4000_0000 + low;
    let head = |constant: String, op: &str| format!("7f{constant} 5f 35 {op}");
    for (name, bounds) in [
        ("no bound", vec![]),
        ("one bit is open", vec![from(second + 1)]),
        ("a lower bound only", vec![below(0x1000_0000)]),
        // The arguments decide whether the second one gets through.
        (
            "less than the second one with an argument",
            vec![format!(
                "{} 15",
                head(format!("{second:08x}{:056x}", 5), "10")
            )],
        ),
        (
            "not greater than the second one without arguments",
            vec![head(format!("{second:08x}{:056x}", 0), "11")],
        ),
        // With a sign, the upper half of the words comes first.
        (
            "less than the second one, as a word with a sign",
            vec![format!(
                "{} 15",
                head(format!("{second:08x}{:056x}", 0), "12")
            )],
        ),
    ] {
        let code = guarded(&bounds, &masked(0x3fff_ffff, low));
        assert_eq!(report(&code), (BTreeSet::new(), true), "{name}");
    }
}

#[test]
fn a_test_that_no_selector_in_the_range_passes_is_no_function() {
    let low = 0x023f_5097;
    for (name, bounds) in [
        ("just below", vec![from(low)]),
        ("just above", vec![below(low + 1), from(0x4000_0000 + low)]),
    ] {
        let code = guarded(&bounds, &masked(0x3fff_ffff, low));
        assert_eq!(report(&code), (BTreeSet::new(), false), "{name}");
    }
}

/// One dispatcher that searches in halves, and the selectors that get to a function.
struct Dispatcher<'a> {
    code: Code,
    rng: &'a mut Rng,
    accepted: BTreeSet<u32>,
    /// More than one selector passes one of the tests.
    is_open: bool,
    /// Tests that leave bits out.
    left_out: usize,
}

impl Dispatcher<'_> {
    /// Emits the search for one of `selectors` among those from `start` to `end`.
    fn search(&mut self, selectors: &[u32], start: u32, end: u32) {
        if selectors.len() > 1 && (selectors.len() > 4 || self.rng.below(2) == 0) {
            let middle = 1 + self.rng.below(selectors.len() - 1);
            let gap = selectors[middle] - selectors[middle - 1];
            let pivot = selectors[middle] - self.rng.below(gap as usize) as u32;
            let upper = self.code.label();
            // The selector with or without a sign, which it never has, or the whole word with the arguments.
            let ones = "ff".repeat(28);
            let test = match self.rng.below(6) {
                0 => format!("80 63{:08x} 90 11", pivot - 1),
                1 => format!("63{pivot:08x} 81 10 15"),
                2 => format!("63{:08x} 81 13", pivot - 1),
                3 => format!("63{pivot:08x} 81 12 15"),
                4 => format!("63{pivot:08x} 60e0 1b 5f 35 10 15"),
                _ => format!("7f{:08x}{ones} 5f 35 11", pivot - 1),
            };
            self.code.op(&test);
            self.code.jump_if(upper);
            self.search(&selectors[..middle], start, pivot - 1);
            self.code.place(upper);
            self.search(&selectors[middle..], pivot, end);
            return;
        }
        let mut hits = Vec::new();
        for &selector in selectors {
            // How many of the lowest bits have to be tested, so that only one of these numbers passes.
            let passes = |bits: usize| {
                let (step, start) = (1u64 << bits, u64::from(start));
                let first = u64::from(selector) % step;
                let first = first + start.saturating_sub(first).div_ceil(step) * step;
                (first..=end.into()).step_by(1 << bits).map(|s| s as u32)
            };
            let needed = (1..32).find(|bits| passes(*bits).nth(1).is_none());
            let bits = match self.rng.below(12) {
                0 => needed.unwrap_or(32) - 1,
                1 => 32,
                _ => needed.unwrap_or(32),
            };
            let mask = u32::MAX.checked_shr(32 - bits as u32).unwrap_or(0);
            // The lowest bits of a sum, or of a product with an odd number, depend on the same bits.
            let key = self.rng.next() as u32 | 1;
            let (computed, value) = match self.rng.below(8) {
                0 => (format!("63{key:08x} 81 18"), selector ^ key),
                1 => (format!("63{key:08x} 81 01"), selector.wrapping_add(key)),
                2 => (format!("63{key:08x} 81 02"), selector.wrapping_mul(key)),
                _ => ("80".into(), selector),
            };
            let wanted = value & mask;
            self.code.op(&if self.rng.below(2) == 0 {
                format!("{computed} 63{mask:08x} 16 63{wanted:08x} 14")
            } else {
                format!("{computed} 63{mask:08x} 16 63{wanted:08x} 90 03 15")
            });
            hits.push(self.code.label());
            self.code.jump_if(hits[hits.len() - 1]);
            self.is_open |= passes(bits).nth(1).is_some();
            self.left_out += usize::from(bits < 32);
            self.accepted.extend(passes(bits).take(1000));
        }
        self.code.op("5f 5f fd");
        for hit in hits {
            self.code.place(hit);
            self.code.op("33 5f 55 00");
        }
    }
}

#[test]
fn random_searches_that_leave_bits_out() {
    let (mut open, mut left_out) = (0, 0);
    for seed in 0..400 {
        let mut rng = Rng::new(seed);
        let count = 1 + rng.below(12);
        let selectors: BTreeSet<u32> = (0..count).map(|_| (rng.next() as u32).max(1)).collect();
        let selectors: Vec<u32> = selectors.into_iter().collect();
        let mut dispatcher = Dispatcher {
            code: Code::default(),
            rng: &mut rng,
            accepted: BTreeSet::new(),
            is_open: false,
            left_out: 0,
        };
        dispatcher.code.op(SIG);
        dispatcher.search(&selectors, 0, u32::MAX);
        let (accepted, is_open) = (dispatcher.accepted, dispatcher.is_open);
        let tests = dispatcher.left_out;
        let code = dispatcher.code.finish();
        let (functions, others) = report(&code);
        let listing = hex::encode(&code);
        assert!(functions.is_subset(&accepted), "seed {seed}: {listing}");
        // Whatever gets through is a function, or the report says that there is more.
        assert!(others || functions == accepted, "seed {seed}: {listing}");
        if is_open {
            open += 1;
        } else {
            left_out += tests;
            assert_eq!(
                (functions, others),
                (accepted, false),
                "seed {seed}: {listing}"
            );
        }
    }
    assert!(open > 50 && left_out > 500, "{open} {left_out}");
}

/// One contract, compiled by solx 0.1.8 with both pipelines at every level. One of its builds with `-Oz` tests
/// `selector & 0x7fffffff`.
#[test]
fn all_functions_are_found_in_every_build_of_solx() {
    use Mutability::{Nonpayable, Payable, Pure, View};
    let expected: BTreeSet<(String, String)> = [
        ("first()", View),
        ("second(uint256)", Nonpayable),
        ("third(address)", View),
        ("fourth(address,uint256)", Nonpayable),
        ("fifth()", Payable),
        ("sixth(uint256)", Pure),
        ("seventh(uint256,uint256)", Nonpayable),
        ("eighth(bytes32)", Pure),
        ("ninth(bool)", Nonpayable),
        ("tenth()", View),
        ("eleventh(int256)", Pure),
        ("twelfth(address)", Nonpayable),
    ]
    .map(|(signature, mutability)| {
        let selector = evm_re::keccak256_hex(signature.as_bytes())[..10].to_string();
        (selector, format!("{mutability:?}"))
    })
    .into();
    let builds = include_str!("fixtures/settled_bits/matrix.txt").lines();
    let builds: Vec<_> = builds.filter(|line| !line.starts_with('#')).collect();
    assert_eq!(builds.len(), 10);
    for build in builds {
        let (options, code) = build.rsplit_once(' ').expect("options and code");
        let dispatch = analyze_bytecode(&hex::decode(code).expect("hex"))
            .0
            .dispatch;
        let found = dispatch.functions.iter();
        let found = found.map(|f| (f.selector.clone(), format!("{:?}", f.mutability)));
        assert_eq!(found.collect::<BTreeSet<_>>(), expected, "{options}");
        // The fallback in the source always fails.
        assert!(!dispatch.has_fallback_or_receive, "{options}");
    }
}
