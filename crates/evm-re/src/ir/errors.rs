//! Revert and Solidity custom-error selector recovery.

use super::expr::SymExpr;
use std::collections::{BTreeMap, BTreeSet};

/// Accumulates 4-byte revert/custom-error selectors observed feeding `REVERT`.
pub(crate) struct RevertSelectorTracker {
    selectors: BTreeSet<[u8; 4]>,
}

impl RevertSelectorTracker {
    pub(crate) fn new() -> Self {
        Self {
            selectors: BTreeSet::new(),
        }
    }

    pub(crate) fn record_revert(
        &mut self,
        mem: &BTreeMap<u64, SymExpr>,
        offset: &SymExpr,
        size: &SymExpr,
    ) {
        if let Some(size) = size.as_u64()
            && size < 4
        {
            return;
        }
        if let Some(offset) = offset.as_u64() {
            if let Some(word) = mem.get(&offset) {
                self.record_word(word);
            }
        } else if let Some(word) = mem.get(&0) {
            // Fall back to the ABI scratch window when the revert offset is symbolic.
            self.record_word(word);
        }
    }

    fn record_word(&mut self, word: &SymExpr) {
        if let Some(selector) = extract_error_selector(word)
            && selector != [0, 0, 0, 0]
        {
            self.selectors.insert(selector);
        }
    }

    pub(crate) fn finish(self) -> Vec<String> {
        self.selectors
            .into_iter()
            .map(|selector| format!("0x{}", hex::encode(selector)))
            .collect()
    }
}

/// Extract the leading 4-byte error selector from a memory word.
///
/// Handles:
/// - legacy Solidity `SHL(224, PUSH1..4 <selector>)` (left-aligned word)
/// - via-ir right-padded `PUSH32 <selector || 28 zero bytes>`
pub(crate) fn extract_error_selector(word: &SymExpr) -> Option<[u8; 4]> {
    match word {
        SymExpr::Const(h) => selector_from_right_padded_const(h),
        SymExpr::BinOp {
            op: "SHL",
            lhs,
            rhs,
        } if lhs.as_u64() == Some(224) => selector_from_shifted_value(rhs),
        _ => None,
    }
}

fn selector_from_shifted_value(value: &SymExpr) -> Option<[u8; 4]> {
    match value {
        SymExpr::ConstU64(v) if *v <= u32::MAX as u64 => Some((*v as u32).to_be_bytes()),
        _ => None,
    }
}

fn selector_from_right_padded_const(hex_word: &str) -> Option<[u8; 4]> {
    let digits = hex_word.strip_prefix("0x")?;
    if digits.len() != 64 {
        return None;
    }
    let bytes = hex::decode(digits).ok()?;
    if bytes.len() != 32 || bytes[4..].iter().any(|&b| b != 0) {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3]])
}
