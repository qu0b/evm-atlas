//! Which contracts are the same program, so that one source proves all of them.

use crate::segment::{Codehash, parse_codehash};
use crate::verify::has_immutables;
use evm_re::metadata::ContractMetadata;
use evm_re::opcode::decode_first;

const PUSH20: u8 = 0x73;
/// solc writes an immutable as the operand of this instruction, and zeros until its value is known.
const PUSH32: u8 = 0x7f;
const ADDRESS_LEN: usize = 20;
/// What follows the `PUSH20` of its own address at the start of a library: `ADDRESS EQ`.
const IS_CALLED_DIRECTLY: [u8; 2] = [0x30, 0x14];
/// Only one hash in four billion ends with this many zeros.
const ZEROS_BEHIND_A_CONSTANT: usize = 4;

/// [`code_digest`] of a code whose compiler only its metadata names.
pub(crate) fn program_digest(runtime: &[u8]) -> Option<Codehash> {
    let metadata = evm_re::split_executable(runtime).1;
    let has_immutables = metadata.is_none_or(|metadata| can_have_immutables(&metadata));
    code_digest(runtime, has_immutables)
}

/// The digest of a code without what its source does not decide: the metadata at the end, the own address of a
/// library, and, if `has_immutables`, the operands that can be immutables. None if there is no code to run.
///
/// Two contracts with the same digest most likely have the same source, but only a compilation tells for sure:
/// a hash in the source looks like an immutable.
pub(crate) fn code_digest(runtime: &[u8], has_immutables: bool) -> Option<Codehash> {
    let mut code = evm_re::split_executable(runtime).0.to_vec();
    if code.first() == Some(&PUSH20)
        && code
            .get(1 + ADDRESS_LEN..)
            .is_some_and(|c| c.starts_with(&IS_CALLED_DIRECTLY))
    {
        code[1..=ADDRESS_LEN].fill(0);
    }
    let mut at = 0;
    while has_immutables && let Some(opcode) = code.get(at..).and_then(decode_first) {
        // The last operand can be cut off.
        let end = code.len().min(at + 1 + usize::from(opcode.immediate_len));
        let operand = &mut code[at + 1..end];
        if opcode.byte == PUSH32 && !is_constant(operand) {
            operand.fill(0);
        }
        at = end;
    }
    let digest = (!code.is_empty()).then(|| evm_re::keccak256_hex(&code))?;
    parse_codehash(&digest).ok()
}

/// Whether the operand of a `PUSH32` is a constant of the source and no immutable. solc writes a constant with
/// as few bytes as it needs, so one that takes all 32 starts at the left end: a text, or a selector or another
/// `bytesN` with zeros behind it. A hash does as well, but immutables often are hashes. An immutable that is a
/// `bytes4` or a text would be taken for a constant, and few are.
fn is_constant(operand: &[u8]) -> bool {
    let zeros = operand.iter().rev().take_while(|&&byte| byte == 0).count();
    let value = &operand[..operand.len() - zeros];
    let is_text = std::str::from_utf8(value)
        .is_ok_and(|text| !text.contains(|c: char| c.is_control() && !c.is_whitespace()));
    let starts_at_the_left = value.first().is_some_and(|&byte| byte != 0);
    starts_at_the_left && (is_text || zeros >= ZEROS_BEHIND_A_CONSTANT)
}

/// Whether the operand of a `PUSH32` can be an immutable in code with this metadata. solc names its release
/// since 0.5.9, so without one it is too old. Other compilers of Solidity write immutables like solc.
fn can_have_immutables(metadata: &ContractMetadata) -> bool {
    match metadata.compiler.as_deref() {
        Some(name @ ("solc" | "vyper")) => {
            has_immutables(Some(name), metadata.compiler_version.as_deref())
        }
        _ => true,
    }
}

#[cfg(test)]
#[path = "program_tests.rs"]
mod tests;
