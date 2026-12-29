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

/// The digest of a code without what its source does not decide: the metadata at the end, the operands that can
/// be immutables, and the own address of a library. None if there is no code to run.
///
/// Two contracts with the same digest most likely have the same source, but only a compilation tells for sure:
/// a constant of 32 bytes looks like an immutable, unless it is a text.
pub(crate) fn program_digest(runtime: &[u8]) -> Option<Codehash> {
    let (code, metadata) = evm_re::split_executable(runtime);
    let has_immutables = metadata.is_none_or(|metadata| can_have_immutables(&metadata));
    let mut code = code.to_vec();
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
        if opcode.byte == PUSH32 && !is_text(operand) {
            operand.fill(0);
        }
        at = end;
    }
    let digest = (!code.is_empty()).then(|| evm_re::keccak256_hex(&code))?;
    parse_codehash(&digest).ok()
}

/// Whether an operand is a text with zeros behind it, as solc pushes a string of the source. An address and
/// most numbers start with zeros. An immutable `bytes32` can be a text, but few are.
fn is_text(operand: &[u8]) -> bool {
    let len = operand
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |last| last + 1);
    let text = std::str::from_utf8(&operand[..len]);
    text.is_ok_and(|text| !text.is_empty() && !text.contains(char::is_control))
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
