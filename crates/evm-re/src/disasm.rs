use crate::opcode::{OpcodeInfo, decode_first, exchanged};
use serde::{Serialize, Serializer};
use std::fmt;
use std::ops::Deref;

/// Operand of an instruction, stored inline. For `PUSH1`..`PUSH32`, `word` is what the instruction pushes.
///
/// Dereferences to the operand bytes as declared in the code (`len` of them), so leading zeros
/// written by the compiler stay visible. Only `PUSH1`..`PUSH32`, `DUPN`, `SWAPN`, and `EXCHANGE` have one.
///
/// Not `Copy`, so that callers can borrow it like the `Vec<u8>` it replaced without a Clippy warning.
#[derive(Clone, Eq)]
pub struct Immediate {
    /// Big-endian value. The operand is its last `len` bytes; the ones before are zero.
    word: [u8; 32],
    len: u8,
}

impl Immediate {
    /// Operand of `opcode`, read from the start of `rest`.
    /// Per EVM Yellow Paper and EIP-8024, an operand truncated by the end of the code reads zero bytes there.
    fn read(opcode: &OpcodeInfo, rest: &[u8]) -> Self {
        let len = usize::from(opcode.immediate_len);
        let present = &rest[..len.min(rest.len())];
        let mut word = [0u8; 32];
        word[32 - len..][..present.len()].copy_from_slice(present);
        Self {
            word,
            len: opcode.immediate_len,
        }
    }
}

impl Deref for Immediate {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.word[32 - usize::from(self.len)..]
    }
}

impl AsRef<[u8]> for Immediate {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl<T: AsRef<[u8]> + ?Sized> PartialEq<T> for Immediate {
    fn eq(&self, other: &T) -> bool {
        **self == *other.as_ref()
    }
}

impl fmt::Debug for Immediate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(f)
    }
}

impl Serialize for Immediate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (**self).serialize(serializer)
    }
}

/// A single decoded EVM instruction with its byte offset and optional immediate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instruction {
    pub pc: usize,
    pub opcode: OpcodeInfo,
    pub immediate: Immediate,
}

impl Instruction {
    /// Total byte length of this instruction (`1 + immediate.len()`).
    pub fn byte_len(&self) -> usize {
        1 + self.immediate.len()
    }

    /// Interpret the immediate as a big-endian `u64` if it fits in 8 bytes (after stripping leading zeros).
    pub fn imm_as_u64(&self) -> Option<u64> {
        let word = self.imm_as_word32()?;
        let (high, low) = word.split_last_chunk::<8>()?;
        (*high == [0; 24]).then(|| u64::from_be_bytes(*low))
    }

    /// Interpret the immediate as a 4-byte function selector if pushed via PUSH1..PUSH4.
    pub fn imm_as_selector4(&self) -> Option<[u8; 4]> {
        (self.opcode.is_push() && matches!(self.immediate.len, 1..=4))
            .then(|| self.immediate.word.last_chunk().copied())
            .flatten()
    }

    /// Interpret the immediate as a 32-byte word (left-padded with zeros).
    pub fn imm_as_word32(&self) -> Option<[u8; 32]> {
        self.opcode.is_push().then_some(self.immediate.word)
    }

    /// The depths of the two stack values that `SWAP1`..`SWAP16`, `SWAPN`, or `EXCHANGE` swaps, the smaller one
    /// first. The top of the stack has depth 0.
    pub fn swapped_depths(&self) -> Option<(usize, usize)> {
        let (upper, lower) = match (self.opcode.byte, &self.immediate[..]) {
            (0xe8, &[operand]) => exchanged(operand),
            _ => (0, self.opcode.swap_depth()?),
        };
        Some((upper.into(), lower.into()))
    }
}

impl fmt::Display for Instruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.immediate.is_empty() {
            write!(f, "0x{:04x}: {}", self.pc, self.opcode.name)
        } else if !self.opcode.is_push() {
            // What the operand means, in the notation of EIP-8024.
            write!(f, "0x{:04x}: {}", self.pc, self.opcode.name)?;
            match (self.opcode.dup_depth(), self.swapped_depths()) {
                (Some(depth), _) => write!(f, " {depth}"),
                (_, Some((0, depth))) => write!(f, " {depth}"),
                (_, Some((upper, lower))) => write!(f, " {upper} {lower}"),
                _ => Ok(()),
            }
        } else {
            write!(
                f,
                "0x{:04x}: {} 0x{}",
                self.pc,
                self.opcode.name,
                hex::encode(&self.immediate)
            )
        }
    }
}

/// Linear-sweep disassembler over executable EVM bytecode (pass metadata-stripped bytes).
///
/// The returned vector is the only allocation, whatever the code contains.
pub fn disassemble(code: &[u8]) -> Vec<Instruction> {
    let starts = || {
        let mut next = 0usize;
        std::iter::from_fn(move || {
            let pc = next;
            let opcode = decode_first(code.get(pc..)?)?;
            next += 1 + usize::from(opcode.immediate_len);
            Some((pc, opcode))
        })
    };
    let mut out = Vec::with_capacity(starts().count());
    out.extend(starts().map(|(pc, opcode)| Instruction {
        pc,
        opcode,
        immediate: Immediate::read(&opcode, &code[pc + 1..]),
    }));
    out
}

/// Look up the instruction starting exactly at `pc` using binary search over `insns`.
pub fn instruction_at_pc(insns: &[Instruction], pc: usize) -> Option<&Instruction> {
    let idx = insns.partition_point(|insn| insn.pc < pc);
    insns.get(idx).filter(|insn| insn.pc == pc)
}

/// Deterministic human-readable disassembly listing, one instruction per line.
pub fn format_listing(insns: &[Instruction]) -> String {
    insns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_push_and_jumpdest() {
        // PUSH1 0x80, PUSH1 0x40, MSTORE, JUMPDEST, STOP
        let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x5b, 0x00];
        let insns = disassemble(&code);
        assert_eq!(insns.len(), 5);
        assert_eq!(insns[0].opcode.name, "PUSH1");
        assert_eq!(insns[0].imm_as_u64(), Some(0x80));
        assert_eq!(insns[3].pc, 5);
        assert_eq!(insns[3].opcode.name, "JUMPDEST");
    }
}
