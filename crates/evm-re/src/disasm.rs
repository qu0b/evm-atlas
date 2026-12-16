use crate::opcode::{OpcodeInfo, decode_opcode};
use serde::Serialize;
use std::fmt;

/// A single decoded EVM instruction with its byte offset and optional PUSH immediate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Instruction {
    pub pc: usize,
    pub opcode: OpcodeInfo,
    pub immediate: Vec<u8>,
}

impl Instruction {
    /// Total byte length of this instruction (`1 + immediate.len()`).
    pub fn byte_len(&self) -> usize {
        1 + self.immediate.len()
    }

    /// Interpret the immediate as a big-endian `u64` if it fits in 8 bytes (after stripping leading zeros).
    pub fn imm_as_u64(&self) -> Option<u64> {
        if self.opcode.byte == 0x5f {
            return Some(0);
        }
        if self.immediate.is_empty() {
            return None;
        }
        let first_nz = self
            .immediate
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(self.immediate.len());
        let sig = &self.immediate[first_nz..];
        if sig.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[8 - sig.len()..].copy_from_slice(sig);
        Some(u64::from_be_bytes(buf))
    }

    /// Interpret the immediate as a 4-byte function selector if pushed via PUSH1..PUSH4.
    pub fn imm_as_selector4(&self) -> Option<[u8; 4]> {
        if self.immediate.is_empty() || self.immediate.len() > 4 {
            return None;
        }
        let mut out = [0u8; 4];
        out[4 - self.immediate.len()..].copy_from_slice(&self.immediate);
        Some(out)
    }

    /// Interpret the immediate as a 32-byte word (left-padded with zeros).
    pub fn imm_as_word32(&self) -> Option<[u8; 32]> {
        if self.opcode.byte == 0x5f {
            return Some([0u8; 32]);
        }
        if self.immediate.is_empty() || self.immediate.len() > 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out[32 - self.immediate.len()..].copy_from_slice(&self.immediate);
        Some(out)
    }
}

impl fmt::Display for Instruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.immediate.is_empty() {
            write!(f, "0x{:04x}: {}", self.pc, self.opcode.name)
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
pub fn disassemble(code: &[u8]) -> Vec<Instruction> {
    let mut out = Vec::with_capacity(code.len() / 2);
    let mut pc = 0usize;
    while pc < code.len() {
        let byte = code[pc];
        let opcode = decode_opcode(byte);
        let imm_len = opcode.immediate_len as usize;
        let imm_start = pc + 1;
        let imm_end = (imm_start + imm_len).min(code.len());
        let mut immediate = code[imm_start..imm_end].to_vec();
        // Per EVM Yellow Paper, truncated PUSH at EOF is right-padded with zero bytes.
        if immediate.len() < imm_len {
            immediate.resize(imm_len, 0);
        }
        out.push(Instruction {
            pc,
            opcode,
            immediate,
        });
        pc = imm_start + imm_len;
    }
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
