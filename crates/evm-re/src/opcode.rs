use serde::Serialize;
use std::fmt;

/// EVM hard-fork classification for opcode introduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum EvmFork {
    Frontier,
    Homestead,
    Byzantium,
    Constantinople,
    Istanbul,
    London,
    Shanghai,
    Cancun,
    Osaka,
    Amsterdam,
}

/// What is known about an opcode, or, from [`decode_first`], about one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct OpcodeInfo {
    pub byte: u8,
    pub name: &'static str,
    /// Number of immediate bytes following the opcode (1..=32 for PUSH1..PUSH32, 1 for DUPN, SWAPN, and
    /// EXCHANGE, 0 otherwise).
    pub immediate_len: u8,
    /// Number of stack items popped.
    pub inputs: u8,
    /// Number of stack items pushed.
    pub outputs: u8,
    /// True if this opcode ends a basic block.
    pub is_terminator: bool,
    /// True if this opcode modifies blockchain state or emits logs / external calls.
    pub is_state_modifying: bool,
    /// True if this opcode reads chain/storage state (makes a function at least `view`, not `pure`).
    pub is_state_reading: bool,
}

impl OpcodeInfo {
    pub const fn is_push(&self) -> bool {
        self.byte == 0x5f || (self.byte >= 0x60 && self.byte <= 0x7f)
    }

    pub const fn is_dup(&self) -> bool {
        self.dup_depth().is_some()
    }

    pub const fn is_swap(&self) -> bool {
        self.swap_depth().is_some()
    }

    pub const fn is_log(&self) -> bool {
        self.byte >= 0xa0 && self.byte <= 0xa4
    }

    /// Hard fork that introduced this opcode, or `None` for unknown bytes.
    pub const fn introduced_in(&self) -> Option<EvmFork> {
        match self.byte {
            0xf4 => Some(EvmFork::Homestead),
            0x3d | 0x3e | 0xfa | 0xfd => Some(EvmFork::Byzantium),
            0x1b | 0x1c | 0x1d | 0x3f | 0xf5 => Some(EvmFork::Constantinople),
            0x46 | 0x47 => Some(EvmFork::Istanbul),
            0x48 => Some(EvmFork::London),
            0x5f => Some(EvmFork::Shanghai),
            0x49 | 0x4a | 0x5c | 0x5d | 0x5e => Some(EvmFork::Cancun),
            0x1e => Some(EvmFork::Osaka),
            0x4b | 0xe6..=0xe8 => Some(EvmFork::Amsterdam),
            byte => {
                if is_valid_byte(byte) {
                    Some(EvmFork::Frontier)
                } else {
                    None
                }
            }
        }
    }

    /// Net stack change: `outputs - inputs`.
    pub const fn stack_delta(&self) -> i8 {
        // DUPN pushes one of up to 235 values back, so the counts themselves may not fit.
        self.outputs.wrapping_sub(self.inputs) as i8
    }

    /// True for bytes that do not map to a defined EVM opcode.
    pub const fn is_unknown(&self) -> bool {
        !is_valid_byte(self.byte)
    }

    /// True for opcodes that terminate execution.
    pub const fn is_halting(&self) -> bool {
        matches!(self.byte, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) || self.has_invalid_operand()
    }

    /// True for a DUPN, SWAPN, or EXCHANGE whose operand is not allowed. Execution fails there, and the
    /// byte behind it is an instruction of its own.
    pub const fn has_invalid_operand(&self) -> bool {
        matches!(self.byte, 0xe6..=0xe8) && self.immediate_len == 0
    }

    pub const fn is_jump(&self) -> bool {
        matches!(self.byte, 0x56 | 0x57)
    }

    pub const fn is_call(&self) -> bool {
        matches!(self.byte, 0xf1 | 0xf2 | 0xf4 | 0xfa)
    }

    pub const fn is_create(&self) -> bool {
        matches!(self.byte, 0xf0 | 0xf5)
    }

    pub const fn is_storage_access(&self) -> bool {
        matches!(self.byte, 0x54 | 0x55)
    }

    pub const fn is_transient_storage(&self) -> bool {
        matches!(self.byte, 0x5c | 0x5d)
    }

    /// Immediate length for `PUSH0` (0) and `PUSH1..PUSH32` (1..=32).
    pub const fn push_len(&self) -> Option<u8> {
        match self.byte {
            0x5f => Some(0),
            0x60..=0x7f => Some(self.byte - 0x5f),
            _ => None,
        }
    }

    /// Depth for `DUP1..DUP16` (1..=16) and `DUPN` (17..=235).
    pub const fn dup_depth(&self) -> Option<u8> {
        match self.byte {
            0x80..=0x8f => Some(self.byte - 0x7f),
            0xe6 if !self.has_invalid_operand() => Some(self.inputs),
            _ => None,
        }
    }

    /// Depth for `SWAP1..SWAP16` (1..=16) and `SWAPN` (17..=235).
    pub const fn swap_depth(&self) -> Option<u8> {
        match self.byte {
            0x90..=0x9f => Some(self.byte - 0x8f),
            0xe7 if !self.has_invalid_operand() => Some(self.inputs - 1),
            _ => None,
        }
    }

    /// Topic count for `LOG0..LOG4` (0..=4).
    pub const fn log_topics(&self) -> Option<u8> {
        match self.byte {
            0xa0..=0xa4 => Some(self.byte - 0xa0),
            _ => None,
        }
    }
}

impl fmt::Display for OpcodeInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

const fn is_valid_byte(byte: u8) -> bool {
    matches!(
        byte,
        0x00..=0x0b
            | 0x10..=0x1e
            | 0x20
            | 0x30..=0x3f
            | 0x40..=0x4b
            | 0x50..=0x5f
            | 0x60..=0x7f
            | 0x80..=0x8f
            | 0x90..=0x9f
            | 0xa0..=0xa4
            | 0xe6..=0xe8
            | 0xf0..=0xf5
            | 0xfa
            | 0xfd..=0xff
    )
}

#[allow(clippy::too_many_arguments)] // const opcode-table row constructor
const fn op(
    byte: u8,
    name: &'static str,
    immediate_len: u8,
    inputs: u8,
    outputs: u8,
    is_terminator: bool,
    is_state_modifying: bool,
    is_state_reading: bool,
) -> OpcodeInfo {
    OpcodeInfo {
        byte,
        name,
        immediate_len,
        inputs,
        outputs,
        is_terminator,
        is_state_modifying,
        is_state_reading,
    }
}

const fn unk(byte: u8) -> OpcodeInfo {
    op(byte, "UNKNOWN", 0, 0, 0, true, false, false)
}

/// Complete 256-entry opcode lookup table (Frontier through Amsterdam).
///
/// The rows of DUPN, SWAPN, and EXCHANGE are those of the smallest operand. [`decode_first`] reads the real one.
pub const OPCODE_TABLE: [OpcodeInfo; 256] = [
    op(0x00, "STOP", 0, 0, 0, true, false, false),  // 0x00
    op(0x01, "ADD", 0, 2, 1, false, false, false),  // 0x01
    op(0x02, "MUL", 0, 2, 1, false, false, false),  // 0x02
    op(0x03, "SUB", 0, 2, 1, false, false, false),  // 0x03
    op(0x04, "DIV", 0, 2, 1, false, false, false),  // 0x04
    op(0x05, "SDIV", 0, 2, 1, false, false, false), // 0x05
    op(0x06, "MOD", 0, 2, 1, false, false, false),  // 0x06
    op(0x07, "SMOD", 0, 2, 1, false, false, false), // 0x07
    op(0x08, "ADDMOD", 0, 3, 1, false, false, false), // 0x08
    op(0x09, "MULMOD", 0, 3, 1, false, false, false), // 0x09
    op(0x0a, "EXP", 0, 2, 1, false, false, false),  // 0x0a
    op(0x0b, "SIGNEXTEND", 0, 2, 1, false, false, false), // 0x0b
    unk(0x0c),
    unk(0x0d),
    unk(0x0e),
    unk(0x0f),
    op(0x10, "LT", 0, 2, 1, false, false, false), // 0x10
    op(0x11, "GT", 0, 2, 1, false, false, false), // 0x11
    op(0x12, "SLT", 0, 2, 1, false, false, false), // 0x12
    op(0x13, "SGT", 0, 2, 1, false, false, false), // 0x13
    op(0x14, "EQ", 0, 2, 1, false, false, false), // 0x14
    op(0x15, "ISZERO", 0, 1, 1, false, false, false), // 0x15
    op(0x16, "AND", 0, 2, 1, false, false, false), // 0x16
    op(0x17, "OR", 0, 2, 1, false, false, false), // 0x17
    op(0x18, "XOR", 0, 2, 1, false, false, false), // 0x18
    op(0x19, "NOT", 0, 1, 1, false, false, false), // 0x19
    op(0x1a, "BYTE", 0, 2, 1, false, false, false), // 0x1a
    op(0x1b, "SHL", 0, 2, 1, false, false, false), // 0x1b
    op(0x1c, "SHR", 0, 2, 1, false, false, false), // 0x1c
    op(0x1d, "SAR", 0, 2, 1, false, false, false), // 0x1d
    op(0x1e, "CLZ", 0, 1, 1, false, false, false), // 0x1e
    unk(0x1f),
    op(0x20, "KECCAK256", 0, 2, 1, false, false, false), // 0x20
    unk(0x21),
    unk(0x22),
    unk(0x23),
    unk(0x24),
    unk(0x25),
    unk(0x26),
    unk(0x27),
    unk(0x28),
    unk(0x29),
    unk(0x2a),
    unk(0x2b),
    unk(0x2c),
    unk(0x2d),
    unk(0x2e),
    unk(0x2f),
    op(0x30, "ADDRESS", 0, 0, 1, false, false, true), // 0x30
    op(0x31, "BALANCE", 0, 1, 1, false, false, true), // 0x31
    op(0x32, "ORIGIN", 0, 0, 1, false, false, true),  // 0x32
    op(0x33, "CALLER", 0, 0, 1, false, false, true),  // 0x33
    op(0x34, "CALLVALUE", 0, 0, 1, false, false, false), // 0x34
    op(0x35, "CALLDATALOAD", 0, 1, 1, false, false, false), // 0x35
    op(0x36, "CALLDATASIZE", 0, 0, 1, false, false, false), // 0x36
    op(0x37, "CALLDATACOPY", 0, 3, 0, false, false, false), // 0x37
    op(0x38, "CODESIZE", 0, 0, 1, false, false, false), // 0x38
    op(0x39, "CODECOPY", 0, 3, 0, false, false, false), // 0x39
    op(0x3a, "GASPRICE", 0, 0, 1, false, false, true), // 0x3a
    op(0x3b, "EXTCODESIZE", 0, 1, 1, false, false, true), // 0x3b
    op(0x3c, "EXTCODECOPY", 0, 4, 0, false, false, true), // 0x3c
    op(0x3d, "RETURNDATASIZE", 0, 0, 1, false, false, false), // 0x3d
    op(0x3e, "RETURNDATACOPY", 0, 3, 0, false, false, false), // 0x3e
    op(0x3f, "EXTCODEHASH", 0, 1, 1, false, false, true), // 0x3f
    op(0x40, "BLOCKHASH", 0, 1, 1, false, false, true), // 0x40
    op(0x41, "COINBASE", 0, 0, 1, false, false, true), // 0x41
    op(0x42, "TIMESTAMP", 0, 0, 1, false, false, true), // 0x42
    op(0x43, "NUMBER", 0, 0, 1, false, false, true),  // 0x43
    op(0x44, "PREVRANDAO", 0, 0, 1, false, false, true), // 0x44
    op(0x45, "GASLIMIT", 0, 0, 1, false, false, true), // 0x45
    op(0x46, "CHAINID", 0, 0, 1, false, false, true), // 0x46
    op(0x47, "SELFBALANCE", 0, 0, 1, false, false, true), // 0x47
    op(0x48, "BASEFEE", 0, 0, 1, false, false, true), // 0x48
    op(0x49, "BLOBHASH", 0, 1, 1, false, false, true), // 0x49
    op(0x4a, "BLOBBASEFEE", 0, 0, 1, false, false, true), // 0x4a
    op(0x4b, "SLOTNUM", 0, 0, 1, false, false, true), // 0x4b
    unk(0x4c),
    unk(0x4d),
    unk(0x4e),
    unk(0x4f),
    op(0x50, "POP", 0, 1, 0, false, false, false), // 0x50
    op(0x51, "MLOAD", 0, 1, 1, false, false, false), // 0x51
    op(0x52, "MSTORE", 0, 2, 0, false, false, false), // 0x52
    op(0x53, "MSTORE8", 0, 2, 0, false, false, false), // 0x53
    op(0x54, "SLOAD", 0, 1, 1, false, false, true), // 0x54
    op(0x55, "SSTORE", 0, 2, 0, false, true, false), // 0x55
    op(0x56, "JUMP", 0, 1, 0, true, false, false), // 0x56
    op(0x57, "JUMPI", 0, 2, 0, true, false, false), // 0x57
    op(0x58, "PC", 0, 0, 1, false, false, false),  // 0x58
    op(0x59, "MSIZE", 0, 0, 1, false, false, false), // 0x59
    op(0x5a, "GAS", 0, 0, 1, false, false, true),  // 0x5a
    op(0x5b, "JUMPDEST", 0, 0, 0, false, false, false), // 0x5b
    op(0x5c, "TLOAD", 0, 1, 1, false, false, true), // 0x5c
    op(0x5d, "TSTORE", 0, 2, 0, false, true, false), // 0x5d
    op(0x5e, "MCOPY", 0, 3, 0, false, false, false), // 0x5e
    op(0x5f, "PUSH0", 0, 0, 1, false, false, false), // 0x5f
    op(0x60, "PUSH1", 1, 0, 1, false, false, false), // 0x60
    op(0x61, "PUSH2", 2, 0, 1, false, false, false), // 0x61
    op(0x62, "PUSH3", 3, 0, 1, false, false, false), // 0x62
    op(0x63, "PUSH4", 4, 0, 1, false, false, false), // 0x63
    op(0x64, "PUSH5", 5, 0, 1, false, false, false), // 0x64
    op(0x65, "PUSH6", 6, 0, 1, false, false, false), // 0x65
    op(0x66, "PUSH7", 7, 0, 1, false, false, false), // 0x66
    op(0x67, "PUSH8", 8, 0, 1, false, false, false), // 0x67
    op(0x68, "PUSH9", 9, 0, 1, false, false, false), // 0x68
    op(0x69, "PUSH10", 10, 0, 1, false, false, false), // 0x69
    op(0x6a, "PUSH11", 11, 0, 1, false, false, false), // 0x6a
    op(0x6b, "PUSH12", 12, 0, 1, false, false, false), // 0x6b
    op(0x6c, "PUSH13", 13, 0, 1, false, false, false), // 0x6c
    op(0x6d, "PUSH14", 14, 0, 1, false, false, false), // 0x6d
    op(0x6e, "PUSH15", 15, 0, 1, false, false, false), // 0x6e
    op(0x6f, "PUSH16", 16, 0, 1, false, false, false), // 0x6f
    op(0x70, "PUSH17", 17, 0, 1, false, false, false), // 0x70
    op(0x71, "PUSH18", 18, 0, 1, false, false, false), // 0x71
    op(0x72, "PUSH19", 19, 0, 1, false, false, false), // 0x72
    op(0x73, "PUSH20", 20, 0, 1, false, false, false), // 0x73
    op(0x74, "PUSH21", 21, 0, 1, false, false, false), // 0x74
    op(0x75, "PUSH22", 22, 0, 1, false, false, false), // 0x75
    op(0x76, "PUSH23", 23, 0, 1, false, false, false), // 0x76
    op(0x77, "PUSH24", 24, 0, 1, false, false, false), // 0x77
    op(0x78, "PUSH25", 25, 0, 1, false, false, false), // 0x78
    op(0x79, "PUSH26", 26, 0, 1, false, false, false), // 0x79
    op(0x7a, "PUSH27", 27, 0, 1, false, false, false), // 0x7a
    op(0x7b, "PUSH28", 28, 0, 1, false, false, false), // 0x7b
    op(0x7c, "PUSH29", 29, 0, 1, false, false, false), // 0x7c
    op(0x7d, "PUSH30", 30, 0, 1, false, false, false), // 0x7d
    op(0x7e, "PUSH31", 31, 0, 1, false, false, false), // 0x7e
    op(0x7f, "PUSH32", 32, 0, 1, false, false, false), // 0x7f
    op(0x80, "DUP1", 0, 1, 2, false, false, false), // 0x80
    op(0x81, "DUP2", 0, 2, 3, false, false, false), // 0x81
    op(0x82, "DUP3", 0, 3, 4, false, false, false), // 0x82
    op(0x83, "DUP4", 0, 4, 5, false, false, false), // 0x83
    op(0x84, "DUP5", 0, 5, 6, false, false, false), // 0x84
    op(0x85, "DUP6", 0, 6, 7, false, false, false), // 0x85
    op(0x86, "DUP7", 0, 7, 8, false, false, false), // 0x86
    op(0x87, "DUP8", 0, 8, 9, false, false, false), // 0x87
    op(0x88, "DUP9", 0, 9, 10, false, false, false), // 0x88
    op(0x89, "DUP10", 0, 10, 11, false, false, false), // 0x89
    op(0x8a, "DUP11", 0, 11, 12, false, false, false), // 0x8a
    op(0x8b, "DUP12", 0, 12, 13, false, false, false), // 0x8b
    op(0x8c, "DUP13", 0, 13, 14, false, false, false), // 0x8c
    op(0x8d, "DUP14", 0, 14, 15, false, false, false), // 0x8d
    op(0x8e, "DUP15", 0, 15, 16, false, false, false), // 0x8e
    op(0x8f, "DUP16", 0, 16, 17, false, false, false), // 0x8f
    op(0x90, "SWAP1", 0, 2, 2, false, false, false), // 0x90
    op(0x91, "SWAP2", 0, 3, 3, false, false, false), // 0x91
    op(0x92, "SWAP3", 0, 4, 4, false, false, false), // 0x92
    op(0x93, "SWAP4", 0, 5, 5, false, false, false), // 0x93
    op(0x94, "SWAP5", 0, 6, 6, false, false, false), // 0x94
    op(0x95, "SWAP6", 0, 7, 7, false, false, false), // 0x95
    op(0x96, "SWAP7", 0, 8, 8, false, false, false), // 0x96
    op(0x97, "SWAP8", 0, 9, 9, false, false, false), // 0x97
    op(0x98, "SWAP9", 0, 10, 10, false, false, false), // 0x98
    op(0x99, "SWAP10", 0, 11, 11, false, false, false), // 0x99
    op(0x9a, "SWAP11", 0, 12, 12, false, false, false), // 0x9a
    op(0x9b, "SWAP12", 0, 13, 13, false, false, false), // 0x9b
    op(0x9c, "SWAP13", 0, 14, 14, false, false, false), // 0x9c
    op(0x9d, "SWAP14", 0, 15, 15, false, false, false), // 0x9d
    op(0x9e, "SWAP15", 0, 16, 16, false, false, false), // 0x9e
    op(0x9f, "SWAP16", 0, 17, 17, false, false, false), // 0x9f
    op(0xa0, "LOG0", 0, 2, 0, false, true, false), // 0xa0
    op(0xa1, "LOG1", 0, 3, 0, false, true, false), // 0xa1
    op(0xa2, "LOG2", 0, 4, 0, false, true, false), // 0xa2
    op(0xa3, "LOG3", 0, 5, 0, false, true, false), // 0xa3
    op(0xa4, "LOG4", 0, 6, 0, false, true, false), // 0xa4
    unk(0xa5),
    unk(0xa6),
    unk(0xa7),
    unk(0xa8),
    unk(0xa9),
    unk(0xaa),
    unk(0xab),
    unk(0xac),
    unk(0xad),
    unk(0xae),
    unk(0xaf),
    unk(0xb0),
    unk(0xb1),
    unk(0xb2),
    unk(0xb3),
    unk(0xb4),
    unk(0xb5),
    unk(0xb6),
    unk(0xb7),
    unk(0xb8),
    unk(0xb9),
    unk(0xba),
    unk(0xbb),
    unk(0xbc),
    unk(0xbd),
    unk(0xbe),
    unk(0xbf),
    unk(0xc0),
    unk(0xc1),
    unk(0xc2),
    unk(0xc3),
    unk(0xc4),
    unk(0xc5),
    unk(0xc6),
    unk(0xc7),
    unk(0xc8),
    unk(0xc9),
    unk(0xca),
    unk(0xcb),
    unk(0xcc),
    unk(0xcd),
    unk(0xce),
    unk(0xcf),
    unk(0xd0),
    unk(0xd1),
    unk(0xd2),
    unk(0xd3),
    unk(0xd4),
    unk(0xd5),
    unk(0xd6),
    unk(0xd7),
    unk(0xd8),
    unk(0xd9),
    unk(0xda),
    unk(0xdb),
    unk(0xdc),
    unk(0xdd),
    unk(0xde),
    unk(0xdf),
    unk(0xe0),
    unk(0xe1),
    unk(0xe2),
    unk(0xe3),
    unk(0xe4),
    unk(0xe5),
    op(0xe6, "DUPN", 1, 17, 18, false, false, false), // 0xe6
    op(0xe7, "SWAPN", 1, 18, 18, false, false, false), // 0xe7
    op(0xe8, "EXCHANGE", 1, 3, 3, false, false, false), // 0xe8
    unk(0xe9),
    unk(0xea),
    unk(0xeb),
    unk(0xec),
    unk(0xed),
    unk(0xee),
    unk(0xef),
    op(0xf0, "CREATE", 0, 3, 1, false, true, false), // 0xf0
    op(0xf1, "CALL", 0, 7, 1, false, true, false),   // 0xf1
    op(0xf2, "CALLCODE", 0, 7, 1, false, true, false), // 0xf2
    op(0xf3, "RETURN", 0, 2, 0, true, false, false), // 0xf3
    op(0xf4, "DELEGATECALL", 0, 6, 1, false, true, false), // 0xf4
    op(0xf5, "CREATE2", 0, 4, 1, false, true, false), // 0xf5
    unk(0xf6),
    unk(0xf7),
    unk(0xf8),
    unk(0xf9),
    op(0xfa, "STATICCALL", 0, 6, 1, false, false, true), // 0xfa
    unk(0xfb),
    unk(0xfc),
    op(0xfd, "REVERT", 0, 2, 0, true, false, false), // 0xfd
    op(0xfe, "INVALID", 0, 0, 0, true, false, false), // 0xfe
    op(0xff, "SELFDESTRUCT", 0, 1, 0, true, true, false), // 0xff
];

/// Look up an EVM opcode by byte value. Unknown bytes return an `UNKNOWN` entry.
///
/// To step through code, use [`decode_first`]: one byte does not tell the length of every instruction.
pub const fn decode_opcode(byte: u8) -> OpcodeInfo {
    OPCODE_TABLE[byte as usize]
}

/// The instruction at the start of `code`, or `None` if `code` is empty.
///
/// EIP-8024 gives DUPN, SWAPN, and EXCHANGE an operand that says how deep they reach, and it leaves out the
/// operands that would hide a `JUMPDEST` or look like a `PUSH`. With one of these, the instruction fails and
/// has no operand, so the bytes that a jump can land on are the same as before that fork.
pub const fn decode_first(code: &[u8]) -> Option<OpcodeInfo> {
    let (byte, operand) = match code {
        [] => return None,
        // An operand behind the end of the code reads as zero.
        [byte] => (*byte, 0),
        [byte, operand, ..] => (*byte, *operand),
    };
    let mut info = decode_opcode(byte);
    match (byte, operand) {
        (0xe6 | 0xe7, 0..=90 | 128..) => {
            let depth = operand.wrapping_add(145);
            info.outputs = depth + 1;
            info.inputs = if byte == 0xe6 { depth } else { depth + 1 };
        }
        (0xe8, 0..=81 | 128..) => {
            let (_, deeper) = exchanged(operand);
            info.inputs = deeper + 1;
            info.outputs = deeper + 1;
        }
        (0xe6, _) => info = invalid(byte, "INVALID_DUPN"),
        (0xe7, _) => info = invalid(byte, "INVALID_SWAPN"),
        (0xe8, _) => info = invalid(byte, "INVALID_EXCHANGE"),
        _ => {}
    }
    Some(info)
}

const fn invalid(byte: u8, name: &'static str) -> OpcodeInfo {
    op(byte, name, 0, 0, 0, true, false, false)
}

/// The depths of the two values that EXCHANGE swaps, for an operand that is allowed. The top of the stack has depth 0.
pub(crate) const fn exchanged(operand: u8) -> (u8, u8) {
    let (row, column) = ((operand ^ 143) / 16, (operand ^ 143) % 16);
    if row < column {
        (row + 1, column + 1)
    } else {
        (column + 1, 29 - row)
    }
}

/// Look up an opcode by mnemonic, case-insensitively, ignoring surrounding whitespace.
///
/// Supports the standard aliases `SHA3`/`KECCAK` -> `KECCAK256`, `DIFFICULTY` -> `PREVRANDAO`,
/// and `SUICIDE` -> `SELFDESTRUCT`.
pub fn opcode_by_name(name: &str) -> Option<OpcodeInfo> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    if name.eq_ignore_ascii_case("SHA3") || name.eq_ignore_ascii_case("KECCAK") {
        return Some(OPCODE_TABLE[0x20]);
    }
    if name.eq_ignore_ascii_case("DIFFICULTY") {
        return Some(OPCODE_TABLE[0x44]);
    }
    if name.eq_ignore_ascii_case("SUICIDE") {
        return Some(OPCODE_TABLE[0xff]);
    }
    OPCODE_TABLE
        .iter()
        .copied()
        .find(|info| !info.is_unknown() && info.name.eq_ignore_ascii_case(name))
}
