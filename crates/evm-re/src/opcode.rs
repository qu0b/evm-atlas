use serde::Serialize;
use std::fmt;

/// Complete EVM opcode table (Frontier through Cancun/Pectra).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct OpcodeInfo {
    pub byte: u8,
    pub name: &'static str,
    /// Number of immediate bytes following the opcode (1..=32 for PUSH1..PUSH32, 0 otherwise).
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
        self.byte >= 0x80 && self.byte <= 0x8f
    }

    pub const fn is_swap(&self) -> bool {
        self.byte >= 0x90 && self.byte <= 0x9f
    }

    pub const fn is_log(&self) -> bool {
        self.byte >= 0xa0 && self.byte <= 0xa4
    }
}

impl fmt::Display for OpcodeInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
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

/// Look up an EVM opcode by byte value. Unknown bytes return an `INVALID_<hex>` entry.
pub fn decode_opcode(byte: u8) -> OpcodeInfo {
    match byte {
        // 0x00: Stop and Arithmetic
        0x00 => op(0x00, "STOP", 0, 0, 0, true, false, false),
        0x01 => op(0x01, "ADD", 0, 2, 1, false, false, false),
        0x02 => op(0x02, "MUL", 0, 2, 1, false, false, false),
        0x03 => op(0x03, "SUB", 0, 2, 1, false, false, false),
        0x04 => op(0x04, "DIV", 0, 2, 1, false, false, false),
        0x05 => op(0x05, "SDIV", 0, 2, 1, false, false, false),
        0x06 => op(0x06, "MOD", 0, 2, 1, false, false, false),
        0x07 => op(0x07, "SMOD", 0, 2, 1, false, false, false),
        0x08 => op(0x08, "ADDMOD", 0, 3, 1, false, false, false),
        0x09 => op(0x09, "MULMOD", 0, 3, 1, false, false, false),
        0x0a => op(0x0a, "EXP", 0, 2, 1, false, false, false),
        0x0b => op(0x0b, "SIGNEXTEND", 0, 2, 1, false, false, false),

        // 0x10: Comparison & Bitwise Logic
        0x10 => op(0x10, "LT", 0, 2, 1, false, false, false),
        0x11 => op(0x11, "GT", 0, 2, 1, false, false, false),
        0x12 => op(0x12, "SLT", 0, 2, 1, false, false, false),
        0x13 => op(0x13, "SGT", 0, 2, 1, false, false, false),
        0x14 => op(0x14, "EQ", 0, 2, 1, false, false, false),
        0x15 => op(0x15, "ISZERO", 0, 1, 1, false, false, false),
        0x16 => op(0x16, "AND", 0, 2, 1, false, false, false),
        0x17 => op(0x17, "OR", 0, 2, 1, false, false, false),
        0x18 => op(0x18, "XOR", 0, 2, 1, false, false, false),
        0x19 => op(0x19, "NOT", 0, 1, 1, false, false, false),
        0x1a => op(0x1a, "BYTE", 0, 2, 1, false, false, false),
        0x1b => op(0x1b, "SHL", 0, 2, 1, false, false, false),
        0x1c => op(0x1c, "SHR", 0, 2, 1, false, false, false),
        0x1d => op(0x1d, "SAR", 0, 2, 1, false, false, false),
        0x1e => op(0x1e, "CLZ", 0, 1, 1, false, false, false),

        // 0x20: Keccak256
        0x20 => op(0x20, "KECCAK256", 0, 2, 1, false, false, false),

        // 0x30: Environmental Information
        0x30 => op(0x30, "ADDRESS", 0, 0, 1, false, false, true),
        0x31 => op(0x31, "BALANCE", 0, 1, 1, false, false, true),
        0x32 => op(0x32, "ORIGIN", 0, 0, 1, false, false, true),
        0x33 => op(0x33, "CALLER", 0, 0, 1, false, false, true),
        0x34 => op(0x34, "CALLVALUE", 0, 0, 1, false, false, false), // Checked by nonpayable guards too
        0x35 => op(0x35, "CALLDATALOAD", 0, 1, 1, false, false, false),
        0x36 => op(0x36, "CALLDATASIZE", 0, 0, 1, false, false, false),
        0x37 => op(0x37, "CALLDATACOPY", 0, 3, 0, false, false, false),
        0x38 => op(0x38, "CODESIZE", 0, 0, 1, false, false, false),
        0x39 => op(0x39, "CODECOPY", 0, 3, 0, false, false, false),
        0x3a => op(0x3a, "GASPRICE", 0, 0, 1, false, false, true),
        0x3b => op(0x3b, "EXTCODESIZE", 0, 1, 1, false, false, true),
        0x3c => op(0x3c, "EXTCODECOPY", 0, 4, 0, false, false, true),
        0x3d => op(0x3d, "RETURNDATASIZE", 0, 0, 1, false, false, false),
        0x3e => op(0x3e, "RETURNDATACOPY", 0, 3, 0, false, false, false),
        0x3f => op(0x3f, "EXTCODEHASH", 0, 1, 1, false, false, true),

        // 0x40: Block Information
        0x40 => op(0x40, "BLOCKHASH", 0, 1, 1, false, false, true),
        0x41 => op(0x41, "COINBASE", 0, 0, 1, false, false, true),
        0x42 => op(0x42, "TIMESTAMP", 0, 0, 1, false, false, true),
        0x43 => op(0x43, "NUMBER", 0, 0, 1, false, false, true),
        0x44 => op(0x44, "PREVRANDAO", 0, 0, 1, false, false, true),
        0x45 => op(0x45, "GASLIMIT", 0, 0, 1, false, false, true),
        0x46 => op(0x46, "CHAINID", 0, 0, 1, false, false, true),
        0x47 => op(0x47, "SELFBALANCE", 0, 0, 1, false, false, true),
        0x48 => op(0x48, "BASEFEE", 0, 0, 1, false, false, true),
        0x49 => op(0x49, "BLOBHASH", 0, 1, 1, false, false, true),
        0x4a => op(0x4a, "BLOBBASEFEE", 0, 0, 1, false, false, true),

        // 0x50: Stack, Memory, Storage, Flow
        0x50 => op(0x50, "POP", 0, 1, 0, false, false, false),
        0x51 => op(0x51, "MLOAD", 0, 1, 1, false, false, false),
        0x52 => op(0x52, "MSTORE", 0, 2, 0, false, false, false),
        0x53 => op(0x53, "MSTORE8", 0, 2, 0, false, false, false),
        0x54 => op(0x54, "SLOAD", 0, 1, 1, false, false, true),
        0x55 => op(0x55, "SSTORE", 0, 2, 0, false, true, false),
        0x56 => op(0x56, "JUMP", 0, 1, 0, true, false, false),
        0x57 => op(0x57, "JUMPI", 0, 2, 0, true, false, false),
        0x58 => op(0x58, "PC", 0, 0, 1, false, false, false),
        0x59 => op(0x59, "MSIZE", 0, 0, 1, false, false, false),
        0x5a => op(0x5a, "GAS", 0, 0, 1, false, false, true),
        0x5b => op(0x5b, "JUMPDEST", 0, 0, 0, false, false, false),
        0x5c => op(0x5c, "TLOAD", 0, 1, 1, false, false, true),
        0x5d => op(0x5d, "TSTORE", 0, 2, 0, false, true, false),
        0x5e => op(0x5e, "MCOPY", 0, 3, 0, false, false, false),
        0x5f => op(0x5f, "PUSH0", 0, 0, 1, false, false, false),

        // 0x60..0x7f: PUSH1..PUSH32
        0x60 => op(0x60, "PUSH1", 1, 0, 1, false, false, false),
        0x61 => op(0x61, "PUSH2", 2, 0, 1, false, false, false),
        0x62 => op(0x62, "PUSH3", 3, 0, 1, false, false, false),
        0x63 => op(0x63, "PUSH4", 4, 0, 1, false, false, false),
        0x64 => op(0x64, "PUSH5", 5, 0, 1, false, false, false),
        0x65 => op(0x65, "PUSH6", 6, 0, 1, false, false, false),
        0x66 => op(0x66, "PUSH7", 7, 0, 1, false, false, false),
        0x67 => op(0x67, "PUSH8", 8, 0, 1, false, false, false),
        0x68 => op(0x68, "PUSH9", 9, 0, 1, false, false, false),
        0x69 => op(0x69, "PUSH10", 10, 0, 1, false, false, false),
        0x6a => op(0x6a, "PUSH11", 11, 0, 1, false, false, false),
        0x6b => op(0x6b, "PUSH12", 12, 0, 1, false, false, false),
        0x6c => op(0x6c, "PUSH13", 13, 0, 1, false, false, false),
        0x6d => op(0x6d, "PUSH14", 14, 0, 1, false, false, false),
        0x6e => op(0x6e, "PUSH15", 15, 0, 1, false, false, false),
        0x6f => op(0x6f, "PUSH16", 16, 0, 1, false, false, false),
        0x70 => op(0x70, "PUSH17", 17, 0, 1, false, false, false),
        0x71 => op(0x71, "PUSH18", 18, 0, 1, false, false, false),
        0x72 => op(0x72, "PUSH19", 19, 0, 1, false, false, false),
        0x73 => op(0x73, "PUSH20", 20, 0, 1, false, false, false),
        0x74 => op(0x74, "PUSH21", 21, 0, 1, false, false, false),
        0x75 => op(0x75, "PUSH22", 22, 0, 1, false, false, false),
        0x76 => op(0x76, "PUSH23", 23, 0, 1, false, false, false),
        0x77 => op(0x77, "PUSH24", 24, 0, 1, false, false, false),
        0x78 => op(0x78, "PUSH25", 25, 0, 1, false, false, false),
        0x79 => op(0x79, "PUSH26", 26, 0, 1, false, false, false),
        0x7a => op(0x7a, "PUSH27", 27, 0, 1, false, false, false),
        0x7b => op(0x7b, "PUSH28", 28, 0, 1, false, false, false),
        0x7c => op(0x7c, "PUSH29", 29, 0, 1, false, false, false),
        0x7d => op(0x7d, "PUSH30", 30, 0, 1, false, false, false),
        0x7e => op(0x7e, "PUSH31", 31, 0, 1, false, false, false),
        0x7f => op(0x7f, "PUSH32", 32, 0, 1, false, false, false),

        // 0x80..0x8f: DUP1..DUP16
        0x80 => op(0x80, "DUP1", 0, 1, 2, false, false, false),
        0x81 => op(0x81, "DUP2", 0, 2, 3, false, false, false),
        0x82 => op(0x82, "DUP3", 0, 3, 4, false, false, false),
        0x83 => op(0x83, "DUP4", 0, 4, 5, false, false, false),
        0x84 => op(0x84, "DUP5", 0, 5, 6, false, false, false),
        0x85 => op(0x85, "DUP6", 0, 6, 7, false, false, false),
        0x86 => op(0x86, "DUP7", 0, 7, 8, false, false, false),
        0x87 => op(0x87, "DUP8", 0, 8, 9, false, false, false),
        0x88 => op(0x88, "DUP9", 0, 9, 10, false, false, false),
        0x89 => op(0x89, "DUP10", 0, 10, 11, false, false, false),
        0x8a => op(0x8a, "DUP11", 0, 11, 12, false, false, false),
        0x8b => op(0x8b, "DUP12", 0, 12, 13, false, false, false),
        0x8c => op(0x8c, "DUP13", 0, 13, 14, false, false, false),
        0x8d => op(0x8d, "DUP14", 0, 14, 15, false, false, false),
        0x8e => op(0x8e, "DUP15", 0, 15, 16, false, false, false),
        0x8f => op(0x8f, "DUP16", 0, 16, 17, false, false, false),

        // 0x90..0x9f: SWAP1..SWAP16
        0x90 => op(0x90, "SWAP1", 0, 2, 2, false, false, false),
        0x91 => op(0x91, "SWAP2", 0, 3, 3, false, false, false),
        0x92 => op(0x92, "SWAP3", 0, 4, 4, false, false, false),
        0x93 => op(0x93, "SWAP4", 0, 5, 5, false, false, false),
        0x94 => op(0x94, "SWAP5", 0, 6, 6, false, false, false),
        0x95 => op(0x95, "SWAP6", 0, 7, 7, false, false, false),
        0x96 => op(0x96, "SWAP7", 0, 8, 8, false, false, false),
        0x97 => op(0x97, "SWAP8", 0, 9, 9, false, false, false),
        0x98 => op(0x98, "SWAP9", 0, 10, 10, false, false, false),
        0x99 => op(0x99, "SWAP10", 0, 11, 11, false, false, false),
        0x9a => op(0x9a, "SWAP11", 0, 12, 12, false, false, false),
        0x9b => op(0x9b, "SWAP12", 0, 13, 13, false, false, false),
        0x9c => op(0x9c, "SWAP13", 0, 14, 14, false, false, false),
        0x9d => op(0x9d, "SWAP14", 0, 15, 15, false, false, false),
        0x9e => op(0x9e, "SWAP15", 0, 16, 16, false, false, false),
        0x9f => op(0x9f, "SWAP16", 0, 17, 17, false, false, false),

        // 0xa0..0xa4: Logging
        0xa0 => op(0xa0, "LOG0", 0, 2, 0, false, true, false),
        0xa1 => op(0xa1, "LOG1", 0, 3, 0, false, true, false),
        0xa2 => op(0xa2, "LOG2", 0, 4, 0, false, true, false),
        0xa3 => op(0xa3, "LOG3", 0, 5, 0, false, true, false),
        0xa4 => op(0xa4, "LOG4", 0, 6, 0, false, true, false),

        // 0xf0..0xff: System operations
        0xf0 => op(0xf0, "CREATE", 0, 3, 1, false, true, false),
        0xf1 => op(0xf1, "CALL", 0, 7, 1, false, true, false),
        0xf2 => op(0xf2, "CALLCODE", 0, 7, 1, false, true, false),
        0xf3 => op(0xf3, "RETURN", 0, 2, 0, true, false, false),
        0xf4 => op(0xf4, "DELEGATECALL", 0, 6, 1, false, true, false),
        0xf5 => op(0xf5, "CREATE2", 0, 4, 1, false, true, false),
        0xfa => op(0xfa, "STATICCALL", 0, 6, 1, false, false, true),
        0xfd => op(0xfd, "REVERT", 0, 2, 0, true, false, false),
        0xfe => op(0xfe, "INVALID", 0, 0, 0, true, false, false),
        0xff => op(0xff, "SELFDESTRUCT", 0, 1, 0, true, true, false),

        _ => op(byte, "UNKNOWN", 0, 0, 0, true, false, false),
    }
}
