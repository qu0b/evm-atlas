#![forbid(unsafe_code)]
//! Stage-3 research prototype: EVM Object Format v1 (EOFv1) container parser,
//! structural validator, EOF instruction disassembler, static relative-jump
//! checker, typed inter-section call-graph builder, and deterministic report.
//!
//! This is intentionally confined to a single integration test target so it is
//! conflict-free with the Wave-1 `crates/evm-re/src/` work.

use evm_re::keccak256_hex;
use evm_re::opcode::decode_opcode;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt;

/// EOFv1 magic + version: `0xef 0x00 0x01` (EIP-3540).
pub const EOF_MAGIC: [u8; 3] = [0xef, 0x00, 0x01];
/// EIP-7702 delegation designator prefix: `0xef 0x01 0x00`.
pub const EIP7702_MAGIC: [u8; 3] = [0xef, 0x01, 0x00];
/// Size of one type-section entry: `(inputs: u8, outputs: u8, max_stack_height: u16)`.
pub const TYPE_ENTRY_SIZE: usize = 4;
/// The `outputs` field value denoting a non-returning code section (EIP-4750).
pub const NON_RETURNING_OUTPUT: u8 = 0x80;
/// EIP-170 / EIP-3540 practical maximum container size (24 KiB).
pub const MAX_EOF_CONTAINER_SIZE: usize = 24 * 1024;
/// Strict default recursion cap for nested subcontainers.
pub const DEFAULT_MAX_DEPTH: usize = 8;

/// High-level classification of raw deployed/init bytecode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BytecodeClass {
    EofV1,
    Eip7702,
    Legacy,
}

/// Classify bytecode without assuming it is valid EOF.
pub fn classify_bytecode(bytes: &[u8]) -> BytecodeClass {
    if bytes.starts_with(&EOF_MAGIC) {
        BytecodeClass::EofV1
    } else if bytes.starts_with(&EIP7702_MAGIC) {
        BytecodeClass::Eip7702
    } else {
        BytecodeClass::Legacy
    }
}

/// Options controlling EOF parsing and recursive subcontainer validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Maximum subcontainer nesting depth (top-level is depth 0).
    pub max_depth: usize,
    /// Accept a data section shorter than its declared `data_size` (deployed EOF).
    pub allow_truncated_data: bool,
    /// Maximum accepted container size in bytes.
    pub max_container_size: usize,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            allow_truncated_data: false,
            max_container_size: MAX_EOF_CONTAINER_SIZE,
        }
    }
}

impl ParseOptions {
    /// Options for a deployed EOF contract whose trailing data section may be
    /// truncated by the EVM when persisted on chain (EIP-7620).
    pub fn deployed() -> Self {
        Self {
            allow_truncated_data: true,
            ..Self::default()
        }
    }
}

/// A decoded type-section entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TypeEntry {
    pub inputs: u8,
    pub outputs: u8,
    pub max_stack_height: u16,
}

impl TypeEntry {
    pub const fn new(inputs: u8, outputs: u8, max_stack_height: u16) -> Self {
        Self {
            inputs,
            outputs,
            max_stack_height,
        }
    }

    pub const fn is_non_returning(&self) -> bool {
        self.outputs == NON_RETURNING_OUTPUT
    }
}

/// Structured validation / parse error. Every variant is deterministic and
/// carries no local paths or external state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EofError {
    NotEofV1 {
        class: BytecodeClass,
    },
    ContainerTooLarge {
        size: usize,
        max: usize,
    },
    DepthExceeded {
        depth: usize,
        max: usize,
    },
    TruncatedHeader {
        offset: usize,
        needed: usize,
        available: usize,
    },
    MissingHeaderTerminator {
        offset: usize,
        found: u8,
    },
    UnexpectedSectionKind {
        offset: usize,
        found: u8,
        expected: u8,
    },
    TypesSizeNotMultipleOfFour {
        types_size: usize,
    },
    InvalidTypesSize {
        types_size: usize,
        num_code_sections: usize,
    },
    ZeroCodeSections,
    InvalidCodeSectionLength {
        index: usize,
    },
    ZeroContainerSectionLength {
        index: usize,
    },
    EntryPointTypeInvalid {
        inputs: u8,
        outputs: u8,
    },
    InvalidTypeOutput {
        section: usize,
        outputs: u8,
    },
    MaxStackBelowInputs {
        section: usize,
        max_stack_height: u16,
        inputs: u8,
    },
    BodyLengthOverflow,
    TruncatedBody {
        expected: usize,
        available: usize,
    },
    TruncatedDataSection {
        declared: usize,
        available: usize,
    },
    TrailingBytes {
        extra: usize,
    },
    BannedOpcode {
        section: usize,
        pc: usize,
        opcode: u8,
    },
    UndefinedOpcode {
        section: usize,
        pc: usize,
        opcode: u8,
    },
    TruncatedImmediate {
        section: usize,
        pc: usize,
        opcode: u8,
        needed: usize,
        available: usize,
    },
    JumpTargetOutOfBounds {
        section: usize,
        pc: usize,
        target: i64,
        code_len: usize,
    },
    JumpTargetNotInstructionBoundary {
        section: usize,
        pc: usize,
        target: usize,
    },
    CallTargetOutOfRange {
        section: usize,
        pc: usize,
        target: u16,
        num_code_sections: usize,
    },
    NonReturningCallTarget {
        section: usize,
        pc: usize,
        target: u16,
    },
    ContainerIndexOutOfRange {
        section: usize,
        pc: usize,
        opcode: u8,
        index: u8,
        num_container_sections: usize,
    },
}

impl fmt::Display for EofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for EofError {}

/// Parsed EOFv1 container (top-level or nested).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EofContainer {
    pub bytes_len: usize,
    pub header_len: usize,
    pub types_size: u16,
    pub types: Vec<TypeEntry>,
    pub code_sections: Vec<Vec<u8>>,
    pub container_section_lengths: Vec<u32>,
    pub subcontainers: Vec<EofContainer>,
    pub data_size: u16,
    pub data: Vec<u8>,
    pub data_truncated: bool,
}

/// Parse an EOFv1 container from raw bytes, enforcing header layout,
/// section ordering, type invariants, exact body accounting, and recursive
/// subcontainer parsing with a strict depth cap.
pub fn parse_eof_container(bytes: &[u8], opts: ParseOptions) -> Result<EofContainer, EofError> {
    parse_container_at(bytes, opts, 0)
}

fn parse_container_at(
    bytes: &[u8],
    opts: ParseOptions,
    depth: usize,
) -> Result<EofContainer, EofError> {
    if depth > opts.max_depth {
        return Err(EofError::DepthExceeded {
            depth,
            max: opts.max_depth,
        });
    }
    if bytes.len() > opts.max_container_size {
        return Err(EofError::ContainerTooLarge {
            size: bytes.len(),
            max: opts.max_container_size,
        });
    }
    let class = classify_bytecode(bytes);
    if class != BytecodeClass::EofV1 {
        return Err(EofError::NotEofV1 { class });
    }

    let mut offset = EOF_MAGIC.len();

    // kind_types (0x01) + types_size (u16) + type payload
    let kind_offset = offset;
    let kind = read_u8_header(bytes, &mut offset)?;
    if kind != 0x01 {
        return Err(EofError::UnexpectedSectionKind {
            offset: kind_offset,
            found: kind,
            expected: 0x01,
        });
    }
    let types_size = read_u16_header(bytes, &mut offset)?;
    if !(types_size as usize).is_multiple_of(TYPE_ENTRY_SIZE) {
        return Err(EofError::TypesSizeNotMultipleOfFour {
            types_size: types_size as usize,
        });
    }
    let type_payload_len = types_size as usize;
    let type_payload_start = offset;
    offset = offset
        .checked_add(type_payload_len)
        .ok_or(EofError::BodyLengthOverflow)?;
    if offset > bytes.len() {
        return Err(EofError::TruncatedHeader {
            offset: type_payload_start,
            needed: type_payload_len,
            available: bytes.len().saturating_sub(type_payload_start),
        });
    }
    let type_payload = &bytes[type_payload_start..offset];

    // kind_code (0x02) + count (u16) + per-section lengths (u16 each)
    let kind_offset = offset;
    let kind = read_u8_header(bytes, &mut offset)?;
    if kind != 0x02 {
        return Err(EofError::UnexpectedSectionKind {
            offset: kind_offset,
            found: kind,
            expected: 0x02,
        });
    }
    let num_code_sections = read_u16_header(bytes, &mut offset)? as usize;
    if num_code_sections == 0 {
        return Err(EofError::ZeroCodeSections);
    }
    if types_size as usize != num_code_sections * TYPE_ENTRY_SIZE {
        return Err(EofError::InvalidTypesSize {
            types_size: types_size as usize,
            num_code_sections,
        });
    }
    let mut code_lengths = Vec::with_capacity(num_code_sections);
    for index in 0..num_code_sections {
        let len = read_u16_header(bytes, &mut offset)?;
        if len == 0 {
            return Err(EofError::InvalidCodeSectionLength { index });
        }
        code_lengths.push(len as usize);
    }

    let mut types = Vec::with_capacity(num_code_sections);
    for (section, chunk) in type_payload.chunks_exact(TYPE_ENTRY_SIZE).enumerate() {
        let inputs = chunk[0];
        let outputs = chunk[1];
        let max_stack_height = u16::from_be_bytes([chunk[2], chunk[3]]);
        if outputs > NON_RETURNING_OUTPUT {
            return Err(EofError::InvalidTypeOutput { section, outputs });
        }
        if max_stack_height < inputs as u16 {
            return Err(EofError::MaxStackBelowInputs {
                section,
                max_stack_height,
                inputs,
            });
        }
        types.push(TypeEntry {
            inputs,
            outputs,
            max_stack_height,
        });
    }
    let entry = types.first().copied().expect("types has num_code entries");
    if entry.inputs != 0 || entry.outputs != NON_RETURNING_OUTPUT {
        return Err(EofError::EntryPointTypeInvalid {
            inputs: entry.inputs,
            outputs: entry.outputs,
        });
    }

    // Optional kind_container (0x03) + count (u16) + per-container lengths (u32 each)
    let mut container_lengths: Vec<u32> = Vec::new();
    let next_offset = offset;
    let next_kind = read_u8_header(bytes, &mut offset)?;
    if next_kind == 0x03 {
        let num_containers = read_u16_header(bytes, &mut offset)? as usize;
        container_lengths.reserve(num_containers);
        for index in 0..num_containers {
            let len = read_u32_header(bytes, &mut offset)?;
            if len == 0 {
                return Err(EofError::ZeroContainerSectionLength { index });
            }
            container_lengths.push(len);
        }
        // Consume the required kind_data (0x04) after the optional section.
        let data_kind_offset = offset;
        let data_kind = read_u8_header(bytes, &mut offset)?;
        if data_kind != 0x04 {
            return Err(EofError::UnexpectedSectionKind {
                offset: data_kind_offset,
                found: data_kind,
                expected: 0x04,
            });
        }
    } else if next_kind != 0x04 {
        return Err(EofError::UnexpectedSectionKind {
            offset: next_offset,
            found: next_kind,
            expected: 0x04,
        });
    }

    // kind_data (0x04) was already consumed above; read its data_size field.
    let data_size = read_u16_header(bytes, &mut offset)?;
    let terminator_offset = offset;
    let terminator = read_u8_header(bytes, &mut offset)?;
    if terminator != 0x00 {
        return Err(EofError::MissingHeaderTerminator {
            offset: terminator_offset,
            found: terminator,
        });
    }
    let header_len = offset;

    // Body accounting: code sections, then container sections, then data.
    let mut required_code: usize = 0;
    for len in &code_lengths {
        required_code = required_code
            .checked_add(*len)
            .ok_or(EofError::BodyLengthOverflow)?;
    }
    let mut required_containers: usize = 0;
    for len in &container_lengths {
        required_containers = required_containers
            .checked_add(*len as usize)
            .ok_or(EofError::BodyLengthOverflow)?;
    }
    let required_non_data = required_code
        .checked_add(required_containers)
        .ok_or(EofError::BodyLengthOverflow)?;
    let expected_total = required_non_data
        .checked_add(data_size as usize)
        .ok_or(EofError::BodyLengthOverflow)?;
    let body = &bytes[header_len..];
    if body.len() < required_non_data {
        return Err(EofError::TruncatedBody {
            expected: expected_total,
            available: body.len(),
        });
    }
    let data_available = body.len() - required_non_data;
    if data_available > data_size as usize {
        return Err(EofError::TrailingBytes {
            extra: data_available - data_size as usize,
        });
    }
    if data_available < data_size as usize && !opts.allow_truncated_data {
        return Err(EofError::TruncatedDataSection {
            declared: data_size as usize,
            available: data_available,
        });
    }
    let data_truncated = data_available < data_size as usize;

    // Slice code sections.
    let mut cursor = 0usize;
    let mut code_sections = Vec::with_capacity(num_code_sections);
    for len in &code_lengths {
        let end = cursor + *len;
        code_sections.push(body[cursor..end].to_vec());
        cursor = end;
    }

    // Slice and recursively parse subcontainers.
    let mut subcontainers = Vec::with_capacity(container_lengths.len());
    for len in &container_lengths {
        let len = *len as usize;
        let end = cursor + len;
        let slice = &body[cursor..end];
        subcontainers.push(parse_container_at(slice, opts, depth + 1)?);
        cursor = end;
    }

    let data = body[cursor..cursor + data_available].to_vec();

    Ok(EofContainer {
        bytes_len: bytes.len(),
        header_len,
        types_size,
        types,
        code_sections,
        container_section_lengths: container_lengths,
        subcontainers,
        data_size,
        data,
        data_truncated,
    })
}

fn read_u8_header(bytes: &[u8], offset: &mut usize) -> Result<u8, EofError> {
    let available = bytes.len().saturating_sub(*offset);
    if available < 1 {
        return Err(EofError::TruncatedHeader {
            offset: *offset,
            needed: 1,
            available,
        });
    }
    let value = bytes[*offset];
    *offset += 1;
    Ok(value)
}

fn read_u16_header(bytes: &[u8], offset: &mut usize) -> Result<u16, EofError> {
    let available = bytes.len().saturating_sub(*offset);
    if available < 2 {
        return Err(EofError::TruncatedHeader {
            offset: *offset,
            needed: 2,
            available,
        });
    }
    let value = u16::from_be_bytes([bytes[*offset], bytes[*offset + 1]]);
    *offset += 2;
    Ok(value)
}

fn read_u32_header(bytes: &[u8], offset: &mut usize) -> Result<u32, EofError> {
    let available = bytes.len().saturating_sub(*offset);
    if available < 4 {
        return Err(EofError::TruncatedHeader {
            offset: *offset,
            needed: 4,
            available,
        });
    }
    let value = u32::from_be_bytes([
        bytes[*offset],
        bytes[*offset + 1],
        bytes[*offset + 2],
        bytes[*offset + 3],
    ]);
    *offset += 4;
    Ok(value)
}

/// A decoded EOFv1 instruction with exact immediate bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EofInstruction {
    pub pc: usize,
    pub opcode: u8,
    pub name: String,
    pub immediate: Vec<u8>,
    pub byte_len: usize,
}

/// Legacy opcodes removed/banned by EOFv1 code validation (EIP-3670 + EIP-3540).
pub fn banned_eof_opcode_name(byte: u8) -> Option<&'static str> {
    match byte {
        0x39 => Some("CODECOPY"),
        0x56 => Some("JUMP"),
        0x57 => Some("JUMPI"),
        0x58 => Some("PC"),
        0x5b => Some("JUMPDEST"),
        0xf0 => Some("CREATE"),
        0xf2 => Some("CALLCODE"),
        0xf5 => Some("CREATE2"),
        0xfe => Some("INVALID"),
        0xff => Some("SELFDESTRUCT"),
        _ => None,
    }
}

/// Disassemble a single EOFv1 code section with exact immediate widths.
///
/// This rejects banned legacy opcodes, undefined opcodes, and truncated
/// immediates. Jump/call target validation is performed separately so the
/// disassembler can be unit-tested directly.
pub fn disassemble_eof_section(
    section: usize,
    code: &[u8],
) -> Result<Vec<EofInstruction>, EofError> {
    let mut instructions = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let opcode = code[pc];
        if banned_eof_opcode_name(opcode).is_some() {
            return Err(EofError::BannedOpcode {
                section,
                pc,
                opcode,
            });
        }
        let (name, imm_len): (&'static str, usize) = match opcode {
            0xd0 => ("DATALOAD", 0),
            0xd1 => ("DATALOADN", 2),
            0xd2 => ("DATASIZE", 0),
            0xd3 => ("DATACOPY", 0),
            0xe0 => ("RJUMP", 2),
            0xe1 => ("RJUMPI", 2),
            0xe2 => {
                let available = code.len().saturating_sub(pc + 1);
                if available < 1 {
                    return Err(EofError::TruncatedImmediate {
                        section,
                        pc,
                        opcode,
                        needed: 1,
                        available,
                    });
                }
                let max_index = code[pc + 1] as usize;
                let entries = max_index
                    .checked_add(1)
                    .ok_or(EofError::BodyLengthOverflow)?;
                let imm_len = 1usize
                    .checked_add(entries.checked_mul(2).ok_or(EofError::BodyLengthOverflow)?)
                    .ok_or(EofError::BodyLengthOverflow)?;
                ("RJUMPV", imm_len)
            }
            0xe3 => ("CALLF", 2),
            0xe4 => ("RETF", 0),
            0xe5 => ("JUMPF", 2),
            0xe6 => ("DUPN", 1),
            0xe7 => ("SWAPN", 1),
            0xe8 => ("EXCHANGE", 1),
            0xec => ("EOFCREATE", 1),
            0xee => ("RETURNCONTRACT", 1),
            _ => {
                let info = decode_opcode(opcode);
                if info.name == "UNKNOWN" {
                    return Err(EofError::UndefinedOpcode {
                        section,
                        pc,
                        opcode,
                    });
                }
                (info.name, info.immediate_len as usize)
            }
        };

        let imm_start = pc + 1;
        let imm_end = imm_start
            .checked_add(imm_len)
            .ok_or(EofError::BodyLengthOverflow)?;
        if imm_end > code.len() {
            return Err(EofError::TruncatedImmediate {
                section,
                pc,
                opcode,
                needed: imm_len,
                available: code.len().saturating_sub(imm_start),
            });
        }
        let immediate = code[imm_start..imm_end].to_vec();
        instructions.push(EofInstruction {
            pc,
            opcode,
            name: name.to_string(),
            immediate,
            byte_len: 1 + imm_len,
        });
        pc = imm_end;
    }
    Ok(instructions)
}

/// Kind of inter-section control transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Callf,
    Jumpf,
}

/// Typed signature of a code section (from the type section).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CallSignature {
    pub inputs: u8,
    pub outputs: u8,
    pub max_stack_height: u16,
}

impl From<TypeEntry> for CallSignature {
    fn from(value: TypeEntry) -> Self {
        Self {
            inputs: value.inputs,
            outputs: value.outputs,
            max_stack_height: value.max_stack_height,
        }
    }
}

/// One typed edge in the inter-section call graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallEdge {
    pub from_section: usize,
    pub pc: usize,
    pub kind: CallKind,
    pub to_section: usize,
    pub caller_signature: CallSignature,
    pub callee_signature: CallSignature,
}

/// A statically resolved relative jump target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JumpTargetRecord {
    pub pc: usize,
    pub opcode: u8,
    pub target: usize,
}

/// Per-code-section analysis output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodeSectionAnalysis {
    pub index: usize,
    pub signature: TypeEntry,
    pub code_len: usize,
    pub instruction_count: usize,
    pub instructions: Vec<EofInstruction>,
    pub jump_targets: Vec<JumpTargetRecord>,
}

/// Canonical header layout summary for the deterministic JSON report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderLayout {
    pub magic: String,
    pub version: u8,
    pub header_len: usize,
    pub types_size: u16,
    pub code_section_count: usize,
    pub container_section_count: usize,
    pub data_size: u16,
    pub data_available: usize,
    pub data_truncated: bool,
    pub body_len: usize,
    pub container_len: usize,
}

/// Validated analysis of one container, with its nested subcontainer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerAnalysis {
    pub header: HeaderLayout,
    pub types: Vec<TypeEntry>,
    pub code_sections: Vec<CodeSectionAnalysis>,
    pub call_graph: Vec<CallEdge>,
    pub subcontainers: Vec<ContainerAnalysis>,
}

/// Complete deterministic analysis report for an input bytecode buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EofReport {
    pub input_len: usize,
    pub codehash: String,
    pub classification: BytecodeClass,
    pub valid: bool,
    pub errors: Vec<EofError>,
    pub container: Option<ContainerAnalysis>,
}

/// Parse and fully validate an EOFv1 container, returning its analysis tree.
pub fn parse_and_validate_eof(
    bytes: &[u8],
    opts: ParseOptions,
) -> Result<ContainerAnalysis, EofError> {
    let container = parse_eof_container(bytes, opts)?;
    validate_and_analyze_container(&container)
}

/// Validate an already parsed container tree and build the analysis tree.
pub fn validate_and_analyze_container(
    container: &EofContainer,
) -> Result<ContainerAnalysis, EofError> {
    let num_code = container.types.len();
    let mut code_sections = Vec::with_capacity(num_code);
    let mut call_graph = Vec::new();

    for (section_idx, code) in container.code_sections.iter().enumerate() {
        let instructions = disassemble_eof_section(section_idx, code)?;
        let boundaries: BTreeSet<usize> = instructions.iter().map(|i| i.pc).collect();
        let mut jump_targets = Vec::new();
        let caller_signature = CallSignature::from(container.types[section_idx]);

        for insn in &instructions {
            match insn.opcode {
                0xe0 | 0xe1 => {
                    let rel = i16::from_be_bytes([insn.immediate[0], insn.immediate[1]]) as i64;
                    let next_pc = (insn.pc + insn.byte_len) as i64;
                    let target = check_jump_target(
                        section_idx,
                        insn.pc,
                        next_pc + rel,
                        code.len(),
                        &boundaries,
                    )?;
                    jump_targets.push(JumpTargetRecord {
                        pc: insn.pc,
                        opcode: insn.opcode,
                        target,
                    });
                }
                0xe2 => {
                    let max_index = insn.immediate[0] as usize;
                    let next_pc = (insn.pc + insn.byte_len) as i64;
                    for i in 0..=max_index {
                        let start = 1 + i * 2;
                        let rel =
                            i16::from_be_bytes([insn.immediate[start], insn.immediate[start + 1]])
                                as i64;
                        let target = check_jump_target(
                            section_idx,
                            insn.pc,
                            next_pc + rel,
                            code.len(),
                            &boundaries,
                        )?;
                        jump_targets.push(JumpTargetRecord {
                            pc: insn.pc,
                            opcode: insn.opcode,
                            target,
                        });
                    }
                }
                0xe3 | 0xe5 => {
                    let target = u16::from_be_bytes([insn.immediate[0], insn.immediate[1]]);
                    let target_idx = target as usize;
                    if target_idx >= num_code {
                        return Err(EofError::CallTargetOutOfRange {
                            section: section_idx,
                            pc: insn.pc,
                            target,
                            num_code_sections: num_code,
                        });
                    }
                    if insn.opcode == 0xe3 && container.types[target_idx].is_non_returning() {
                        return Err(EofError::NonReturningCallTarget {
                            section: section_idx,
                            pc: insn.pc,
                            target,
                        });
                    }
                    let kind = if insn.opcode == 0xe3 {
                        CallKind::Callf
                    } else {
                        CallKind::Jumpf
                    };
                    call_graph.push(CallEdge {
                        from_section: section_idx,
                        pc: insn.pc,
                        kind,
                        to_section: target_idx,
                        caller_signature,
                        callee_signature: CallSignature::from(container.types[target_idx]),
                    });
                }
                0xec | 0xee => {
                    let index = insn.immediate[0];
                    let count = container.subcontainers.len();
                    if index as usize >= count {
                        return Err(EofError::ContainerIndexOutOfRange {
                            section: section_idx,
                            pc: insn.pc,
                            opcode: insn.opcode,
                            index,
                            num_container_sections: count,
                        });
                    }
                }
                _ => {}
            }
        }

        code_sections.push(CodeSectionAnalysis {
            index: section_idx,
            signature: container.types[section_idx],
            code_len: code.len(),
            instruction_count: instructions.len(),
            instructions,
            jump_targets,
        });
    }

    call_graph.sort_by_key(|edge| {
        (
            edge.from_section,
            edge.pc,
            edge.to_section,
            edge.kind,
            edge.callee_signature.inputs,
            edge.callee_signature.outputs,
        )
    });

    let mut subcontainers = Vec::with_capacity(container.subcontainers.len());
    for sub in &container.subcontainers {
        subcontainers.push(validate_and_analyze_container(sub)?);
    }

    let header = HeaderLayout {
        magic: "0xef0001".to_string(),
        version: 1,
        header_len: container.header_len,
        types_size: container.types_size,
        code_section_count: container.code_sections.len(),
        container_section_count: container.subcontainers.len(),
        data_size: container.data_size,
        data_available: container.data.len(),
        data_truncated: container.data_truncated,
        body_len: container.bytes_len.saturating_sub(container.header_len),
        container_len: container.bytes_len,
    };

    Ok(ContainerAnalysis {
        header,
        types: container.types.clone(),
        code_sections,
        call_graph,
        subcontainers,
    })
}

fn check_jump_target(
    section: usize,
    pc: usize,
    target: i64,
    code_len: usize,
    boundaries: &BTreeSet<usize>,
) -> Result<usize, EofError> {
    if target < 0 || target >= code_len as i64 {
        return Err(EofError::JumpTargetOutOfBounds {
            section,
            pc,
            target,
            code_len,
        });
    }
    let target = target as usize;
    if !boundaries.contains(&target) {
        return Err(EofError::JumpTargetNotInstructionBoundary {
            section,
            pc,
            target,
        });
    }
    Ok(target)
}

/// Analyze any bytecode buffer and produce a deterministic report, including
/// classification and validation errors for non-EOF / malformed inputs.
pub fn analyze_eof(bytes: &[u8], opts: ParseOptions) -> EofReport {
    let classification = classify_bytecode(bytes);
    let codehash = keccak256_hex(bytes);
    if classification != BytecodeClass::EofV1 {
        return EofReport {
            input_len: bytes.len(),
            codehash,
            classification,
            valid: false,
            errors: vec![EofError::NotEofV1 {
                class: classification,
            }],
            container: None,
        };
    }
    match parse_and_validate_eof(bytes, opts) {
        Ok(container) => EofReport {
            input_len: bytes.len(),
            codehash,
            classification,
            valid: true,
            errors: Vec::new(),
            container: Some(container),
        },
        Err(err) => EofReport {
            input_len: bytes.len(),
            codehash,
            classification,
            valid: false,
            errors: vec![err],
            container: None,
        },
    }
}

/// Serialize a report to deterministic pretty-printed JSON.
pub fn report_to_json(report: &EofReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ty(inputs: u8, outputs: u8, max_stack: u16) -> TypeEntry {
        TypeEntry::new(inputs, outputs, max_stack)
    }

    fn entry(max_stack: u16) -> TypeEntry {
        TypeEntry::new(0, NON_RETURNING_OUTPUT, max_stack)
    }

    fn build_eof(
        types: &[TypeEntry],
        code_sections: &[Vec<u8>],
        subcontainers: &[Vec<u8>],
        data: &[u8],
    ) -> Vec<u8> {
        build_eof_with_data_size(
            types,
            code_sections,
            subcontainers,
            data,
            u16::try_from(data.len()).expect("test data fits u16"),
        )
    }

    fn build_eof_with_data_size(
        types: &[TypeEntry],
        code_sections: &[Vec<u8>],
        subcontainers: &[Vec<u8>],
        data: &[u8],
        data_size: u16,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&EOF_MAGIC);
        out.push(0x01);
        out.extend_from_slice(&((types.len() * TYPE_ENTRY_SIZE) as u16).to_be_bytes());
        for t in types {
            out.push(t.inputs);
            out.push(t.outputs);
            out.extend_from_slice(&t.max_stack_height.to_be_bytes());
        }
        out.push(0x02);
        out.extend_from_slice(&(code_sections.len() as u16).to_be_bytes());
        for code in code_sections {
            out.extend_from_slice(&(code.len() as u16).to_be_bytes());
        }
        if !subcontainers.is_empty() {
            out.push(0x03);
            out.extend_from_slice(&(subcontainers.len() as u16).to_be_bytes());
            for sub in subcontainers {
                out.extend_from_slice(&(sub.len() as u32).to_be_bytes());
            }
        }
        out.push(0x04);
        out.extend_from_slice(&data_size.to_be_bytes());
        out.push(0x00);
        for code in code_sections {
            out.extend_from_slice(code);
        }
        for sub in subcontainers {
            out.extend_from_slice(sub);
        }
        out.extend_from_slice(data);
        out
    }

    fn minimal_eof() -> Vec<u8> {
        build_eof(&[entry(0)], &[vec![0x00]], &[], &[])
    }

    fn wrap_with_child(child: Vec<u8>) -> Vec<u8> {
        // Entry section: EOFCREATE 0, POP, STOP.
        build_eof(&[entry(2)], &[vec![0xec, 0x00, 0x50, 0x00]], &[child], &[])
    }

    #[test]
    fn classifies_eof_v1_eip7702_and_legacy() {
        assert_eq!(classify_bytecode(&minimal_eof()), BytecodeClass::EofV1);

        let mut eip7702 = vec![0xef, 0x01, 0x00];
        eip7702.extend_from_slice(&[0x11; 20]);
        assert_eq!(classify_bytecode(&eip7702), BytecodeClass::Eip7702);
        assert_eq!(
            classify_bytecode(&[0x60, 0x00, 0x60, 0x00]),
            BytecodeClass::Legacy
        );
        assert_eq!(classify_bytecode(&[0xef, 0x00]), BytecodeClass::Legacy);
        assert_eq!(classify_bytecode(&[]), BytecodeClass::Legacy);
    }

    #[test]
    fn parses_minimal_valid_eof_v1_container() {
        let bytes = minimal_eof();
        let container =
            parse_eof_container(&bytes, ParseOptions::default()).expect("minimal container parses");
        assert_eq!(container.header_len, 19);
        assert_eq!(container.types_size, 4);
        assert_eq!(container.types, vec![entry(0)]);
        assert_eq!(container.code_sections, vec![vec![0x00]]);
        assert!(container.subcontainers.is_empty());
        assert_eq!(container.data_size, 0);
        assert!(container.data.is_empty());
        assert!(!container.data_truncated);

        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::default()).expect("valid minimal EOF");
        assert_eq!(analysis.header.magic, "0xef0001");
        assert_eq!(analysis.header.version, 1);
        assert_eq!(analysis.header.code_section_count, 1);
        assert_eq!(analysis.header.container_section_count, 0);
        assert_eq!(analysis.code_sections.len(), 1);
        assert_eq!(analysis.code_sections[0].instruction_count, 1);
        assert_eq!(analysis.code_sections[0].instructions[0].name, "STOP");
        assert!(analysis.call_graph.is_empty());
        assert!(analysis.subcontainers.is_empty());
    }

    #[test]
    fn rejects_eip7702_and_legacy_as_non_eof() {
        let mut eip7702 = vec![0xef, 0x01, 0x00];
        eip7702.extend_from_slice(&[0x22; 20]);
        assert_eq!(
            parse_eof_container(&eip7702, ParseOptions::default()),
            Err(EofError::NotEofV1 {
                class: BytecodeClass::Eip7702
            })
        );
        let legacy = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
        assert_eq!(
            parse_eof_container(&legacy, ParseOptions::default()),
            Err(EofError::NotEofV1 {
                class: BytecodeClass::Legacy
            })
        );
        let report = analyze_eof(&legacy, ParseOptions::default());
        assert!(!report.valid);
        assert_eq!(report.classification, BytecodeClass::Legacy);
        assert_eq!(
            report.errors,
            vec![EofError::NotEofV1 {
                class: BytecodeClass::Legacy
            }]
        );
    }

    #[test]
    fn rejects_wrong_version_truncated_and_malformed_headers() {
        // Wrong version magic 0xef0002 classifies as legacy and is rejected.
        let mut wrong_version = minimal_eof();
        wrong_version[2] = 0x02;
        assert_eq!(classify_bytecode(&wrong_version), BytecodeClass::Legacy);
        assert!(matches!(
            parse_eof_container(&wrong_version, ParseOptions::default()),
            Err(EofError::NotEofV1 { .. })
        ));

        // Truncated header at every prefix of a valid minimal container.
        let valid = minimal_eof();
        for cut in 0..valid.len() {
            let prefix = &valid[..cut];
            let result = parse_eof_container(prefix, ParseOptions::default());
            assert!(
                result.is_err(),
                "prefix length {cut} must be rejected as malformed/truncated"
            );
        }

        // Missing header terminator (terminator byte replaced by 0xff).
        let mut bad_terminator = valid.clone();
        bad_terminator[18] = 0xff;
        assert!(matches!(
            parse_eof_container(&bad_terminator, ParseOptions::default()),
            Err(EofError::MissingHeaderTerminator { .. })
        ));

        // Missing data section before terminator.
        let mut missing_data = Vec::new();
        missing_data.extend_from_slice(&EOF_MAGIC);
        missing_data.extend_from_slice(&[
            0x01, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        ]);
        assert!(matches!(
            parse_eof_container(&missing_data, ParseOptions::default()),
            Err(EofError::UnexpectedSectionKind {
                found: 0x00,
                expected: 0x04,
                ..
            })
        ));
    }

    #[test]
    fn rejects_out_of_order_and_duplicate_sections() {
        let mut out_of_order = Vec::new();
        out_of_order.extend_from_slice(&EOF_MAGIC);
        out_of_order.extend_from_slice(&[0x02, 0x00, 0x01, 0x00, 0x01]);
        assert!(matches!(
            parse_eof_container(&out_of_order, ParseOptions::default()),
            Err(EofError::UnexpectedSectionKind {
                found: 0x02,
                expected: 0x01,
                ..
            })
        ));

        // Duplicate type section where code section is expected.
        let mut duplicate_types = Vec::new();
        duplicate_types.extend_from_slice(&EOF_MAGIC);
        duplicate_types
            .extend_from_slice(&[0x01, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x04]);
        assert!(matches!(
            parse_eof_container(&duplicate_types, ParseOptions::default()),
            Err(EofError::UnexpectedSectionKind {
                found: 0x01,
                expected: 0x02,
                ..
            })
        ));

        // Duplicate container section where data section is expected.
        let mut duplicate_containers = Vec::new();
        duplicate_containers.extend_from_slice(&EOF_MAGIC);
        duplicate_containers.extend_from_slice(&[
            0x01, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x00,
        ]);
        assert!(matches!(
            parse_eof_container(&duplicate_containers, ParseOptions::default()),
            Err(EofError::UnexpectedSectionKind {
                found: 0x03,
                expected: 0x04,
                ..
            })
        ));
    }

    #[test]
    fn rejects_types_size_and_entry_type_invariants() {
        // types_size not a multiple of 4.
        let mut not_multiple = Vec::new();
        not_multiple.extend_from_slice(&EOF_MAGIC);
        not_multiple.extend_from_slice(&[0x01, 0x00, 0x03]);
        assert_eq!(
            parse_eof_container(&not_multiple, ParseOptions::default()),
            Err(EofError::TypesSizeNotMultipleOfFour { types_size: 3 })
        );

        // types_size == 4 * num_code violated: declare two code sections but one type.
        let mut mismatch = Vec::new();
        mismatch.extend_from_slice(&EOF_MAGIC);
        mismatch.extend_from_slice(&[
            0x01, 0x00, 0x04, 0x00, 0x80, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01,
            0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(
            parse_eof_container(&mismatch, ParseOptions::default()),
            Err(EofError::InvalidTypesSize {
                types_size: 4,
                num_code_sections: 2
            })
        );

        // Entry section must have (inputs=0, outputs=0x80).
        let wrong_entry = build_eof(&[ty(1, 0x80, 4)], &[vec![0x00]], &[], &[]);
        assert_eq!(
            parse_eof_container(&wrong_entry, ParseOptions::default()),
            Err(EofError::EntryPointTypeInvalid {
                inputs: 1,
                outputs: 0x80
            })
        );
        let returning_entry = build_eof(&[ty(0, 0x00, 4)], &[vec![0x00]], &[], &[]);
        assert!(matches!(
            parse_eof_container(&returning_entry, ParseOptions::default()),
            Err(EofError::EntryPointTypeInvalid { outputs: 0, .. })
        ));

        // max_stack_height below inputs is rejected.
        let bad_stack = build_eof(
            &[entry(1), ty(2, 0, 1)],
            &[vec![0x00], vec![0x00]],
            &[],
            &[],
        );
        assert!(matches!(
            parse_eof_container(&bad_stack, ParseOptions::default()),
            Err(EofError::MaxStackBelowInputs {
                section: 1,
                max_stack_height: 1,
                inputs: 2
            })
        ));

        // Invalid outputs > 0x80.
        let bad_outputs = build_eof(
            &[entry(0), ty(0, 0x81, 1)],
            &[vec![0x00], vec![0x00]],
            &[],
            &[],
        );
        assert!(matches!(
            parse_eof_container(&bad_outputs, ParseOptions::default()),
            Err(EofError::InvalidTypeOutput {
                section: 1,
                outputs: 0x81
            })
        ));
    }

    #[test]
    fn rejects_invalid_section_lengths_and_body_accounting() {
        // Zero code sections.
        let mut zero_code = Vec::new();
        zero_code.extend_from_slice(&EOF_MAGIC);
        zero_code.extend_from_slice(&[0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]);
        assert_eq!(
            parse_eof_container(&zero_code, ParseOptions::default()),
            Err(EofError::ZeroCodeSections)
        );

        // Zero code section length.
        let mut zero_len = minimal_eof();
        // Code section length field is at bytes 13..15 (00 01).
        zero_len[13] = 0x00;
        zero_len[14] = 0x00;
        assert_eq!(
            parse_eof_container(&zero_len, ParseOptions::default()),
            Err(EofError::InvalidCodeSectionLength { index: 0 })
        );

        // Zero container section length.
        let mut zero_container = minimal_eof();
        // Insert a container section header before data (offset 15).
        let mut with_zero_container = Vec::new();
        with_zero_container.extend_from_slice(&zero_container[..15]);
        with_zero_container.extend_from_slice(&[0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        with_zero_container.extend_from_slice(&zero_container[15..]);
        zero_container = with_zero_container;
        assert_eq!(
            parse_eof_container(&zero_container, ParseOptions::default()),
            Err(EofError::ZeroContainerSectionLength { index: 0 })
        );

        // Truncated body: declared code length 2 but only one byte present.
        let mut truncated = minimal_eof();
        // Change code length from 1 to 2 and keep only one body byte.
        truncated[13] = 0x00;
        truncated[14] = 0x02;
        assert!(matches!(
            parse_eof_container(&truncated, ParseOptions::default()),
            Err(EofError::TruncatedBody { .. })
        ));

        // Trailing bytes beyond declared body.
        let mut trailing = minimal_eof();
        trailing.push(0xaa);
        assert_eq!(
            parse_eof_container(&trailing, ParseOptions::default()),
            Err(EofError::TrailingBytes { extra: 1 })
        );
    }

    #[test]
    fn supports_deployed_truncated_data_only_when_enabled() {
        let bytes = build_eof_with_data_size(&[entry(0)], &[vec![0x00]], &[], &[1, 2, 3, 4], 16);
        assert_eq!(
            parse_eof_container(&bytes, ParseOptions::default()),
            Err(EofError::TruncatedDataSection {
                declared: 16,
                available: 4
            })
        );
        let container = parse_eof_container(&bytes, ParseOptions::deployed())
            .expect("deployed container allows truncated data");
        assert!(container.data_truncated);
        assert_eq!(container.data, vec![1, 2, 3, 4]);
        assert_eq!(container.data_size, 16);

        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::deployed()).expect("valid deployed EOF");
        assert_eq!(analysis.header.data_size, 16);
        assert_eq!(analysis.header.data_available, 4);
        assert!(analysis.header.data_truncated);

        // More data bytes than declared is always rejected.
        let overflow = build_eof_with_data_size(&[entry(0)], &[vec![0x00]], &[], &[1, 2, 3], 2);
        assert_eq!(
            parse_eof_container(&overflow, ParseOptions::deployed()),
            Err(EofError::TrailingBytes { extra: 1 })
        );
    }

    #[test]
    fn rejects_banned_legacy_opcodes_and_undefined_opcodes() {
        let banned = [0x39u8, 0x56, 0x57, 0x58, 0x5b, 0xf0, 0xf2, 0xf5, 0xfe, 0xff];
        for opcode in banned {
            let bytes = build_eof(&[entry(0)], &[vec![opcode, 0x00]], &[], &[]);
            let result = parse_and_validate_eof(&bytes, ParseOptions::default());
            assert_eq!(
                result,
                Err(EofError::BannedOpcode {
                    section: 0,
                    pc: 0,
                    opcode
                }),
                "opcode 0x{opcode:02x} must be rejected"
            );
        }

        // Undefined opcode 0x0c.
        let undefined = build_eof(&[entry(0)], &[vec![0x0c, 0x00]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&undefined, ParseOptions::default()),
            Err(EofError::UndefinedOpcode {
                section: 0,
                pc: 0,
                opcode: 0x0c
            })
        );
    }

    #[test]
    fn disassembles_eof_specific_opcodes_with_exact_immediates() {
        let mut code = Vec::new();
        code.extend_from_slice(&[0xd0, 0xd1, 0x00, 0x20, 0xd2, 0xd3]);
        code.extend_from_slice(&[0xe0, 0x00, 0x02, 0xe1, 0xff, 0xf0]);
        code.extend_from_slice(&[0xe2, 0x01, 0x00, 0x04, 0x00, 0x06]);
        code.extend_from_slice(&[0xe3, 0x00, 0x01, 0xe4, 0xe5, 0x00, 0x01]);
        code.extend_from_slice(&[0xe6, 0x0f, 0xe7, 0x0f, 0xe8, 0x0f]);
        code.extend_from_slice(&[0xec, 0x00, 0xee, 0x00]);
        code.extend_from_slice(&[0x5f, 0x60, 0xaa]);
        code.push(0x7f);
        code.extend_from_slice(&[0xbb; 32]);
        code.push(0x00);

        let insns = disassemble_eof_section(0, &code).expect("all opcodes decode");
        let names: Vec<&str> = insns.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "DATALOAD",
                "DATALOADN",
                "DATASIZE",
                "DATACOPY",
                "RJUMP",
                "RJUMPI",
                "RJUMPV",
                "CALLF",
                "RETF",
                "JUMPF",
                "DUPN",
                "SWAPN",
                "EXCHANGE",
                "EOFCREATE",
                "RETURNCONTRACT",
                "PUSH0",
                "PUSH1",
                "PUSH32",
                "STOP",
            ]
        );
        let expected: &[(usize, usize, usize)] = &[
            (0, 1, 0),
            (1, 3, 2),
            (4, 1, 0),
            (5, 1, 0),
            (6, 3, 2),
            (9, 3, 2),
            (12, 6, 5),
            (18, 3, 2),
            (21, 1, 0),
            (22, 3, 2),
            (25, 2, 1),
            (27, 2, 1),
            (29, 2, 1),
            (31, 2, 1),
            (33, 2, 1),
            (35, 1, 0),
            (36, 2, 1),
            (38, 33, 32),
            (71, 1, 0),
        ];
        for (insn, (pc, byte_len, imm_len)) in insns.iter().zip(expected) {
            assert_eq!(insn.pc, *pc, "pc mismatch for {}", insn.name);
            assert_eq!(insn.byte_len, *byte_len, "len mismatch for {}", insn.name);
            assert_eq!(insn.immediate.len(), *imm_len, "imm for {}", insn.name);
        }
        assert_eq!(insns[1].immediate, vec![0x00, 0x20]);
        assert_eq!(insns[6].immediate, vec![0x01, 0x00, 0x04, 0x00, 0x06]);
    }

    #[test]
    fn resolves_rjump_forward_and_backward_loop() {
        // pc0: RJUMPI +3 -> target pc6
        // pc3: RJUMP -6  -> target pc0
        // pc6: STOP
        let code = vec![0xe1, 0x00, 0x03, 0xe0, 0xff, 0xfa, 0x00];
        let bytes = build_eof(&[entry(1)], &[code], &[], &[]);
        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::default()).expect("valid rjump loop");
        let section = &analysis.code_sections[0];
        assert_eq!(section.jump_targets.len(), 2);
        assert_eq!(section.jump_targets[0].pc, 0);
        assert_eq!(section.jump_targets[0].target, 6);
        assert_eq!(section.jump_targets[1].pc, 3);
        assert_eq!(section.jump_targets[1].target, 0);
    }

    #[test]
    fn resolves_rjumpv_multiway_targets() {
        // pc0: RJUMPV max_index=2, 3 targets relative to pc8: 8, 10, 12
        // pc8: PUSH1 0xaa, pc10: PUSH1 0xbb, pc12: STOP
        let mut code = vec![0xe2, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x04];
        code.extend_from_slice(&[0x60, 0xaa, 0x60, 0xbb, 0x00]);
        let bytes = build_eof(&[entry(1)], &[code], &[], &[]);
        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::default()).expect("valid rjumpv");
        let targets: Vec<usize> = analysis.code_sections[0]
            .jump_targets
            .iter()
            .map(|j| j.target)
            .collect();
        assert_eq!(targets, vec![8, 10, 12]);
    }

    #[test]
    fn rejects_jump_into_push_immediate_and_out_of_bounds() {
        // pc0: PUSH1 0x00 (imm at pc1), pc2: RJUMP with target pc1 (mid-immediate).
        let code = vec![0x60, 0x00, 0xe0, 0xff, 0xfc];
        let bytes = build_eof(&[entry(1)], &[code], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes, ParseOptions::default()),
            Err(EofError::JumpTargetNotInstructionBoundary {
                section: 0,
                pc: 2,
                target: 1
            })
        );

        // Positive out-of-bounds target.
        let code_oob = vec![0xe0, 0x00, 0x01, 0x00];
        let bytes_oob = build_eof(&[entry(0)], &[code_oob], &[], &[]);
        assert!(matches!(
            parse_and_validate_eof(&bytes_oob, ParseOptions::default()),
            Err(EofError::JumpTargetOutOfBounds {
                section: 0,
                pc: 0,
                target: 4,
                code_len: 4
            })
        ));

        // Negative out-of-bounds target.
        let code_neg = vec![0xe0, 0xff, 0xf0, 0x00];
        let bytes_neg = build_eof(&[entry(0)], &[code_neg], &[], &[]);
        assert!(matches!(
            parse_and_validate_eof(&bytes_neg, ParseOptions::default()),
            Err(EofError::JumpTargetOutOfBounds {
                section: 0,
                pc: 0,
                target: -13,
                code_len: 4
            })
        ));

        // RJUMPV entry landing inside a PUSH1 immediate.
        let mut code_table = vec![0xe2, 0x01, 0x00, 0x00, 0x00, 0x01];
        code_table.extend_from_slice(&[0x60, 0xaa, 0x60, 0xbb, 0x00]);
        let bytes_table = build_eof(&[entry(2)], &[code_table], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes_table, ParseOptions::default()),
            Err(EofError::JumpTargetNotInstructionBoundary {
                section: 0,
                pc: 0,
                target: 7
            })
        );
    }

    #[test]
    fn builds_typed_call_graph_with_callf_retf_and_jumpf() {
        let types = [entry(2), ty(0, 0, 3), ty(0, 0, 3), ty(0, 0, 3)];
        let code_sections = vec![
            vec![0xe3, 0x00, 0x01, 0x00], // CALLF 1; STOP
            vec![0xe3, 0x00, 0x02, 0xe4], // CALLF 2; RETF
            vec![0xe5, 0x00, 0x03],       // JUMPF 3
            vec![0xe4],                   // RETF
        ];
        let bytes = build_eof(&types, &code_sections, &[], &[]);
        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::default()).expect("valid call graph");
        assert_eq!(analysis.call_graph.len(), 3);
        assert_eq!(analysis.call_graph[0].from_section, 0);
        assert_eq!(analysis.call_graph[0].kind, CallKind::Callf);
        assert_eq!(analysis.call_graph[0].to_section, 1);
        assert_eq!(analysis.call_graph[0].caller_signature.inputs, 0);
        assert_eq!(
            analysis.call_graph[0].caller_signature.outputs,
            NON_RETURNING_OUTPUT
        );
        assert_eq!(analysis.call_graph[0].callee_signature.outputs, 0);
        assert_eq!(analysis.call_graph[1].from_section, 1);
        assert_eq!(analysis.call_graph[1].kind, CallKind::Callf);
        assert_eq!(analysis.call_graph[1].to_section, 2);
        assert_eq!(analysis.call_graph[2].from_section, 2);
        assert_eq!(analysis.call_graph[2].kind, CallKind::Jumpf);
        assert_eq!(analysis.call_graph[2].to_section, 3);
        assert_eq!(analysis.call_graph[2].callee_signature.max_stack_height, 3);
    }

    #[test]
    fn rejects_callf_out_of_range_and_non_returning_target() {
        let out_of_range = build_eof(&[entry(1)], &[vec![0xe3, 0x00, 0x05, 0x00]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&out_of_range, ParseOptions::default()),
            Err(EofError::CallTargetOutOfRange {
                section: 0,
                pc: 0,
                target: 5,
                num_code_sections: 1
            })
        );

        let call_entry = build_eof(
            &[entry(1), ty(0, 0, 1)],
            &[vec![0x00], vec![0xe3, 0x00, 0x00, 0xe4]],
            &[],
            &[],
        );
        assert_eq!(
            parse_and_validate_eof(&call_entry, ParseOptions::default()),
            Err(EofError::NonReturningCallTarget {
                section: 1,
                pc: 0,
                target: 0
            })
        );

        let jumpf_oob = build_eof(&[entry(1)], &[vec![0xe5, 0x00, 0x09, 0x00]], &[], &[]);
        assert!(matches!(
            parse_and_validate_eof(&jumpf_oob, ParseOptions::default()),
            Err(EofError::CallTargetOutOfRange { target: 9, .. })
        ));
    }

    #[test]
    fn parses_nested_subcontainers_with_eofcreate_and_returncontract() {
        let inner_a = build_eof(&[entry(0)], &[vec![0xe4]], &[], &[]);
        let inner_b = build_eof(
            &[entry(1), ty(0, 0, 1)],
            &[vec![0x00], vec![0xe4]],
            &[],
            &[],
        );
        let outer_types = [entry(3)];
        let outer_code = vec![0xec, 0x00, 0xee, 0x01, 0x00];
        let outer = build_eof(
            &outer_types,
            &[outer_code],
            &[inner_a, inner_b],
            &[0xde, 0xad],
        );
        let analysis =
            parse_and_validate_eof(&outer, ParseOptions::default()).expect("nested EOF valid");
        assert_eq!(analysis.header.container_section_count, 2);
        assert_eq!(analysis.subcontainers.len(), 2);
        assert_eq!(analysis.subcontainers[0].code_sections.len(), 1);
        assert_eq!(analysis.subcontainers[1].code_sections.len(), 2);
        assert_eq!(analysis.subcontainers[1].types.len(), 2);
        assert_eq!(analysis.header.data_available, 2);

        // EOFCREATE index out of range.
        let bad_outer = build_eof(
            &[entry(2)],
            &[vec![0xec, 0x05, 0x00]],
            &[build_eof(&[entry(0)], &[vec![0x00]], &[], &[])],
            &[],
        );
        assert_eq!(
            parse_and_validate_eof(&bad_outer, ParseOptions::default()),
            Err(EofError::ContainerIndexOutOfRange {
                section: 0,
                pc: 0,
                opcode: 0xec,
                index: 5,
                num_container_sections: 1
            })
        );

        // RETURNCONTRACT index out of range when there are no container sections.
        let no_containers = build_eof(&[entry(1)], &[vec![0xee, 0x00, 0x00]], &[], &[]);
        assert!(matches!(
            parse_and_validate_eof(&no_containers, ParseOptions::default()),
            Err(EofError::ContainerIndexOutOfRange {
                opcode: 0xee,
                index: 0,
                num_container_sections: 0,
                ..
            })
        ));
    }

    #[test]
    fn enforces_strict_subcontainer_depth_cap() {
        // Build 4 wrappers around the minimal container.
        let mut nested = minimal_eof();
        for _ in 0..4 {
            nested = wrap_with_child(nested);
        }
        let opts = ParseOptions {
            max_depth: 3,
            ..ParseOptions::default()
        };
        assert_eq!(
            parse_eof_container(&nested, opts),
            Err(EofError::DepthExceeded { depth: 4, max: 3 })
        );
        // At exactly the cap (3 wrappers) parsing succeeds.
        let mut ok_nested = minimal_eof();
        for _ in 0..3 {
            ok_nested = wrap_with_child(ok_nested);
        }
        let ok = parse_eof_container(&ok_nested, opts).expect("depth 3 allowed");
        assert_eq!(ok.subcontainers[0].subcontainers[0].subcontainers.len(), 1);
    }

    #[test]
    fn rejects_truncated_immediates() {
        // RJUMP with only one immediate byte.
        let bytes = build_eof(&[entry(0)], &[vec![0xe0, 0x00]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes, ParseOptions::default()),
            Err(EofError::TruncatedImmediate {
                section: 0,
                pc: 0,
                opcode: 0xe0,
                needed: 2,
                available: 1
            })
        );

        // RJUMPV max_index present but table truncated.
        let bytes_table = build_eof(&[entry(0)], &[vec![0xe2, 0x02, 0x00, 0x01]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes_table, ParseOptions::default()),
            Err(EofError::TruncatedImmediate {
                section: 0,
                pc: 0,
                opcode: 0xe2,
                needed: 7,
                available: 3
            })
        );

        // Truncated PUSH32 immediate.
        let bytes_push = build_eof(&[entry(0)], &[vec![0x7f, 0xaa, 0xbb]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes_push, ParseOptions::default()),
            Err(EofError::TruncatedImmediate {
                section: 0,
                pc: 0,
                opcode: 0x7f,
                needed: 32,
                available: 2
            })
        );

        // Truncated RJUMPV max_index byte itself.
        let bytes_table_header = build_eof(&[entry(0)], &[vec![0xe2]], &[], &[]);
        assert_eq!(
            parse_and_validate_eof(&bytes_table_header, ParseOptions::default()),
            Err(EofError::TruncatedImmediate {
                section: 0,
                pc: 0,
                opcode: 0xe2,
                needed: 1,
                available: 0
            })
        );
    }

    #[test]
    fn handles_adversarial_24kib_container_and_size_cap() {
        // Minimal header overhead for one code section, no containers, no data is 19 bytes.
        let code_len = MAX_EOF_CONTAINER_SIZE - 19;
        let code = vec![0x00; code_len];
        let bytes = build_eof(&[entry(0)], &[code], &[], &[]);
        assert_eq!(bytes.len(), MAX_EOF_CONTAINER_SIZE);
        let analysis =
            parse_and_validate_eof(&bytes, ParseOptions::default()).expect("24 KiB container ok");
        assert_eq!(analysis.code_sections[0].code_len, code_len);
        assert_eq!(analysis.code_sections[0].instruction_count, code_len);

        // One byte over the cap is rejected cleanly.
        let mut over = bytes.clone();
        over.push(0x00);
        assert_eq!(
            parse_eof_container(&over, ParseOptions::default()),
            Err(EofError::ContainerTooLarge {
                size: MAX_EOF_CONTAINER_SIZE + 1,
                max: MAX_EOF_CONTAINER_SIZE
            })
        );
    }

    #[test]
    fn deterministic_json_report_contains_expected_structure() {
        let inner = build_eof(&[entry(0)], &[vec![0xe4]], &[], &[]);
        let types = [entry(2), ty(0, 0, 1)];
        let code_sections = vec![vec![0xe3, 0x00, 0x01, 0xe4], vec![0xe5, 0x00, 0x01, 0xe4]];
        let bytes = build_eof(&types, &code_sections, &[inner], &[0xaa, 0xbb]);

        let report_a = analyze_eof(&bytes, ParseOptions::default());
        let report_b = analyze_eof(&bytes, ParseOptions::default());
        assert!(report_a.valid);
        assert!(report_a.errors.is_empty());
        assert_eq!(report_a, report_b);

        let json_a = report_to_json(&report_a).expect("serialize report");
        let json_b = report_to_json(&report_b).expect("serialize report");
        assert_eq!(json_a, json_b);

        let value: serde_json::Value = serde_json::from_str(&json_a).expect("valid JSON");
        assert_eq!(value["classification"], "eof_v1");
        assert_eq!(value["valid"], true);
        assert_eq!(value["errors"].as_array().expect("errors array").len(), 0);
        assert_eq!(value["container"]["header"]["magic"], "0xef0001");
        assert_eq!(value["container"]["header"]["version"], 1);
        assert_eq!(value["container"]["header"]["code_section_count"], 2);
        assert_eq!(value["container"]["header"]["container_section_count"], 1);
        assert_eq!(
            value["container"]["types"].as_array().expect("types").len(),
            2
        );
        assert_eq!(
            value["container"]["code_sections"]
                .as_array()
                .expect("sections")
                .len(),
            2
        );
        assert_eq!(
            value["container"]["call_graph"]
                .as_array()
                .expect("call graph")
                .len(),
            2
        );
        assert_eq!(
            value["container"]["subcontainers"]
                .as_array()
                .expect("subcontainers")
                .len(),
            1
        );

        // Invalid report still serializes deterministically with structured errors.
        let invalid = analyze_eof(&[0x60, 0x00], ParseOptions::default());
        assert!(!invalid.valid);
        let invalid_json = report_to_json(&invalid).expect("serialize invalid report");
        let invalid_value: serde_json::Value =
            serde_json::from_str(&invalid_json).expect("valid invalid-report JSON");
        assert_eq!(invalid_value["classification"], "legacy");
        assert_eq!(invalid_value["valid"], false);
        assert_eq!(invalid_value["errors"][0]["kind"], "not_eof_v1");
    }
}
