//! Expressions over EVM words. They are public, but no report is made from them any more.

use serde::Serialize;

/// What an EVM word was computed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SymExpr {
    Const(String),
    ConstU64(u64),
    CalldataLoad(Box<SymExpr>),
    CalldataSize,
    Caller,
    CallValue,
    Origin,
    Address,
    Timestamp,
    BlockNumber,
    ChainId,
    SLoad(Box<SymExpr>),
    TLoad(Box<SymExpr>),
    MLoad(Box<SymExpr>),
    Keccak256 {
        offset: Box<SymExpr>,
        size: Box<SymExpr>,
    },
    MappingSlot {
        base_slot: u64,
        key: Box<SymExpr>,
    },
    BinOp {
        op: &'static str,
        lhs: Box<SymExpr>,
        rhs: Box<SymExpr>,
    },
    UnaryOp {
        op: &'static str,
        arg: Box<SymExpr>,
    },
    StackInput(usize),
    Unknown(String),
}

impl SymExpr {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SymExpr::ConstU64(v) => Some(*v),
            _ => None,
        }
    }

    /// Borrow the raw hex payload of a constant whose value did not fit in `u64`.
    pub fn as_const_hex(&self) -> Option<&str> {
        match self {
            SymExpr::Const(h) => Some(h),
            _ => None,
        }
    }

    pub fn format_short(&self) -> String {
        match self {
            SymExpr::ConstU64(v) => format!("0x{v:x}"),
            SymExpr::Const(h) => h.clone(),
            SymExpr::CalldataLoad(off) => format!("calldata[{}]", off.format_short()),
            SymExpr::CalldataSize => "calldatasize".to_string(),
            SymExpr::Caller => "msg.sender".to_string(),
            SymExpr::CallValue => "msg.value".to_string(),
            SymExpr::Origin => "tx.origin".to_string(),
            SymExpr::Address => "address(this)".to_string(),
            SymExpr::Timestamp => "block.timestamp".to_string(),
            SymExpr::BlockNumber => "block.number".to_string(),
            SymExpr::ChainId => "block.chainid".to_string(),
            SymExpr::SLoad(slot) => format!("sload({})", slot.format_short()),
            SymExpr::TLoad(slot) => format!("tload({})", slot.format_short()),
            SymExpr::MLoad(off) => format!("mload({})", off.format_short()),
            SymExpr::Keccak256 { offset, size } => {
                format!(
                    "keccak256({}, {})",
                    offset.format_short(),
                    size.format_short()
                )
            }
            SymExpr::MappingSlot { base_slot, key } => {
                format!("mapping[slot=0x{base_slot:x}][{}]", key.format_short())
            }
            SymExpr::BinOp { op, lhs, rhs } => {
                format!("({} {} {})", lhs.format_short(), op, rhs.format_short())
            }
            SymExpr::UnaryOp { op, arg } => format!("({op} {})", arg.format_short()),
            SymExpr::StackInput(i) => format!("arg_stack_{i}"),
            SymExpr::Unknown(s) => s.clone(),
        }
    }
}
