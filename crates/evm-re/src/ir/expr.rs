//! Symbolic expression DAG for per-block EVM stack lifting.

use serde::Serialize;

/// Maximum supported symbolic expression tree depth.
///
/// Keeping lifted expressions shallow guarantees that recursive operations
/// (`Clone`, `Drop`, `Debug`, `format_short`) cannot overflow the stack even on
/// adversarial bytecode with long `ADD`/`MUL`/`KECCAK256` chains. The bound is
/// deliberately tight (12) so even repeated `DUP` cloning stays O(1) work.
pub(crate) const MAX_EXPR_DEPTH: usize = 12;

/// Maximum number of nodes in a lifted symbolic expression tree.
///
/// Prevents exponential blowup from repeated `DUP`+binary-op sequences such as
/// `DUP1; ADD`, which otherwise double the tree size on every operation, and
/// keeps the O(n) cloned growth of repeated `MLOAD; ADD; MSTORE` chains tiny.
/// Oversized expressions collapse to `SymExpr::Unknown`.
pub(crate) const MAX_EXPR_NODES: usize = 64;

/// Lightweight symbolic expression recovered during per-block stack lifting.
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

    /// Iteratively measure whether this expression stays within the configured
    /// depth and node budgets. Iterative on purpose so it is safe even if called
    /// on an externally constructed deeply nested value.
    fn within_budget(&self) -> bool {
        let mut work: Vec<(&SymExpr, usize)> = vec![(self, 1)];
        let mut nodes = 0usize;
        while let Some((expr, depth)) = work.pop() {
            nodes += 1;
            if nodes > MAX_EXPR_NODES || depth > MAX_EXPR_DEPTH {
                return false;
            }
            match expr {
                SymExpr::CalldataLoad(arg)
                | SymExpr::SLoad(arg)
                | SymExpr::TLoad(arg)
                | SymExpr::MLoad(arg)
                | SymExpr::UnaryOp { arg, .. } => work.push((arg, depth + 1)),
                SymExpr::Keccak256 { offset, size } => {
                    work.push((offset, depth + 1));
                    work.push((size, depth + 1));
                }
                SymExpr::MappingSlot { key, .. } => work.push((key, depth + 1)),
                SymExpr::BinOp { lhs, rhs, .. } => {
                    work.push((lhs, depth + 1));
                    work.push((rhs, depth + 1));
                }
                SymExpr::Const(_)
                | SymExpr::ConstU64(_)
                | SymExpr::CalldataSize
                | SymExpr::Caller
                | SymExpr::CallValue
                | SymExpr::Origin
                | SymExpr::Address
                | SymExpr::Timestamp
                | SymExpr::BlockNumber
                | SymExpr::ChainId
                | SymExpr::StackInput(_)
                | SymExpr::Unknown(_) => {}
            }
        }
        true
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

/// Return `expr` if it stays within the depth/node budgets, otherwise drop it and
/// construct the supplied shallow fallback expression.
pub(crate) fn bound_or_unknown(expr: SymExpr, fallback: impl FnOnce() -> SymExpr) -> SymExpr {
    if expr.within_budget() {
        expr
    } else {
        drop(expr);
        fallback()
    }
}

/// Return true when an expression is within the depth/node budgets.
pub(crate) fn is_bounded(expr: &SymExpr) -> bool {
    expr.within_budget()
}

/// Fold constant `u64` binary operations.
///
/// Operands are in EVM stack order: `lhs` is the top of stack (first popped), `rhs` is
/// the second popped value. Shifts beyond 64 bits are left symbolic because EVM arithmetic
/// is 256-bit wide.
pub(crate) fn fold_binop(op: u8, lhs: &SymExpr, rhs: &SymExpr) -> Option<SymExpr> {
    let (SymExpr::ConstU64(a), SymExpr::ConstU64(b)) = (lhs, rhs) else {
        return None;
    };
    let res = match op {
        0x01 => a.wrapping_add(*b),
        0x02 => a.wrapping_mul(*b),
        0x03 => a.wrapping_sub(*b),
        0x04 if *b != 0 => a / b,
        0x06 if *b != 0 => a % b,
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x1b if *a < 64 => b.wrapping_shl(*a as u32),
        0x1c if *a < 64 => b.wrapping_shr(*a as u32),
        _ => return None,
    };
    Some(SymExpr::ConstU64(res))
}
