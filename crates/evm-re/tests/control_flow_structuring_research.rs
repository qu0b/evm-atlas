//! Standalone Stage-3 control-flow structuring research prototype.
//!
//! This offline test module experiments with turning raw EVM basic-block CFGs into a
//! clean structured `Stmt` AST (require guards, if/else, while, switch, labeled-goto
//! fallback) plus a deterministic pseudo-Solidity renderer and a structural coverage
//! invariant check. It intentionally lives only in `tests/` so it stays conflict-free
//! with the production Wave-1 passes.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::disassemble;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const EXIT: usize = usize::MAX;
const MAX_NESTING: usize = 64;
const MAX_STEPS: usize = 1_000_000;

// ---------------------------------------------------------------------------
// Expressions used for branch conditions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const(u64),
    BigConst(String),
    Var(String),
    Not(Box<Expr>),
    IsZero(Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    BinOp(String, Box<Expr>, Box<Expr>),
}

impl Expr {
    fn var(name: &str) -> Self {
        Self::Var(name.to_string())
    }

    fn c(value: u64) -> Self {
        Self::Const(value)
    }

    fn eq(a: Expr, b: Expr) -> Self {
        if is_const_like(&a) && !is_const_like(&b) {
            Self::Eq(Box::new(b), Box::new(a))
        } else {
            Self::Eq(Box::new(a), Box::new(b))
        }
    }
}

fn is_const_like(e: &Expr) -> bool {
    matches!(e, Expr::Const(_) | Expr::BigConst(_))
}

fn render_atom(e: &Expr) -> String {
    match e {
        Expr::And(..) | Expr::Or(..) | Expr::BinOp(..) => format!("({})", render_expr(e)),
        _ => render_expr(e),
    }
}

fn render_expr(e: &Expr) -> String {
    match e {
        Expr::Const(0) => "0".to_string(),
        Expr::Const(v) if *v < 16 => v.to_string(),
        Expr::Const(v) => format!("0x{v:x}"),
        Expr::BigConst(h) => format!("0x{h}"),
        Expr::Var(s) => s.clone(),
        Expr::Not(x) => format!("!{}", render_atom(x)),
        Expr::IsZero(x) => format!("{} == 0", render_atom(x)),
        Expr::Eq(a, b) => format!("{} == {}", render_expr(a), render_expr(b)),
        Expr::Ne(a, b) => format!("{} != {}", render_expr(a), render_expr(b)),
        Expr::Gt(a, b) => format!("{} > {}", render_expr(a), render_expr(b)),
        Expr::Lt(a, b) => format!("{} < {}", render_expr(a), render_expr(b)),
        Expr::Ge(a, b) => format!("{} >= {}", render_expr(a), render_expr(b)),
        Expr::Le(a, b) => format!("{} <= {}", render_expr(a), render_expr(b)),
        Expr::And(a, b) => format!("({} && {})", render_expr(a), render_expr(b)),
        Expr::Or(a, b) => format!("({} || {})", render_expr(a), render_expr(b)),
        Expr::BinOp(op, a, b) => format!("({} {op} {})", render_expr(a), render_expr(b)),
    }
}

fn negate(e: Expr) -> Expr {
    match e {
        Expr::Not(x) => *x,
        Expr::IsZero(x) => Expr::Ne(x, Box::new(Expr::Const(0))),
        Expr::Eq(a, b) => Expr::Ne(a, b),
        Expr::Ne(a, b) => Expr::Eq(a, b),
        Expr::Gt(a, b) => Expr::Le(a, b),
        Expr::Lt(a, b) => Expr::Ge(a, b),
        Expr::Ge(a, b) => Expr::Lt(a, b),
        Expr::Le(a, b) => Expr::Gt(a, b),
        Expr::Var(name) if name == "CALLVALUE" => {
            Expr::Eq(Box::new(Expr::Var(name)), Box::new(Expr::Const(0)))
        }
        other => Expr::Not(Box::new(other)),
    }
}

// ---------------------------------------------------------------------------
// Structured AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SwitchCase {
    value: String,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Stmt {
    RevertGuard {
        cond: String,
        reason: Option<String>,
        blocks: Vec<usize>,
    },
    IfElse {
        cond: String,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        blocks: Vec<usize>,
    },
    While {
        cond: String,
        body: Vec<Stmt>,
        blocks: Vec<usize>,
    },
    Switch {
        expr: String,
        cases: Vec<SwitchCase>,
        default: Vec<Stmt>,
        blocks: Vec<usize>,
    },
    Return {
        pc: usize,
        value: Option<String>,
        ops: Vec<String>,
    },
    Revert {
        pc: usize,
        reason: Option<String>,
        ops: Vec<String>,
    },
    BlockOps {
        pc: usize,
        ops: Vec<String>,
    },
    Break,
    Continue,
    Label {
        pc: usize,
    },
    Goto {
        target: usize,
    },
    CondGoto {
        cond: String,
        true_target: usize,
        false_target: usize,
    },
    IrreducibleLoop {
        header: usize,
        entries: Vec<usize>,
        body: Vec<Stmt>,
        blocks: Vec<usize>,
    },
}

// ---------------------------------------------------------------------------
// Normalized function CFG
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Term {
    Stop,
    Return,
    Revert,
    Linear,
    JumpI,
    Dynamic,
}

#[derive(Debug, Clone)]
struct Succ {
    target: usize,
    kind: EdgeKind,
}

#[derive(Debug, Clone)]
struct FBlock {
    pc: usize,
    ops: Vec<String>,
    term: Term,
    cond: Option<Expr>,
    succs: Vec<Succ>,
}

impl FBlock {
    fn true_false(&self) -> Option<(usize, usize)> {
        if self.term != Term::JumpI {
            return None;
        }
        let t = self
            .succs
            .iter()
            .find(|s| matches!(s.kind, EdgeKind::ConditionalJumpTrue))
            .map(|s| s.target)?;
        let f = self
            .succs
            .iter()
            .find(|s| matches!(s.kind, EdgeKind::ConditionalJumpFalse))
            .map(|s| s.target)?;
        Some((t, f))
    }

    fn next_targets(&self) -> Vec<usize> {
        if self.succs.is_empty() {
            vec![EXIT]
        } else {
            self.succs.iter().map(|s| s.target).collect()
        }
    }
}

#[derive(Debug, Clone)]
struct FunctionCfg {
    entry: usize,
    blocks: BTreeMap<usize, FBlock>,
    reachable: BTreeSet<usize>,
    preds: BTreeMap<usize, BTreeSet<usize>>,
}

impl FunctionCfg {
    fn empty(entry: usize) -> Self {
        Self {
            entry,
            blocks: BTreeMap::new(),
            reachable: BTreeSet::new(),
            preds: BTreeMap::new(),
        }
    }

    fn from_blocks(entry: usize, all_blocks: BTreeMap<usize, FBlock>) -> Self {
        if !all_blocks.contains_key(&entry) {
            return Self::empty(entry);
        }
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(entry);
        reachable.insert(entry);
        while let Some(pc) = queue.pop_front() {
            if reachable.len() > MAX_STEPS {
                break;
            }
            if let Some(block) = all_blocks.get(&pc) {
                for succ in block.next_targets() {
                    if succ != EXIT && all_blocks.contains_key(&succ) && reachable.insert(succ) {
                        queue.push_back(succ);
                    }
                }
            }
        }
        let mut blocks = BTreeMap::new();
        let mut preds: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &pc in &reachable {
            if let Some(b) = all_blocks.get(&pc) {
                blocks.insert(pc, b.clone());
                preds.entry(pc).or_default();
            }
        }
        for (&pc, b) in &blocks {
            for succ in b.next_targets() {
                if succ != EXIT && reachable.contains(&succ) {
                    preds.entry(succ).or_default().insert(pc);
                }
            }
        }
        Self {
            entry,
            blocks,
            reachable,
            preds,
        }
    }

    fn from_bytecode(code: &[u8]) -> Self {
        if code.is_empty() {
            return Self::empty(0);
        }
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        let mut all_blocks = BTreeMap::new();
        for (&pc, b) in &cfg.blocks {
            let slice = &insns[b.insn_start..b.insn_end];
            let (cond, ops) = lift_block(slice);
            let last = &insns[b.insn_end - 1];
            let term = match last.opcode.byte {
                0x57 => Term::JumpI,
                0x56 => {
                    if b.has_dynamic_jump
                        || !b.edges.iter().any(|e| matches!(e.kind, EdgeKind::Jump))
                    {
                        Term::Dynamic
                    } else {
                        Term::Linear
                    }
                }
                0x00 | 0xff => Term::Stop,
                0xf3 => Term::Return,
                0xfd | 0xfe => Term::Revert,
                _ => {
                    if b.has_dynamic_jump {
                        Term::Dynamic
                    } else {
                        Term::Linear
                    }
                }
            };
            let mut succs = Vec::new();
            for edge in &b.edges {
                if cfg.blocks.contains_key(&edge.target_pc) {
                    succs.push(Succ {
                        target: edge.target_pc,
                        kind: edge.kind.clone(),
                    });
                }
            }
            all_blocks.insert(
                pc,
                FBlock {
                    pc,
                    ops,
                    term,
                    cond,
                    succs,
                },
            );
        }
        Self::from_blocks(0, all_blocks)
    }
}

fn is_summary_op(name: &str) -> bool {
    !(name == "JUMPDEST"
        || name == "JUMP"
        || name == "JUMPI"
        || name == "POP"
        || name == "STOP"
        || name == "RETURN"
        || name == "REVERT"
        || name == "INVALID"
        || name == "SELFDESTRUCT"
        || name.starts_with("PUSH")
        || name.starts_with("DUP")
        || name.starts_with("SWAP"))
}

fn lift_block(slice: &[evm_re::disasm::Instruction]) -> (Option<Expr>, Vec<String>) {
    let mut stack: Vec<Expr> = Vec::new();
    let mut cond: Option<Expr> = None;
    let mut ops = Vec::new();

    let pop =
        |stack: &mut Vec<Expr>| -> Expr { stack.pop().unwrap_or_else(|| Expr::var("unknown")) };

    for insn in slice {
        let byte = insn.opcode.byte;
        if is_summary_op(insn.opcode.name) {
            ops.push(insn.opcode.name.to_string());
        }
        match byte {
            0x5f => stack.push(Expr::c(0)),
            0x60..=0x7f => {
                if let Some(v) = insn.imm_as_u64() {
                    stack.push(Expr::c(v));
                } else {
                    stack.push(Expr::BigConst(hex::encode(&insn.immediate)));
                }
            }
            0x80..=0x8f => {
                let depth = (byte - 0x7f) as usize;
                let value = if stack.len() >= depth {
                    stack[stack.len() - depth].clone()
                } else {
                    Expr::var(&format!("stack_{depth}"))
                };
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x8f) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                stack.pop();
            }
            0x33 => stack.push(Expr::var("CALLER")),
            0x34 => stack.push(Expr::var("CALLVALUE")),
            0x35 => {
                let off = pop(&mut stack);
                match off {
                    Expr::Const(v) => stack.push(Expr::var(&format!("calldata[{v}]"))),
                    other => stack.push(Expr::var(&format!("calldata[{}]", render_expr(&other)))),
                }
            }
            0x36 => stack.push(Expr::var("calldatasize")),
            0x15 => {
                let x = pop(&mut stack);
                stack.push(Expr::IsZero(Box::new(x)));
            }
            0x14 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::eq(a, b));
            }
            0x10 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::Lt(Box::new(a), Box::new(b)));
            }
            0x11 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::Gt(Box::new(a), Box::new(b)));
            }
            0x16 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::BinOp("&".to_string(), Box::new(a), Box::new(b)));
            }
            0x17 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::BinOp("|".to_string(), Box::new(a), Box::new(b)));
            }
            0x18 => {
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::BinOp("^".to_string(), Box::new(a), Box::new(b)));
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 => {
                let sym = match byte {
                    0x01 => "+",
                    0x02 => "*",
                    0x03 => "-",
                    0x04 => "/",
                    _ => "%",
                };
                let a = pop(&mut stack);
                let b = pop(&mut stack);
                stack.push(Expr::BinOp(sym.to_string(), Box::new(a), Box::new(b)));
            }
            0x57 => {
                let _dest = pop(&mut stack);
                cond = Some(pop(&mut stack));
            }
            0x56 => {}
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
            _ => {
                let info = insn.opcode;
                for _ in 0..info.inputs {
                    stack.pop();
                }
                for i in 0..info.outputs {
                    stack.push(Expr::var(&format!("{}_{i}", info.name)));
                }
            }
        }
    }
    (cond, ops)
}

// ---------------------------------------------------------------------------
// Dominators / post-dominators
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct DomTree {
    root: usize,
    idom: BTreeMap<usize, usize>,
}

impl DomTree {
    fn empty(root: usize) -> Self {
        Self {
            root,
            idom: BTreeMap::new(),
        }
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        if !self.idom.contains_key(&a) || !self.idom.contains_key(&b) {
            return false;
        }
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            if cur == self.root {
                return false;
            }
            let Some(&parent) = self.idom.get(&cur) else {
                return false;
            };
            if parent == cur {
                return false;
            }
            cur = parent;
        }
    }

    fn idom_strict(&self, node: usize) -> Option<usize> {
        if node == self.root {
            return None;
        }
        match self.idom.get(&node) {
            Some(&p) if p != node => Some(p),
            _ => None,
        }
    }
}

fn build_dom_tree(root: usize, edges: &BTreeMap<usize, Vec<usize>>) -> DomTree {
    if !edges.contains_key(&root) {
        return DomTree::empty(root);
    }

    // Iterative DFS postorder to avoid stack overflows on large adversarial CFGs.
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    visited.insert(root);
    while let Some((node, idx)) = stack.last_mut() {
        let succs = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
        if *idx < succs.len() {
            let next = succs[*idx];
            *idx += 1;
            if visited.insert(next) {
                stack.push((next, 0));
            }
        } else {
            let finished = *node;
            stack.pop();
            postorder.push(finished);
        }
    }

    let mut post_num = BTreeMap::new();
    for (i, &node) in postorder.iter().enumerate() {
        post_num.insert(node, i);
    }
    let rpo: Vec<usize> = postorder.iter().rev().copied().collect();

    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &node in &visited {
        preds.entry(node).or_default();
    }
    for &node in &visited {
        if let Some(succs) = edges.get(&node) {
            for &succ in succs {
                if visited.contains(&succ) {
                    preds.entry(succ).or_default().push(node);
                }
            }
        }
    }

    let intersect = |mut b1: usize, mut b2: usize, idom: &BTreeMap<usize, usize>| -> usize {
        while b1 != b2 {
            while post_num[&b1] < post_num[&b2] {
                b1 = idom[&b1];
            }
            while post_num[&b2] < post_num[&b1] {
                b2 = idom[&b2];
            }
        }
        b1
    };

    let mut idom = BTreeMap::new();
    idom.insert(root, root);
    let mut changed = true;
    let mut iterations = 0usize;
    while changed && iterations <= visited.len() + 1 {
        changed = false;
        iterations += 1;
        for &node in rpo.iter().skip(1) {
            let mut new_idom: Option<usize> = None;
            if let Some(node_preds) = preds.get(&node) {
                for &p in node_preds {
                    if !idom.contains_key(&p) {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(cur, p, &idom),
                    });
                }
            }
            if let Some(ni) = new_idom
                && idom.get(&node) != Some(&ni)
            {
                idom.insert(node, ni);
                changed = true;
            }
        }
    }

    DomTree { root, idom }
}

#[derive(Debug, Clone)]
struct NaturalLoop {
    header: usize,
    latches: BTreeSet<usize>,
    body: BTreeSet<usize>,
}

fn compute_natural_loops(cfg: &FunctionCfg, dom: &DomTree) -> BTreeMap<usize, NaturalLoop> {
    let mut loops: BTreeMap<usize, NaturalLoop> = BTreeMap::new();
    for (&pc, block) in &cfg.blocks {
        for target in block.next_targets() {
            if target == EXIT || !cfg.blocks.contains_key(&target) {
                continue;
            }
            if !dom.dominates(target, pc) {
                continue;
            }
            let header = target;
            let latch = pc;
            let entry = loops.entry(header).or_insert_with(|| NaturalLoop {
                header,
                latches: BTreeSet::new(),
                body: BTreeSet::new(),
            });
            entry.latches.insert(latch);
            entry.body.insert(header);
            let mut work = vec![latch];
            while let Some(node) = work.pop() {
                if node == header {
                    continue;
                }
                if !entry.body.insert(node) {
                    continue;
                }
                if let Some(preds) = cfg.preds.get(&node) {
                    for &p in preds {
                        if p != header && !entry.body.contains(&p) {
                            work.push(p);
                        }
                    }
                }
            }
        }
    }
    loops
}

// ---------------------------------------------------------------------------
// Structuring engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LoopCtx {
    header: usize,
    exit: usize,
    body: BTreeSet<usize>,
}

#[derive(Debug, Clone)]
struct SwitchPlan {
    expr: String,
    cases: Vec<(u64, usize)>,
    default_target: Option<usize>,
    chain: Vec<usize>,
}

fn eq_const(e: &Expr) -> Option<(Expr, u64)> {
    if let Expr::Eq(a, b) = e {
        match (&**a, &**b) {
            (Expr::Const(v), other) if !matches!(other, Expr::Const(_)) => {
                Some((other.clone(), *v))
            }
            (other, Expr::Const(v)) if !matches!(other, Expr::Const(_)) => {
                Some((other.clone(), *v))
            }
            _ => None,
        }
    } else {
        None
    }
}

struct Structurer<'a> {
    cfg: &'a FunctionCfg,
    postdom: DomTree,
    loops: BTreeMap<usize, NaturalLoop>,
    visited: BTreeSet<usize>,
    steps: usize,
}

impl<'a> Structurer<'a> {
    fn new(cfg: &'a FunctionCfg) -> Self {
        if cfg.reachable.is_empty() {
            return Self {
                cfg,
                postdom: DomTree::empty(EXIT),
                loops: BTreeMap::new(),
                visited: BTreeSet::new(),
                steps: 0,
            };
        }
        let mut forward: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &pc in &cfg.reachable {
            forward.entry(pc).or_default();
        }
        for (&pc, block) in &cfg.blocks {
            let mut targets = Vec::new();
            for target in block.next_targets() {
                if target != EXIT && cfg.reachable.contains(&target) {
                    targets.push(target);
                }
            }
            forward.entry(pc).or_default().extend(targets);
        }
        let dom = build_dom_tree(cfg.entry, &forward);

        // Post-dominators are dominators in the reversed CFG rooted at EXIT.
        let mut reverse: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        reverse.entry(EXIT).or_default();
        for &pc in &cfg.reachable {
            reverse.entry(pc).or_default();
        }
        for (&pc, block) in &cfg.blocks {
            for target in block.next_targets() {
                if target == EXIT || !cfg.reachable.contains(&target) {
                    reverse.entry(EXIT).or_default().push(pc);
                } else {
                    reverse.entry(target).or_default().push(pc);
                }
            }
        }
        for list in reverse.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        let postdom = build_dom_tree(EXIT, &reverse);
        let loops = compute_natural_loops(cfg, &dom);
        Self {
            cfg,
            postdom,
            loops,
            visited: BTreeSet::new(),
            steps: 0,
        }
    }

    fn structure(&mut self) -> Vec<Stmt> {
        if self.cfg.reachable.is_empty() || !self.cfg.blocks.contains_key(&self.cfg.entry) {
            return Vec::new();
        }
        self.emit_region(Some(self.cfg.entry), None, None, 0)
    }

    fn is_revert_target(&self, pc: usize) -> bool {
        if pc == EXIT {
            return false;
        }
        match self.cfg.blocks.get(&pc) {
            Some(b) => b.term == Term::Revert && b.succs.iter().all(|s| s.target == EXIT),
            None => false,
        }
    }

    fn revert_leaf_stmt(&self, pc: usize) -> Stmt {
        let ops = self
            .cfg
            .blocks
            .get(&pc)
            .map(|b| b.ops.clone())
            .unwrap_or_default();
        Stmt::Revert {
            pc,
            reason: None,
            ops,
        }
    }

    fn candidate_cond_block(
        &self,
        pc: usize,
        stop: Option<usize>,
        loop_ctx: &Option<LoopCtx>,
    ) -> Option<FBlock> {
        if pc == EXIT
            || Some(pc) == stop
            || self.visited.contains(&pc)
            || self.loops.contains_key(&pc)
        {
            return None;
        }
        if let Some(lc) = loop_ctx
            && !lc.body.contains(&pc)
        {
            return None;
        }
        let block = self.cfg.blocks.get(&pc)?;
        if block.term != Term::JumpI || block.cond.is_none() || block.true_false().is_none() {
            return None;
        }
        Some(block.clone())
    }

    fn switch_step_matches(&self, pc: usize, key: &str) -> bool {
        if pc == EXIT || self.visited.contains(&pc) || self.loops.contains_key(&pc) {
            return false;
        }
        let Some(block) = self.cfg.blocks.get(&pc) else {
            return false;
        };
        if block.term != Term::JumpI || block.true_false().is_none() {
            return false;
        }
        match block.cond.as_ref().and_then(eq_const) {
            Some((expr, _)) => render_expr(&expr) == key,
            None => false,
        }
    }

    fn detect_switch(&self, start: usize) -> Option<SwitchPlan> {
        let mut chain = Vec::new();
        let mut cases = Vec::new();
        let mut expr_key: Option<String> = None;
        let mut cur = start;
        let mut default_target = None;

        for _ in 0..64 {
            let Some(block) = self.cfg.blocks.get(&cur) else {
                break;
            };
            if block.term != Term::JumpI {
                break;
            }
            let Some((t, f)) = block.true_false() else {
                break;
            };
            let Some((key_expr, value)) = block.cond.as_ref().and_then(eq_const) else {
                break;
            };
            let key = render_expr(&key_expr);
            if let Some(prev) = &expr_key {
                if prev != &key {
                    break;
                }
            } else {
                expr_key = Some(key.clone());
            }
            chain.push(cur);
            cases.push((value, t));
            if f == EXIT || !self.cfg.blocks.contains_key(&f) {
                default_target = None;
                break;
            }
            if self.switch_step_matches(f, &key) {
                cur = f;
                continue;
            }
            default_target = Some(f);
            break;
        }

        if cases.len() < 2 {
            return None;
        }
        Some(SwitchPlan {
            expr: expr_key.unwrap_or_else(|| "expr".to_string()),
            cases,
            default_target,
            chain,
        })
    }

    fn emit_fallback_into(
        &mut self,
        out: &mut Vec<Stmt>,
        start: Option<usize>,
        stop: Option<usize>,
    ) {
        let mut fallback = self.fallback_region(start, stop);
        out.append(&mut fallback);
    }

    fn fallback_region(&mut self, start: Option<usize>, stop: Option<usize>) -> Vec<Stmt> {
        let Some(start) = start else {
            return Vec::new();
        };
        if start == EXIT
            || Some(start) == stop
            || self.visited.contains(&start)
            || !self.cfg.blocks.contains_key(&start)
        {
            return Vec::new();
        }

        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(start);
        seen.insert(start);
        while let Some(pc) = queue.pop_front() {
            if pc == EXIT
                || Some(pc) == stop
                || self.visited.contains(&pc)
                || !self.cfg.blocks.contains_key(&pc)
            {
                continue;
            }
            self.visited.insert(pc);
            self.steps += 1;
            order.push(pc);
            let block = self.cfg.blocks.get(&pc).cloned();
            if let Some(block) = block {
                for succ in block.next_targets() {
                    if succ != EXIT
                        && Some(succ) != stop
                        && !self.visited.contains(&succ)
                        && self.cfg.blocks.contains_key(&succ)
                        && seen.insert(succ)
                    {
                        queue.push_back(succ);
                    }
                }
            }
        }
        if order.is_empty() {
            return Vec::new();
        }

        let order_set: BTreeSet<usize> = order.iter().copied().collect();
        let mut entries = Vec::new();
        for &pc in &order {
            let preds = self.cfg.preds.get(&pc);
            let is_entry = match preds {
                None => true,
                Some(p) => p.is_empty() || p.iter().any(|pred| !order_set.contains(pred)),
            };
            if is_entry {
                entries.push(pc);
            }
        }
        if entries.is_empty() {
            entries.push(start);
        }
        let header = entries[0];

        let mut body = Vec::new();
        for &pc in &order {
            body.push(Stmt::Label { pc });
            let block = match self.cfg.blocks.get(&pc).cloned() {
                Some(b) => b,
                None => continue,
            };
            if !block.ops.is_empty() {
                body.push(Stmt::BlockOps {
                    pc,
                    ops: block.ops.clone(),
                });
            }
            match block.term {
                Term::Revert => body.push(Stmt::Revert {
                    pc,
                    reason: None,
                    ops: Vec::new(),
                }),
                Term::Stop | Term::Return => body.push(Stmt::Return {
                    pc,
                    value: None,
                    ops: Vec::new(),
                }),
                _ => {
                    if let Some((t, f)) = block.true_false() {
                        let cond = block
                            .cond
                            .as_ref()
                            .map(render_expr)
                            .unwrap_or_else(|| "unknown".to_string());
                        body.push(Stmt::CondGoto {
                            cond,
                            true_target: t,
                            false_target: f,
                        });
                    } else {
                        let targets = block.next_targets();
                        if let Some(&target) = targets.first()
                            && target != EXIT
                        {
                            body.push(Stmt::Goto { target });
                        }
                    }
                }
            }
        }
        vec![Stmt::IrreducibleLoop {
            header,
            entries,
            body,
            blocks: order,
        }]
    }

    fn structure_while(&mut self, lp: &NaturalLoop, depth: usize) -> (Stmt, Option<usize>) {
        let header = lp.header;
        let Some(block) = self.cfg.blocks.get(&header).cloned() else {
            self.visited.insert(header);
            self.steps += 1;
            return (
                Stmt::While {
                    cond: "false".to_string(),
                    body: Vec::new(),
                    blocks: vec![header],
                },
                None,
            );
        };
        let raw_cond = block
            .cond
            .clone()
            .unwrap_or_else(|| Expr::var(&format!("cond_at_0x{:x}", header)));
        let Some((t, f)) = block.true_false() else {
            self.visited.insert(header);
            self.steps += 1;
            return (
                Stmt::While {
                    cond: render_expr(&raw_cond),
                    body: vec![Stmt::Continue],
                    blocks: vec![header],
                },
                None,
            );
        };
        let t_in = t != header && lp.body.contains(&t);
        let f_in = f != header && lp.body.contains(&f);
        let (cond, body_entry, exit_target) = if t_in && !f_in {
            (raw_cond.clone(), t, f)
        } else if f_in && !t_in {
            (negate(raw_cond.clone()), f, t)
        } else if t_in && f_in {
            self.visited.insert(header);
            self.steps += 1;
            let body = self.fallback_region(Some(t), None);
            return (
                Stmt::While {
                    cond: render_expr(&raw_cond),
                    body,
                    blocks: vec![header],
                },
                None,
            );
        } else {
            self.visited.insert(header);
            self.steps += 1;
            let exit = if t != header && t != EXIT {
                Some(t)
            } else if f != header && f != EXIT {
                Some(f)
            } else {
                None
            };
            return (
                Stmt::While {
                    cond: render_expr(&raw_cond),
                    body: vec![Stmt::Continue],
                    blocks: vec![header],
                },
                exit,
            );
        };

        self.visited.insert(header);
        self.steps += 1;
        let lc = LoopCtx {
            header,
            exit: exit_target,
            body: lp.body.clone(),
        };
        let body = if body_entry == header || body_entry == exit_target {
            vec![Stmt::Continue]
        } else {
            self.emit_region(Some(body_entry), None, Some(lc), depth + 1)
        };
        let next = if exit_target == EXIT {
            None
        } else {
            Some(exit_target)
        };
        (
            Stmt::While {
                cond: render_expr(&cond),
                body,
                blocks: vec![header],
            },
            next,
        )
    }

    fn emit_region(
        &mut self,
        start: Option<usize>,
        stop: Option<usize>,
        loop_ctx: Option<LoopCtx>,
        depth: usize,
    ) -> Vec<Stmt> {
        let mut out = Vec::new();
        let Some(mut pc) = start else {
            return out;
        };
        let mut iterations = 0usize;

        loop {
            iterations += 1;
            if iterations > MAX_STEPS {
                self.emit_fallback_into(&mut out, Some(pc), stop);
                break;
            }
            if Some(pc) == stop || pc == EXIT {
                break;
            }
            if let Some(lc) = &loop_ctx {
                if pc == lc.header {
                    out.push(Stmt::Continue);
                    break;
                }
                if pc == lc.exit || !lc.body.contains(&pc) {
                    out.push(Stmt::Break);
                    break;
                }
            }
            if depth > MAX_NESTING || self.steps >= MAX_STEPS {
                self.emit_fallback_into(&mut out, Some(pc), stop);
                break;
            }
            if !self.cfg.blocks.contains_key(&pc) {
                break;
            }
            if self.visited.contains(&pc) {
                out.push(Stmt::IrreducibleLoop {
                    header: pc,
                    entries: vec![pc],
                    body: vec![Stmt::Label { pc }, Stmt::Goto { target: pc }],
                    blocks: Vec::new(),
                });
                break;
            }

            // Natural loop header?
            if let Some(lp) = self.loops.get(&pc).cloned()
                && !lp.latches.is_empty()
            {
                let (stmt, next) = self.structure_while(&lp, depth);
                out.push(stmt);
                match next {
                    Some(next_pc) if next_pc != EXIT => {
                        pc = next_pc;
                        continue;
                    }
                    _ => break,
                }
            }

            let Some(block) = self.cfg.blocks.get(&pc).cloned() else {
                break;
            };
            self.visited.insert(pc);
            self.steps += 1;

            match block.term {
                Term::Stop | Term::Return => {
                    out.push(Stmt::Return {
                        pc,
                        value: None,
                        ops: block.ops.clone(),
                    });
                    break;
                }
                Term::Revert => {
                    out.push(Stmt::Revert {
                        pc,
                        reason: None,
                        ops: block.ops.clone(),
                    });
                    break;
                }
                Term::Dynamic => {
                    out.push(Stmt::BlockOps {
                        pc,
                        ops: block.ops.clone(),
                    });
                    break;
                }
                Term::Linear => {
                    out.push(Stmt::BlockOps {
                        pc,
                        ops: block.ops.clone(),
                    });
                    let next = block
                        .succs
                        .first()
                        .map(|s| s.target)
                        .filter(|&t| t != EXIT && self.cfg.blocks.contains_key(&t));
                    match next {
                        Some(n) => {
                            pc = n;
                            continue;
                        }
                        None => break,
                    }
                }
                Term::JumpI => {
                    let Some((raw_true, raw_false)) = block.true_false() else {
                        out.push(Stmt::BlockOps {
                            pc,
                            ops: block.ops.clone(),
                        });
                        break;
                    };
                    let raw_cond = block
                        .cond
                        .clone()
                        .unwrap_or_else(|| Expr::var(&format!("cond_at_0x{:x}", pc)));

                    // Switch chain recognition first (before && / || folding).
                    if let Some(plan) = self.detect_switch(pc) {
                        let mut consumed = 0usize;
                        for &chain_pc in plan.chain.iter().skip(1) {
                            if self.visited.insert(chain_pc) {
                                consumed += 1;
                            }
                        }
                        self.steps += consumed;
                        let merge = self.postdom.idom_strict(pc);
                        let mut cases = Vec::new();
                        for (value, target) in plan.cases {
                            let body = if Some(target) == merge || target == EXIT {
                                Vec::new()
                            } else {
                                self.emit_region(Some(target), merge, loop_ctx.clone(), depth + 1)
                            };
                            cases.push(SwitchCase {
                                value: format!("0x{value:x}"),
                                body,
                            });
                        }
                        let default_body = match plan.default_target {
                            Some(target) if Some(target) != merge && target != EXIT => {
                                self.emit_region(Some(target), merge, loop_ctx.clone(), depth + 1)
                            }
                            _ => Vec::new(),
                        };
                        out.push(Stmt::Switch {
                            expr: plan.expr,
                            cases,
                            default: default_body,
                            blocks: plan.chain,
                        });
                        match merge {
                            Some(m) if m != EXIT => {
                                pc = m;
                                continue;
                            }
                            _ => break,
                        }
                    }

                    // Fold short-circuit && / || chains sharing a common successor.
                    let mut cond = raw_cond;
                    let mut t = raw_true;
                    let mut f = raw_false;
                    let mut folded = Vec::new();
                    for _ in 0..16 {
                        let mut progressed = false;
                        if t != f
                            && let Some(next) = self.candidate_cond_block(t, stop, &loop_ctx)
                            && let Some((nt, nf)) = next.true_false()
                            && let Some(nc) = next.cond.clone()
                        {
                            if nf == f {
                                cond = Expr::And(Box::new(cond), Box::new(nc));
                                t = nt;
                                f = nf;
                                folded.push(next.pc);
                                progressed = true;
                            } else if nt == f {
                                cond = Expr::And(Box::new(cond), Box::new(negate(nc)));
                                t = nf;
                                f = nt;
                                folded.push(next.pc);
                                progressed = true;
                            }
                        }
                        if progressed {
                            continue;
                        }
                        if t != f
                            && let Some(next) = self.candidate_cond_block(f, stop, &loop_ctx)
                            && let Some((nt, nf)) = next.true_false()
                            && let Some(nc) = next.cond.clone()
                        {
                            if nt == t {
                                cond = Expr::Or(Box::new(cond), Box::new(nc));
                                t = nt;
                                f = nf;
                                folded.push(next.pc);
                                progressed = true;
                            } else if nf == t {
                                cond = Expr::Or(Box::new(cond), Box::new(negate(nc)));
                                t = nf;
                                f = nt;
                                folded.push(next.pc);
                                progressed = true;
                            }
                        }
                        if !progressed {
                            break;
                        }
                    }
                    for &folded_pc in &folded {
                        if self.visited.insert(folded_pc) {
                            self.steps += 1;
                        }
                    }
                    let mut all_blocks = vec![pc];
                    all_blocks.extend(folded.iter().copied());

                    // Secondary loop exit becomes a clean `if (cond) break;`.
                    if let Some(lc) = &loop_ctx {
                        let t_out = !lc.body.contains(&t);
                        let f_out = !lc.body.contains(&f);
                        if t_out || f_out {
                            if t_out && f_out {
                                out.push(Stmt::IfElse {
                                    cond: render_expr(&cond),
                                    then_body: vec![Stmt::Break],
                                    else_body: vec![Stmt::Break],
                                    blocks: all_blocks,
                                });
                                break;
                            }
                            let (break_cond, cont) = if t_out {
                                (cond.clone(), f)
                            } else {
                                (negate(cond.clone()), t)
                            };
                            out.push(Stmt::IfElse {
                                cond: render_expr(&break_cond),
                                then_body: vec![Stmt::Break],
                                else_body: Vec::new(),
                                blocks: all_blocks,
                            });
                            if cont == EXIT || !self.cfg.blocks.contains_key(&cont) {
                                break;
                            }
                            pc = cont;
                            continue;
                        }
                    }

                    // Early-exit revert guard flattening.
                    let t_rev = self.is_revert_target(t);
                    let f_rev = self.is_revert_target(f);
                    if t_rev || f_rev {
                        if t_rev && f_rev {
                            self.visited.insert(t);
                            self.visited.insert(f);
                            self.steps += 2;
                            let then_stmt = self.revert_leaf_stmt(t);
                            let else_stmt = self.revert_leaf_stmt(f);
                            out.push(Stmt::IfElse {
                                cond: render_expr(&cond),
                                then_body: vec![then_stmt],
                                else_body: vec![else_stmt],
                                blocks: all_blocks,
                            });
                            break;
                        }
                        let (require_cond, cont, rev_pc) = if t_rev {
                            (negate(cond.clone()), f, t)
                        } else {
                            (cond.clone(), t, f)
                        };
                        if self.visited.insert(rev_pc) {
                            self.steps += 1;
                        }
                        all_blocks.push(rev_pc);
                        out.push(Stmt::RevertGuard {
                            cond: render_expr(&require_cond),
                            reason: None,
                            blocks: all_blocks,
                        });
                        if cont == EXIT || !self.cfg.blocks.contains_key(&cont) {
                            break;
                        }
                        pc = cont;
                        continue;
                    }

                    // General if / else using immediate post-dominator merge.
                    let merge_opt = self.postdom.idom_strict(pc);
                    let Some(merge) = merge_opt else {
                        let then_body = self.fallback_region(Some(t), stop);
                        let else_body = self.fallback_region(Some(f), stop);
                        out.push(Stmt::IfElse {
                            cond: render_expr(&cond),
                            then_body,
                            else_body,
                            blocks: all_blocks,
                        });
                        break;
                    };
                    if merge == pc {
                        let then_body = self.fallback_region(Some(t), stop);
                        let else_body = self.fallback_region(Some(f), stop);
                        out.push(Stmt::IfElse {
                            cond: render_expr(&cond),
                            then_body,
                            else_body,
                            blocks: all_blocks,
                        });
                        break;
                    }

                    let (if_cond, then_target, else_target) = if t == merge && f != merge {
                        (negate(cond.clone()), f, t)
                    } else {
                        (cond.clone(), t, f)
                    };
                    let branch_stop = Some(merge);
                    let then_body = if then_target == merge || then_target == EXIT {
                        Vec::new()
                    } else {
                        self.emit_region(
                            Some(then_target),
                            branch_stop,
                            loop_ctx.clone(),
                            depth + 1,
                        )
                    };
                    let else_body = if else_target == merge || else_target == EXIT {
                        Vec::new()
                    } else {
                        self.emit_region(
                            Some(else_target),
                            branch_stop,
                            loop_ctx.clone(),
                            depth + 1,
                        )
                    };
                    out.push(Stmt::IfElse {
                        cond: render_expr(&if_cond),
                        then_body,
                        else_body,
                        blocks: all_blocks,
                    });
                    if merge == EXIT {
                        break;
                    }
                    pc = merge;
                    continue;
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Structural coverage invariant + deterministic pretty printer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StructureReport {
    reachable: BTreeSet<usize>,
    covered: BTreeSet<usize>,
    missing: Vec<usize>,
    extra: Vec<usize>,
    max_depth: usize,
    stmt_count: usize,
}

impl StructureReport {
    fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.max_depth <= MAX_NESTING + 4
    }
}

fn walk_stmts(
    stmts: &[Stmt],
    depth: usize,
    covered: &mut BTreeSet<usize>,
    max_depth: &mut usize,
    count: &mut usize,
) {
    for stmt in stmts {
        *count += 1;
        *max_depth = (*max_depth).max(depth);
        match stmt {
            Stmt::RevertGuard { blocks, .. }
            | Stmt::IfElse { blocks, .. }
            | Stmt::While { blocks, .. }
            | Stmt::Switch { blocks, .. } => {
                covered.extend(blocks.iter().copied());
            }
            Stmt::Return { pc, .. }
            | Stmt::Revert { pc, .. }
            | Stmt::BlockOps { pc, .. }
            | Stmt::Label { pc } => {
                covered.insert(*pc);
            }
            Stmt::Break | Stmt::Continue | Stmt::Goto { .. } | Stmt::CondGoto { .. } => {}
            Stmt::IrreducibleLoop { blocks, .. } => {
                covered.extend(blocks.iter().copied());
            }
        }
        match stmt {
            Stmt::IfElse {
                then_body,
                else_body,
                ..
            } => {
                walk_stmts(then_body, depth + 1, covered, max_depth, count);
                walk_stmts(else_body, depth + 1, covered, max_depth, count);
            }
            Stmt::While { body, .. } => {
                walk_stmts(body, depth + 1, covered, max_depth, count);
            }
            Stmt::Switch { cases, default, .. } => {
                for case in cases {
                    walk_stmts(&case.body, depth + 1, covered, max_depth, count);
                }
                walk_stmts(default, depth + 1, covered, max_depth, count);
            }
            Stmt::IrreducibleLoop { body, .. } => {
                walk_stmts(body, depth + 1, covered, max_depth, count);
            }
            _ => {}
        }
    }
}

fn verify_structure(cfg: &FunctionCfg, stmts: &[Stmt]) -> StructureReport {
    let mut covered = BTreeSet::new();
    let mut max_depth = 0usize;
    let mut stmt_count = 0usize;
    walk_stmts(stmts, 0, &mut covered, &mut max_depth, &mut stmt_count);
    let missing: Vec<usize> = cfg.reachable.difference(&covered).copied().collect();
    let extra: Vec<usize> = covered.difference(&cfg.reachable).copied().collect();
    StructureReport {
        reachable: cfg.reachable.clone(),
        covered,
        missing,
        extra,
        max_depth,
        stmt_count,
    }
}

fn structure(cfg: &FunctionCfg) -> (Vec<Stmt>, StructureReport) {
    let mut structurer = Structurer::new(cfg);
    let ast = structurer.structure();
    let report = verify_structure(cfg, &ast);
    (ast, report)
}

fn render_pseudo_solidity(ast: &[Stmt]) -> String {
    let mut out = String::new();
    render_block(ast, 0, &mut out);
    out
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn render_block(stmts: &[Stmt], depth: usize, out: &mut String) {
    for stmt in stmts {
        render_stmt(stmt, depth, out);
    }
}

fn render_stmt(stmt: &Stmt, depth: usize, out: &mut String) {
    match stmt {
        Stmt::RevertGuard { cond, reason, .. } => {
            push_indent(out, depth);
            match reason {
                Some(r) => {
                    out.push_str(&format!("require({cond}, \"{r}\");\n"));
                }
                None => {
                    out.push_str(&format!("require({cond});\n"));
                }
            }
        }
        Stmt::IfElse {
            cond,
            then_body,
            else_body,
            ..
        } => {
            push_indent(out, depth);
            out.push_str(&format!("if ({cond}) {{\n"));
            render_block(then_body, depth + 1, out);
            push_indent(out, depth);
            if else_body.is_empty() {
                out.push_str("}\n");
            } else {
                out.push_str("} else {\n");
                render_block(else_body, depth + 1, out);
                push_indent(out, depth);
                out.push_str("}\n");
            }
        }
        Stmt::While { cond, body, .. } => {
            push_indent(out, depth);
            out.push_str(&format!("while ({cond}) {{\n"));
            render_block(body, depth + 1, out);
            push_indent(out, depth);
            out.push_str("}\n");
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            push_indent(out, depth);
            out.push_str(&format!("switch ({expr}) {{\n"));
            for case in cases {
                push_indent(out, depth + 1);
                out.push_str(&format!("case {}:\n", case.value));
                render_block(&case.body, depth + 2, out);
            }
            if !default.is_empty() {
                push_indent(out, depth + 1);
                out.push_str("default:\n");
                render_block(default, depth + 2, out);
            }
            push_indent(out, depth);
            out.push_str("}\n");
        }
        Stmt::Return { value, ops, .. } => {
            if !ops.is_empty() {
                push_indent(out, depth);
                out.push_str(&format!("// ops: {}\n", ops.join(" ")));
            }
            push_indent(out, depth);
            match value {
                Some(v) => out.push_str(&format!("return {v};\n")),
                None => out.push_str("return;\n"),
            }
        }
        Stmt::Revert { reason, ops, .. } => {
            if !ops.is_empty() {
                push_indent(out, depth);
                out.push_str(&format!("// ops: {}\n", ops.join(" ")));
            }
            push_indent(out, depth);
            match reason {
                Some(r) => out.push_str(&format!("revert(\"{r}\");\n")),
                None => out.push_str("revert();\n"),
            }
        }
        Stmt::BlockOps { pc, ops } => {
            push_indent(out, depth);
            if ops.is_empty() {
                out.push_str(&format!("// block @0x{pc:x}\n"));
            } else {
                out.push_str(&format!("// block @0x{pc:x}: {}\n", ops.join(" ")));
            }
        }
        Stmt::Break => {
            push_indent(out, depth);
            out.push_str("break;\n");
        }
        Stmt::Continue => {
            push_indent(out, depth);
            out.push_str("continue;\n");
        }
        Stmt::Label { pc } => {
            push_indent(out, depth);
            out.push_str(&format!("L_0x{pc:x}:\n"));
        }
        Stmt::Goto { target } => {
            push_indent(out, depth);
            out.push_str(&format!("goto L_0x{target:x};\n"));
        }
        Stmt::CondGoto {
            cond,
            true_target,
            false_target,
        } => {
            push_indent(out, depth);
            out.push_str(&format!(
                "if ({cond}) goto L_0x{true_target:x}; else goto L_0x{false_target:x};\n"
            ));
        }
        Stmt::IrreducibleLoop {
            header,
            entries,
            body,
            ..
        } => {
            let entry_list = entries
                .iter()
                .map(|pc| format!("L_0x{pc:x}"))
                .collect::<Vec<_>>()
                .join(", ");
            push_indent(out, depth);
            out.push_str(&format!(
                "irreducible_loop L_0x{header:x} (entries: {entry_list}) {{\n"
            ));
            render_block(body, depth + 1, out);
            push_indent(out, depth);
            out.push_str("}\n");
        }
    }
}

// ---------------------------------------------------------------------------
// Test helpers: bytecode assembler + synthetic CFG builder
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn pc(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.op(0x60);
        self.op(value);
    }

    fn push4(&mut self, value: u32) {
        self.op(0x63);
        self.code.extend_from_slice(&value.to_be_bytes());
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let imm_pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((imm_pos, label.to_string()));
    }

    fn jumpdest(&mut self, label: &str) {
        let pc = self.pc();
        self.op(0x5b);
        self.labels.insert(label.to_string(), pc);
    }

    fn jump(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self.labels.get(label).expect("label must be defined");
            assert!(target <= u16::MAX as usize, "label target exceeds PUSH2");
            let bytes = (target as u16).to_be_bytes();
            self.code[*pos] = bytes[0];
            self.code[*pos + 1] = bytes[1];
        }
        self.code
    }
}

#[derive(Default)]
struct CfgDsl {
    blocks: BTreeMap<usize, FBlock>,
}

impl CfgDsl {
    fn new() -> Self {
        Self::default()
    }

    fn add_linear(&mut self, pc: usize, target: usize, ops: &[&str]) {
        self.blocks.insert(
            pc,
            FBlock {
                pc,
                ops: ops.iter().map(|s| (*s).to_string()).collect(),
                term: Term::Linear,
                cond: None,
                succs: vec![Succ {
                    target,
                    kind: EdgeKind::Jump,
                }],
            },
        );
    }

    fn add_cond(&mut self, pc: usize, cond: Expr, t: usize, f: usize) {
        self.blocks.insert(
            pc,
            FBlock {
                pc,
                ops: Vec::new(),
                term: Term::JumpI,
                cond: Some(cond),
                succs: vec![
                    Succ {
                        target: t,
                        kind: EdgeKind::ConditionalJumpTrue,
                    },
                    Succ {
                        target: f,
                        kind: EdgeKind::ConditionalJumpFalse,
                    },
                ],
            },
        );
    }

    fn add_terminal(&mut self, pc: usize, term: Term, ops: &[&str]) {
        self.blocks.insert(
            pc,
            FBlock {
                pc,
                ops: ops.iter().map(|s| (*s).to_string()).collect(),
                term,
                cond: None,
                succs: Vec::new(),
            },
        );
    }

    fn add_revert(&mut self, pc: usize) {
        self.add_terminal(pc, Term::Revert, &[]);
    }

    fn add_stop(&mut self, pc: usize) {
        self.add_terminal(pc, Term::Stop, &[]);
    }

    fn build(self, entry: usize) -> FunctionCfg {
        FunctionCfg::from_blocks(entry, self.blocks)
    }
}

fn parse_and_structure(bytecode: &[u8]) -> (Vec<Stmt>, StructureReport, String) {
    let cfg = FunctionCfg::from_bytecode(bytecode);
    let (ast, report) = structure(&cfg);
    let rendered = render_pseudo_solidity(&ast);
    (ast, report, rendered)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn empty_bytecode_produces_empty_program() {
    let (ast, report, rendered) = parse_and_structure(&[]);
    assert!(ast.is_empty());
    assert!(report.reachable.is_empty());
    assert!(report.is_clean());
    assert_eq!(rendered, "");
}

#[test]
fn single_stop_bytecode_terminates() {
    let (ast, report, rendered) = parse_and_structure(&[0x00]);
    assert_eq!(ast.len(), 1);
    assert!(matches!(ast[0], Stmt::Return { pc: 0, .. }));
    assert!(report.is_clean());
    assert_eq!(report.covered, BTreeSet::from([0usize]));
    assert!(rendered.contains("return;"));
}

#[test]
fn truncated_and_dynamic_bytecode_do_not_panic() {
    // Truncated PUSH2 (right-padded per EVM) and a bare dynamic JUMP.
    let (ast_a, report_a, _) = parse_and_structure(&[0x61, 0xff]);
    assert!(report_a.is_clean());
    assert!(!ast_a.is_empty());

    let (ast_b, report_b, rendered_b) = parse_and_structure(&[0x56]);
    assert!(report_b.is_clean());
    assert!(!ast_b.is_empty());
    assert!(rendered_b.contains("block @0x0"));
}

#[test]
fn flat_require_guard_chain_flattens() {
    let mut dsl = CfgDsl::new();
    // require(CALLVALUE == 0)
    dsl.add_cond(0, Expr::eq(Expr::var("CALLVALUE"), Expr::c(0)), 2, 1);
    dsl.add_revert(1);
    // require(CALLER == owner)
    dsl.add_cond(2, Expr::eq(Expr::var("CALLER"), Expr::var("owner")), 4, 3);
    dsl.add_revert(3);
    // require(amount > 0)
    dsl.add_cond(
        4,
        Expr::Gt(Box::new(Expr::var("amount")), Box::new(Expr::c(0))),
        6,
        5,
    );
    dsl.add_revert(5);
    dsl.add_terminal(6, Term::Stop, &["SSTORE"]);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());
    assert_eq!(report.reachable.len(), 7);

    // Three flat guards in order, not nested if/else ladders.
    assert!(matches!(ast[0], Stmt::RevertGuard { .. }));
    assert!(matches!(ast[1], Stmt::RevertGuard { .. }));
    assert!(matches!(ast[2], Stmt::RevertGuard { .. }));
    assert!(!ast.iter().any(|s| matches!(s, Stmt::IfElse { .. })));

    let rendered = render_pseudo_solidity(&ast);
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(lines[0], "require(CALLVALUE == 0);");
    assert_eq!(lines[1], "require(CALLER == owner);");
    assert_eq!(lines[2], "require(amount > 0);");
    assert!(rendered.trim_end().ends_with("return;"));
}

#[test]
fn require_guard_chain_from_bytecode() {
    let mut a = Asm::new();
    // require(CALLVALUE == 0)
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.jumpi("g2");
    a.jumpdest("rev1");
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    // require(CALLER == 0x42)
    a.jumpdest("g2");
    a.op(0x33); // CALLER
    a.push1(0x42);
    a.op(0x14); // EQ
    a.jumpi("g3");
    a.jumpdest("rev2");
    a.push0();
    a.push0();
    a.op(0xfd);
    // require(calldata[4] > 0)
    a.jumpdest("g3");
    a.push0();
    a.push1(4);
    a.op(0x35); // CALLDATALOAD
    a.op(0x11); // GT
    a.jumpi("body");
    a.jumpdest("rev3");
    a.push0();
    a.push0();
    a.op(0xfd);
    // body
    a.jumpdest("body");
    a.push1(1);
    a.push0();
    a.op(0x55); // SSTORE
    a.op(0x00); // STOP

    let code = a.finish();
    let (ast, report, rendered) = parse_and_structure(&code);
    assert!(report.is_clean());
    let guards: Vec<&Stmt> = ast
        .iter()
        .filter(|s| matches!(s, Stmt::RevertGuard { .. }))
        .collect();
    assert_eq!(guards.len(), 3);
    assert!(matches!(ast[0], Stmt::RevertGuard { .. }));
    assert!(matches!(ast[1], Stmt::RevertGuard { .. }));
    assert!(matches!(ast[2], Stmt::RevertGuard { .. }));
    assert!(rendered.contains("require(CALLVALUE == 0);"));
    assert!(rendered.contains("require(CALLER == 0x42);"));
    assert!(rendered.contains("require(calldata[4] > 0);"));
    assert!(!rendered.contains("if ("));
}

#[test]
fn symmetric_if_else_diamond() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("cond"), 1, 2);
    dsl.add_linear(1, 3, &["SSTORE"]);
    dsl.add_linear(2, 3, &["LOG1"]);
    dsl.add_stop(3);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());
    assert_eq!(report.reachable.len(), 4);

    let Stmt::IfElse {
        ref cond,
        ref then_body,
        ref else_body,
        ..
    } = ast[0]
    else {
        panic!("expected top-level IfElse, got {:?}", ast[0]);
    };
    assert_eq!(cond, "cond");
    assert!(!then_body.is_empty());
    assert!(!else_body.is_empty());
    assert!(matches!(ast[1], Stmt::Return { pc: 3, .. }));

    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if (cond) {"));
    assert!(rendered.contains("} else {"));
    assert!(rendered.contains("SSTORE"));
    assert!(rendered.contains("LOG1"));
}

#[test]
fn one_sided_if_triangle() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("flag"), 1, 2);
    dsl.add_linear(1, 2, &["SSTORE"]);
    dsl.add_stop(2);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    let Stmt::IfElse {
        ref cond,
        ref then_body,
        ref else_body,
        ..
    } = ast[0]
    else {
        panic!("expected IfElse");
    };
    assert_eq!(cond, "flag");
    assert!(!then_body.is_empty());
    assert!(else_body.is_empty());
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if (flag) {"));
    assert!(!rendered.contains("else"));
}

#[test]
fn inverted_triangle_normalizes_condition() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("ok"), 2, 1);
    dsl.add_linear(1, 2, &["SSTORE"]);
    dsl.add_stop(2);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());
    let Stmt::IfElse {
        cond, else_body, ..
    } = &ast[0]
    else {
        panic!("expected IfElse");
    };
    assert_eq!(cond, "!ok");
    assert!(else_body.is_empty());
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if (!ok) {"));
}

#[test]
fn nested_if_inside_else() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("outer"), 1, 2);
    dsl.add_linear(1, 6, &["SSTORE"]);
    dsl.add_cond(2, Expr::var("inner"), 3, 4);
    dsl.add_linear(3, 6, &["LOG1"]);
    dsl.add_linear(4, 6, &["LOG2"]);
    dsl.add_cond(5, Expr::var("shadow"), 6, 6);
    dsl.add_stop(6);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    let Stmt::IfElse { else_body, .. } = &ast[0] else {
        panic!("expected outer IfElse");
    };
    assert!(
        else_body.iter().any(|s| matches!(s, Stmt::IfElse { .. })),
        "expected nested IfElse in else branch: {else_body:?}"
    );
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if (outer)"));
    assert!(rendered.contains("if (inner)"));
}

#[test]
fn short_circuit_and_folding() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("A"), 1, 3);
    dsl.add_cond(1, Expr::var("B"), 2, 3);
    dsl.add_linear(2, 3, &["SSTORE"]);
    dsl.add_stop(3);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    assert_eq!(ast.len(), 2, "expected one folded IfElse + Return: {ast:?}");
    let Stmt::IfElse {
        cond,
        then_body,
        else_body,
        ..
    } = &ast[0]
    else {
        panic!("expected IfElse");
    };
    assert_eq!(cond, "(A && B)");
    assert!(!then_body.is_empty());
    assert!(else_body.is_empty());
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if ((A && B)) {"));
}

#[test]
fn short_circuit_or_folding() {
    let mut dsl = CfgDsl::new();
    dsl.add_cond(0, Expr::var("A"), 2, 1);
    dsl.add_cond(1, Expr::var("B"), 2, 3);
    dsl.add_linear(2, 3, &["SSTORE"]);
    dsl.add_stop(3);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    assert_eq!(ast.len(), 2, "expected one folded IfElse + Return: {ast:?}");
    let Stmt::IfElse {
        cond, then_body, ..
    } = &ast[0]
    else {
        panic!("expected IfElse");
    };
    assert_eq!(cond, "(A || B)");
    assert!(!then_body.is_empty());
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("if ((A || B)) {"));
}

#[test]
fn while_loop_with_break() {
    let mut dsl = CfgDsl::new();
    // Entry guard reaches loop header at pc 1.
    dsl.add_linear(0, 1, &["SSTORE"]);
    // while (n > 0) { if (stop) break; body_latch; }
    dsl.add_cond(
        1,
        Expr::Gt(Box::new(Expr::var("n")), Box::new(Expr::c(0))),
        2,
        5,
    );
    dsl.add_cond(2, Expr::var("stop"), 5, 3);
    dsl.add_linear(3, 1, &["LOG1"]);
    dsl.add_revert(4);
    dsl.add_stop(5);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    assert!(matches!(ast[1], Stmt::While { .. }), "ast: {ast:?}");
    let Stmt::While { cond, body, .. } = &ast[1] else {
        panic!("expected While");
    };
    assert_eq!(cond, "n > 0");
    assert!(body.iter().any(|s| matches!(s, Stmt::IfElse { .. })));
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("while (n > 0) {"));
    assert!(rendered.contains("break;"));
}

#[test]
fn nested_while_loops() {
    let mut dsl = CfgDsl::new();
    // Outer header pc0 -> inner header pc1 or exit pc6.
    dsl.add_cond(0, Expr::var("outer_cond"), 1, 6);
    // Inner header pc1 -> inner body pc2 or outer latch pc4.
    dsl.add_cond(1, Expr::var("inner_cond"), 2, 4);
    dsl.add_linear(2, 1, &["SSTORE"]);
    dsl.add_stop(3);
    dsl.add_linear(4, 0, &["LOG1"]);
    dsl.add_stop(6);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    let Stmt::While {
        body: outer_body, ..
    } = &ast[0]
    else {
        panic!("expected outer While, got: {ast:?}");
    };
    assert!(
        outer_body.iter().any(|s| matches!(s, Stmt::While { .. })),
        "expected nested While: {outer_body:?}"
    );
    let rendered = render_pseudo_solidity(&ast);
    assert_eq!(rendered.matches("while (").count(), 2);
    assert!(rendered.contains("while (outer_cond)"));
    assert!(rendered.contains("while (inner_cond)"));
}

#[test]
fn switch_selector_chain_recognized() {
    let mut a = Asm::new();
    // Comparison chain: calldata[0] == selector -> case body; fallthrough next.
    for (idx, selector) in [0x1111_1111u32, 0x2222_2222, 0x3333_3333]
        .into_iter()
        .enumerate()
    {
        if idx > 0 {
            // Fallthrough block starts immediately after previous JUMPI.
        }
        a.push0();
        a.op(0x35); // CALLDATALOAD 0
        a.push4(selector);
        a.op(0x14); // EQ
        a.jumpi(&format!("case{idx}"));
    }
    // Default falls through after last JUMPI.
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT

    for idx in 0..3 {
        a.jumpdest(&format!("case{idx}"));
        a.push1((idx + 1) as u8);
        a.push0();
        a.op(0x55); // SSTORE
        a.op(0x00); // STOP
    }

    let code = a.finish();
    let (ast, report, rendered) = parse_and_structure(&code);
    assert!(report.is_clean());
    assert!(matches!(ast[0], Stmt::Switch { .. }), "ast: {ast:?}");
    let Stmt::Switch {
        expr,
        cases,
        default,
        ..
    } = &ast[0]
    else {
        panic!("expected Switch");
    };
    assert_eq!(expr, "calldata[0]");
    assert_eq!(cases.len(), 3);
    let values: Vec<&str> = cases.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(values, vec!["0x11111111", "0x22222222", "0x33333333"]);
    assert!(cases.iter().all(|c| !c.body.is_empty()));
    assert!(default.iter().any(|s| matches!(s, Stmt::Revert { .. })));
    assert!(rendered.contains("switch (calldata[0]) {"));
    assert!(rendered.contains("case 0x11111111:"));
    assert!(rendered.contains("default:"));
}

#[test]
fn irreducible_two_entry_cfg_terminates_with_fallback() {
    let mut dsl = CfgDsl::new();
    // E branches to two entries A and B of the same cycle (no natural loop header).
    dsl.add_cond(0, Expr::var("sel"), 1, 2);
    dsl.add_linear(1, 2, &["SSTORE"]);
    dsl.add_linear(2, 1, &["LOG1"]);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());
    assert_eq!(report.reachable, BTreeSet::from([0, 1, 2]));
    assert_eq!(report.covered, BTreeSet::from([0, 1, 2]));

    let has_fallback = format!("{ast:?}").contains("IrreducibleLoop");
    assert!(has_fallback, "expected IrreducibleLoop fallback: {ast:?}");
    let rendered = render_pseudo_solidity(&ast);
    assert!(rendered.contains("irreducible_loop"));
    assert!(rendered.contains("goto L_0x1;"));
    assert!(rendered.contains("goto L_0x2;"));
}

#[test]
fn dead_blocks_excluded() {
    // 0: PUSH1 0x04, 2: JUMP, 3: STOP (dead), 4: JUMPDEST, 5: STOP
    let code = [0x60, 0x04, 0x56, 0x00, 0x5b, 0x00];
    let cfg = FunctionCfg::from_bytecode(&code);
    assert_eq!(cfg.reachable, BTreeSet::from([0usize, 4usize]));
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());
    assert_eq!(report.covered, BTreeSet::from([0usize, 4usize]));
    assert!(!report.covered.contains(&3));
    let rendered = render_pseudo_solidity(&ast);
    assert!(!rendered.contains("0x3"));
}

#[test]
fn deep_diamond_24kib_bounded_and_covered() {
    // Build a 24 KiB-class bytecode payload consisting of a deep chain of diamonds.
    // Each stage: header (8 B) + false leg (5 B) + true leg (5 B) = 18 B.
    // 1365 stages => 24570 B + final JUMPDEST/STOP = 24572 B.
    const STAGES: usize = 1365;
    let mut a = Asm::new();
    for stage in 0..STAGES {
        let next = if stage + 1 < STAGES {
            format!("h{}", stage + 1)
        } else {
            "end".to_string()
        };
        a.jumpdest(&format!("h{stage}"));
        a.push1(0);
        a.op(0x35); // CALLDATALOAD 0
        a.jumpi(&format!("t{stage}"));
        a.jumpdest(&format!("f{stage}"));
        a.jump(&next);
        a.jumpdest(&format!("t{stage}"));
        a.jump(&next);
    }
    a.jumpdest("end");
    a.op(0x00); // STOP
    let code = a.finish();
    assert!(code.len() > 24_000 && code.len() <= 24_576);

    let started = Instant::now();
    let cfg = FunctionCfg::from_bytecode(&code);
    assert_eq!(cfg.reachable.len(), STAGES * 3 + 1);
    let (ast, report) = structure(&cfg);
    let rendered = render_pseudo_solidity(&ast);
    let elapsed = started.elapsed();

    assert!(report.is_clean(), "structure report not clean: {report:?}");
    assert_eq!(report.covered.len(), STAGES * 3 + 1);
    assert!(
        report.max_depth <= 4,
        "unexpected nesting {}",
        report.max_depth
    );
    assert!(rendered.contains("if (calldata[0])"));
    assert!(rendered.len() > 50_000);
    assert!(
        elapsed.as_secs() < 15,
        "deep-diamond structuring took too long: {elapsed:?}"
    );
}

#[test]
fn deterministic_rendering_and_repeat_analysis() {
    let mut a = Asm::new();
    // require(CALLVALUE == 0) -> if/else diamond with a loop body -> stop.
    a.op(0x34);
    a.op(0x15);
    a.jumpi("main");
    a.jumpdest("rev");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.jumpdest("main");
    a.op(0x36); // CALLDATASIZE as a simple condition
    a.jumpi("then");
    a.jumpdest("else");
    a.push1(1);
    a.push0();
    a.op(0x55);
    a.jump("merge");
    a.jumpdest("then");
    a.push1(2);
    a.push0();
    a.op(0x55);
    a.jump("merge");
    a.jumpdest("merge");
    a.op(0x00);
    let code = a.finish();

    let (ast1, report1, rendered1) = parse_and_structure(&code);
    let (ast2, report2, rendered2) = parse_and_structure(&code);
    assert!(report1.is_clean());
    assert!(report1.stmt_count > 0);
    assert_eq!(report1.covered, report2.covered);
    assert_eq!(ast1, ast2);
    assert_eq!(rendered1, rendered2);
    assert!(!rendered1.is_empty());
    for line in rendered1.lines().filter(|l| !l.trim().is_empty()) {
        let spaces = line.len() - line.trim_start_matches(' ').len();
        assert_eq!(spaces % 2, 0, "non-deterministic/odd indent line: {line:?}");
    }
}

#[test]
fn structure_checker_detects_missing_block() {
    let mut dsl = CfgDsl::new();
    dsl.add_linear(0, 1, &["SSTORE"]);
    dsl.add_stop(1);
    let cfg = dsl.build(0);
    let (ast, report) = structure(&cfg);
    assert!(report.is_clean());

    // Dropping a block from the AST must be detected by the coverage invariant.
    let trimmed: Vec<Stmt> = ast
        .iter()
        .filter(|s| !matches!(s, Stmt::BlockOps { pc: 0, .. }))
        .cloned()
        .collect();
    let broken = verify_structure(&cfg, &trimmed);
    assert_eq!(broken.missing, vec![0usize]);
    assert!(!broken.is_clean());
}
