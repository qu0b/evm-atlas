//! Standalone Stage-3 compiler-analysis research engine and differential verifier.
//!
//! This integration test is deliberately self-contained and offline: it builds a
//! reachable EVM CFG (CBOR-stripped, PUSH-immediate-safe), computes Cooper-Harvey-Kennedy
//! immediate dominators, Cytron dominance frontiers, natural loops / irreducibility,
//! post-dominators with a virtual EXIT sink, reverse dominance frontiers, the
//! control-dependence graph, and backward storage-slot liveness with dead-`SSTORE`
//! detection.  Every graph relation is cross-checked against an independent brute-force
//! reachability oracle, and the JSON report is deterministic and properly escaped.

use evm_re::disasm::{Instruction, disassemble};
use evm_re::opcode::decode_opcode;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Small deterministic helpers
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Minimal deterministic SplitMix64 generator (no external dependencies).
struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

// ---------------------------------------------------------------------------
// CBOR metadata stripping (independent minimal validator)
// ---------------------------------------------------------------------------

struct Cbor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cbor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn peek_major(&self) -> Option<u8> {
        self.data.get(self.pos).map(|b| b >> 5)
    }

    fn header(&mut self) -> Option<(u8, u64)> {
        let first = *self.data.get(self.pos)?;
        self.pos += 1;
        let major = first >> 5;
        let ai = first & 0x1f;
        let value = match ai {
            0..=23 => ai as u64,
            24 => {
                let v = *self.data.get(self.pos)? as u64;
                self.pos += 1;
                v
            }
            25 => {
                let b = self.take(2)?;
                u16::from_be_bytes([b[0], b[1]]) as u64
            }
            26 => {
                let b = self.take(4)?;
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
            }
            27 => {
                let b = self.take(8)?;
                u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
            _ => return None,
        };
        Some((major, value))
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_text(&mut self) -> Option<String> {
        let (major, len) = self.header()?;
        if major != 3 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).ok().map(str::to_string)
    }

    fn skip(&mut self, depth: usize) -> Option<()> {
        if depth > 32 {
            return None;
        }
        let (major, value) = self.header()?;
        match major {
            0 | 1 | 7 => Some(()),
            2 | 3 => {
                let len = usize::try_from(value).ok()?;
                self.take(len)?;
                Some(())
            }
            4 => {
                if value > 4096 {
                    return None;
                }
                for _ in 0..value {
                    self.skip(depth + 1)?;
                }
                Some(())
            }
            5 => {
                if value > 4096 {
                    return None;
                }
                for _ in 0..value {
                    self.skip(depth + 1)?;
                    self.skip(depth + 1)?;
                }
                Some(())
            }
            6 => self.skip(depth + 1),
            _ => None,
        }
    }

    fn validate_metadata_map(&mut self, allowed: &[&str]) -> Option<bool> {
        let (major, count) = self.header()?;
        if major != 5 || count == 0 || count > 16 {
            return None;
        }
        let mut saw_known = false;
        for _ in 0..count {
            let key = self.read_text()?;
            if allowed.contains(&key.as_str()) {
                saw_known = true;
            }
            self.skip(0)?;
        }
        Some(saw_known)
    }
}

const METADATA_KEYS: &[&str] = &["ipfs", "bzzr0", "bzzr1", "solc", "vyper", "experimental"];

/// Return the executable prefix length after removing a validated trailing CBOR auxdata tail.
fn strip_cbor_tail(bytecode: &[u8]) -> Option<usize> {
    if bytecode.len() < 4 {
        return None;
    }
    let tail_len =
        u16::from_be_bytes([bytecode[bytecode.len() - 2], bytecode[bytecode.len() - 1]]) as usize;
    if !(4..=1024).contains(&tail_len) || tail_len + 2 > bytecode.len() {
        return None;
    }
    let offset = bytecode.len() - 2 - tail_len;
    let mut cbor = Cbor::new(&bytecode[offset..bytecode.len() - 2]);
    let known = match cbor.peek_major()? {
        5 => cbor.validate_metadata_map(METADATA_KEYS)?,
        4 => {
            let (major, count) = cbor.header()?;
            if major != 4 || count == 0 || count > 8 {
                return None;
            }
            let mut known = false;
            for _ in 0..count {
                if cbor.peek_major()? == 5 {
                    known |= cbor.validate_metadata_map(METADATA_KEYS)?;
                } else {
                    cbor.skip(0)?;
                }
            }
            known
        }
        _ => false,
    };
    if !known || cbor.remaining() != 0 {
        return None;
    }
    Some(offset)
}

// ---------------------------------------------------------------------------
// Reachable EVM CFG builder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Terminator {
    Fallthrough,
    Jump,
    JumpI,
    Stop,
    Return,
    Revert,
    Invalid,
    SelfDestruct,
}

impl Terminator {
    fn is_halt(self) -> bool {
        matches!(
            self,
            Terminator::Stop
                | Terminator::Return
                | Terminator::Revert
                | Terminator::Invalid
                | Terminator::SelfDestruct
        )
    }

    fn is_dead_exit(self) -> bool {
        matches!(self, Terminator::Revert | Terminator::Invalid)
    }
}

#[derive(Debug, Clone)]
struct Block {
    start_pc: usize,
    end_pc: usize,
    insn_start: usize,
    insn_end: usize,
    terminator: Terminator,
    exits_to_exit: bool,
    /// True if there is a normal-halt exit path from this block (implicit STOP at EOF,
    /// JUMPI whose fallthrough is past the end of bytecode, STOP, RETURN, SELFDESTRUCT,
    /// or an unresolved dynamic jump whose runtime target may halt normally).
    /// Such exits persist storage writes, unlike exceptional exits (REVERT/INVALID).
    normal_exit: bool,
}

#[derive(Debug, Clone)]
struct Graph {
    n: usize,
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
}

impl Graph {
    fn from_edges(n: usize, edges: &[(usize, usize)]) -> Self {
        let mut succ_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        let mut pred_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        for &(u, v) in edges {
            if u < n && v < n {
                succ_sets[u].insert(v);
                pred_sets[v].insert(u);
            }
        }
        Self {
            n,
            succ: succ_sets
                .into_iter()
                .map(|s| s.into_iter().collect())
                .collect(),
            pred: pred_sets
                .into_iter()
                .map(|s| s.into_iter().collect())
                .collect(),
        }
    }

    fn reverse(&self) -> Self {
        let mut edges = Vec::new();
        for (u, succs) in self.succ.iter().enumerate() {
            for &v in succs {
                edges.push((v, u));
            }
        }
        Self::from_edges(self.n, &edges)
    }
}

struct Program {
    insns: Vec<Instruction>,
    blocks: Vec<Block>,
    graph: Graph,
}

enum JumpTarget {
    Static(usize),
    /// A known static PUSH destination that is not a valid JUMPDEST.
    InvalidStatic,
    /// The destination is computed at runtime and cannot be resolved statically.
    Dynamic,
}

fn classify_jump_target(
    insns: &[Instruction],
    block_start: usize,
    jump_idx: usize,
    valid_jumpdests: &BTreeSet<usize>,
) -> JumpTarget {
    if jump_idx <= block_start {
        return JumpTarget::Dynamic;
    }
    let prev = &insns[jump_idx - 1];
    if !prev.opcode.is_push() {
        return JumpTarget::Dynamic;
    }
    let Some(value) = prev.imm_as_u64() else {
        return JumpTarget::InvalidStatic;
    };
    let Ok(pc) = usize::try_from(value) else {
        return JumpTarget::InvalidStatic;
    };
    if valid_jumpdests.contains(&pc) {
        JumpTarget::Static(pc)
    } else {
        JumpTarget::InvalidStatic
    }
}

fn build_program(raw_bytecode: &[u8]) -> Program {
    let exec_len = strip_cbor_tail(raw_bytecode).unwrap_or(raw_bytecode.len());
    let exec = &raw_bytecode[..exec_len];
    let insns = disassemble(exec);

    if insns.is_empty() {
        let blocks = vec![Block {
            start_pc: 0,
            end_pc: 0,
            insn_start: 0,
            insn_end: 0,
            terminator: Terminator::Stop,
            exits_to_exit: true,
            normal_exit: true,
        }];
        return Program {
            insns,
            graph: Graph::from_edges(1, &[]),
            blocks,
        };
    }

    let mut valid_jumpdests = BTreeSet::new();
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte == 0x5b {
            valid_jumpdests.insert(insn.pc);
            leaders.insert(idx);
        }
        if insn.opcode.is_terminator && idx + 1 < insns.len() {
            leaders.insert(idx + 1);
        }
    }

    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut raw_blocks = Vec::with_capacity(leader_vec.len());
    for (i, &start_idx) in leader_vec.iter().enumerate() {
        let end_idx = leader_vec.get(i + 1).copied().unwrap_or(insns.len());
        if start_idx >= end_idx {
            continue;
        }
        raw_blocks.push((start_idx, end_idx));
    }

    let mut pc_to_raw: BTreeMap<usize, usize> = BTreeMap::new();
    for (raw_id, &(start_idx, _)) in raw_blocks.iter().enumerate() {
        pc_to_raw.insert(insns[start_idx].pc, raw_id);
    }

    // Raw edges are stored as raw block ids.
    let mut raw_succ: Vec<Vec<usize>> = vec![Vec::new(); raw_blocks.len()];
    let mut raw_terminators: Vec<Terminator> = vec![Terminator::Fallthrough; raw_blocks.len()];
    let mut raw_exits: Vec<bool> = vec![false; raw_blocks.len()];
    let mut raw_normal_exit: Vec<bool> = vec![false; raw_blocks.len()];

    for (raw_id, &(start_idx, end_idx)) in raw_blocks.iter().enumerate() {
        let last_idx = end_idx - 1;
        let last = &insns[last_idx];
        let byte = last.opcode.byte;
        let next_raw = raw_blocks
            .get(raw_id + 1)
            .filter(|_| end_idx < insns.len())
            .map(|_| raw_id + 1);

        match byte {
            0x00 => {
                raw_terminators[raw_id] = Terminator::Stop;
                raw_exits[raw_id] = true;
                raw_normal_exit[raw_id] = true;
            }
            0xf3 => {
                raw_terminators[raw_id] = Terminator::Return;
                raw_exits[raw_id] = true;
                raw_normal_exit[raw_id] = true;
            }
            0xfd => {
                raw_terminators[raw_id] = Terminator::Revert;
                raw_exits[raw_id] = true;
            }
            0xfe => {
                raw_terminators[raw_id] = Terminator::Invalid;
                raw_exits[raw_id] = true;
            }
            0xff => {
                raw_terminators[raw_id] = Terminator::SelfDestruct;
                raw_exits[raw_id] = true;
                raw_normal_exit[raw_id] = true;
            }
            0x56 => {
                raw_terminators[raw_id] = Terminator::Jump;
                match classify_jump_target(&insns, start_idx, last_idx, &valid_jumpdests) {
                    JumpTarget::Static(pc) => {
                        if let Some(&target_raw) = pc_to_raw.get(&pc) {
                            raw_succ[raw_id].push(target_raw);
                        } else {
                            raw_exits[raw_id] = true;
                        }
                    }
                    JumpTarget::InvalidStatic => {
                        // Known non-JUMPDEST target: guaranteed exceptional halt.
                        raw_exits[raw_id] = true;
                    }
                    JumpTarget::Dynamic => {
                        // The runtime target is unknown and may reach normal-halting
                        // code, so keep liveness conservative rather than claiming
                        // the whole path rolls back.
                        raw_exits[raw_id] = true;
                        raw_normal_exit[raw_id] = true;
                    }
                }
            }
            0x57 => {
                raw_terminators[raw_id] = Terminator::JumpI;
                if let Some(fall) = next_raw {
                    raw_succ[raw_id].push(fall);
                } else {
                    // A JUMPI at the very end of bytecode falls off into an implicit
                    // STOP on its false branch, which persists storage writes.
                    raw_exits[raw_id] = true;
                    raw_normal_exit[raw_id] = true;
                }
                match classify_jump_target(&insns, start_idx, last_idx, &valid_jumpdests) {
                    JumpTarget::Static(pc) => {
                        if let Some(&target_raw) = pc_to_raw.get(&pc) {
                            raw_succ[raw_id].push(target_raw);
                        } else {
                            raw_exits[raw_id] = true;
                        }
                    }
                    JumpTarget::InvalidStatic => {
                        // Known non-JUMPDEST target: this branch rolls back storage.
                        raw_exits[raw_id] = true;
                    }
                    JumpTarget::Dynamic => {
                        // An unresolved JUMPI target may jump to a normal-halting
                        // block, so conservatively keep all slots live on that path.
                        raw_exits[raw_id] = true;
                        raw_normal_exit[raw_id] = true;
                    }
                }
            }
            _ => {
                if last.opcode.is_terminator {
                    // Unknown/unsupported opcode treated as an exceptional INVALID halt.
                    raw_terminators[raw_id] = Terminator::Invalid;
                    raw_exits[raw_id] = true;
                } else {
                    raw_terminators[raw_id] = Terminator::Fallthrough;
                    if let Some(fall) = next_raw {
                        raw_succ[raw_id].push(fall);
                    } else {
                        // Falling off the end of bytecode is an implicit STOP.
                        raw_exits[raw_id] = true;
                        raw_normal_exit[raw_id] = true;
                    }
                }
            }
        }
        if raw_succ[raw_id].is_empty() {
            raw_exits[raw_id] = true;
        }
    }

    // Reachable-only BFS from the entry block (pc 0, raw id 0).
    let mut reachable = vec![false; raw_blocks.len()];
    let mut queue = VecDeque::new();
    reachable[0] = true;
    queue.push_back(0usize);
    while let Some(u) = queue.pop_front() {
        for &v in &raw_succ[u] {
            if !reachable[v] {
                reachable[v] = true;
                queue.push_back(v);
            }
        }
    }

    let mut raw_to_new: Vec<Option<usize>> = vec![None; raw_blocks.len()];
    let mut blocks = Vec::new();
    for raw_id in 0..raw_blocks.len() {
        if reachable[raw_id] {
            let (start_idx, end_idx) = raw_blocks[raw_id];
            let start_pc = insns[start_idx].pc;
            let last = &insns[end_idx - 1];
            let end_pc = last.pc + last.byte_len();
            let new_id = blocks.len();
            raw_to_new[raw_id] = Some(new_id);
            blocks.push(Block {
                start_pc,
                end_pc,
                insn_start: start_idx,
                insn_end: end_idx,
                terminator: raw_terminators[raw_id],
                exits_to_exit: raw_exits[raw_id],
                normal_exit: raw_normal_exit[raw_id],
            });
        }
    }

    let mut edges = Vec::new();
    for raw_id in 0..raw_blocks.len() {
        let Some(new_u) = raw_to_new[raw_id] else {
            continue;
        };
        for &raw_v in &raw_succ[raw_id] {
            if let Some(new_v) = raw_to_new[raw_v] {
                edges.push((new_u, new_v));
            }
        }
    }
    let n = blocks.len();
    Program {
        insns,
        blocks,
        graph: Graph::from_edges(n, &edges),
    }
}

// ---------------------------------------------------------------------------
// Dominators, dominance frontiers, SCCs, natural loops, irreducibility
// ---------------------------------------------------------------------------

fn reverse_postorder(graph: &Graph, root: usize) -> Vec<usize> {
    if graph.n == 0 || root >= graph.n {
        return Vec::new();
    }
    let mut visited = vec![false; graph.n];
    let mut postorder = Vec::with_capacity(graph.n);
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    visited[root] = true;
    while !stack.is_empty() {
        let last = stack.len() - 1;
        let u = stack[last].0;
        let next_idx = stack[last].1;
        if next_idx < graph.succ[u].len() {
            let v = graph.succ[u][next_idx];
            stack[last].1 += 1;
            if !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u);
            stack.pop();
        }
    }
    postorder.reverse();
    postorder
}

fn intersect_dominators(b1: usize, b2: usize, idom: &[Option<usize>], rpo_num: &[usize]) -> usize {
    let mut f1 = b1;
    let mut f2 = b2;
    while f1 != f2 {
        while rpo_num[f1] > rpo_num[f2] {
            match idom[f1] {
                Some(p) if p != f1 => f1 = p,
                _ => break,
            }
        }
        while rpo_num[f2] > rpo_num[f1] {
            match idom[f2] {
                Some(p) if p != f2 => f2 = p,
                _ => break,
            }
        }
    }
    f1
}

#[derive(Clone)]
struct DomTree {
    n: usize,
    root: usize,
    rpo: Vec<usize>,
    idom: Vec<Option<usize>>,
}

impl DomTree {
    fn compute(graph: &Graph, root: usize) -> Self {
        let rpo = reverse_postorder(graph, root);
        let mut rpo_num = vec![usize::MAX; graph.n];
        for (i, &node) in rpo.iter().enumerate() {
            rpo_num[node] = i;
        }
        let mut idom: Vec<Option<usize>> = vec![None; graph.n];
        if graph.n > 0 && root < graph.n {
            idom[root] = Some(root);
            let mut changed = true;
            let mut iterations = 0usize;
            let max_iterations = graph.n.saturating_mul(64).saturating_add(1024);
            while changed && iterations < max_iterations {
                changed = false;
                iterations += 1;
                for &b in rpo.iter().skip(1) {
                    let mut new_idom: Option<usize> = None;
                    for &p in &graph.pred[b] {
                        if idom[p].is_none() {
                            continue;
                        }
                        new_idom = Some(match new_idom {
                            None => p,
                            Some(cur) => intersect_dominators(p, cur, &idom, &rpo_num),
                        });
                    }
                    if let Some(nid) = new_idom
                        && idom[b] != Some(nid)
                    {
                        idom[b] = Some(nid);
                        changed = true;
                    }
                }
            }
        }
        Self {
            n: graph.n,
            root,
            rpo,
            idom,
        }
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        if a == b {
            return a < self.n;
        }
        if a >= self.n || b >= self.n || self.idom[b].is_none() {
            return false;
        }
        let mut cur = b;
        loop {
            let Some(parent) = self.idom[cur] else {
                return false;
            };
            if parent == a {
                return true;
            }
            if parent == cur {
                return false;
            }
            cur = parent;
        }
    }

    fn strictly_dominates(&self, a: usize, b: usize) -> bool {
        a != b && self.dominates(a, b)
    }
}

fn dominance_frontiers(graph: &Graph, dom: &DomTree, include_self: bool) -> Vec<BTreeSet<usize>> {
    let n = graph.n;
    let mut df = vec![BTreeSet::new(); n];
    for b in 0..n {
        let Some(idom_b) = dom.idom[b] else {
            continue;
        };
        for &p in &graph.pred[b] {
            if dom.idom[p].is_none() {
                continue;
            }
            let mut runner = p;
            let mut guard = 0usize;
            while runner != idom_b {
                if include_self || runner != b {
                    df[runner].insert(b);
                }
                let Some(next) = dom.idom[runner] else {
                    break;
                };
                if next == runner {
                    break;
                }
                runner = next;
                guard += 1;
                if guard > n.saturating_add(8) {
                    break;
                }
            }
        }
        // For the root with an incoming back edge, idom[root] == root makes the
        // climbing loop stop before inserting root into its own frontier.
        if include_self && b == dom.root && !graph.pred[b].is_empty() {
            df[b].insert(b);
        }
    }
    df
}

fn strongly_connected_components(graph: &Graph) -> Vec<Vec<usize>> {
    let n = graph.n;
    if n == 0 {
        return Vec::new();
    }
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while !stack.is_empty() {
            let last = stack.len() - 1;
            let u = stack[last].0;
            let next_idx = stack[last].1;
            if next_idx < graph.succ[u].len() {
                let v = graph.succ[u][next_idx];
                stack[last].1 += 1;
                if !visited[v] {
                    visited[v] = true;
                    stack.push((v, 0));
                }
            } else {
                order.push(u);
                stack.pop();
            }
        }
    }

    let rev = graph.reverse();
    let mut assigned = vec![false; n];
    let mut comps = Vec::new();
    for &start in order.iter().rev() {
        if assigned[start] {
            continue;
        }
        assigned[start] = true;
        let mut comp = Vec::new();
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            comp.push(u);
            for &v in &rev.succ[u] {
                if !assigned[v] {
                    assigned[v] = true;
                    stack.push(v);
                }
            }
        }
        comp.sort_unstable();
        comps.push(comp);
    }
    comps.sort_by_key(|c| c.first().copied().unwrap_or(usize::MAX));
    comps
}

type LoopGroup = (BTreeSet<usize>, BTreeSet<(usize, usize)>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct NaturalLoop {
    header: usize,
    body: BTreeSet<usize>,
    back_edges: BTreeSet<(usize, usize)>,
}

fn compute_natural_loops(graph: &Graph, dom: &DomTree) -> Vec<NaturalLoop> {
    let mut grouped: BTreeMap<usize, LoopGroup> = BTreeMap::new();
    for u in 0..graph.n {
        for &h in &graph.succ[u] {
            if !dom.dominates(h, u) {
                continue;
            }
            let entry = grouped.entry(h).or_default();
            entry.1.insert((u, h));
            let mut body = BTreeSet::new();
            body.insert(h);
            body.insert(u);
            let mut stack = vec![u];
            while let Some(x) = stack.pop() {
                if x == h {
                    continue;
                }
                for &p in &graph.pred[x] {
                    if body.insert(p) {
                        stack.push(p);
                    }
                }
            }
            entry.0.extend(body);
        }
    }
    grouped
        .into_iter()
        .map(|(header, (body, back_edges))| NaturalLoop {
            header,
            body,
            back_edges,
        })
        .collect()
}

fn detect_irreducibility(
    graph: &Graph,
    dom: &DomTree,
    entry: usize,
    sccs: &[Vec<usize>],
) -> Vec<Vec<usize>> {
    let n = graph.n;
    let mut comp_of = vec![usize::MAX; n];
    for (ci, comp) in sccs.iter().enumerate() {
        for &v in comp {
            comp_of[v] = ci;
        }
    }
    let mut bad = Vec::new();
    for (ci, comp) in sccs.iter().enumerate() {
        let mut entries = BTreeSet::new();
        for &v in comp {
            if v == entry {
                entries.insert(v);
            }
            for &p in &graph.pred[v] {
                if comp_of[p] != ci {
                    entries.insert(v);
                }
            }
        }
        let multiple_entries = entries.len() > 1;
        let dominated_gap = entries
            .iter()
            .next()
            .is_some_and(|&h| comp.iter().any(|&v| !dom.dominates(h, v)));
        if multiple_entries || dominated_gap {
            bad.push(comp.clone());
        }
    }
    bad
}

// ---------------------------------------------------------------------------
// Post-dominators, reverse dominance frontiers and CDG
// ---------------------------------------------------------------------------

struct PostDominators {
    n_blocks: usize,
    exit: usize,
    rev_dom: DomTree,
    ipdom: Vec<Option<usize>>,
    rdf: Vec<BTreeSet<usize>>,
    cdg_edges: Vec<(usize, usize)>,
    synthetic_exits: Vec<usize>,
}

impl PostDominators {
    fn compute(program: &Program) -> Self {
        let nb = program.blocks.len();
        let exit = nb;
        let mut edge_set: BTreeSet<(usize, usize)> = BTreeSet::new();
        for u in 0..nb {
            for &v in &program.graph.succ[u] {
                edge_set.insert((u, v));
            }
            if program.blocks[u].exits_to_exit || program.graph.succ[u].is_empty() {
                edge_set.insert((u, exit));
            }
        }
        let base_edges: Vec<(usize, usize)> = edge_set.iter().copied().collect();
        let aug = Graph::from_edges(nb + 1, &base_edges);

        // Nodes that can reach the normal EXIT sink: BFS back from EXIT over augmented predecessors.
        let mut can_exit = vec![false; nb + 1];
        can_exit[exit] = true;
        let mut stack = vec![exit];
        while let Some(x) = stack.pop() {
            for &p in &aug.pred[x] {
                if !can_exit[p] {
                    can_exit[p] = true;
                    stack.push(p);
                }
            }
        }

        let sccs = strongly_connected_components(&program.graph);
        let mut comp_of = vec![usize::MAX; nb];
        for (ci, comp) in sccs.iter().enumerate() {
            for &v in comp {
                comp_of[v] = ci;
            }
        }
        let mut synthetic_exits = Vec::new();
        for comp in &sccs {
            if comp.is_empty() || comp.iter().any(|&v| can_exit[v]) {
                continue;
            }
            let ci = comp_of[comp[0]];
            let is_bottom_scc = comp
                .iter()
                .all(|&v| program.graph.succ[v].iter().all(|&w| comp_of[w] == ci));
            if is_bottom_scc {
                let rep = comp[0];
                synthetic_exits.push(rep);
                edge_set.insert((rep, exit));
            }
        }
        synthetic_exits.sort_unstable();
        synthetic_exits.dedup();

        let aug = if synthetic_exits.is_empty() {
            aug
        } else {
            let edges: Vec<(usize, usize)> = edge_set.iter().copied().collect();
            Graph::from_edges(nb + 1, &edges)
        };
        let rev = aug.reverse();
        let rev_dom = DomTree::compute(&rev, exit);
        // Formal CDG includes self-control-dependence on loop headers: y is
        // control-dependent on x when some edge x -> z has y post-dominating z
        // and y not strictly post-dominating x.  For y == x this is legal, and a
        // reverse-dominance-frontier pass with self-inclusion captures it.
        let rdf = dominance_frontiers(&rev, &rev_dom, true);
        let ipdom = rev_dom.idom.clone();
        let mut cdg_edges = Vec::new();
        for (y, controllers) in rdf.iter().enumerate().take(nb) {
            for &x in controllers {
                if x < nb {
                    cdg_edges.push((x, y));
                }
            }
        }
        cdg_edges.sort_unstable();
        cdg_edges.dedup();

        Self {
            n_blocks: nb,
            exit,
            rev_dom,
            ipdom,
            rdf,
            cdg_edges,
            synthetic_exits,
        }
    }

    /// `a` post-dominates `b` iff `a` dominates `b` in the reversed EXIT-rooted graph.
    fn post_dominates(&self, a: usize, b: usize) -> bool {
        self.rev_dom.dominates(a, b)
    }

    fn strictly_post_dominates(&self, a: usize, b: usize) -> bool {
        a != b && self.post_dominates(a, b)
    }

    fn is_control_dependent_on(&self, sink: usize, cond: usize) -> bool {
        sink < self.n_blocks && cond < self.n_blocks && self.rdf[sink].contains(&cond)
    }
}

// ---------------------------------------------------------------------------
// Brute-force reference oracles (independent of the iterative algorithms)
// ---------------------------------------------------------------------------

fn brute_reachable(
    n: usize,
    succ: &[Vec<usize>],
    start: usize,
    removed: Option<usize>,
) -> Vec<bool> {
    let mut seen = vec![false; n];
    if start >= n || removed == Some(start) {
        return seen;
    }
    seen[start] = true;
    let mut queue = VecDeque::new();
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        for &v in &succ[u] {
            if removed == Some(v) || seen[v] {
                continue;
            }
            seen[v] = true;
            queue.push_back(v);
        }
    }
    seen
}

fn brute_dominates(n: usize, succ: &[Vec<usize>], entry: usize, a: usize, b: usize) -> bool {
    if a == b {
        return true;
    }
    if a == entry {
        return true;
    }
    let seen = brute_reachable(n, succ, entry, Some(a));
    !seen[b]
}

fn brute_forward_df(graph: &Graph, dom: &DomTree, x: usize, y: usize) -> bool {
    let dominates_pred = graph.pred[y].iter().any(|&p| dom.dominates(x, p));
    dominates_pred && !dom.strictly_dominates(x, y)
}

fn brute_post_dominates(forward_succ: &[Vec<usize>], exit: usize, a: usize, b: usize) -> bool {
    if a == b {
        return true;
    }
    let n = forward_succ.len();
    if a == exit {
        return true;
    }
    let seen = brute_reachable(n, forward_succ, b, Some(a));
    !seen[exit]
}

fn brute_cdg_edge(
    post: &PostDominators,
    forward_succ: &[Vec<usize>],
    cond: usize,
    sink: usize,
) -> bool {
    // Formal definition, including self-control-dependence on loop headers:
    // sink is control-dependent on cond iff there is an edge cond -> z such that
    // sink post-dominates z and sink does not strictly post-dominate cond.
    forward_succ[cond]
        .iter()
        .any(|&z| post.post_dominates(sink, z) && !post.strictly_post_dominates(sink, cond))
}

// ---------------------------------------------------------------------------
// Bytecode assembler for deterministic fixtures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn label(&mut self, name: &str) {
        let pc = self.bytes.len();
        self.labels.insert(name.to_string(), pc);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let be = value.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - first;
        self.op(0x60 + (len as u8 - 1));
        self.bytes.extend_from_slice(&be[first..]);
    }

    fn push_label(&mut self, name: &str) {
        let imm_pos = self.bytes.len() + 1;
        self.bytes.extend_from_slice(&[0x61, 0x00, 0x00]);
        self.fixups.push((imm_pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        // JUMPI stack order: push condition first, then destination.
        self.push_u64(1);
        self.push_label(name);
        self.op(0x57);
    }

    fn sload(&mut self, slot: u64) {
        self.push_u64(slot);
        self.op(0x54);
        self.op(0x50);
    }

    fn sstore(&mut self, slot: u64, value: u64) {
        // EVM SSTORE pops key (top) then value.
        self.push_u64(value);
        self.push_u64(slot);
        self.op(0x55);
    }

    fn raw_callsite(&mut self, opcode: u8) {
        let inputs = match opcode {
            0xf1 | 0xf2 => 7,
            0xf4 | 0xfa => 6,
            0xf0 => 3,
            0xf5 => 4,
            _ => 0,
        };
        for _ in 0..inputs {
            self.push_u64(0);
        }
        self.op(opcode);
        self.op(0x50);
    }

    fn finish(mut self) -> Vec<u8> {
        for (imm_pos, name) in self.fixups {
            let addr = *self.labels.get(&name).expect("defined label");
            let bytes = (addr as u16).to_be_bytes();
            self.bytes[imm_pos] = bytes[0];
            self.bytes[imm_pos + 1] = bytes[1];
        }
        self.bytes
    }
}

// ---------------------------------------------------------------------------
// Storage-slot abstract stack + backward liveness / dead SSTORE analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Slot([u8; 32]);

impl Slot {
    fn zero() -> Self {
        Self([0u8; 32])
    }

    fn from_u64(value: u64) -> Self {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&value.to_be_bytes());
        Self(bytes)
    }

    fn from_push(v: &[u8]) -> Option<Self> {
        if v.len() > 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes[32 - v.len()..].copy_from_slice(v);
        Some(Self(bytes))
    }

    fn from_imm(insn: &Instruction) -> Option<Self> {
        if insn.opcode.byte == 0x5f {
            return Some(Self::zero());
        }
        Self::from_push(&insn.immediate)
    }

    fn to_hex(self) -> String {
        format!("0x{}", hex_encode(&self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackVal {
    Known(Slot),
    Unknown,
}

impl StackVal {
    fn join(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            StackVal::Unknown
        }
    }
}

const STACK_CAP: usize = 64;

fn join_stacks(a: &[StackVal], b: &[StackVal]) -> Vec<StackVal> {
    // Stacks are stored bottom-to-top, but EVM operations address entries from
    // the top.  Align the two stacks by depth from the top; entries that only
    // exist on the taller stack become Unknown rather than being paired with a
    // same-index element of the shorter stack (which would be unsound).
    let len = a.len().max(b.len()).min(STACK_CAP);
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let depth = len - 1 - i;
        let av = if depth < a.len() {
            a[a.len() - 1 - depth]
        } else {
            StackVal::Unknown
        };
        let bv = if depth < b.len() {
            b[b.len() - 1 - depth]
        } else {
            StackVal::Unknown
        };
        out.push(av.join(bv));
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StorageEventKind {
    SLoad(Option<Slot>),
    SStore(Option<Slot>),
    Barrier,
}

#[derive(Clone, Copy)]
struct StorageEvent {
    insn_idx: usize,
    kind: StorageEventKind,
}

struct BlockStorage {
    events: Vec<StorageEvent>,
    terminator: Terminator,
    normal_exit: bool,
}

fn push_capped(stack: &mut Vec<StackVal>, value: StackVal) {
    if stack.len() >= STACK_CAP {
        stack.remove(0);
    }
    stack.push(value);
}

fn pop_or_unknown(stack: &mut Vec<StackVal>) -> StackVal {
    stack.pop().unwrap_or(StackVal::Unknown)
}

fn apply_abstract_insn(stack: &mut Vec<StackVal>, insn: &Instruction) -> Option<StorageEventKind> {
    let byte = insn.opcode.byte;
    if byte == 0x5f || (0x60..=0x7f).contains(&byte) {
        let value = Slot::from_imm(insn).map_or(StackVal::Unknown, StackVal::Known);
        push_capped(stack, value);
        return None;
    }
    if (0x80..=0x8f).contains(&byte) {
        let n = (byte - 0x7f) as usize;
        let value = if stack.len() >= n {
            stack[stack.len() - n]
        } else {
            StackVal::Unknown
        };
        push_capped(stack, value);
        return None;
    }
    if (0x90..=0x9f).contains(&byte) {
        let n = (byte - 0x8f) as usize;
        if stack.len() > n {
            let top = stack.len() - 1;
            let other = stack.len() - 1 - n;
            stack.swap(top, other);
        }
        return None;
    }
    if byte == 0x54 {
        let key = pop_or_unknown(stack);
        let slot = match key {
            StackVal::Known(s) => Some(s),
            StackVal::Unknown => None,
        };
        push_capped(stack, StackVal::Unknown);
        return Some(StorageEventKind::SLoad(slot));
    }
    if byte == 0x55 {
        let key = pop_or_unknown(stack);
        let _value = pop_or_unknown(stack);
        let slot = match key {
            StackVal::Known(s) => Some(s),
            StackVal::Unknown => None,
        };
        return Some(StorageEventKind::SStore(slot));
    }

    let info = decode_opcode(byte);
    for _ in 0..info.inputs {
        pop_or_unknown(stack);
    }
    for _ in 0..info.outputs {
        push_capped(stack, StackVal::Unknown);
    }
    // CALL/CALLCODE/DELEGATECALL/STATICCALL can re-enter or read this contract,
    // and CREATE/CREATE2 run arbitrary initcode which can call back and read it.
    if matches!(byte, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa) {
        return Some(StorageEventKind::Barrier);
    }
    None
}

fn analyze_block_stack(
    program: &Program,
    block_id: usize,
    entry_stack: &[StackVal],
    collect: bool,
) -> (Vec<StackVal>, Vec<StorageEvent>) {
    let block = &program.blocks[block_id];
    let mut stack = entry_stack.to_vec();
    let mut events = Vec::new();
    for insn_idx in block.insn_start..block.insn_end {
        let insn = &program.insns[insn_idx];
        if let Some(kind) = apply_abstract_insn(&mut stack, insn)
            && collect
        {
            events.push(StorageEvent { insn_idx, kind });
        }
    }
    (stack, events)
}

struct LivenessResult {
    live_in: Vec<BTreeSet<Slot>>,
    live_out: Vec<BTreeSet<Slot>>,
    dead_sstores: Vec<(usize, usize, Slot)>, // (block id, insn idx, slot)
    storage: Vec<BlockStorage>,
    slots: BTreeSet<Slot>,
    block_use: Vec<BTreeSet<Slot>>,
    block_def: Vec<BTreeSet<Slot>>,
}

fn analyze_liveness(program: &Program) -> LivenessResult {
    let nb = program.blocks.len();

    // 1. Forward abstract stack dataflow to resolve concrete storage slots.
    let mut entry_stacks: Vec<Option<Vec<StackVal>>> = vec![None; nb];
    if nb > 0 {
        entry_stacks[0] = Some(Vec::new());
    }
    let mut worklist = VecDeque::new();
    if nb > 0 {
        worklist.push_back(0usize);
    }
    let mut steps = 0usize;
    let max_steps = nb.saturating_mul(256).saturating_add(4096);
    while let Some(b) = worklist.pop_front() {
        steps += 1;
        if steps > max_steps {
            break;
        }
        let Some(entry) = entry_stacks[b].clone() else {
            continue;
        };
        let (out_stack, _) = analyze_block_stack(program, b, &entry, false);
        for &succ in &program.graph.succ[b] {
            let changed = match &entry_stacks[succ] {
                None => {
                    entry_stacks[succ] = Some(out_stack.clone());
                    true
                }
                Some(old) => {
                    let joined = join_stacks(old, &out_stack);
                    if joined != *old {
                        entry_stacks[succ] = Some(joined);
                        true
                    } else {
                        false
                    }
                }
            };
            if changed {
                worklist.push_back(succ);
            }
        }
    }

    // 2. Collect per-block storage events with the converged entry stacks.
    let mut storage = Vec::with_capacity(nb);
    let mut slots = BTreeSet::new();
    for (b, entry_opt) in entry_stacks.iter().enumerate() {
        let entry = entry_opt.clone().unwrap_or_default();
        let (_, events) = analyze_block_stack(program, b, &entry, true);
        for ev in &events {
            match ev.kind {
                StorageEventKind::SLoad(Some(s)) | StorageEventKind::SStore(Some(s)) => {
                    slots.insert(s);
                }
                _ => {}
            }
        }
        storage.push(BlockStorage {
            events,
            terminator: program.blocks[b].terminator,
            normal_exit: program.blocks[b].normal_exit,
        });
    }

    // 3. Block-level liveness fixpoint in backward order.
    let all_slots = slots.clone();
    let mut live_in: Vec<BTreeSet<Slot>> = vec![BTreeSet::new(); nb];
    let mut live_out: Vec<BTreeSet<Slot>> = vec![BTreeSet::new(); nb];
    let mut block_use: Vec<BTreeSet<Slot>> = vec![BTreeSet::new(); nb];
    let mut block_def: Vec<BTreeSet<Slot>> = vec![BTreeSet::new(); nb];

    let transfer_block = |b: usize,
                          out_set: &BTreeSet<Slot>,
                          all: &BTreeSet<Slot>,
                          storage: &[BlockStorage]|
     -> (BTreeSet<Slot>, BTreeSet<Slot>, BTreeSet<Slot>) {
        let mut live = out_set.clone();
        if storage[b].terminator.is_dead_exit() {
            live.clear();
        } else if storage[b].normal_exit || storage[b].terminator.is_halt() {
            live = all.clone();
        }
        let mut use_set = BTreeSet::new();
        let mut def_set = BTreeSet::new();
        for ev in storage[b].events.iter().rev() {
            match ev.kind {
                StorageEventKind::Barrier => {
                    live = all.clone();
                    use_set.extend(all.iter().copied());
                }
                StorageEventKind::SLoad(None) => {
                    live = all.clone();
                    use_set.extend(all.iter().copied());
                }
                StorageEventKind::SLoad(Some(slot)) => {
                    live.insert(slot);
                    use_set.insert(slot);
                }
                StorageEventKind::SStore(None) => {
                    // Unknown slot cannot be proven to overwrite any concrete slot.
                }
                StorageEventKind::SStore(Some(slot)) => {
                    live.remove(&slot);
                    def_set.insert(slot);
                }
            }
        }
        (live, use_set, def_set)
    };

    let mut changed = true;
    let mut iterations = 0usize;
    let max_iterations = nb.saturating_mul(64).saturating_add(1024);
    while changed && iterations < max_iterations {
        changed = false;
        iterations += 1;
        for b in 0..nb {
            let mut new_out = BTreeSet::new();
            for &succ in &program.graph.succ[b] {
                new_out.extend(live_in[succ].iter().copied());
            }
            let (new_in, use_set, def_set) = transfer_block(b, &new_out, &all_slots, &storage);
            if new_out != live_out[b] || new_in != live_in[b] {
                live_out[b] = new_out;
                live_in[b] = new_in;
                changed = true;
            }
            block_use[b] = use_set;
            block_def[b] = def_set;
        }
    }

    // 4. Replay each block backwards to identify provably overwritten dead SSTOREs.
    let mut dead_sstores = Vec::new();
    for b in 0..nb {
        let mut live = live_out[b].clone();
        if storage[b].terminator.is_dead_exit() {
            live.clear();
        } else if storage[b].normal_exit || storage[b].terminator.is_halt() {
            live = all_slots.clone();
        }
        for ev in storage[b].events.iter().rev() {
            match ev.kind {
                StorageEventKind::Barrier | StorageEventKind::SLoad(None) => {
                    live = all_slots.clone();
                }
                StorageEventKind::SLoad(Some(slot)) => {
                    live.insert(slot);
                }
                StorageEventKind::SStore(None) => {}
                StorageEventKind::SStore(Some(slot)) => {
                    if !live.contains(&slot) {
                        dead_sstores.push((b, ev.insn_idx, slot));
                    }
                    live.remove(&slot);
                }
            }
        }
    }
    dead_sstores.sort_by_key(|(b, idx, slot)| (*b, *idx, *slot));

    LivenessResult {
        live_in,
        live_out,
        dead_sstores,
        storage,
        slots,
        block_use,
        block_def,
    }
}

// ---------------------------------------------------------------------------
// Security queries and deterministic JSON report
// ---------------------------------------------------------------------------

struct Engine {
    program: Program,
    dom: DomTree,
    df: Vec<BTreeSet<usize>>,
    loops: Vec<NaturalLoop>,
    irreducible_sccs: Vec<Vec<usize>>,
    post: PostDominators,
    liveness: LivenessResult,
}

impl Engine {
    fn analyze(raw_bytecode: &[u8]) -> Self {
        let program = build_program(raw_bytecode);
        let dom = DomTree::compute(&program.graph, 0);
        let df = dominance_frontiers(&program.graph, &dom, true);
        let loops = compute_natural_loops(&program.graph, &dom);
        let sccs = strongly_connected_components(&program.graph);
        let irreducible_sccs = detect_irreducibility(&program.graph, &dom, 0, &sccs);
        let post = PostDominators::compute(&program);
        let liveness = analyze_liveness(&program);
        Self {
            program,
            dom,
            df,
            loops,
            irreducible_sccs,
            post,
            liveness,
        }
    }

    fn dominates_all_paths(&self, guard_bb: usize, sink_bb: usize) -> bool {
        guard_bb < self.program.blocks.len()
            && sink_bb < self.program.blocks.len()
            && self.dom.dominates(guard_bb, sink_bb)
    }

    fn is_control_dependent_on(&self, sink_bb: usize, cond_bb: usize) -> bool {
        self.post.is_control_dependent_on(sink_bb, cond_bb)
    }

    fn is_irreducible(&self) -> bool {
        !self.irreducible_sccs.is_empty()
    }

    fn block_by_pc(&self, pc: usize) -> Option<usize> {
        self.program.blocks.iter().position(|b| b.start_pc == pc)
    }

    fn json_report(&self) -> String {
        let mut out = String::new();
        out.push('{');
        out.push_str("\"idom\":{");
        for (i, parent) in self.dom.idom.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_string(&block_label(&self.program, i)));
            out.push(':');
            match parent {
                Some(p) => out.push_str(&json_string(&block_label(&self.program, *p))),
                None => out.push_str("null"),
            }
        }
        out.push_str("},\"df\":{");
        for (i, frontier) in self.df.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_string(&block_label(&self.program, i)));
            out.push_str(":[");
            for (j, &target) in frontier.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(&block_label(&self.program, target)));
            }
            out.push(']');
        }
        out.push_str("},\"ipdom\":{");
        for b in 0..self.program.blocks.len() {
            if b > 0 {
                out.push(',');
            }
            out.push_str(&json_string(&block_label(&self.program, b)));
            out.push(':');
            match self.post.ipdom[b] {
                Some(p) => out.push_str(&json_string(&post_label(&self.program, p))),
                None => out.push_str("null"),
            }
        }
        out.push_str("},\"rdf\":{");
        for b in 0..self.program.blocks.len() {
            if b > 0 {
                out.push(',');
            }
            out.push_str(&json_string(&block_label(&self.program, b)));
            out.push_str(":[");
            let controllers: Vec<&usize> = self.post.rdf[b]
                .iter()
                .filter(|&&x| x < self.program.blocks.len())
                .collect();
            for (j, &&controller) in controllers.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(&block_label(&self.program, controller)));
            }
            out.push(']');
        }
        out.push_str("},\"cdg_edges\":[");
        for (i, &(cond, sink)) in self.post.cdg_edges.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('[');
            out.push_str(&json_string(&block_label(&self.program, cond)));
            out.push(',');
            out.push_str(&json_string(&block_label(&self.program, sink)));
            out.push(']');
        }
        out.push_str("],\"natural_loops\":[");
        for (i, lp) in self.loops.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"header\":");
            out.push_str(&json_string(&block_label(&self.program, lp.header)));
            out.push_str(",\"body\":[");
            for (j, &node) in lp.body.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(&block_label(&self.program, node)));
            }
            out.push_str("],\"back_edges\":[");
            for (j, &(from, to)) in lp.back_edges.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push('[');
                out.push_str(&json_string(&block_label(&self.program, from)));
                out.push(',');
                out.push_str(&json_string(&block_label(&self.program, to)));
                out.push(']');
            }
            out.push_str("]}");
        }
        out.push_str("],\"irreducible\":");
        out.push_str(if self.is_irreducible() {
            "true"
        } else {
            "false"
        });
        out.push_str(",\"dead_sstores\":[");
        for (i, &(b, insn_idx, slot)) in self.liveness.dead_sstores.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let pc = self
                .program
                .insns
                .get(insn_idx)
                .map(|insn| insn.pc)
                .unwrap_or(0);
            out.push_str("{\"block\":");
            out.push_str(&json_string(&block_label(&self.program, b)));
            out.push_str(",\"pc\":");
            out.push_str(&pc.to_string());
            out.push_str(",\"slot\":");
            out.push_str(&json_string(&slot.to_hex()));
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

fn block_label(program: &Program, block_id: usize) -> String {
    match program.blocks.get(block_id) {
        Some(block) => format!("B{}@0x{:04x}", block_id, block.start_pc),
        None => format!("B{block_id}"),
    }
}

fn post_label(program: &Program, node: usize) -> String {
    if node == program.blocks.len() {
        "EXIT".to_string()
    } else {
        block_label(program, node)
    }
}

/// JSON string escaper handling quotes, backslashes and all control characters.
fn json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Shared test utilities
// ---------------------------------------------------------------------------

fn assert_dom_oracle_agreement(program: &Program, dom: &DomTree) {
    let n = program.graph.n;
    for a in 0..n {
        for b in 0..n {
            let got = dom.dominates(a, b);
            let want = brute_dominates(n, &program.graph.succ, 0, a, b);
            assert_eq!(
                got, want,
                "dom mismatch on {n}-node graph for a={a} b={b} (succ={:?})",
                program.graph.succ
            );
        }
    }
}

fn augmented_forward_succ(program: &Program, post: &PostDominators) -> Vec<Vec<usize>> {
    let n = program.blocks.len();
    let mut succ = program.graph.succ.clone();
    succ.push(Vec::new());
    for (u, list) in succ.iter_mut().enumerate().take(n) {
        if program.blocks[u].exits_to_exit || program.graph.succ[u].is_empty() {
            list.push(post.exit);
        }
    }
    for &rep in &post.synthetic_exits {
        succ[rep].push(post.exit);
    }
    for list in &mut succ {
        list.sort_unstable();
        list.dedup();
    }
    succ
}

fn assert_postdom_oracle_agreement(post: &PostDominators, forward_succ: &[Vec<usize>]) {
    let exit = post.exit;
    let n = post.n_blocks;
    for a in 0..=exit {
        for b in 0..=exit {
            let got = post.post_dominates(a, b);
            let want = brute_post_dominates(forward_succ, exit, a, b);
            assert_eq!(
                got, want,
                "postdom mismatch on {n}-block graph for a={a} b={b}"
            );
        }
    }
}

fn synthetic_program(n: usize, edges: &[(usize, usize)], exit_blocks: &[bool]) -> Program {
    let blocks: Vec<Block> = (0..n)
        .map(|i| Block {
            start_pc: i * 2,
            end_pc: i * 2 + 1,
            insn_start: 0,
            insn_end: 0,
            terminator: if exit_blocks.get(i).copied().unwrap_or(false) {
                Terminator::Stop
            } else {
                Terminator::Fallthrough
            },
            exits_to_exit: exit_blocks.get(i).copied().unwrap_or(false),
            normal_exit: exit_blocks.get(i).copied().unwrap_or(false),
        })
        .collect();
    Program {
        insns: Vec::new(),
        blocks,
        graph: Graph::from_edges(n, edges),
    }
}

/// Build a synthetic graph where all nodes are reachable from 0 and every node can reach
/// an exit (via a terminal node or an explicit exit edge).
fn random_terminating_cfg(prng: &mut Prng, n: usize) -> (Vec<(usize, usize)>, Vec<bool>) {
    let mut edges = Vec::new();
    // Spanning arborescence: each node i > 0 gets an edge from some earlier node (reachable).
    for i in 1..n {
        let p = prng.below(i);
        edges.push((p, i));
    }
    // Guarantee every node can reach the terminal node n-1 by adding a forward tree edge
    // for nodes that have no forward edge yet.
    for i in 0..n - 1 {
        if !edges.iter().any(|&(u, v)| u == i && v > i) {
            let target = i + 1 + prng.below(n - 1 - i);
            edges.push((i, target));
        }
    }
    // Extra random edges (including backward edges to create loops).
    let extra = 1 + prng.below(n.max(2));
    for _ in 0..extra {
        let u = prng.below(n);
        let v = prng.below(n);
        edges.push((u, v));
    }
    let mut exit_blocks = vec![false; n];
    exit_blocks[n - 1] = true;
    (edges, exit_blocks)
}

/// Build a random CFG that is fully reachable from node 0 (loops and irreducible
/// components are allowed).
fn random_reachable_cfg(prng: &mut Prng, n: usize) -> Vec<(usize, usize)> {
    let mut edges = Vec::new();
    for i in 1..n {
        let p = prng.below(i);
        edges.push((p, i));
    }
    let extra = prng.below(n * 2 + 1);
    for _ in 0..extra {
        let u = prng.below(n);
        let v = prng.below(n);
        edges.push((u, v));
    }
    edges
}

// ---------------------------------------------------------------------------
// Tests: CFG construction and anti-spoofing
// ---------------------------------------------------------------------------

#[test]
fn cfg_builds_static_jump_and_strips_unreachable_blocks() {
    // 0: PUSH1 7; 2: JUMP; 3: STOP; 4: INVALID; 5: JUMPDEST; ...
    // Dead block at pc 3 must not be a CFG node.
    let mut asm = Asm::new();
    asm.jump("target");
    asm.op(0x00); // dead STOP
    asm.op(0xfe); // dead INVALID
    asm.label("dead_jumpdest");
    asm.op(0x5b);
    asm.jump("target"); // unreachable jump to target
    asm.label("target");
    asm.op(0x5b);
    asm.sstore(1, 2);
    asm.op(0x00);
    let code = asm.finish();
    let program = build_program(&code);
    // pc 0 block + target block only; pc 3/4/5 dead blocks absent.
    assert_eq!(program.blocks.len(), 2);
    assert_eq!(program.blocks[0].start_pc, 0);
    assert_eq!(program.blocks[0].terminator, Terminator::Jump);
    assert_eq!(program.graph.succ[0], vec![1]);
    assert!(program.blocks.iter().all(|b| b.start_pc != 3));
    assert_eq!(program.blocks[1].terminator, Terminator::Stop);
}

#[test]
fn cfg_conditional_jump_has_true_and_false_edges() {
    let mut asm = Asm::new();
    asm.jumpi("taken");
    asm.sstore(7, 1);
    asm.op(0x00);
    asm.label("taken");
    asm.op(0x5b);
    asm.sstore(8, 2);
    asm.op(0x00);
    let program = build_program(&asm.finish());
    assert_eq!(program.blocks.len(), 3);
    assert_eq!(program.graph.succ[0], vec![1, 2]);
    assert_eq!(program.blocks[1].start_pc, program.blocks[0].end_pc);
    assert!(program.blocks[2].start_pc > program.blocks[1].start_pc);
}

#[test]
fn cfg_push_immediate_bytes_are_not_nodes_or_jumpdests() {
    // PUSH3 with immediate bytes 0x5b 0x56 0x00 that look like JUMPDEST/JUMP/STOP.
    let code = [0x62, 0x5b, 0x56, 0x00, 0x00];
    let program = build_program(&code);
    assert_eq!(program.blocks.len(), 1);
    assert_eq!(program.insns.len(), 2);
    assert_eq!(program.insns[0].pc, 0);
    assert_eq!(program.insns[1].pc, 4);
    assert_eq!(program.insns[1].opcode.byte, 0x00);
}

#[test]
fn cfg_cbor_metadata_tail_is_stripped_before_disassembly() {
    let mut code = vec![0x60, 0x02, 0x60, 0x00, 0x55, 0x00];
    let exec_len = code.len();
    // CBOR map {"ipfs": h'deadbeef'} = a1 64 69 70 66 73 44 de ad be ef
    let cbor = [
        0xa1, 0x64, b'i', b'p', b'f', b's', 0x44, 0xde, 0xad, 0xbe, 0xef,
    ];
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    let program = build_program(&code);
    assert_eq!(strip_cbor_tail(&code), Some(exec_len));
    assert_eq!(program.blocks.len(), 1);
    assert!(program.insns.len() <= 5);
    // None of the metadata bytes became instructions.
    assert!(program.insns.iter().all(|insn| insn.pc < exec_len));
}

#[test]
fn cfg_cbor_fake_jumpdest_and_fake_sstore_are_not_analyzed() {
    let mut asm = Asm::new();
    asm.op(0x5f); // PUSH0
    asm.op(0x50); // POP
    asm.op(0x00); // STOP
    let mut code = asm.finish();
    let exec_len = code.len();
    // Valid CBOR metadata whose payload embeds SSTORE-like opcodes and JUMPDEST/STOP bytes.
    let mut payload = vec![0x5b, 0x60, 0x01, 0x60, 0x00, 0x55, 0x00, 0xfe];
    let cbor_map_entries = 1u8;
    let text = b"solc";
    let mut cbor = Vec::new();
    cbor.push(0xa0 | cbor_map_entries);
    cbor.push(0x60 | text.len() as u8);
    cbor.extend_from_slice(text);
    // byte string value: header major 2 length payload.len()
    cbor.push(0x40 | (payload.len() as u8 & 0x1f));
    cbor.extend_from_slice(&payload);
    payload.clear();
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    let engine = Engine::analyze(&code);
    assert_eq!(strip_cbor_tail(&code), Some(exec_len));
    assert_eq!(engine.program.blocks.len(), 1);
    assert!(engine.program.blocks.iter().all(|b| b.start_pc < exec_len));
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn cfg_malformed_cbor_length_is_ignored_safely() {
    // Tail declares a length larger than the bytecode; must not panic or slice out of range.
    let code = [0x60, 0x01, 0x00, 0xaa, 0xbb, 0xff, 0xff];
    assert_eq!(strip_cbor_tail(&code), None);
    let program = build_program(&code);
    assert_eq!(program.blocks.len(), 1);
    assert!(program.insns.len() >= 2);
}

#[test]
fn cfg_empty_bytecode_is_a_single_implicit_stop_block() {
    let program = build_program(&[]);
    assert_eq!(program.blocks.len(), 1);
    assert_eq!(program.blocks[0].terminator, Terminator::Stop);
    assert!(program.blocks[0].exits_to_exit);
}

#[test]
fn cfg_halting_terminators_have_no_fallthrough_edges() {
    for opcode in [0x00u8, 0xf3, 0xfd, 0xfe, 0xff] {
        let mut asm = Asm::new();
        asm.op(opcode);
        asm.op(0x5b); // unreachable JUMPDEST after halt
        asm.sstore(1, 2);
        asm.op(0x00);
        let program = build_program(&asm.finish());
        assert_eq!(program.blocks.len(), 1, "halt opcode {opcode:#x}");
        assert!(program.blocks[0].exits_to_exit);
        assert!(program.graph.succ[0].is_empty());
    }
}

#[test]
fn cfg_static_invalid_jump_is_exceptional_exit() {
    // PUSH1 0x03; JUMP  (pc 3 is not a JUMPDEST)
    let code = [0x60, 0x03, 0x56, 0x00];
    let program = build_program(&code);
    assert_eq!(program.blocks.len(), 1);
    assert!(program.blocks[0].exits_to_exit);
    assert!(program.graph.succ[0].is_empty());
    let post = PostDominators::compute(&program);
    assert_eq!(post.ipdom[0], Some(post.exit));
}

// ---------------------------------------------------------------------------
// Tests: dominators, DF, natural loops, irreducibility
// ---------------------------------------------------------------------------

#[test]
fn dominators_simple_diamond_agreement() {
    // 0 -> {1,2} -> 3
    let program = synthetic_program(
        4,
        &[(0, 1), (0, 2), (1, 3), (2, 3)],
        &[false, false, false, true],
    );
    let dom = DomTree::compute(&program.graph, 0);
    assert_eq!(dom.idom[1], Some(0));
    assert_eq!(dom.idom[2], Some(0));
    assert_eq!(dom.idom[3], Some(0));
    assert!(dom.dominates(0, 3));
    assert!(dom.dominates(3, 3));
    assert!(!dom.dominates(1, 3));
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn dominators_chain_is_total_order() {
    let program = synthetic_program(4, &[(0, 1), (1, 2), (2, 3)], &[false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    for i in 0..4 {
        for j in 0..4 {
            assert_eq!(dom.dominates(i, j), i <= j);
        }
    }
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn dominators_switch_merge_agreement() {
    // 0 -> {1,2,3,4} -> 5
    let edges = [
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 4),
        (1, 5),
        (2, 5),
        (3, 5),
        (4, 5),
    ];
    let program = synthetic_program(6, &edges, &[false, false, false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    for arm in 1..5 {
        assert_eq!(dom.idom[arm], Some(0));
    }
    assert_eq!(dom.idom[5], Some(0));
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn dominators_nested_loops_agreement() {
    // 0 -> 1(outer header) -> 2(inner header) -> {2,3(inner body),4(outer latch)}
    // inner: 2 -> 3, 3 -> 2, 2 -> 4, 4 -> 1, 1 -> exit 5
    let edges = [(0, 1), (1, 2), (2, 3), (2, 4), (3, 2), (4, 1), (1, 5)];
    let program = synthetic_program(6, &edges, &[false, false, false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    assert_eq!(dom.idom[1], Some(0));
    assert_eq!(dom.idom[2], Some(1));
    assert_eq!(dom.idom[3], Some(2));
    assert_eq!(dom.idom[4], Some(2));
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn dominators_irreducible_two_entry_loop_agreement() {
    // 0 -> 1 and 0 -> 2; 1 <-> 2; both lead to exit 3.
    let edges = [(0, 1), (0, 2), (1, 2), (2, 1), (1, 3)];
    let program = synthetic_program(4, &edges, &[false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    assert_eq!(dom.idom[1], Some(0));
    assert_eq!(dom.idom[2], Some(0));
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn dominance_frontiers_diamond_matches_bruteforce() {
    let program = synthetic_program(
        4,
        &[(0, 1), (0, 2), (1, 3), (2, 3)],
        &[false, false, false, true],
    );
    let dom = DomTree::compute(&program.graph, 0);
    let df = dominance_frontiers(&program.graph, &dom, true);
    assert!(df[1].contains(&3));
    assert!(df[2].contains(&3));
    assert!(df[0].is_empty());
    for (x, frontier) in df.iter().enumerate() {
        for y in 0..4 {
            let got = frontier.contains(&y);
            let want = brute_forward_df(&program.graph, &dom, x, y);
            assert_eq!(got, want, "DF mismatch x={x} y={y}");
        }
    }
}

#[test]
fn dominance_frontiers_nested_loops_match_bruteforce() {
    let edges = [(0, 1), (1, 2), (2, 3), (2, 4), (3, 2), (4, 1), (1, 5)];
    let program = synthetic_program(6, &edges, &[false, false, false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let df = dominance_frontiers(&program.graph, &dom, true);
    for (x, frontier) in df.iter().enumerate() {
        for y in 0..6 {
            let got = frontier.contains(&y);
            let want = brute_forward_df(&program.graph, &dom, x, y);
            assert_eq!(got, want, "DF mismatch x={x} y={y}");
        }
    }
}

#[test]
fn natural_loop_detects_single_loop_body_and_backedge() {
    // 0 -> 1 (header) -> 2 (body) -> 1; 1 -> exit 3
    let edges = [(0, 1), (1, 2), (1, 3), (2, 1)];
    let program = synthetic_program(4, &edges, &[false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let loops = compute_natural_loops(&program.graph, &dom);
    assert_eq!(loops.len(), 1);
    let lp = &loops[0];
    assert_eq!(lp.header, 1);
    assert_eq!(
        lp.back_edges.iter().copied().collect::<Vec<_>>(),
        vec![(2, 1)]
    );
    assert_eq!(lp.body.iter().copied().collect::<Vec<_>>(), vec![1, 2]);
}

#[test]
fn natural_loop_self_loop_body_is_header_only() {
    let edges = [(0, 1), (1, 1), (1, 2)];
    let program = synthetic_program(3, &edges, &[false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let loops = compute_natural_loops(&program.graph, &dom);
    assert_eq!(loops.len(), 1);
    assert_eq!(loops[0].header, 1);
    assert_eq!(loops[0].body.iter().copied().collect::<Vec<_>>(), vec![1]);
    assert!(loops[0].back_edges.contains(&(1, 1)));
}

#[test]
fn natural_loops_groups_multiple_backedges_by_header() {
    // Two branches both loop back to header 1.
    // 0->1; 1->2, 1->3; 2->1; 3->1; 1->4
    let edges = [(0, 1), (1, 2), (1, 3), (2, 1), (3, 1), (1, 4)];
    let program = synthetic_program(5, &edges, &[false, false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let loops = compute_natural_loops(&program.graph, &dom);
    assert_eq!(loops.len(), 1);
    assert_eq!(loops[0].header, 1);
    assert_eq!(
        loops[0].body.iter().copied().collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(loops[0].back_edges.len(), 2);
}

#[test]
fn irreducibility_reports_two_entry_irreducible_scc() {
    let edges = [(0, 1), (0, 2), (1, 2), (2, 1), (1, 3)];
    let program = synthetic_program(4, &edges, &[false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let sccs = strongly_connected_components(&program.graph);
    let bad = detect_irreducibility(&program.graph, &dom, 0, &sccs);
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0], vec![1, 2]);
}

#[test]
fn irreducibility_accepts_reducible_nested_loops() {
    let edges = [(0, 1), (1, 2), (2, 3), (2, 4), (3, 2), (4, 1), (1, 5)];
    let program = synthetic_program(6, &edges, &[false, false, false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    let sccs = strongly_connected_components(&program.graph);
    let bad = detect_irreducibility(&program.graph, &dom, 0, &sccs);
    assert!(bad.is_empty());
}

#[test]
fn irreducibility_from_real_bytecode_two_entry_loop() {
    // 0: PUSH1 cond; PUSH label_a; JUMPI; fallthrough to label_b path
    // Build: entry branches to A or B; A and B unconditionally jump to each other,
    // with A also able to STOP.
    let mut asm = Asm::new();
    asm.jumpi("a");
    asm.jump("b");
    asm.label("a");
    asm.op(0x5b);
    asm.jumpi("stop");
    asm.jump("b");
    asm.label("b");
    asm.op(0x5b);
    asm.jump("a");
    asm.label("stop");
    asm.op(0x5b);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.is_irreducible());
    assert!(!engine.irreducible_sccs.is_empty());
}

#[test]
fn bytecode_loop_is_reducible_with_natural_loop() {
    let mut asm = Asm::new();
    asm.label("loop");
    asm.op(0x5b);
    asm.sstore(1, 2);
    asm.jumpi("loop");
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(!engine.is_irreducible());
    assert_eq!(engine.loops.len(), 1);
    let loop_block = engine.loops[0].header;
    assert_eq!(engine.program.blocks[loop_block].start_pc, 0);
    assert!(
        engine.loops[0]
            .back_edges
            .iter()
            .any(|&(_, h)| h == loop_block)
    );
}

// ---------------------------------------------------------------------------
// Tests: post-dominators, RDF/CDG, infinite-loop handling
// ---------------------------------------------------------------------------

#[test]
fn postdominators_diamond_agreement() {
    let program = synthetic_program(
        4,
        &[(0, 1), (0, 2), (1, 3), (2, 3)],
        &[false, false, false, true],
    );
    let post = PostDominators::compute(&program);
    assert_eq!(post.ipdom[3], Some(post.exit));
    assert_eq!(post.ipdom[1], Some(3));
    assert_eq!(post.ipdom[2], Some(3));
    assert_eq!(post.ipdom[0], Some(3));
    let succ = augmented_forward_succ(&program, &post);
    assert_postdom_oracle_agreement(&post, &succ);
}

#[test]
fn postdominators_if_then_agreement() {
    // 0 -> {1,2}; 1->2; 2 exits
    let program = synthetic_program(3, &[(0, 1), (0, 2), (1, 2)], &[false, false, true]);
    let post = PostDominators::compute(&program);
    assert_eq!(post.ipdom[1], Some(2));
    assert_eq!(post.ipdom[0], Some(2));
    let succ = augmented_forward_succ(&program, &post);
    assert_postdom_oracle_agreement(&post, &succ);
}

#[test]
fn postdominators_when_branch_with_bypass_agreement() {
    // 0->1; 1->2,1->3; 2->3; 3 exits
    let program = synthetic_program(
        4,
        &[(0, 1), (1, 2), (1, 3), (2, 3)],
        &[false, false, false, true],
    );
    let post = PostDominators::compute(&program);
    assert_eq!(post.ipdom[2], Some(3));
    assert_eq!(post.ipdom[1], Some(3));
    let succ = augmented_forward_succ(&program, &post);
    assert_postdom_oracle_agreement(&post, &succ);
}

#[test]
fn postdominators_loop_with_exit_agreement() {
    // 0->1; 1->2,1->3(exit); 2->1
    let program = synthetic_program(
        4,
        &[(0, 1), (1, 2), (1, 3), (2, 1)],
        &[false, false, false, true],
    );
    let post = PostDominators::compute(&program);
    assert_eq!(post.ipdom[1], Some(3));
    assert_eq!(post.ipdom[2], Some(1));
    let succ = augmented_forward_succ(&program, &post);
    assert_postdom_oracle_agreement(&post, &succ);
}

#[test]
fn postdominators_explicit_revert_exit_is_sink() {
    let mut asm = Asm::new();
    asm.op(0xfd); // REVERT
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.post.ipdom[0], Some(engine.post.exit));
    assert_eq!(engine.post.exit, 1);
}

#[test]
fn postdominators_infinite_self_loop_does_not_hang_or_drop_nodes() {
    let mut asm = Asm::new();
    asm.label("loop");
    asm.op(0x5b);
    asm.jump("loop");
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.program.blocks.len(), 1);
    assert_eq!(engine.post.synthetic_exits, vec![0]);
    assert_eq!(engine.post.ipdom.len(), engine.program.blocks.len() + 1);
    assert_eq!(engine.post.ipdom[0], Some(engine.post.exit));
    // Every block has a postdominator entry.
    for b in 0..engine.program.blocks.len() {
        assert!(engine.post.ipdom[b].is_some());
    }
}

#[test]
fn postdominators_infinite_loop_with_body_keeps_internal_structure() {
    let mut asm = Asm::new();
    asm.label("header");
    asm.op(0x5b);
    asm.jump("body");
    asm.label("body");
    asm.op(0x5b);
    asm.jump("header");
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.program.blocks.len(), 2);
    assert_eq!(engine.post.synthetic_exits, vec![0]);
    assert_eq!(engine.post.ipdom[0], Some(engine.post.exit));
    assert_eq!(engine.post.ipdom[1], Some(0));
}

#[test]
fn postdominators_mixed_exit_and_infinite_loop_keeps_all_nodes() {
    let mut asm = Asm::new();
    asm.jumpi("inf");
    asm.op(0x00); // STOP exit
    asm.label("inf");
    asm.op(0x5b);
    asm.jump("inf");
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.program.blocks.len(), 3);
    assert!(engine.post.synthetic_exits.contains(&2));
    for b in 0..engine.program.blocks.len() {
        assert!(
            engine.post.ipdom[b].is_some(),
            "missing ipdom for block {b}"
        );
        assert!(!engine.post.rev_dom.rpo.is_empty());
    }
    assert_eq!(
        engine.post.rev_dom.rpo.len(),
        engine.program.blocks.len() + 1
    );
}

#[test]
fn rdf_and_cdg_diamond_matches_bruteforce() {
    let program = synthetic_program(
        4,
        &[(0, 1), (0, 2), (1, 3), (2, 3)],
        &[false, false, false, true],
    );
    let post = PostDominators::compute(&program);
    let succ = augmented_forward_succ(&program, &post);
    // Branch 0 controls arms 1 and 2; merge 3 is not controlled.
    assert!(post.is_control_dependent_on(1, 0));
    assert!(post.is_control_dependent_on(2, 0));
    assert!(!post.is_control_dependent_on(3, 0));
    assert!(!post.is_control_dependent_on(0, 0));
    for y in 0..4 {
        for x in 0..4 {
            let got = post.rdf[y].contains(&x) && x != y;
            let want = brute_cdg_edge(&post, &succ, x, y);
            assert_eq!(got, want, "RDF/CDG mismatch x={x} y={y}");
        }
    }
}

#[test]
fn cdg_if_then_controls_body_only() {
    let program = synthetic_program(3, &[(0, 1), (0, 2), (1, 2)], &[false, false, true]);
    let post = PostDominators::compute(&program);
    assert!(post.is_control_dependent_on(1, 0));
    assert!(!post.is_control_dependent_on(2, 0));
    assert!(!post.is_control_dependent_on(0, 0));
    assert!(post.cdg_edges.contains(&(0, 1)));
    assert!(!post.cdg_edges.contains(&(0, 2)));
}

#[test]
fn cdg_nested_loops_matches_bruteforce_edges() {
    let edges = [(0, 1), (1, 2), (2, 3), (2, 4), (3, 2), (4, 1), (1, 5)];
    let program = synthetic_program(6, &edges, &[false, false, false, false, false, true]);
    let post = PostDominators::compute(&program);
    let succ = augmented_forward_succ(&program, &post);
    for y in 0..6 {
        for x in 0..6 {
            let got = post.is_control_dependent_on(y, x);
            let want = brute_cdg_edge(&post, &succ, x, y);
            assert_eq!(got, want, "CDG mismatch x={x} y={y}");
        }
    }
}

#[test]
fn cdg_includes_self_control_dependence_on_loop_header() {
    let mut asm = Asm::new();
    asm.label("loop");
    asm.op(0x5b);
    asm.jumpi("loop");
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    let header = 0usize;
    // Formal CDG: the loop header has an edge back to itself, post-dominates its
    // own successor, and does not strictly post-dominate itself.
    assert!(engine.is_control_dependent_on(header, header));
    assert!(engine.post.cdg_edges.contains(&(header, header)));
    let succ = augmented_forward_succ(&engine.program, &engine.post);
    assert!(brute_cdg_edge(&engine.post, &succ, header, header));
}

#[test]
fn postdominators_random_terminating_cfgs_match_bruteforce_oracle() {
    let mut prng = Prng::new(0x00c0_ffee_1234_5678);
    for case in 0..80 {
        let n = 3 + prng.below(8);
        let (edges, exit_blocks) = random_terminating_cfg(&mut prng, n);
        let program = synthetic_program(n, &edges, &exit_blocks);
        let post = PostDominators::compute(&program);
        let succ = augmented_forward_succ(&program, &post);
        for a in 0..=post.exit {
            for b in 0..=post.exit {
                let got = post.post_dominates(a, b);
                let want = brute_post_dominates(&succ, post.exit, a, b);
                assert_eq!(got, want, "postdom case {case} n={n} a={a} b={b}");
            }
        }
        // RDF/CDG brute verification on the same terminating CFG.
        for y in 0..n {
            for x in 0..n {
                let got = post.is_control_dependent_on(y, x);
                let want = brute_cdg_edge(&post, &succ, x, y);
                assert_eq!(got, want, "CDG case {case} n={n} x={x} y={y}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: randomized differential verification (>= 120 deterministic CFGs)
// ---------------------------------------------------------------------------

#[test]
fn randomized_dominators_agree_with_bruteforce_oracle_140_cfgs() {
    let mut prng = Prng::new(0x2980_d0a1_5e5e_0001);
    let mut total_pairs = 0usize;
    for case in 0..140 {
        let n = 3 + prng.below(11);
        let edges = random_reachable_cfg(&mut prng, n);
        let program = synthetic_program(n, &edges, &[]);
        let dom = DomTree::compute(&program.graph, 0);
        assert_eq!(
            dom.rpo.len(),
            n,
            "all random nodes should be reachable (case {case})"
        );
        for a in 0..n {
            for b in 0..n {
                total_pairs += 1;
                let got = dom.dominates(a, b);
                let want = brute_dominates(n, &program.graph.succ, 0, a, b);
                assert_eq!(
                    got, want,
                    "dom mismatch case={case} n={n} a={a} b={b} succ={:?}",
                    program.graph.succ
                );
            }
        }
    }
    assert!(total_pairs > 140 * 9);
}

#[test]
fn randomized_dominance_frontiers_agree_with_bruteforce_oracle_140_cfgs() {
    let mut prng = Prng::new(0x2980_d0a1_5e5e_0002);
    for case in 0..140 {
        let n = 3 + prng.below(11);
        let edges = random_reachable_cfg(&mut prng, n);
        let program = synthetic_program(n, &edges, &[]);
        let dom = DomTree::compute(&program.graph, 0);
        let df = dominance_frontiers(&program.graph, &dom, true);
        for (x, frontier) in df.iter().enumerate() {
            for y in 0..n {
                let got = frontier.contains(&y);
                let want = brute_forward_df(&program.graph, &dom, x, y);
                assert_eq!(got, want, "DF mismatch case={case} n={n} x={x} y={y}");
            }
        }
    }
}

#[test]
fn randomized_natural_loops_and_irreducibility_are_consistent() {
    let mut prng = Prng::new(0x2980_d0a1_5e5e_0003);
    for case in 0..140 {
        let n = 3 + prng.below(11);
        let edges = random_reachable_cfg(&mut prng, n);
        let program = synthetic_program(n, &edges, &[]);
        let dom = DomTree::compute(&program.graph, 0);
        let loops = compute_natural_loops(&program.graph, &dom);
        // Every back edge from u to h has h dominating u and loops grouped by unique header.
        let mut headers = BTreeSet::new();
        for lp in &loops {
            assert!(
                headers.insert(lp.header),
                "duplicate loop header case {case}"
            );
            for &(u, h) in &lp.back_edges {
                assert_eq!(h, lp.header);
                assert!(dom.dominates(h, u));
                assert!(lp.body.contains(&h));
                assert!(lp.body.contains(&u));
            }
            // Header dominates every node in the natural loop body.
            for &node in &lp.body {
                assert!(dom.dominates(lp.header, node));
            }
        }
        let sccs = strongly_connected_components(&program.graph);
        let bad = detect_irreducibility(&program.graph, &dom, 0, &sccs);
        // An irreducible SCC must contain at least two entries from outside the SCC.
        for comp in bad {
            let comp_set: BTreeSet<usize> = comp.iter().copied().collect();
            let mut entries = BTreeSet::new();
            for &v in &comp {
                if v == 0 || program.graph.pred[v].iter().any(|p| !comp_set.contains(p)) {
                    entries.insert(v);
                }
            }
            assert!(
                entries.len() > 1,
                "irreducible SCC must have multiple entries"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: storage liveness and dead SSTORE detection
// ---------------------------------------------------------------------------

fn block_id_by_pc(engine: &Engine, pc: usize) -> usize {
    engine.block_by_pc(pc).expect("block at pc")
}

#[test]
fn liveness_detects_overwritten_dead_sstore() {
    let mut asm = Asm::new();
    asm.label("start");
    asm.sstore(1, 7); // dead: immediately overwritten
    asm.sstore(1, 9); // live: reaches STOP (all slots live-out)
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    let (_, insn_idx, slot) = engine.liveness.dead_sstores[0];
    assert_eq!(slot, Slot::from_u64(1));
    assert!(engine.program.insns[insn_idx].pc < 10);
}

#[test]
fn liveness_keeps_sstore_read_by_sload_live() {
    let mut asm = Asm::new();
    asm.sstore(4, 1);
    asm.sload(4);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn liveness_keeps_sstore_that_reaches_stop_live_even_without_read() {
    let mut asm = Asm::new();
    asm.sstore(9, 3);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn liveness_treats_revert_as_dead_exit() {
    let mut asm = Asm::new();
    asm.sstore(9, 3);
    asm.op(0xfd); // REVERT
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::from_u64(9));
}

#[test]
fn liveness_treats_invalid_as_dead_exit() {
    let mut asm = Asm::new();
    asm.sstore(9, 3);
    asm.op(0xfe); // INVALID
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
}

#[test]
fn liveness_call_is_conservative_read_barrier() {
    for call_opcode in [0xf1u8, 0xf4, 0xfa] {
        let mut asm = Asm::new();
        asm.sstore(5, 1);
        asm.raw_callsite(call_opcode);
        asm.sstore(5, 2); // overwrite after call
        asm.op(0x00);
        let engine = Engine::analyze(&asm.finish());
        assert!(
            engine.liveness.dead_sstores.is_empty(),
            "call barrier opcode {call_opcode:#x} must keep earlier store live"
        );
    }
}

#[test]
fn liveness_overwrite_after_call_is_dead() {
    let mut asm = Asm::new();
    asm.raw_callsite(0xf1);
    asm.sstore(5, 1);
    asm.sstore(5, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
}

#[test]
fn liveness_branch_path_to_stop_prevents_false_positive() {
    let mut asm = Asm::new();
    asm.sstore(1, 1);
    asm.jumpi("other");
    // fallthrough overwrites slot 1 and STOPs
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("other");
    asm.op(0x5b);
    asm.op(0x00); // STOP without overwrite -> slot 1 is live
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "a path that exits at STOP keeps the slot live"
    );
}

#[test]
fn liveness_branch_path_to_revert_still_allows_dead_sstore() {
    let mut asm = Asm::new();
    asm.sstore(1, 1); // dead: both branches overwrite or revert
    asm.jumpi("revert_path");
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("revert_path");
    asm.op(0x5b);
    asm.op(0xfd);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
}

#[test]
fn liveness_both_branches_overwrite_marks_first_store_dead() {
    let mut asm = Asm::new();
    asm.sstore(1, 1);
    asm.jumpi("b");
    // fallthrough
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("b");
    asm.op(0x5b);
    asm.sstore(1, 3);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::from_u64(1));
}

#[test]
fn liveness_distinct_slots_are_not_confused() {
    let mut asm = Asm::new();
    asm.sstore(1, 1);
    asm.sstore(2, 2);
    asm.sstore(1, 3); // overwrites slot 1, slot 2 still live
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    let dead_slot = engine.liveness.dead_sstores[0].2;
    assert_eq!(dead_slot, Slot::from_u64(1));
    assert!(
        !engine
            .liveness
            .dead_sstores
            .iter()
            .any(|&(_, _, s)| s == Slot::from_u64(2))
    );
}

#[test]
fn liveness_unknown_sload_reads_all_slots() {
    // Slot computed via arithmetic (unknown), then SLOAD pops it.
    let mut asm = Asm::new();
    asm.sstore(3, 1);
    asm.push_u64(1);
    asm.push_u64(2);
    asm.op(0x01); // ADD -> unknown slot 3? unknown
    asm.op(0x54); // SLOAD unknown
    asm.op(0x50);
    asm.sstore(3, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn liveness_unknown_sstore_does_not_prove_dead_prior_store() {
    let mut asm = Asm::new();
    asm.sstore(3, 1);
    asm.push_u64(1);
    asm.push_u64(2);
    asm.op(0x01); // unknown slot
    asm.push_u64(9);
    asm.op(0x55); // unknown-slot SSTORE (value below key on stack? stack underflow tolerated)
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn liveness_live_in_and_live_out_sets_are_populated() {
    let mut asm = Asm::new();
    asm.sstore(1, 1);
    asm.sstore(1, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.slots.contains(&Slot::from_u64(1)));
    assert_eq!(engine.liveness.live_out.len(), engine.program.blocks.len());
    assert_eq!(engine.liveness.live_in.len(), engine.program.blocks.len());
    assert_eq!(engine.liveness.storage.len(), engine.program.blocks.len());
    for i in 0..engine.program.blocks.len() {
        assert_eq!(engine.liveness.block_use.len(), engine.program.blocks.len());
        assert!(engine.liveness.live_in[i].len() <= engine.liveness.live_out[i].len());
        assert_eq!(
            engine.liveness.storage[i].terminator,
            engine.program.blocks[i].terminator
        );
    }
    // Block summary transfer: last store's slot is live-in before overwrite and its def recorded.
    let b = block_id_by_pc(&engine, 0);
    assert!(engine.liveness.block_def[b].contains(&Slot::from_u64(1)));
}

// ---------------------------------------------------------------------------
// Tests: security queries on real bytecode
// ---------------------------------------------------------------------------

#[test]
fn guard_dominance_proves_revert_guard_dominates_sstore_sink() {
    // if calldata empty -> revert; else store slot 1.
    // 0: CALLDATASIZE; ISZERO; PUSH target_revert; JUMPI; PUSH1 1; PUSH1 1; SSTORE; STOP
    let mut asm = Asm::new();
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x15); // ISZERO
    asm.jumpi("revert");
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("revert");
    asm.op(0x5b);
    asm.op(0xfd);
    let engine = Engine::analyze(&asm.finish());
    let revert_bb = block_id_by_pc(&engine, 0);
    // Find the sstore block by scanning instructions in block 0's fallthrough target.
    let sstore_block = engine
        .program
        .blocks
        .iter()
        .enumerate()
        .find(|(_, b)| {
            engine.program.insns[b.insn_start..b.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x55)
        })
        .map(|(i, _)| i)
        .expect("sstore block");
    assert!(engine.dominates_all_paths(revert_bb, sstore_block));
    // Reverse relation is not generally true.
    assert!(!engine.dominates_all_paths(sstore_block, revert_bb));
}

#[test]
fn guard_dominance_fails_for_bypassable_branch() {
    // Branch around the SSTORE: 0: JUMPI target_store; 1: STOP; target_store: SSTORE; STOP
    // Entry does not dominate the sink if there is a bypass path? Entry always dominates.
    // Instead: guard block inside one arm does not dominate sink in the other arm.
    let mut asm = Asm::new();
    asm.jumpi("guard_branch");
    // Other arm with sstore
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("guard_branch");
    asm.op(0x5b);
    asm.op(0xfe); // INVALID guard-ish
    let engine = Engine::analyze(&asm.finish());
    let guard_bb = block_id_by_pc(&engine, 0);
    let sstore_block = engine
        .program
        .blocks
        .iter()
        .enumerate()
        .find(|(_, b)| {
            engine.program.insns[b.insn_start..b.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x55)
        })
        .map(|(i, _)| i)
        .unwrap();
    let guard_arm = engine
        .program
        .blocks
        .iter()
        .enumerate()
        .find(|(i, b)| *i != guard_bb && *i != sstore_block && b.start_pc > 0)
        .map(|(i, _)| i)
        .unwrap_or(guard_bb);
    assert!(engine.dominates_all_paths(guard_bb, sstore_block));
    // The sibling branch block does not dominate the sstore block.
    if guard_arm != guard_bb && guard_arm != sstore_block {
        assert!(!engine.dominates_all_paths(guard_arm, sstore_block));
    }
}

#[test]
fn control_dependence_query_identifies_branch_governing_sstore() {
    let mut asm = Asm::new();
    asm.jumpi("taken");
    // not-taken arm: sstore slot 1
    asm.sstore(1, 1);
    asm.op(0x00);
    asm.label("taken");
    asm.op(0x5b);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    let branch_bb = block_id_by_pc(&engine, 0);
    let sstore_bb = engine
        .program
        .blocks
        .iter()
        .enumerate()
        .find(|(_, b)| {
            engine.program.insns[b.insn_start..b.insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0x55)
        })
        .map(|(i, _)| i)
        .unwrap();
    assert!(engine.is_control_dependent_on(sstore_bb, branch_bb));
    assert!(engine.post.cdg_edges.contains(&(branch_bb, sstore_bb)));
    assert!(!engine.is_control_dependent_on(branch_bb, sstore_bb));
}

#[test]
fn control_dependence_query_unconditional_store_is_not_branch_dependent() {
    let mut asm = Asm::new();
    asm.sstore(1, 1);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    let bb = block_id_by_pc(&engine, 0);
    assert!(!engine.is_control_dependent_on(bb, bb));
    assert!(engine.post.cdg_edges.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: deterministic JSON report and escaping
// ---------------------------------------------------------------------------

#[test]
fn json_report_is_deterministic_and_well_formed() {
    let mut asm = Asm::new();
    asm.jumpi("taken");
    asm.sstore(1, 1);
    asm.sstore(1, 2);
    asm.op(0x00);
    asm.label("taken");
    asm.op(0x5b);
    asm.sstore(2, 3);
    asm.op(0x00);
    let code = asm.finish();
    let engine = Engine::analyze(&code);
    let report_a = engine.json_report();
    let report_b = Engine::analyze(&code).json_report();
    assert_eq!(report_a, report_b);
    let parsed: serde_json::Value = serde_json::from_str(&report_a).expect("valid JSON");
    for key in [
        "idom",
        "df",
        "ipdom",
        "rdf",
        "cdg_edges",
        "natural_loops",
        "irreducible",
        "dead_sstores",
    ] {
        assert!(parsed.get(key).is_some(), "missing JSON field {key}");
    }
    assert_eq!(parsed["irreducible"], serde_json::Value::Bool(false));
    assert!(
        parsed["dead_sstores"]
            .as_array()
            .is_some_and(|a| a.len() == 1)
    );
}

#[test]
fn json_report_contains_expected_relations() {
    // Diamond-like CFG with two arms.
    let mut asm = Asm::new();
    asm.jumpi("then");
    // else arm
    asm.sstore(1, 1);
    asm.op(0x00);
    asm.label("then");
    asm.op(0x5b);
    asm.sstore(2, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    let parsed: serde_json::Value = serde_json::from_str(&engine.json_report()).unwrap();
    assert!(parsed["idom"].as_object().unwrap().len() == engine.program.blocks.len());
    assert!(parsed["ipdom"].as_object().unwrap().len() == engine.program.blocks.len());
    let edges = parsed["cdg_edges"].as_array().unwrap();
    assert!(!edges.is_empty());
    assert!(
        edges
            .iter()
            .all(|e| e.as_array().is_some_and(|a| a.len() == 2))
    );
}

#[test]
fn json_string_escaping_handles_quotes_backslashes_and_controls() {
    let esc = json_string("a\"b\\c\n\r\t\u{08}\u{0c}\u{01}é");
    assert_eq!(esc, "\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001é\"");
    let parsed: serde_json::Value = serde_json::from_str(&esc).expect("escaped JSON parses");
    assert_eq!(parsed.as_str(), Some("a\"b\\c\n\r\t\u{08}\u{0c}\u{01}é"));
}

#[test]
fn json_report_escapes_slot_and_labels_deterministically() {
    let mut asm = Asm::new();
    asm.sstore(0x0102_0304, 5);
    asm.sstore(0x0102_0304, 6);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    let report = engine.json_report();
    let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
    let dead = parsed["dead_sstores"].as_array().unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(
        dead[0]["slot"].as_str(),
        Some("0x0000000000000000000000000000000000000000000000000000000001020304")
    );
}

// ---------------------------------------------------------------------------
// Tests: adversarial latency / malformed-bytecode robustness
// ---------------------------------------------------------------------------

fn build_adversarial_diamond_ladder(blocks: usize) -> Vec<u8> {
    // Each layer is a conditional branch to a join, forming a ladder/diamond of
    // 2*k blocks; HUGE enough to exceed 24 KiB of bytecode.
    let mut asm = Asm::new();
    for i in 0..blocks {
        let then_lbl = format!("then_{i}");
        let join_lbl = format!("join_{i}");
        asm.jumpi(&then_lbl);
        // else arm falls through to join
        asm.jump(&join_lbl);
        asm.label(&then_lbl);
        asm.op(0x5b);
        asm.jump(&join_lbl);
        asm.label(&join_lbl);
        asm.op(0x5b);
    }
    asm.op(0x00);
    asm.finish()
}

#[test]
fn adversarial_24kib_cfg_analysis_latency_under_one_second() {
    let code = build_adversarial_diamond_ladder(2100);
    assert!(
        code.len() >= 24 * 1024,
        "bytecode size {} < 24 KiB",
        code.len()
    );
    // Ensure we never feed this to the legacy analyze entrypoint; use our research engine.
    let start = Instant::now();
    let engine = Engine::analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "analysis took {:.3}s (>= 1s)",
        elapsed.as_secs_f64()
    );
    assert!(engine.program.blocks.len() > 2000);
    // Dominator tree is populated for every reachable block.
    for b in 0..engine.program.blocks.len() {
        assert!(engine.dom.idom[b].is_some());
        assert!(engine.post.ipdom[b].is_some());
    }
    // Re-run to check deterministic structure (skip JSON to keep the timing test tight).
    let engine2 = Engine::analyze(&code);
    assert_eq!(engine.dom.idom, engine2.dom.idom);
    assert_eq!(engine.post.cdg_edges, engine2.post.cdg_edges);
}

#[test]
fn adversarial_skewed_ladder_latency_and_accuracy() {
    // A skewed chain of unconditional JUMP/JUMPDEST blocks: 6500 tiny blocks.
    let mut code = Vec::new();
    let n = 6500usize;
    for _ in 0..n {
        // Layout per block: [JUMPDEST][PUSH2 lo hi][JUMP] = 5 bytes.
        let target = code.len() + 5;
        code.extend_from_slice(&[0x5b, 0x61, (target >> 8) as u8, target as u8, 0x56]);
    }
    code.extend_from_slice(&[0x5b, 0x00]); // terminal JUMPDEST + STOP
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let engine = Engine::analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "skewed ladder took {:.3}s",
        elapsed.as_secs_f64()
    );
    assert_eq!(engine.program.blocks.len(), n + 1);
    // Chain dominance: block 0 dominates all blocks.
    assert!(engine.dominates_all_paths(0, n));
    assert!(!engine.dominates_all_paths(1, 0));
}

#[test]
fn malformed_bytecode_with_truncated_push_does_not_panic() {
    // PUSH32 at end with only two immediate bytes available.
    let code = [0x7f, 0xaa, 0xbb];
    let engine = Engine::analyze(&code);
    assert_eq!(engine.program.blocks.len(), 1);
    assert!(!engine.program.insns.is_empty());
    let _ = engine.json_report();
}

#[test]
fn malformed_bytecode_with_jump_to_middle_of_push_must_not_form_fake_target() {
    // PUSH3 has immediate 0x000500? Layout: 0: PUSH3 0x00 0x05 0x00 (bytes 0..5),
    // so pc 5 is after; but if immediate contains 0x5b at some byte that is not a
    // leader, a JUMP to it must be rejected.
    let mut code = Vec::new();
    code.extend_from_slice(&[0x62, 0x00, 0x5b, 0x00]); // pc 2 is inside immediate, looks like JUMPDEST
    code.extend_from_slice(&[0x60, 0x02]); // PUSH1 2
    code.extend_from_slice(&[0x56]); // JUMP to pc 2 (invalid: inside PUSH immediate)
    code.extend_from_slice(&[0x00]); // trailing STOP (unreachable)
    let engine = Engine::analyze(&code);
    // The JUMP target is not a valid JUMPDEST, so the entry block is an exceptional exit.
    assert_eq!(engine.program.blocks.len(), 1);
    assert!(engine.program.blocks[0].exits_to_exit);
    let _ = engine.json_report();
}

#[test]
fn analysis_never_panics_on_many_random_malformed_bytecodes() {
    let mut prng = Prng::new(0x2980_d0a1_5e5e_9999);
    for case in 0..50 {
        let len = prng.below(80);
        let mut code = Vec::with_capacity(len);
        for _ in 0..len {
            code.push(prng.next_u64() as u8);
        }
        let engine = Engine::analyze(&code);
        // JSON serialization must remain parseable for every adversarial input.
        let report = engine.json_report();
        let parsed: serde_json::Value = serde_json::from_str(&report)
            .unwrap_or_else(|e| panic!("invalid JSON for random case {case}: {e}"));
        assert!(parsed.is_object());
    }
}

// ---------------------------------------------------------------------------
// Red-team regression tests: graph theory, CDG, liveness soundness, DoS/JSON
// ---------------------------------------------------------------------------

#[test]
fn redteam_dominance_frontier_self_loops_root_and_non_root() {
    // Non-root self-loop: b must be in DF(b) and form a natural loop.
    let nonroot = synthetic_program(3, &[(0, 1), (1, 1), (1, 2)], &[false, false, true]);
    let dom = DomTree::compute(&nonroot.graph, 0);
    let df = dominance_frontiers(&nonroot.graph, &dom, true);
    assert!(df[1].contains(&1), "non-root self-loop missing from DF");
    for (x, frontier) in df.iter().enumerate() {
        for y in 0..3 {
            assert_eq!(
                frontier.contains(&y),
                brute_forward_df(&nonroot.graph, &dom, x, y),
                "self-loop root DF mismatch x={x} y={y}"
            );
        }
    }
    let loops = compute_natural_loops(&nonroot.graph, &dom);
    assert_eq!(loops.len(), 1);
    assert!(loops[0].back_edges.contains(&(1, 1)));
    assert_eq!(loops[0].body.iter().copied().collect::<Vec<_>>(), vec![1]);

    // Root self-loop: formal DF includes entry in DF(entry).
    let rootloop = synthetic_program(2, &[(0, 0), (0, 1)], &[false, true]);
    let dom = DomTree::compute(&rootloop.graph, 0);
    let df = dominance_frontiers(&rootloop.graph, &dom, true);
    assert!(df[0].contains(&0), "root self-loop missing from DF(root)");
    for (x, frontier) in df.iter().enumerate() {
        for y in 0..2 {
            assert_eq!(
                frontier.contains(&y),
                brute_forward_df(&rootloop.graph, &dom, x, y),
                "root self-loop DF mismatch x={x} y={y}"
            );
        }
    }
    let loops = compute_natural_loops(&rootloop.graph, &dom);
    assert_eq!(loops.len(), 1);
    assert_eq!(loops[0].header, 0);
    assert!(loops[0].back_edges.contains(&(0, 0)));
}

#[test]
fn redteam_irreducible_two_entry_loop_idom_df_and_flag() {
    // entry 0 -> A(1), entry 0 -> B(2), A <-> B, A -> exit 3.
    let edges = [(0, 1), (0, 2), (1, 2), (2, 1), (1, 3)];
    let program = synthetic_program(4, &edges, &[false, false, false, true]);
    let dom = DomTree::compute(&program.graph, 0);
    assert_eq!(dom.idom[1], Some(0));
    assert_eq!(dom.idom[2], Some(0));
    assert!(!dom.dominates(1, 2));
    assert!(!dom.dominates(2, 1));
    let df = dominance_frontiers(&program.graph, &dom, true);
    assert!(df[1].contains(&2), "B must be in DF(A)");
    assert!(df[2].contains(&1), "A must be in DF(B)");
    let sccs = strongly_connected_components(&program.graph);
    let bad = detect_irreducibility(&program.graph, &dom, 0, &sccs);
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0], vec![1, 2]);
    assert_dom_oracle_agreement(&program, &dom);
}

#[test]
fn redteam_duplicate_jumpi_edges_and_unreachable_cycle_are_safe() {
    let mut asm = Asm::new();
    asm.label("start");
    asm.op(0x5b);
    asm.jumpi("fall"); // taken target == immediate fallthrough
    asm.label("fall");
    asm.op(0x5b);
    asm.sstore(1, 1);
    asm.op(0x00);
    let dead_pc = asm.bytes.len();
    asm.label("dead_cycle");
    asm.op(0x5b);
    asm.jump("dead_cycle");
    asm.sstore(2, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());

    assert_eq!(engine.program.blocks.len(), 2);
    assert_eq!(engine.program.graph.succ[0], vec![1]);
    assert!(engine.program.blocks.iter().all(|b| b.start_pc != dead_pc));
    // Unreachable cycle's storage must not leak into the slot universe.
    assert!(engine.liveness.slots.contains(&Slot::from_u64(1)));
    assert!(!engine.liveness.slots.contains(&Slot::from_u64(2)));
    assert!(engine.liveness.dead_sstores.is_empty());
    assert_dom_oracle_agreement(&engine.program, &engine.dom);
    let df = dominance_frontiers(&engine.program.graph, &engine.dom, true);
    for (x, frontier) in df.iter().enumerate() {
        for y in 0..engine.program.graph.n {
            assert_eq!(
                frontier.contains(&y),
                brute_forward_df(&engine.program.graph, &engine.dom, x, y)
            );
        }
    }
}

#[test]
fn redteam_infinite_loop_is_control_dependent_on_entry_and_self() {
    // entry: JUMPI(inf_loop, exit); exit: STOP; inf_loop: JUMP inf_loop.
    let mut asm = Asm::new();
    asm.jumpi("inf");
    asm.op(0x00);
    asm.label("inf");
    asm.op(0x5b);
    asm.jump("inf");
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.program.blocks.len(), 3);
    let inf = (0..engine.program.blocks.len())
        .find(|&b| engine.program.graph.succ[b].contains(&b))
        .expect("self-loop block");
    let entry = 0usize;
    assert!(
        engine.is_control_dependent_on(inf, entry),
        "infinite loop must remain control-dependent on entry"
    );
    assert!(engine.post.cdg_edges.contains(&(entry, inf)));
    assert!(engine.is_control_dependent_on(inf, inf));
    for b in 0..engine.program.blocks.len() {
        assert!(engine.post.ipdom[b].is_some());
    }
    assert_eq!(
        engine.post.rev_dom.rpo.len(),
        engine.program.blocks.len() + 1
    );
    let succ = augmented_forward_succ(&engine.program, &engine.post);
    for y in 0..engine.program.blocks.len() {
        for x in 0..engine.program.blocks.len() {
            assert_eq!(
                engine.is_control_dependent_on(y, x),
                brute_cdg_edge(&engine.post, &succ, x, y),
                "infinite-loop CDG mismatch x={x} y={y}"
            );
        }
    }
}

#[test]
fn redteam_cdg_formal_oracle_matches_loop_header_self_dependence() {
    // 0 -> 1(header) -> {2(body)->1, 3(exit)}
    let program = synthetic_program(
        4,
        &[(0, 1), (1, 2), (1, 3), (2, 1)],
        &[false, false, false, true],
    );
    let post = PostDominators::compute(&program);
    let succ = augmented_forward_succ(&program, &post);
    assert!(
        brute_cdg_edge(&post, &succ, 1, 1),
        "formal CDG must include loop-header self dependence"
    );
    assert!(post.strictly_post_dominates(3, 1));
    assert!(!post.strictly_post_dominates(1, 1));
    for y in 0..4 {
        for x in 0..4 {
            assert_eq!(
                post.is_control_dependent_on(y, x),
                brute_cdg_edge(&post, &succ, x, y),
                "formal CDG mismatch x={x} y={y}"
            );
        }
    }
}

#[test]
fn redteam_postdom_infinite_scc_multinode_keeps_all_cdg_nodes() {
    // 0 -> 1(exit STOP), 0 -> 2 <-> 3 (non-terminating SCC).
    let program = synthetic_program(
        4,
        &[(0, 1), (0, 2), (2, 3), (3, 2)],
        &[false, true, false, false],
    );
    let post = PostDominators::compute(&program);
    assert_eq!(post.synthetic_exits, vec![2]);
    for b in 0..4 {
        assert!(post.ipdom[b].is_some(), "dropped ipdom for block {b}");
    }
    assert_eq!(post.rev_dom.rpo.len(), 5);
    let succ = augmented_forward_succ(&program, &post);
    for y in 0..4 {
        for x in 0..4 {
            assert_eq!(
                post.is_control_dependent_on(y, x),
                brute_cdg_edge(&post, &succ, x, y),
                "infinite-SCC CDG mismatch x={x} y={y}"
            );
        }
    }
    // Entry controls the synthetic-exit representative of the non-terminating
    // SCC, and internal control dependence inside the SCC is preserved.
    assert!(brute_cdg_edge(&post, &succ, 0, 2));
    assert!(brute_cdg_edge(&post, &succ, 2, 3));
    assert!(post.cdg_edges.iter().any(|&(_, sink)| sink == 3));
}

#[test]
fn redteam_liveness_same_block_sstore_sload_sstore_first_is_live() {
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.sload(0);
    asm.sstore(0, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "first SSTORE is read by SLOAD and must not be dead"
    );
}

#[test]
fn redteam_liveness_external_calls_keep_prior_sstore_live_same_block() {
    for call_opcode in [0xf1u8, 0xf2, 0xf4, 0xfa] {
        let mut asm = Asm::new();
        asm.sstore(0, 1);
        asm.raw_callsite(call_opcode);
        asm.sstore(0, 2);
        asm.op(0x00);
        let engine = Engine::analyze(&asm.finish());
        assert!(
            engine.liveness.dead_sstores.is_empty(),
            "call opcode {call_opcode:#x} must keep same-block prior SSTORE live"
        );
    }
}

#[test]
fn redteam_liveness_create_and_create2_are_read_barriers() {
    for create_opcode in [0xf0u8, 0xf5] {
        let mut asm = Asm::new();
        asm.sstore(0, 1);
        asm.raw_callsite(create_opcode);
        asm.sstore(0, 2);
        asm.op(0x00);
        let engine = Engine::analyze(&asm.finish());
        assert!(
            engine.liveness.dead_sstores.is_empty(),
            "create opcode {create_opcode:#x} can execute reentrant initcode and must be a barrier"
        );
    }
}

#[test]
fn redteam_liveness_unknown_mapping_sload_marks_all_concrete_slots_live() {
    let mut asm = Asm::new();
    asm.sstore(3, 1);
    asm.push_u64(0x1234);
    asm.push_u64(0x5678);
    asm.op(0x20); // KECCAK256 -> unknown dynamic slot
    asm.op(0x54); // SLOAD(unknown)
    asm.op(0x50);
    asm.sstore(3, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "dynamic SLOAD must conservatively read every concrete slot"
    );

    // Control: without the dynamic SLOAD the first store is genuinely dead.
    let mut ctrl = Asm::new();
    ctrl.sstore(3, 1);
    ctrl.sstore(3, 2);
    ctrl.op(0x00);
    let ctrl_engine = Engine::analyze(&ctrl.finish());
    assert_eq!(ctrl_engine.liveness.dead_sstores.len(), 1);
}

#[test]
fn redteam_liveness_unknown_sstore_neither_kills_nor_rescues() {
    // Case A: unknown-slot SSTORE cannot must-kill concrete slot 0 -> prior store live.
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.push_u64(5); // value
    asm.push_u64(1);
    asm.push_u64(2);
    asm.op(0x01); // ADD -> unknown key
    asm.op(0x55);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "unknown-slot SSTORE must not be treated as a kill"
    );

    // Case B: a later unconditional concrete overwrite still makes the first store dead.
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.push_u64(5);
    asm.push_u64(1);
    asm.push_u64(2);
    asm.op(0x01);
    asm.op(0x55); // unknown slot
    asm.sstore(0, 3);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::zero());
}

#[test]
fn redteam_liveness_branch_partial_overwrite_still_live() {
    // SSTORE(0,1); if (c) { goto done; } SSTORE(0,2); done: RETURN;
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.jumpi("done");
    asm.sstore(0, 2);
    asm.label("done");
    asm.op(0x5b);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0xf3); // RETURN persists storage
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "partial overwrite branch must keep first SSTORE live on the non-overwrite path"
    );
}

#[test]
fn redteam_liveness_push0_and_push1_zero_slot_are_equivalent() {
    // Store slot 0 via PUSH1 0, overwrite via PUSH0 -> first dead.
    let mut asm = Asm::new();
    asm.push_u64(1);
    asm.op(0x60);
    asm.op(0x00); // PUSH1 0x00
    asm.op(0x55);
    asm.push_u64(2);
    asm.op(0x5f); // PUSH0
    asm.op(0x55);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::zero());

    // Store slot 0 via PUSH0, read via PUSH1 0 -> live.
    let mut asm = Asm::new();
    asm.push_u64(7);
    asm.op(0x5f);
    asm.op(0x55);
    asm.op(0x60);
    asm.op(0x00);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.liveness.dead_sstores.is_empty());
}

#[test]
fn redteam_liveness_all_paths_overwrite_or_invalid_rollback_is_dead() {
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.jumpi("bad");
    asm.sstore(0, 2);
    asm.op(0x00);
    asm.label("bad");
    asm.op(0x5b);
    asm.op(0xfe); // INVALID rolls back
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::zero());
}

#[test]
fn redteam_liveness_jumpi_at_eof_implicit_stop_keeps_store_live() {
    // entry jumps forward to main; main does SSTORE(0,1) then a JUMPI as the
    // final instruction of the bytecode.  The false branch falls off the end of
    // code, which is an implicit STOP that persists slot 0's value.
    let mut asm = Asm::new();
    asm.jump("main");
    asm.label("overwrite");
    asm.op(0x5b);
    asm.sstore(0, 2);
    asm.op(0x00);
    asm.label("main");
    asm.op(0x5b);
    asm.sstore(0, 1);
    asm.jumpi("overwrite"); // last byte of bytecode
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine
            .program
            .blocks
            .iter()
            .any(|b| b.terminator == Terminator::JumpI && b.exits_to_exit && b.normal_exit),
        "expected a JUMPI block with an implicit STOP fallthrough"
    );
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "implicit STOP fallthrough must keep the store live"
    );
}

#[test]
fn redteam_liveness_dynamic_jump_and_jumpi_stay_conservative() {
    // Dynamic JUMP target (computed at runtime) may reach normal-halting code,
    // so a preceding store must not be reported dead.
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.op(0x34); // CALLVALUE -> unknown jump destination
    asm.op(0x56);
    let engine = Engine::analyze(&asm.finish());
    assert!(engine.program.blocks.iter().any(|b| b.normal_exit));
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "dynamic JUMP must conservatively keep prior store live"
    );

    // Dynamic JUMPI target plus a fallthrough that overwrites: the unresolved
    // taken branch could still persist slot 0.
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.op(0x5f); // condition
    asm.op(0x34); // unknown destination
    asm.op(0x57);
    asm.sstore(0, 2);
    asm.op(0x00);
    let engine = Engine::analyze(&asm.finish());
    assert!(
        engine.liveness.dead_sstores.is_empty(),
        "dynamic JUMPI must conservatively keep prior store live"
    );
}

#[test]
fn redteam_liveness_invalid_jump_rollback_marks_store_dead() {
    let mut asm = Asm::new();
    asm.sstore(0, 1);
    asm.push_u64(0x00);
    asm.op(0x56); // JUMP to non-JUMPDEST -> exceptional revert halt
    let engine = Engine::analyze(&asm.finish());
    assert_eq!(engine.liveness.dead_sstores.len(), 1);
    assert_eq!(engine.liveness.dead_sstores[0].2, Slot::zero());
}

#[test]
fn redteam_join_stacks_aligns_by_top_depth_not_bottom_index() {
    let k0 = StackVal::Known(Slot::zero());
    let k1 = StackVal::Known(Slot::from_u64(1));
    let k2 = StackVal::Known(Slot::from_u64(2));
    // Same known values at equal bottom indices but different heights must NOT
    // collapse into a known bottom value.
    let tall = [k0, k1, k2, StackVal::Unknown];
    let short = [k0, k1, k2];
    let joined = join_stacks(&tall, &short);
    assert_eq!(joined.len(), 4);
    assert!(
        joined.iter().all(|&v| v == StackVal::Unknown),
        "differing stack heights must not retain spuriously-paired known values: {joined:?}"
    );
    // Equal heights join pairwise from the top.
    assert_eq!(join_stacks(&[k0, k1], &[k0, k1]), vec![k0, k1]);
    assert_eq!(
        join_stacks(&[k0, k1], &[k1, k1]),
        vec![StackVal::Unknown, k1]
    );
}

#[test]
fn redteam_cbor_unknown_key_trailing_bytes_and_indefinite_are_rejected() {
    let mut unknown = Vec::new();
    unknown.extend_from_slice(&[0xa1, 0x64, b'e', b'v', b'i', b'l', 0x01]);
    let mut trailing = Vec::new();
    trailing.extend_from_slice(&[0xa1, 0x64, b's', b'o', b'l', b'c', 0x01, 0x00]);
    let indefinite = vec![0xbf, 0x64, b's', b'o', b'l', b'c'];
    for (name, tail) in [
        ("unknown", unknown),
        ("trailing", trailing),
        ("indefinite", indefinite),
    ] {
        let mut code = vec![0x00];
        code.extend_from_slice(&tail);
        code.extend_from_slice(&(tail.len() as u16).to_be_bytes());
        assert_eq!(strip_cbor_tail(&code), None, "case {name}");
        let engine = Engine::analyze(&code);
        let parsed: serde_json::Value =
            serde_json::from_str(&engine.json_report()).expect("valid JSON");
        assert!(parsed.is_object());
    }
    let valid = [0xa1, 0x64, b's', b'o', b'l', b'c', 0x01];
    let mut code = vec![0x00];
    code.extend_from_slice(&valid);
    code.extend_from_slice(&(valid.len() as u16).to_be_bytes());
    assert_eq!(strip_cbor_tail(&code), Some(1));
}

#[test]
fn redteam_json_string_escapes_every_control_character() {
    let mut s = String::new();
    for b in 0u8..0x20 {
        s.push(b as char);
    }
    s.push_str("\"\\\u{7f}é");
    let escaped = json_string(&s);
    for b in 0u8..0x20 {
        assert!(
            !escaped.contains(b as char),
            "raw control byte {b:#04x} leaked into JSON string"
        );
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&escaped).expect("escaped control string parses");
    assert_eq!(parsed.as_str(), Some(s.as_str()));
}

#[test]
fn redteam_adversarial_24kib_storage_ladder_liveness_latency() {
    let mut asm = Asm::new();
    let layers = 1300usize;
    for i in 0..layers {
        let then_lbl = format!("then_{i}");
        let join_lbl = format!("join_{i}");
        asm.sstore(0, (i as u64) + 1);
        asm.jumpi(&then_lbl);
        asm.jump(&join_lbl);
        asm.label(&then_lbl);
        asm.op(0x5b);
        asm.jump(&join_lbl);
        asm.label(&join_lbl);
        asm.op(0x5b);
    }
    asm.op(0x00);
    let code = asm.finish();
    assert!(
        code.len() >= 24 * 1024,
        "bytecode size {} < 24 KiB",
        code.len()
    );
    let start = Instant::now();
    let engine = Engine::analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "storage ladder analysis took {:.3}s",
        elapsed.as_secs_f64()
    );
    assert!(engine.program.blocks.len() > 3000);
    assert_eq!(engine.liveness.dead_sstores.len(), layers - 1);
    assert!(
        engine
            .liveness
            .dead_sstores
            .iter()
            .all(|&(_, _, slot)| slot == Slot::zero())
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&engine.json_report()).expect("valid JSON");
    assert!(parsed["dead_sstores"].as_array().is_some());
}
