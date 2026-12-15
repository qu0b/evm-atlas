# Stage-3 SSA Decompiler RFC

Status: proposed engineering design (Stage 3). Audience: contributors working on `evm-re`
decompilation, control-flow recovery, storage/ABI typing, and differential equivalence testing.

This document is the design contract for turning the existing Stage 1+2 `evm-re` analysis into a
structured SSA intermediate representation (IR), typed storage/ABI model, and recoverable
Solidity/Yul. It is grounded in the current crate layout and types (`crates/evm-re/src/*.rs`), the
versioned envelope and zero-touch registry contracts in [`ARCHITECTURE.md`](../ARCHITECTURE.md) and
[`crates/evm-re/PASSES.md`](../crates/evm-re/PASSES.md), and the compiler idioms catalogued in
[`docs/compiler-idioms-field-guide.md`](./compiler-idioms-field-guide.md).

## 1. Baseline: what Stage 1+2 already provide

`evm-re::analyze_bytecode(raw_bytecode)` (`crates/evm-re/src/lib.rs`) currently executes this
deterministic pipeline:

1. `keccak256_hex` computes the `codehash` (`0x` + lowercase hex keccak256 of the full runtime
   bytecode).
2. `metadata::strip_metadata` parses trailing Solidity/Vyper CBOR auxdata into a
   `Option<ContractMetadata>` and slices the executable prefix. `ContractMetadata` exposes
   `offset`, `tail_len`, `compiler`, `compiler_version`, `ipfs_hex`, `swarm_hex`, `experimental`,
   and `keys`.
3. `disasm::disassemble` performs a linear-sweep decode over the executable slice. Each
   `Instruction` has `pc`, `opcode: OpcodeInfo`, and a right-zero-padded PUSH `immediate`, plus
   helpers `byte_len()`, `imm_as_u64()`, `imm_as_selector4()`, and `imm_as_word32()`.
4. `cfg::ControlFlowGraph::build` splits instructions into basic blocks at `JUMPDEST` (`0x5b`) and
   after terminators, records `valid_jumpdests`, `dynamic_jump_blocks`, static `edges` with
   `EdgeKind::{Fallthrough, Jump, ConditionalJumpTrue, ConditionalJumpFalse}`, and per-block flags
   `has_dynamic_jump`, `ends_with_revert`, `ends_with_return`, `ends_with_stop`. It also provides
   `reachable_from(entry_pc, max_blocks)`.
5. `proxy::detect_proxy` returns `ProxyInfo { kind: ProxyKind, static_target, slots_to_probe,
   has_delegatecall }` after checking EIP-7702, standard/relaxed EIP-1167, EIP-1967
   implementation/beacon/admin, EIP-1822, ZeppelinOS legacy, EIP-2535 Diamond, and custom
   `DELEGATECALL` forwarders.
6. `selector::analyze_dispatch_and_events` walks the dispatcher subgraph from PC 0, recovers
   `FunctionEntry { selector, entry_pc, mutability, has_nonpayable_guard, reachable_blocks,
   has_dynamic_jumps }`, `EventTopic { topic0, log_arity, pc }`, `has_fallback_or_receive`, and
   `dispatcher_blocks`. It invokes `cfa::run_rc_cfa` and
   `CfaResult::reachable_from_context_sensitive`.
7. `cfa::run_rc_cfa` (Stage 3A RC-CFA) tracks 256-bit constants, `CALLVALUE`,
   `ISZERO(CALLVALUE)`, static constant-offset memory, and return-PC continuations (stack-based
   Solidity returns and static-memory Vyper returns). `CfaResult` exposes
   `resolved_dynamic_edges: BTreeMap<usize, BTreeSet<usize>>`,
   `callvalue_guarded_blocks: BTreeSet<usize>`, `resolved_log_topics: Vec<ResolvedLogTopic>`,
   `states_explored`, and `hit_state_cap`.
8. `ir::analyze_symbolic` performs a per-block symbolic stack-and-scratch-memory lift and
   returns `SymbolicSummary { storage_slots: Vec<StorageSlotSummary>, calldata_offsets,
   external_call_count, staticcall_count, delegatecall_count, create_count, selfdestruct_count }`.
   `StorageSlotSummary` carries `slot`, `is_mapping`, and `access: StorageAccessKind::{Read, Write,
   ReadWrite}`. `SymExpr` currently has `Const`, `ConstU64`, `CalldataLoad`, `CalldataSize`,
   `Caller`, `CallValue`, `Origin`, `Address`, `Timestamp`, `BlockNumber`, `ChainId`, `SLoad`,
   `TLoad`, `MLoad`, `Keccak256 { offset, size }`, `MappingSlot { base_slot, key }`, `BinOp`,
   `UnaryOp`, `StackInput`, and `Unknown`. Note that current `ir.rs` has **no** node-arena,
   expression-depth, stack-height, or scratch-memory cap (`DUP` clones recursive `Box<SymExpr>`
   trees and `mem` is an unbounded `BTreeMap`), so the adversarial hazards in Section 7 must be
   closed as part of Stage 3 rather than assumed to be handled already.
9. `emit::emit_solidity_skeleton` renders a human-readable Solidity-style interface/storage skeleton
   from a `ContractAnalysis` plus `fn_names` / `ev_names` signature maps (both required references,
   normally empty maps when no signature database is supplied). It is a presentation layer, not a
   decompiler.

These outputs are the immutable Stage 1+2 substrate. Stage 3 adds analysis on top and must never
silently reinterpret or regress `metadata`, `proxy`, `dispatch`, or `symbolic` values.

## 2. Pipeline placement and versioning

### 2.1 `ContractAnalysis` v2 envelope

Per `ARCHITECTURE.md`, serialized analyses use the versioned envelope. Status note: the `analysis/`
versioned-envelope module, `pipeline::Pass`, `Section`/`SectionData`, `Diagnostic`, and
`ContractAnalysis::from_json`/`SchemaError::TooNew` are the target `re-core` contracts from
`ARCHITECTURE.md` and `PASSES.md`; current `crates/evm-re/src/lib.rs` still exposes the flat
Stage 1+2 `ContractAnalysis`, and `crates/evm-re/src/analysis/` and `passes/` do not exist yet.
Stage-3 tasks must treat that plumbing as an explicit prerequisite (not an existing API).

- `analysis_version: u32` — v2 for the current envelope; legacy v0.1/v1 documents migrate forward
  in memory via `ContractAnalysis::from_json`, and newer documents fail loudly with
  `SchemaError::TooNew`.
- `engine` — crate version plus a deterministic fingerprint over pass/idiom versions.
- Stage 1+2 core fields (`codehash`, byte/instruction/block counts, `metadata`, `proxy`,
  `dispatch`, `symbolic`).
- `sections: BTreeMap<String, Section>` — ordered map of typed Stage 3/4 extension payloads keyed
  by pass id, each with a payload `version` and JSON `data`.
- `diagnostics` — structured records for pass errors, exploration caps, skipped dependencies, and
  caught panics. Stage 3 failures never abort the whole analysis and never panic on malformed
  bytecode.

Stage 3 outputs live exclusively in new `sections` entries. Adding or replacing a Stage-3 section
does not change `ANALYSIS_VERSION`; changing the meaning of an existing section bumps that
section's `version`. Promoting a section into a typed core field on `ContractAnalysis` is a
deliberate `stream:re-core` change that bumps `ANALYSIS_VERSION`, adds a forward migration,
commits a frozen schema sample, and is reviewed under the schema/human-go path in `SWARM.md`.

### 2.2 Zero-touch `passes/` registry

Per `crates/evm-re/PASSES.md`, Stage 3 is implemented as passes under
`crates/evm-re/src/passes/<id>/mod.rs`:

- Each pass has a lowercase `snake_case` directory name `<id>` and implements `pipeline::Pass`
  with `id() == "<id>"` and an explicit `requires()` dependency list.
- `crates/evm-re/build.rs` scans every directory named `passes` or `idioms` under `src/`. Each
  member exports `pub(crate) const ENTRY: super::Entry` and is discovered without editing a shared
  list. The registry is sorted deterministically by module name.
- Passes read immutable Stage 1+2 inputs (`raw_bytecode`, executable slice, `insns`, `cfg`, and the
  existing section data) and write typed output via `SectionData` into
  `ContractAnalysis.sections["<id>"]`.
- Dependencies are acyclic. Execution order is deterministic topological order; a failed or
  skipped dependency causes dependent passes to be skipped with a `Diagnostic` rather than run on
  partial data.
- Section payloads must be deterministic (`BTreeMap`/`BTreeSet`, no hash-map iteration order,
  no wall-clock values, no floating-point nondeterminism).

Recommended Stage-3 section graph (ids are proposals to be claimed one per task):

| Pass id | Produces (section) | Requires | Owned by stream |
|---|---|---|---|
| `ssa` | Per-function SSA IR (blocks, phis, expressions, memory/storage effects) | Stage 1+2 CFG/CFA/IR | `re-flow` |
| `structure` | Structured regions (`Seq`, `If`, `Loop`, `Break`, `Continue`, `Revert`, `Return`) + resolved call graph | `ssa` | `re-flow` |
| `types` | ABI parameter/return model, memory/storage value types, error selectors | `ssa`, `structure` | `re-flow` |
| `solidity` | Structured Solidity/Yul candidate for emission | `structure`, `types` | `re-proxy-emit` |
| `equiv` | Differential test vectors/results (offline fixtures, optional runtime harness) | `solidity` | `eval-harness` |

`crates/evm-re/src/cfg.rs` and `crates/evm-re/src/cfa.rs` are shared foundations. Prerequisite
changes (dominance frontiers, natural loops, memoization) must be additive methods/fields inside
their existing owning stream, with fixtures under `crates/evm-re/tests/fixtures/` per the
extension-point rules.

## 3. Stack-to-SSA lifting

### 3.1 Goals and invariants

EVM is a stack machine with:

- 256-bit words, no native types.
- A maximum operand stack depth of 1024 in consensus; the current `cfa.rs` caps tracked depth
  defensively at 128 entries and drops the oldest entries on overflow, while current `ir.rs` has no
  stack cap. Stage-3 SSA must cap its abstract frame height and record truncation diagnostics.
- `DUP1..DUP16` (`0x80..0x8f`) copying the `k`-th item from the top (`depth = byte - 0x80`).
- `SWAP1..SWAP16` (`0x90..0x9f`) exchanging the top with the `k`-th item (`depth = byte - 0x90 + 1`).
- Data-dependent, stack-carried return addresses in Solidity legacy/via-ir and static-memory
  return addresses in Vyper 0.2/0.3.

The SSA lift must be deterministic, bounded, and total on malformed or truncated bytecode. Every
block transfer returns values and effects; no pass may panic or index an empty stack.

### 3.2 Per-block block-transfer function

For each basic block `B` (`insn_start..insn_end`), lift instructions in order over an abstract
frame:

```text
Frame {
    stack: Vec<SsaValue>,          // bottom -> top; missing inputs become StackInput(i)
    mem: BTreeMap<u64, SsaValue>,  // constant-offset scratch memory (bounded/COW; see Section 7)
    effects: Vec<Effect>,          // SLoad/SStore/TLoad/TStore/Log/Call/Create/Return/Revert
    next_input: usize,             // synthetic block parameter index for underflowed pops
}
```

The frame is bounded: the SSA arena enforces maximum total node/value count and maximum expression
depth (widening to `Unknown` with a diagnostic), and `mem` uses copy-on-write/bounded cell
tracking (Section 7). Lifting must never clone an exponential expression DAG. Rules mirror the
existing `ir::analyze_symbolic` and `cfa::step_insn`, but produce SSA values:

- EVM operand order (top of stack is argument 0): binary ops pop `lhs` (top) then `rhs` (second),
  so `SUB` computes `top - second`, `DIV` computes `top / second`, and `LT` computes `top < second`;
  `SHL`/`SHR`/`SAR` pop the shift amount (top) then the value (second); `BYTE` pops the byte index
  (top) then the word (second). `MSTORE` pops offset then value; `SLOAD`/`TLOAD` pop the slot;
  `SSTORE`/`TSTORE` pop slot then value; `KECCAK256` pops offset then size; `JUMPI` pops destination
  then condition; `LOGn` pops offset, size, then topics (`topic0` is third from top). Keep this
  order exact in every lift rule and fixture.

- `PUSH0` (`0x5f`) pushes `ConstU64(0)`; `PUSH1..PUSH32` (`0x60..0x7f`) pushes `ConstU64` when
  `imm_as_u64()` succeeds, otherwise a full-word `Const(hex)` using the right-zero-padded immediate
  from `disasm::Instruction`.
- `DUPn` clones the value at depth `n-1`; if the source stack is shorter than `n`, produce a fresh
  `StackInput` block parameter and record the underflow as a widened value. `SWAPn` exchanges stack
  positions and is a pure copy/permutation; no SSA instruction is emitted for a `DUP`/`SWAP` pair
  that copy propagation cancels.
- Binary ops (`ADD 0x01`, `MUL 0x02`, `SUB 0x03`, `DIV 0x04`, `SDIV 0x05`, `MOD 0x06`,
  `SMOD 0x07`, `EXP 0x0a`, `SIGNEXTEND 0x0b`, comparisons `LT 0x10`, `GT 0x11`, `SLT 0x12`,
  `SGT 0x13`, `EQ 0x14`, `AND 0x16`, `OR 0x17`, `XOR 0x18`, shifts `SHL 0x1b`, `SHR 0x1c`,
  `SAR 0x1d`, `BYTE 0x1a`) fold constants using full 256-bit EVM semantics. Current
  `ir::fold_binop` only folds a subset (`ADD/MUL/SUB/DIV/MOD/AND/OR/XOR/SHL/SHR`) on `u64` and
  returns `None` for shifts `>= 64`; do not copy its `None` fallback for division/modulo by zero:
  EVM defines `DIV`/`MOD`/`SDIV`/`SMOD` by zero as `0`, `SHL`/`SHR` by `>= 256` as `0`, `SAR` by
  `>= 256` as `0` or sign-fill, and `EXP(0, 0) = 1`. Stage-3 folding must use big-endian 32-byte
  words, not `u64`.
- `ISZERO 0x15` and `NOT 0x19` produce `UnaryOp`; Stage 3 must fold `ISZERO(Const)` (current
  `ir.rs` emits `UnaryOp` unconditionally); `NOT` must be a 256-bit complement, never silently
  truncated to 64 bits.
- Environment opcodes map to existing `SymExpr` leaves: `ADDRESS 0x30`, `ORIGIN 0x32`, `CALLER
  0x33`, `CALLVALUE 0x34`, `CALLDATALOAD 0x35`, `CALLDATASIZE 0x36`, `TIMESTAMP 0x42`, `NUMBER
  0x43`, `CHAINID 0x46`, plus additional leaves as needed (`CODESIZE 0x38`, `GAS 0x5a`, `BASEFEE
  0x48`, `BLOBBASEFEE 0x4a`, `BLOBHASH 0x49`, `RETURNDATASIZE 0x3d`, `MSIZE 0x59`).
- `MSTORE 0x52`/`MLOAD 0x51` maintain `mem` at constant offsets using the bounded/copy-on-write
  memory state in Section 7. Stage 3 must widen unknown or symbolic offsets to `MLoad(offset)` and
  invalidate writes that cannot be strongly updated (current `ir.rs` keeps a plain `BTreeMap` and
  does not invalidate on unknown-offset `MSTORE`); the compressor must be sound about aliasing.
  `MSTORE8 0x53` and `MCOPY 0x5e` are handled explicitly, not via generic stack effects.
- `KECCAK256 0x20` recognizes mapping-slot construction from memory layouts (Section 5), else emits
  `Keccak256 { offset, size }`.
- `SLOAD 0x54`/`SSTORE 0x55`, `TLOAD 0x5c`/`TSTORE 0x5d`, `LOG0..LOG4 0xa0..0xa4`, and system
  opcodes `CREATE 0xf0`, `CALL 0xf1`, `CALLCODE 0xf2`, `RETURN 0xf3`, `DELEGATECALL 0xf4`,
  `CREATE2 0xf5`, `STATICCALL 0xfa`, `REVERT 0xfd`, `INVALID 0xfe`, `SELFDESTRUCT 0xff` emit explicit
  effects. For `LOGn`, the topic0 is `stack[top - 2]` (after popping offset and size), matching
  `cfa.rs`; all topics and data pointers become SSA operands.
- Terminators `JUMP 0x56`/`JUMPI 0x57` consume their target and condition operands into block
  successors. Static targets come from `cfg::ControlFlowGraph`; dynamic targets come from
  `CfaResult::resolved_dynamic_edges` or remain `Unknown` and block structuring for that region.

Each block exposes `in_stack: Vec<SsaValue>` (its formal parameters) and `out_stack`, plus effects.
Blocks reached with different input stack heights need polymorphic handling (Section 3.4).

### 3.3 Dominance and phi placement

Phi placement uses the standard Cytron et al. SSA construction over the **resolved CFG** (static
edges plus `resolved_dynamic_edges`) per external entrypoint:

1. Compute reachable blocks and reverse postorder (RPO) from the function entry PC.
2. Compute immediate dominators with the Cooper–Harvey–Kennedy iterative algorithm:
   - initialize `idom[entry] = entry`; all other reachable blocks unset;
   - intersect predecessors in RPO order until the map stabilizes;
   - `dominates(a, b)` walks the idom chain.
3. Compute dominance frontiers: `DF[x]` is the set of blocks `B` with at least two predecessors
   such that `x` dominates a predecessor of `B` without strictly dominating `B`. Operationally,
   for each block `B` with predecessors `P1..Pk` (`k >= 2`), walk `runner = Pi` up the idom chain
   (`runner = idom[runner]`) while `runner != entry` and `runner != idom[B]`, adding `B` to
   `DF[runner]`. This is a pure function of the resolved CFG and must be cached per function entry.
4. For each SSA value defined in a set of blocks (stack slots, memory words that survive merges,
   and effect outputs), iterate an `InsertPhi` worklist over the iterated dominance frontier of the
   defining blocks (Cytron's algorithm) until stable. Insert `Phi(block, slot, incoming: Vec<(pred_pc,
   SsaValue)>)` at the block header.
5. Rename: walk the dominator tree in RPO, pushing symbol-table scopes per block; operands are the
   current reaching definitions; phi operands are filled when the successor is processed. Stack
   slots are renamed as virtual registers; scratch-memory cells rename as memory SSA (`MStore`
   writes, `MLoad` reads) so calls and unknown-offset stores invalidate the relevant memory range.

Important details:

- The current `cfg.rs` only builds the static CFG and `reachable_from`. The CHK dominators,
  `predecessors()`, RPO, `dominates()`, dominance frontiers, and `natural_loops()` are prerequisite
  additions to `cfg.rs` (owner stream `re-core`), not assumed to exist yet. Keep them additive so
  existing `ControlFlowGraph` serialization fields and `cfg` tests remain stable.
- Filling `Phi` incoming values requires resolving `JUMPI`/`JUMP` edges by edge kind:
  `ConditionalJumpTrue` corresponds to the taken branch, `ConditionalJumpFalse` to fallthrough.
  Multiple edges with the same target from a constant-folded branch collapse after dead-edge
  elimination; do not emit duplicate phi incomings for the same predecessor edge.
- Phis for the EVM stack are emitted only when a stack position is live and has at least two
  different reaching values. Copy propagation removes trivial phis (`phi(x, x) -> x`) and all
  `DUP`/`SWAP`-only temporaries.
- Effects that cannot be represented in pure SSA (side-effecting opcodes) keep program order via
  dependency edges on a per-block effect list; do not reorder `SSTORE`, `LOG*`, `CALL*`, `CREATE*`,
  `SELFDESTRUCT`, or `REVERT`.

### 3.4 Stack-depth polymorphism, `DUP`/`SWAP`, and dynamic returns

EVM basic blocks in compiled code are usually entered with consistent stack shape, but real
bytecode and adversarial bytecode are not guaranteed to be:

- **Height-polymorphic blocks:** a block can be reached with different stack heights (shared
  helper blocks, tail-jump merges, crafted bytecode). Represent stack positions canonically from the
  **bottom** for block parameters, and track an explicit entry height `h`. If predecessors disagree
  on `h`, either:
  1. split the block context by `(block_pc, height)` (context-sensitive, matching the existing
     internal `CfaContextKey { block_pc, call_string, mem_rets }` style), or
  2. emit explicit `StackPad`/`StackDrop` width adapters at the join if all consumers only access a
     common top suffix.
  Choose option 1 when the mismatch is caused by distinct call continuations; choose option 2 only
  when semantics of the shared code are provably height-independent. Never silently alias different
  heights onto one phi.
- **Context-sensitive returns:** Solidity passes return PCs on the stack and returns with dynamic
  `JUMP`; Vyper 0.2/0.3 stores return PCs in static memory (`PC; PUSH1 off; ADD` or `PUSH; MSTORE;
  ... MLOAD; JUMP`). Reuse `run_rc_cfa`'s continuations: `call_string` (top-most valid JUMPDEST
  constants on the stack, max `MAX_CALL_STRING = 8`) and `mem_rets` (static-memory return PCs, max
  `MAX_MEM_RETS = 4`). In SSA, model a call site as `Call helper(args) -> (rets)` with synthetic
  `ret_pc` edge, and return values as phis at the continuation block. Do not propagate values
  across a shared helper from one caller into another caller's continuation: the existing
  `reachable_from_context_sensitive` already avoids cross-function bleeding, and SSA must preserve
  that context.
- **Underflow/overflow widening:** if stack depth is below an opcode's `inputs`, synthesize
  `StackInput` values (as `ir.rs` already does); if depth exceeds the defensive cap, drop oldest
  values and record an exploration/widening diagnostic rather than panicking.
- **`DUP`/`SWAP` semantics:** `DUPn`/`SWAPn` are stack-only; after SSA construction they disappear.
  Keep their exact depth formulas (`b - 0x80`, `b - 0x90 + 1`) because off-by-one errors here
  corrupt argument/return recovery.
- **Determinism:** use `BTreeMap`/`BTreeSet` for block, phi, and dominator structures; phi
  operand order is predecessor PC order.

### 3.5 SSA output schema (section `ssa`)

The `ssa` section is versioned typed data (serialized via `SectionData`). Suggested shapes:

```text
SsaSection {
  functions: BTreeMap<usize /*entry_pc*/, SsaFunction>,
  unresolved_dynamic_jumps: BTreeSet<usize /*block_pc*/>,
  truncated: bool,
}
SsaFunction {
  entry_pc: usize,
  blocks: BTreeMap<usize /*block_pc*/, SsaBlock>,
  idom: BTreeMap<usize, usize>,
  loops: Vec<LoopSummary>,
}
SsaBlock {
  entry_stack_height: usize,
  params: Vec<SsaValue>,
  phis: Vec<Phi>,
  insts: Vec<SsaInst>,
  out_stack: Vec<SsaValue>,
  successors: Vec<EdgeTarget>,
}
```

Values reference `SymExpr` where possible and new SSA-only variants (for example `Phi`, `MemLoad`,
`CallResult`, `RevertData`) must be additive in the pass's own payload type or in `ir.rs` under
`re-flow` ownership, never a breaking change to existing `SymExpr` serialization without a version
bump and migration.

## 4. Control-flow structuring

### 4.1 Resolved CFG

Structuring consumes the SSA function's resolved CFG: static `ControlFlowGraph` edges plus
`CfaResult::resolved_dynamic_edges`. A function with unresolved dynamic jumps is emitted
conservatively as a linearized block graph with explicit labels and a diagnostic; never force an
unsound structured region.

Every block is classified as:

- `Entry` (function entry PC),
- `Normal` (fallthrough or conditional edges),
- `Return` (`ends_with_return` or a `RETURN` effect),
- `Revert` (`ends_with_revert`; note `cfg.rs` sets this for `0xfd` REVERT and `0xfe` INVALID),
- `Stop` (`ends_with_stop`, or `SELFDESTRUCT`),
- `DynamicUnknown` (`has_dynamic_jump` with no resolved target).

### 4.2 Natural loops

Use the CHK dominator map and `natural_loops(entry_pc)` (header = destination of a back edge whose
source is dominated by the header):

- For each loop header `H`, collect back-edge tails `T = {t | t -> H and H dominates t}` and compute
  the natural loop body as the reverse-predecessor closure of `T` starting at `H`; the loop body
  includes all blocks that can reach a tail without leaving the loop, with `H` as header.
- Merge nested loops into a loop forest ordered by dominance: inner loops (headers dominated by the
  outer header) are structured first, then replaced by a single `Loop` node in the outer region.
- Emit `Loop { header, body }` and lower to a `while (true)` / `for` form:
  - header with a single conditional exit and no post-test becomes `while (cond) { ... }`;
  - header condition plus tail continuation becomes `for (...)` if induction variables are
    recognized (a phi updated by `ADD/SUB` with constant bounds on `LT/GT/SLT/SGT`), otherwise
    `while (true)` with an explicit `break` on the exit branch;
  - back edges that exit through a non-header block become `continue`/`break` with labels.
- Irreducible loops (multiple entry headers not dominated by one header) are emitted with explicit
  labels/gotos in Yul-style output and a diagnostic; no attempt to fake reducibility.

### 4.3 `if`/`else` regions and short-circuit conditions

- Compute post-dominators on the reverse resolved CFG (entry = artificial exit connecting all
  `Return`/`Revert`/`Stop` sinks) using the same CHK algorithm. The immediate post-dominator of a
  conditional branch identifies the reconvergence point.
- A structured `If` is emitted when a `ConditionalJumpTrue`/`ConditionalJumpFalse` pair has a
  common immediate post-dominator `J`; the taken arm is `[true_target .. J)` and the other arm is
  `[false_target .. J)`. Empty arms become `if (cond) revert ...` or a negated condition.
- Region ordering is deterministic (true arm first, sorted internal blocks by PC within a region).
- Short-circuit `&&`/`||` and ternary lowering:
  - Solidity common condition shape: `CALLVALUE; ISZERO; PUSH <pc>; JUMPI` and comparisons
    `EQ/LT/GT; ISZERO; PUSH <pc>; JUMPI`.
  - Build a boolean expression DAG for single-entry/single-exit acyclic subregions where every
    path evaluates a truth value; merge with `AND`/`OR` when a branch target is a test block, and
    with `Phi(0, 1)` when values merge. Only apply when the block's side effects are pure or
    already hoisted in program order; a branch with state writes is structured as an explicit
    `if`, not folded.
  - Constant-folded branches: `run_rc_cfa` constant-folds `JUMPI` conditions only when the popped
    condition is a known `u64`-sized constant (`jump_cond_val.as_ref().and_then(AbsVal::as_u64)`):
    `Some(0)` takes only the false/fallthrough branch, `Some(n != 0)` takes only the true branch,
    and `None` (including non-u64 constants) takes both. Drop unreachable edges before structuring
    and keep the surviving path.
- `require`/`assert` lifting: a guard block whose taken or fallthrough edge terminates in a block
  ending with `REVERT` (or `INVALID` / `Panic(0x01)` for `assert`) and whose condition is a
  comparison or `ISZERO(CALLVALUE)` is normalized to `require(cond)` with the revert data attached:
  - `Error(string)` selector `0x08c379a0`,
  - `Panic(uint256)` selector `0x4e487b71`,
  - custom error 4-byte selectors extracted from memory words,
  - empty revert data for bare `require`/`revert()`.
  The existing `selector.rs` `detect_nonpayable_guard` (module-private today) and
  `cfa::callvalue_guarded_blocks` provide the nonpayable marker; structuring turns it into a
  `nonpayable` function property instead of emitting a user-visible `if` for the compiler guard.
  See the field guide for exact guard polarity: `CALLVALUE; DUP1; ISZERO; PUSH <pass>; JUMPI;
  <revert>; <pass>` is the Solidity pass-on-zero pattern while `CALLVALUE; PUSH <revert>; JUMPI`
  is the Vyper/false-branch pass-on-zero pattern.

### 4.4 Call graph and internal helpers

- Identify internal function starts from stack-carried return-PC patterns (Solidity) and static
  memory return-PC slots (Vyper), plus the `resolved_dynamic_edges` entries. Build a context-
  sensitive call graph per external function entry PC; shared helpers get one SSA body per unique
  context key and call-site edges record `(caller_pc, callee_entry, return_pc)`.
- Do not merge a shared helper's state effects into every caller's body directly: keep the helper
  as a function with parameters and returned stack values so per-function mutability and storage
  summaries remain accurate.
- Unreachable blocks from all entrypoints are kept in a separate `dead_blocks` list rather than
  silently discarded, so crafted/hidden code is visible for review. `ControlFlowGraph::reachable_from`
  exists today; an additive `unreachable_blocks` helper is a prerequisite from Section 6.4 task 1.

## 5. ABI, memory, and storage type propagation

### 5.1 Calldata and ABI parameters

- `CALLDATALOAD 0x35` at constant offsets records `calldata_offsets` (current `ir.rs` records
  offsets in `4..=4096`; `SymbolicSummary::calldata_offsets` excludes the selector read at 0).
- Input arguments are 32-byte ABI words at `0x04 + 32*i` for static types. The selector itself is
  `CALLDATALOAD(0)` shifted right by 224 bits (legacy Solidity `PUSH29 ...; SWAP1; DIV; PUSH4
  0xffffffff; AND`, modern `PUSH1 0xe0; SHR`, or `DIV 2**224`), or loaded from scratch memory in
  Vyper (`CALLDATALOAD(0); SHR 0xe0; PUSH0; MSTORE; PUSH0; MLOAD`).
- For each selector entry, propagate an abstract stack frame from the dispatcher: calldata argument
  offsets become typed parameters. `CALLDATASIZE 0x36` comparisons (`LT`, `GT`) guard the 4-byte
  selector minimum and dynamic tail bounds.
- Dynamic ABI types:
  - `bytes`/`string`: head word is a byte offset `o` relative to start of arguments (`0x04`);
    at `0x04 + o` read length `L`, payload starts at `0x04 + o + 0x20`; bounds are checked against
    `CALLDATASIZE` and `CALLDATACOPY 0x37` copies the payload to memory.
  - dynamic arrays `T[]`: head word offset; tail length `L`; elements at `tail + 0x20 + 32*i`
    (or element-size-scaled for packed types).
  - fixed arrays/structs/tuples: recursively decode head words at `0x04 + 32*i` with nested
    offset dereferences; calldata slices may be non-contiguous when dynamic members are present.
  - `address`/`bool`/`uintN`/`intN`/`bytesN`: narrow by mask/shift (`AND 0xffffffff`,
    `AND (2^160 - 1)`, `SHR 0xe0`, `SIGNEXTEND`, `BYTE`) and validate canonical cleanup patterns
    where Solidity zero-extends.
- Memory layout for ABI encoding/decoding:
  - Solidity scratch space `0x00..0x3f`, free memory pointer at `0x40`, zero slot at `0x60`; the
    first dynamic allocation typically starts at `0x80`.
  - `MSTORE 0x52`, `MLOAD 0x51`, `MSTORE8 0x53`, `MCOPY 0x5e`, `CALLDATACOPY 0x37`, `CODECOPY
    0x39`, `RETURNDATACOPY 0x3e`. Unknown-size copies widen affected memory cells conservatively.
  - Vyper uses its own scratch layout and static memory return slots; do not assume Solidity's
    free-memory-pointer convention for Vyper functions.
- Return values: `RETURN 0xf3(offset, size)` reads memory; decode as ABI tuple if memory contains a
  well-formed head/tail or as raw bytes. `REVERT 0xfd` decodes error data into `Error(string)`,
  `Panic(uint256)`, or custom error selector + ABI payload.

### 5.2 Storage layout and mapping direction

`SymbolicSummary`/`StorageSlotSummary` already distinguishes flat slots (`is_mapping == false`) from
mapping base slots (`is_mapping == true`) and access mode (`Read`, `Write`, `ReadWrite`). Stage-3
type propagation must preserve both compiler layouts:

- **Solidity:** `keccak256(key || slot)` — 64-byte scratch buffer has the key at the lower offset
  and the 32-byte base slot at `offset + 0x20`. The existing `ir.rs` recognizer expects
  `KECCAK256(0x00, 0x40)` with `mem[0x20] = base_slot`; stage 3 generalizes this to any constant
  scratch offset `off` and any base-slot expression, including inherited/namespaced bases.
- **Vyper:** `keccak256(slot || key)` — the base slot is at the lower offset and the key at
  `offset + 0x20`. Stage-3 recognition must accept both word orders at any constant scratch offset
  by comparing which memory word is a constant base slot and which is the dynamic key (current
  `ir.rs` only recognizes the Solidity order at `0x00`/`0x20`).
- Nested mappings hash the key together with the previous slot at each level. Solidity is
  `keccak256(key_i || slot_{i-1})`; Vyper is `keccak256(slot_{i-1} || key_i)`. Model each hash as
  a `MappingSlot { base_slot, key }` node in a slot-expression DAG so nested structures do not
  collapse to `Unknown`.
- **Vyper arrays (`DynArray` / static arrays):** Vyper uses linear storage slots, not Solidity's
  keccak-addressed dynamic arrays: `DynArray[T, N]` stores its length at the base slot and its
  elements contiguously at `base + 1 + i * stride` (bounded by declared max length `N`), while
  static `T[N]` uses `base + i * stride`. Do not apply Solidity's `keccak256(slot)` element-base
  rule to Vyper arrays; a mapping nested inside an array element hashes against the element's
  linear slot.
- Struct fields inside mappings/arrays are `ADD(keccak256(...), field_offset)` or
  `ADD(namespace_base, field_offset)`; `ir::record_slot` already inspects `BinOp { op: "ADD" }`
  for `MappingSlot` children. Extend this to 32-byte constant bases.
- **ERC-7201 namespaced storage:** the base slot is a 32-byte constant computed as
  `keccak256(abi.encode(uint256(keccak256("namespace.id")) - 1)) & ~bytes32(uint256(0xff))`.
  Compiled code pushes it with `PUSH32` (a full 32-byte `SymExpr::Const`, not `ConstU64`), then
  adds field offsets. Current `ir::record_slot` records a direct full-word `Const` as an ordinary
  flat slot (`is_mapping = false`) and ignores `ADD(full_word_const, offset)`; Stage 3 must add a
  dedicated `erc7201_slots` list (or typed namespace model) and follow the `ADD` chain distinct
  from ordinary small flat slots, without mistaking a 32-byte hash constant for a `bytes32`
  literal argument.
- **Transient storage:** `TLOAD 0x5c` / `TSTORE 0x5d` use the same slot expressions as storage;
  keep a separate transient slot namespace in the type model so they are never merged with
  persistent `SLOAD`/`SSTORE` slots. Current `ir.rs` represents `TLOAD` as `SymExpr::TLoad` and
  drops `TSTORE` values without calling `record_slot`, so transient accesses currently do not
  appear in either persistent or transient summaries; Stage 3 adds the transient namespace and a
  distinct summary/counter. Vyper `@nonreentrant` used persistent storage slots in 0.2/0.3 and can
  use `TLOAD`/`TSTORE` in 0.4.x on Cancun targets — distinguish both lock layouts.
- **Storage types:** lift every `SLOAD` consumer through the type lattice (Section 5.3); packed
  struct slots require bitfield extraction (`SHR`/`AND`/`SIGNEXTEND` with known masks) to recover
  field widths and offsets. Keep an `unknown` type rather than guessing when the mask is dynamic.

### 5.3 Type lattice

Use a finite, deterministic lattice with explicit widening:

```text
bottom = Unknown
concrete types = {UInt(n), Int(n), Bool, Address, BytesN, Array/Struct/Mapping}
top / fallback = Word (any 256-bit value; Bytes32 is Word)
```

`join(a, b)` is the least upper bound (commutative and associative): `join(Unknown, t) = t` when
`t` is a known type; identical types stay unchanged; `UInt(n)`/`UInt(m) -> UInt(max(n,m))`;
`Int(n)`/`Int(m) -> Int(max(n,m))`; otherwise widen to `Word` (or `Unknown` only when both sides
are `Unknown`).

Inference rules (sound, monotone):

- `CALLER`, `ORIGIN`, `ADDRESS`, `COINBASE` are `address`; `EXTCODEHASH` is `bytes32`;
  `EXTCODESIZE`, `TIMESTAMP`, `NUMBER`, `CHAINID`, `GASLIMIT`, `BASEFEE`, `BLOBBASEFEE`,
  `CALLVALUE`, `CALLDATASIZE`, `CODESIZE`, `RETURNDATASIZE`, `MSIZE`, `GAS`, `BALANCE`, and
  `SELFBALANCE` are `uint256`.
- `ISZERO`, comparisons (`EQ`, `LT`, `GT`, `SLT`, `SGT`), and their `UnaryOp`/`BinOp` forms yield
  `bool`; `AND`/`OR`/`XOR` on a `bool` keep `bool`; `NOT` of `bool` is `bool` when masked.
- Masking with `AND (2^160 - 1)` yields `address` from a low-aligned word; `SHR 96` yields
  `address` only when the address occupies the upper 160 bits (verify against the consumer mask).
  `AND 0xff` / `AND 1` after `ISZERO` yields `bool`/`uint8` as appropriate; `SHR 224` yields
  selector/`bytes4` for a calldata word; `BYTE` yields `uint8`.
- `SLOAD`/`TLOAD` results start as `Word`; refine from consumers: `AND 0xff...` -> `address`,
  `SHR`/`SIGNEXTEND` -> packed fields, `SLT`/`SGT` -> signed int, `ISZERO` in require context ->
  bool, comparison with address mask -> address. `MLOAD` in ABI return/tuple context inherits the
  type of the corresponding encoded field.
- `MappingSlot` base values are `uint256` keys; key type comes from the argument/callee/expression
  type (commonly `address`, `uint256`, `bytes32`). Struct fields are typed per offset; do not merge
  two fields with different observed types into one unified type unless a phi forces widening.
- Phis join types with the lattice `join(t1, t2)` above; `join(Unknown, concrete) = concrete` so
  a single typed path is not discarded, while conflicting concrete types widen to `Word`.
- The `types` section stores the lattice result plus evidence (source operand, mask/offset) so
  reviewers can audit every recovered type and so `emit` remains deterministic.

### 5.4 Error selectors and ABI surfaces

Extract revert selectors during SSA lifting from memory words written before `REVERT`:

- legacy left-aligned `SHL(224, PUSH1..4 selector)` (for example `PUSH4 0x08c379a0; PUSH1 0xe0;
  SHL; PUSH1 0x00; MSTORE`),
- via-ir right-padded `PUSH32 <selector || 28 zero bytes>` stored via `MSTORE`,
- fallback to the ABI scratch word at memory offset 0 when the revert offset/size is symbolic
  (this mirrors the planned `ir::errors` strategy); ignore the zero selector.
- Recover `Error(string)` (`0x08c379a0`), `Panic(uint256)` (`0x4e487b71`), and custom error
  signatures. Custom error names are unresolved without a 4-byte signature database; emit the
  selector and decoded ABI tuple, and resolve names when `fn_names`/`ev_names`-style maps are
  supplied by the CLI/eval layer.

## 6. Differential equivalence testing

### 6.1 Objective

For every decompiled contract, emitted Solidity should be observationally equivalent to the
original runtime bytecode for all deterministic fuzz inputs in the tested environment:

- same success/revert status,
- same `RETURN` bytes or revert data (selector and ABI payload, after ignoring compiler-specific
  metadata),
- same storage writes (persistent `SSTORE` slots and transient `TSTORE` slots) and emitted logs
  (`LOG*` topic lists and data), and
- same external call trace shape when compared in a sandbox (optional, best-effort; gas is not an
  equivalence criterion, and compiler-generated metadata/gas differences are ignored).

### 6.2 Harness design

1. **Recompilation:** compile the emitted Solidity (`sections["solidity"]` output or
   `emit_solidity_skeleton` candidate plus recovered bodies) with a pinned `solc` version in an
   offline, reproducible build. Record compiler version and optimizer settings in the test case
   metadata. If a contract uses compiler features that cannot be reproduced, mark the case
   `not-applicable` with a reason instead of silently passing.
2. **Execution backends:**
   - **`revm` (primary, in-process Rust):** deploy the original runtime bytecode and the
     recompiled runtime bytecode in two isolated `revm` instances, seed identical storage/address
     state, and execute calls with identical `caller`, `address`, `msg.value`, calldata, block env
     (`timestamp`, `number`, `chainid`, `basefee`, `blob_basefee`), and gas limit. Compare the four
     observable classes above. Use `revm`'s in-memory database and snapshot/revert per case so the
     harness stays fast and offline.
   - **Foundry (secondary, for human-debuggable repros):** generate a `forge` test contract using
     `vm.etch` to place both bytecodes at fixed addresses, `vm.store` for pre-state, `vm.prank` and
     `vm.deal` for caller/value, and `vm.expectRevert`/try-call asserts for status and return data.
     Foundry fuzz runs are seeded deterministically (`--fuzz-seed`, fixed seed list) and run only
     offline in local/CI jobs.
3. **Input generation:** deterministic xorshift-style PRNG with fixed seeds over reconstructed ABI
   signatures:
   - per selector: zero/max/boundary words (`0`, `1`, `2^255`, `2^256-1`, `2^160-1`, `0xdead...`),
     valid/invalid `address` masks, `bool` values, `uintN`/`intN` bounds, `bytesN` lengths,
   - dynamic types: offsets pointing inside/outside calldata, lengths `0, 1, 31, 32, 33, 0xff`,
     overlapping/truncated tails, oversized `CALLDATASIZE` mismatches,
   - call context variants: `msg.value` `0`, `1`, non-zero; `caller` variants (owner, zero,
     random); block env variants; empty calldata and unknown selectors for fallback/receive,
   - storage pre-state variants: zero, nonzero, packed-field boundary values, mapping present/absent.
4. **Classification:** a mismatch reports the input vector, selector, PC-level block or SSA node
   that differs, the first diverging observable (return data/status/slot/log), and a minimized
   reproducer (delta-debug calldata/state). Mismatches become fixtures or `corpus/idioms`
   entries; they are never suppressed by widening equivalence tolerances. Known gaps are recorded
   explicitly as `known_gaps` in fixtures or as `not-applicable` with a reason and issue link.
5. **Determinism and resource caps:** every fuzz run has fixed iterations/seeds, a per-case gas and
   step budget, and a wall-clock/state cap; timeouts are diagnostics, not passes. All test inputs
   and outputs are deterministic across platforms (no `Hash` iteration, no wall clock in expected
   output).

### 6.3 Fixture and corpus integration

- Pass-level regression fixtures live under `crates/evm-re/tests/fixtures/passes/<slug>.toml` with
  partial JSON-pointer assertions into `sections.<id>` (per `PASSES.md`); avoid whole-analysis
  snapshots.
- Differential cases can live under the eval/golden corpus layout once that harness exists in the
  branch/tree: each case records bytecode, recovered ABI, deterministic input vectors, and expected
  equivalence classes. The offline CI eval gate (`scripts/ci/eval-gate.sh`) enforces no regression
  when `corpus/golden/manifest.toml` is present; the contract gate
  (`scripts/ci/contract.sh`) checks the Rust/Python wire contract when the schema exists.
- Off-git mainnet bytecodes are referenced by `codehash` and fetched from dataset segments; only
  license-clean synthetic or permissively licensed bytecode is committed in git per
  `ARCHITECTURE.md`.

### 6.4 Ordered Stage-3 wave tasks

Each task below is scoped to be disjoint so it can be opened as a separate `swarm:ready` issue
without shared-file collisions. Ordering is dependency order; split each into its own task and one
owner stream as indicated.

1. **Stage-3 CFG dominators, frontiers, and loop summaries** (`re-core`; owned paths:
   `crates/evm-re/src/cfg.rs`, `crates/evm-re/tests/fixtures/harness/**`).
   Add `predecessors`, `reverse_postorder`, Cooper–Harvey–Kennedy `immediate_dominators`,
   `dominates`, dominance frontiers, `natural_loops`, and `unreachable_blocks`; add fixtures for
   diamonds, loops, unreachable blocks, and malformed bytecode. Done when existing CFG behavior is
   unchanged and new tests cover deterministic ordering and edge cases.
2. **SSA lift pass (`ssa`)** (`re-flow`; owned paths:
   `crates/evm-re/src/passes/ssa/**`, additive `crates/evm-re/src/ir/**` if needed,
   `crates/evm-re/tests/fixtures/passes/ssa-*.toml`). Implement the block transfer, context
   keying for stack heights and return PCs, phi insertion via dominance frontiers, `DUP`/`SWAP`
   elimination, and `sections["ssa"]` with diagnostics, node/arena/depth/memory caps, and
   per-`entry_pc` memoization. Done when fixture
   assertions cover straight-line arithmetic, branches, loops, Solidity/Vyper returns, and
   malformed/truncated inputs with zero panics.
3. **Resolved-CFG structuring and revert-guard lifting (`structure`)** (`re-flow`; owned paths:
   `crates/evm-re/src/passes/structure/**`,
   `crates/evm-re/tests/fixtures/passes/structure-*.toml`). Implement natural-loop/`if`-`else`
   structuring, short-circuit condensation, dead constant-edge removal from `resolved_dynamic_edges`,
   call graph from return-PC contexts, and lifting of `CALLVALUE` guards and revert data into
   `require`/`revert` nodes. Done when structured output is deterministic and irreducible/unresolved
   regions degrade to labeled blocks with diagnostics.
4. **ABI, memory, storage, and error type pass (`types`)** (`re-flow`; owned paths:
   `crates/evm-re/src/passes/types/**`, additive `crates/evm-re/src/ir/**`,
   `crates/evm-re/tests/fixtures/passes/types-*.toml`). Generalize mapping recognition to arbitrary
   scratch offsets and both Solidity/Vyper key orderings, add ERC-7201 namespace and transient
   storage modeling, calldata slice/dynamic ABI typing, return/error decoding, and
   `sections["types"]`. Done when fixtures cover nested mappings, structs, dynamic arrays/bytes,
   ERC-7201, `Error(string)`, `Panic(uint256)`, and custom selectors.
5. **Structured Solidity/Yul emitter integration (`solidity`)** (`re-proxy-emit`; owned paths:
   `crates/evm-re/src/emit/**`, `crates/evm-re/tests/fixtures/emit/**`). Consume `structure` and
   `types` sections (behind deterministic pass ordering) to emit function bodies and typed storage
   while preserving the existing skeleton header/interface compatibility when sections are absent.
   Done when generated output compiles with pinned `solc` on the golden fixture subset and existing
   skeleton tests stay green.
6. **Offline `revm` differential equivalence runner** (`eval-harness`; owned paths:
   `crates/evm-eval/**`, `corpus/golden/**`, `scripts/ci/eval-gate.sh`). Add deterministic fuzz
   generation, `revm` deployment/execution comparison (status/return/revert/storage/logs), foundry
   repro emitter, minimized mismatch fixtures, and baselines. Done when the offline gate runs with
   fixed seeds, zero network, and fails on a synthetic regression.
7. **Idiom corpus and adversarial regression expansion** (`corpus`; owned paths:
   `corpus/idioms/**`, datasets manifests if needed). Add bytecode-idiom fixtures for every
   dispatcher/guard/proxy/metadata/storage category in the field guide plus adversarial DoS cases
   (deep CBOR, `u64::MAX` lengths, `0x5b` in PUSH, truncated EOF PUSH, shared `body_pc` RC-CFA
   fanout) and wire them to the offline validator gate. Done when the validator and fixtures pass
   cleanly and each edge case has a reproducible input.

## 7. Failure modes, bounds, and diagnostics

- **No panics:** every pass returns structured errors/diagnostics; handling of malformed bytecode
  must be total. The adversarial invariant suite (`crates/evm-re/tests/adversarial_bytecode.rs`
  once added; the tree currently has only the fixture-harness placeholder under
  `crates/evm-re/tests/`) must cover every single-byte opcode, truncated `PUSH2..PUSH32` prefixes,
  repeated opcode floods, deep CBOR, `u64::MAX` lengths, `0x5b` in `PUSH`, and deep symbolic chains.
- **Explicit Stage 1+2 caps (current):** `cfa.rs` bounds state exploration
  (`MAX_STATES_TOTAL = 24_000`, `MAX_VISITS_PER_KEY = 3`, `MAX_CALL_STRING = 8`,
  `MAX_MEM_RETS = 4`), truncates tracked stacks at 128 entries, and guards `MSTORE` keys at
  `o <= 0x4000` (clearing `const_mem` on unknown-offset writes); `selector.rs` stops the dispatcher
  walk when `visited_dispatch.len() > 2048`; `cfg.rs` takes a `max_blocks` traversal cap; and
  `metadata.rs` bounds trailing `cbor_len` to `4..=1024`, top-level map length to `1..=16`, and the
  32-byte-step Vyper post-CBOR scan to `min(2048, len.saturating_sub(8))`. All caps must be
  surfaced through diagnostics when hit; partial output is retained with a cap diagnostic rather
  than silently claimed complete. (CBOR nesting depth 16, non-canonical CBOR rejection, and
  non-aligned Vyper trailer scans are not yet implemented in `metadata.rs`; they are required
  hardening, not existing behavior.)
- **Expression-tree depth + total node-arena limits (mandatory):** current `ir.rs` `DUP` clones
  recursive `Box<SymExpr>` trees and every binary op wraps a new node, so repeated `DUP1; ADD` can
  double the tree size per step (exponential time/memory OOM), while a long linear chain can
  overflow the call stack in recursive `format_short()`, `Drop`, or serialization. Stage-3 SSA
  must hash-cons or arena-allocate values with sharing, and enforce a deterministic total node
  arena limit (for example `MAX_ARENA_NODES` per function) and maximum expression depth (for
  example `MAX_EXPR_DEPTH = 256`). Exceeding either widens the affected value to `Unknown` and
  records a cap diagnostic; never clone an unshared expression DAG per stack entry, and traverse
  iteratively.
- **Copy-on-write / bounded symbolic memory (mandatory):** current `cfa.rs` clones
  `AbsState { stack, const_mem, ... }` along every CFG edge and `ir.rs` keeps an unbounded
  `BTreeMap<u64, SymExpr>`, so a 24 KiB block with many distinct `MSTORE`/`MLOAD` offsets or
  symbolic writes that copy `const_mem` causes quadratic memory/time. Stage-3 CFA/SSA lifting must
  use a persistent/copy-on-write memory state (for example `Arc`/`Rc` map with structural sharing,
  or a delta/version chain) and cap tracked memory cells/offsets (bounded window plus explicit
  invalidation on unknown-offset writes, widening to `Unknown` with a diagnostic). Do not clone a
  full memory map per successor or per instruction.
- **Per-`entry_pc` memoization of return-continuation CFA (mandatory):**
  `selector::analyze_dispatch_and_events` calls `infer_function_mutability` (and therefore
  `CfaResult::reachable_from_context_sensitive`) once per recovered selector, even when many
  selectors share the same `entry_pc`/`body_pc`. A large dispatcher with thousands of selectors
  targeting one shared `body_pc` repeats identical work `N_selectors` times (quadratic
  shared-`body_pc` dispatcher DoS). Memoize `reachable_from_context_sensitive` by `entry_pc` in
  `selector.rs` (`BTreeMap<usize, (BTreeSet<usize>, bool)>`) and cache SSA, dominance-frontier, and
  natural-loop results per unique `entry_pc` in Stage-3 passes; never recompute per selector or
  per context-equivalent `body_pc`. Keep `run_rc_cfa`'s exploration caps and propagate
  `hit_state_cap` into `DispatchAnalysis`/diagnostics so capped runs are visible.
- **Determinism:** all pass outputs are ordered maps/sets, serialized deterministically, and
  fingerprint-stable. No local paths, usernames, hostnames, secret data, or network access in
  analysis or fixtures.
- **Version discipline:** section payloads carry versions; schema changes follow the forward-only
  migration and frozen-sample rules in `ARCHITECTURE.md`; code touching CODEOWNERS paths follows
  the human-go rule in `SWARM.md`.

## 8. Acceptance criteria for Stage-3 completion

The Stage-3 milestone is complete when, on the integrated branch:

- `./scripts/check.sh` passes cleanly with zero public-hygiene findings;
- Stage 1+2 outputs and existing fixtures are unchanged, while `sections["ssa"]`,
  `sections["structure"]`, and `sections["types"]` are populated deterministically for fixture
  and golden contracts;
- structured Solidity emits compilable code for the golden corpus baseline with no regression in
  selector/event/mutability/proxy recall or precision under the offline eval gate;
- differential `revm`/Foundry cases pass on deterministic fuzz inputs for all license-clean golden
  contracts, with every known divergence recorded as an explicit diagnostic/fixture rather than a
  suppressed pass;
- adversarial tests (deep CBOR, `u64::MAX` lengths, `0x5b` in PUSH immediates, truncated EOF
  `PUSH`, shared `body_pc` fanout, `DUP1; ADD` exponential chains, 24 KiB memory-map floods, and
  deep symbolic chains) complete under bounded resources (node-arena, expression-depth, and
  memory-cell caps with diagnostics) with no panics and no quadratic/exponential blowups.
