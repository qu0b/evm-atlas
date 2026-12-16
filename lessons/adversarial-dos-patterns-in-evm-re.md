# 2026-12-15: Adversarial DoS patterns in static EVM analyzers

- Tried: Stress-testing the `evm-re` static pipeline (`ir`, `cfa`, `selector`) with deterministic, max-size adversarial bytecode reproducers during issue #47 / PR #54 and follow-up hardening work.
- Scope: `crates/evm-re/src/ir.rs` symbolic lifting, `crates/evm-re/src/cfa.rs` RC-CFA worklist state, and `crates/evm-re/src/selector.rs` per-selector dispatcher analysis.
- Yield: Four independent failure classes are reachable from small, malformed, or max-size bytecodes: exponential `SymExpr` trees, quadratic symbolic-memory cloning, quadratic per-selector RC-CFA reachability, and missing stress coverage that lets all three regress.
- Retry of: no
- Killed by: Unbounded recursive data structures, clone-heavy worklist transitions, per-selector recomputation, and opt-in-only stress tests.
- Worth retrying: no; prevention: enforce the four rules below for every new analysis pass.
- Evidence: issue #47, PR #54 (`crates/evm-re/tests/adversarial_bytecode.rs` on the PR branch); PR #78.

## Rule 1: Bound symbolic expression trees by BOTH depth and total node count

`SymExpr` is a recursive `Box<SymExpr>` tree. Depth protects recursive `Clone`/`Drop`/`Debug`/`format_short`/serde from stack overflow; node count bounds allocation and clone time because a tree can be shallow yet very wide, and a `DUP1; ADD` chain doubles the entire tree on every instruction before a depth-only check reaches a small enough limit.

Reproducer shape: `CALLVALUE; (DUP1; ADD) x 25; STOP` is exactly 52 bytes (`0x34` + 25 x `0x80 0x01` + `0x00`) but builds a tree with ~2^26 - 1 `SymExpr` nodes when `Clone` duplicates `Box` children by value, causing multi-GB allocation/OOM. The same failure appears as a 10,000-deep linear `ADD`/`KECCAK256` chain (depth blowup) and as a 24 KiB `PUSH0; MLOAD; PUSH1 1; ADD; PUSH0; MSTORE` chain (O(N^2) cloning of a growing tree).

Rule: enforce both `MAX_EXPR_DEPTH` and `MAX_EXPR_NODES` (tight budgets, for example depth 12 and 64 nodes) when constructing or wrapping a `SymExpr`; measure the budget iteratively so checking an externally built deep tree cannot recurse; collapse over-budget nodes to `SymExpr::Unknown`. Do not ship depth-only or unbounded `Box<SymExpr>` trees.

## Rule 2: Never deep-clone symbolic memory maps on every worklist step

In worklist CFA/IR loops, an abstract state is cloned on every CFG edge/branch. If a state owns a `BTreeMap<u64, AbsVal>` (CFA `const_mem`) or `BTreeMap<u64, SymExpr>` (symbolic scratch `mem`) by value, each edge copies the entire map and every tracked expression. Cost becomes O(entries x edges): a 24 KiB input with ~1,000 distinct constant `MSTORE` offsets followed by a diamond chain took ~5.0 s in debug versus ~0.09 s without stores in `cfa.rs`; IR `MLOAD`/`MSTORE` chains showed ~4x cost per doubling.

Rule: store maps behind shared copy-on-write handles (`Rc::make_mut` for single-threaded worklists, `Arc::make_mut` when shared across threads) and mutate only on writes. Add hard per-state entry caps alongside offset caps (for example `MAX_CONST_MEM_ENTRIES = 512` next to the `<= 0x4000` offset bound). Maintain derived indexes/diffs incrementally on writes (for example a `mem_returns` index updated on `MSTORE`) instead of rescanning the whole map to build context keys or recomputing diffs per state. A bounded expression budget (Rule 1) also makes IR scratch-memory clones O(1).

## Rule 3: Memoize per-`entry_pc` analyses

Dispatcher analysis calls per-selector mutability inference, which runs context-sensitive reachability from that selector's `entry_pc`. It is O(B) per call, but N selectors that share one dispatcher stub all request the same `entry_pc`, turning it into O(N * B).

Reproducer shape: a 24 KiB (24,576-byte) dispatcher with a `JUMPDEST` at `pc = 0` followed by 2,457 `PUSH4 <selector> EQ PUSH2 0x0000 JUMPI` entries, all targeting `pc = 0`. `analyze_dispatch_and_events` -> `infer_function_mutability` called `reachable_from_context_sensitive(insns, cfg, 0, 2_048)` once per selector and took ~70 s in debug; memoizing by `(entry_pc, max_states)` reduces it to one exploration plus 2,456 cache hits and a <2 s debug budget. A 10-target fanout (~245 selectors per target) needs only 10 misses.

Rule: memoize per-`entry_pc` analysis results inside the single contract analysis; the cache key must include the state bound or any other parameter that changes the result, and the cache must not leak between bytecodes. Run whole-contract `run_rc_cfa` once, then reuse its results and the per-entry reachability cache for every selector.

## Rule 4: Pair every new static-analysis pass with a deterministic adversarial stress test

A new pass without an active adversarial test regresses silently: the three reproducers above were found only after writing deterministic synthetic bytecode suites, and each was initially guarded as an `#[ignore]` bug reproducer until fixed.

Rule: every new static-analysis pass or bound must ship an active test over deterministic bytecode shapes covering at least:

- an EIP-170 max-size 24,576-byte (24 KiB) contract;
- deep conditional diamonds (repeated `JUMPDEST; CALLDATASIZE; PUSH2 next; JUMPI` plus fallthrough `JUMP` layers, and 3-way contexts that hit the state cap);
- high-fan-in dispatchers (thousands of selectors sharing one `entry_pc`, and multi-target shared-handler fanout);
- huge symbolic lengths/expressions (52-byte `DUP1; ADD` bomb, 10,000-deep linear chains, 24 KiB `MLOAD`/`ADD`/`MSTORE` and `const_mem` diamond bombs);
- malformed/truncated inputs (empty code, every single-byte opcode, truncated `PUSH2..PUSH32`, deterministic CBOR-tail corpus).

Assert no panic, deterministic identical output across repeated runs, structural invariants, bounded `states_explored`/`hit_state_cap`, and a tight debug-mode time budget so O(N^2) or O(2^N) behavior fails CI. Keep seeds fixed; never leave a known reproducer only as an ignored test.
