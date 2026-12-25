# 2026-12-25: Folding more constants in RC-CFA without sound memory and joins

- Tried: Adding `AND` (then all 256-bit ALU opcodes) to `cfa::step_insn` so masked internal jump
  targets (`PUSH4 0xffffffff; PUSH2 t; AND; JUMP`) resolve.
- Scope: `crates/evm-re/src/cfa/**`; measured on 98 verified mainnet contracts (dev set).
- Yield: Folding alone fixes `writer -> view` labels but loses real events and state writes, because
  every extra constant is also an extra chance to prune a `JUMPI`. Three separate causes:
  1. Memory: `CALL` output, `*COPY`, `MCOPY`, `MSTORE8`, and overlapping `MSTORE` did not invalidate
     tracked words. solc reuses the calldata buffer as the return buffer, so `mload(ptr)` still read
     the call's own selector, and `selector_word & address_mask == 0` pruned the success path.
  2. Visit caps: dropping the 4th state of a context is harmless while loop counters are unknown, but
     once `i < N` folds, a loop takes exactly 3 concrete turns and the code after it is never seen.
  3. Immutables: a zero `immutable` is a constant in the bytecode but not in the source, so pruning
     on it reports a `view` function as `pure`.
- Retry of: no
- Killed by: - (shipped with clobbering, widening joins, and a non-pruning immutable constant)
- Worth retrying: no; prevention: fold only together with (1) a clobber rule for every memory writer,
  (2) a join instead of a drop when a visit budget runs out, and (3) no pruning on `PUSH32` words
  with a leading zero byte (solc emits literals at minimal width, so these are immutables).
  Also: run joins only after precise states drain, in PC order. A FIFO worklist turned one widening
  into a cascade through every later block (quadratic on a 24 KiB diverging-memory diamond chain).
- Evidence: `crates/evm-re/tests/cfa_const_prop.rs`, `crates/evm-re/tests/fixtures/const_prop/`.
