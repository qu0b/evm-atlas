# EVM Compiler-Idioms Field Guide

Reference for reading and reversing bytecode produced by Solidity (legacy 0.4–0.8 and `--via-ir`),
Vyper (0.2–0.4), and common proxy/delegation patterns. The sequences below are the patterns
`evm-re` (`disasm`, `cfg`, `cfa`, `selector`, `proxy`, `metadata`, `ir`, `emit`) recognizes or
should recognize; byte offsets are shown as inline comments where helpful. All opcode bytes are
written in hex, mnemonic-first.

Conventions used throughout:

- `PUSHn xx..` prints the immediate in big-endian byte order; `PUSH0` is `0x5f`.
- `calldata[off]` is `CALLDATALOAD(off)` (`0x35`); `selector` is the top 4 bytes of
  `calldata[0]`.
- Top of stack is argument 0 for every opcode. Binary ops pop `a` (top) then `b` (second), so
  `SUB` = `a - b`, `DIV` = `a / b`, `LT` = `a < b`, `GT` = `a > b` (commutative ops are unaffected).
  `SHL`/`SHR`/`SAR` pop shift amount (top) then value (second); `BYTE` pops index (top) then word.
- `MSTORE(offset, value)` pops offset (top) then value; `MSTORE8` likewise; `MLOAD` pops offset.
  `SLOAD`/`TLOAD` pop the slot; `SSTORE`/`TSTORE` pop slot (top) then value.
- `SHA3/KECCAK256(offset, size)` pops offset (top) then size, so code pushes size then offset
  before `0x20`.
- `CALLDATACOPY`/`CODECOPY`/`RETURNDATACOPY`/`MCOPY` pop `destOffset` (top), `offset`, `size`.
- `JUMPI(dest, cond)` pops `dest` (top), then `cond`; it jumps when `cond != 0`. `JUMP` pops `dest`.
- `LOGn` pops `offset` (top), `size`, then `topic0`, `topic1`, ... in topic order.
- `REVERT(offset, size)`/`RETURN(offset, size)` pop offset (top) then size, so push size before
  offset (e.g. `PUSH1 0; PUSH0; REVERT` is empty revert data).
- `evm-re` instruction PCs come from `disasm::disassemble`, which right-zero-pads a truncated
  trailing `PUSH` immediate per the Yellow Paper. Never infer PCs or `JUMPDEST`s from raw byte
  scans: `0x5b` inside a `PUSH` immediate is data.

---

## 1. Dispatchers

### 1.1 Selector extraction prologues

All dispatchers first derive a 4-byte selector and usually guard `CALLDATASIZE < 4`.

| Compiler / era | Sequence | Notes |
|---|---|---|
| Solidity 0.8.20+ legacy | `5f 35 60 e0 1c` (`PUSH0; CALLDATALOAD; PUSH1 0xe0; SHR`) | `CALLDATALOAD(0) >> 224`; `selector.rs` detects any `CALLDATALOAD` in a dispatcher block as selector extraction (`saw_selector_extract`). Earlier 0.8.x (pre-Shanghai) uses `PUSH1 0x00` in place of `PUSH0`. |
| Solidity 0.4–0.7 | `60 00 35 7c 01 00..00 90 04 63 ff ff ff ff 16` (`PUSH1 0; CALLDATALOAD; PUSH29 0x0100..00; SWAP1; DIV; PUSH4 0xffffffff; AND`) | `7c` is `PUSH29`; after `SWAP1`, `DIV` computes `calldata[0] / 2^224` (shifts right by 28 bytes); final `AND` masks to 32 bits. Other eras may shift by an equivalent full-word power of two or use `PUSH1 0xe0; SHR`. |
| Solidity `--via-ir` | `5f 35 60 e0 1c` followed by inverted `EQ`/`ISZERO` comparisons | Same extraction; see §1.2 for inverted compare pattern. |
| Vyper 0.2–0.4 | `60 00 35 60 e0 1c 60 00 52 60 00 51` (`PUSH1 0; CALLDATALOAD; PUSH1 0xe0; SHR; PUSH1 0; MSTORE; PUSH1 0; MLOAD`) | Selector is shifted, stored at scratch `0x00`, then reloaded with `MLOAD`. Selector extraction code checks `find_nearby_selector_push` by skipping `PUSH1 0x00/0x00; MLOAD` (`0x51`) windows. |
| Minimal/fallback | `60 04 36 10` (`PUSH1 0x04; CALLDATASIZE; LT`) | Guard before selector extraction: `LT` computes top < second = `CALLDATASIZE < 4`, branching to fallback/revert. `find_nearby_selector_push` rejects windows containing `CALLDATASIZE` (`0x36`) so `PUSH1 0x04; CALLDATASIZE; LT` is not mistaken for a binary-search selector pivot. |

Solidity 0.8 legacy fallback guard commonly appears as:

```text
60 04 36 10 61 <fallback_or_revert_pc> 57
PUSH1 0x04; CALLDATASIZE; LT; PUSH2 <pc>; JUMPI
```

Vyper also emits `PUSH1 0x04; CALLDATASIZE; LT` at the top, often followed by a shared empty revert
block (`60 00 60 00 fd`). Note that `CALLDATASIZE; PUSH1 0x04; LT` has swapped operands and tests
`4 < CALLDATASIZE`, not `CALLDATASIZE < 4`.

### 1.2 Linear Solidity `EQ` dispatcher

Canonical non-inverted form (`PUSH4` selector constant, compare with `EQ`, jump to body):

```text
80 63 <selector:4> 14 61 <body_pc:2> 57
DUP1; PUSH4 <sel>; EQ; PUSH2 <body_pc>; JUMPI
```

- `DUP1` preserves the selector for the next comparison when this comparison falls through
  (mismatch).
- On equality (`cond = 1`), `JUMPI` jumps to the function entry `JUMPDEST` at `<body_pc>`.
- On mismatch, control falls through to the next comparison block, which often terminates with
  `PUSH2 <next_pc>; JUMP` (`61 .. 56`) if blocks are not adjacent, or ends in a shared revert.

The inverse form uses `EQ; ISZERO; PUSH2 <next_or_body>; JUMPI`:

```text
80 63 <selector:4> 14 15 61 <next_pc:2> 57
DUP1; PUSH4 <sel>; EQ; ISZERO; PUSH2 <next_pc>; JUMPI
```

Here `ISZERO(EQ)` is `1` on mismatch, so the jump is taken **away** from the body; equality falls
through directly into the inline body block. This is the common `--via-ir` layout (see §1.7).

Inverted equality can also be written with `EQ` where the *next dispatch* target is on the true
branch and the body is the fallthrough; `selector::classify_dispatcher_jumpi` handles both by
inspecting whether `ISZERO` (`0x15`) precedes the `PUSH2` and assigning `body_pc` to the
non-skipped arm.

### 1.3 `XOR` / `SUB` zero-test dispatcher

Some compilers use `XOR` (`0x18`) or `SUB` (`0x03`) plus `ISZERO` instead of `EQ`:

```text
80 63 <sel:4> 18 15 61 <body_pc:2> 57
DUP1; PUSH4 <sel>; XOR; ISZERO; PUSH2 <body_pc>; JUMPI
```

`XOR(selector, sel) == 0` iff equal, so `ISZERO(XOR)` jumps to the body on match. The version
without `ISZERO`:

```text
80 63 <sel:4> 18 61 <next_pc:2> 57
DUP1; PUSH4 <sel>; XOR; PUSH2 <next_pc>; JUMPI
```

jumps on **non-zero** (mismatch) and falls through to the body on match. `SUB` (`0x03`) behaves
identically for equality because `a - b == 0` iff `a == b`.

### 1.4 `PUSH3` / shorter selectors and `0x00000000`

Selector pushes may be `PUSH1`/`PUSH2`/`PUSH3`/`PUSH4` (`0x60..0x63`) when high selector bytes are
zero. `Instruction::imm_as_selector4()` left-pads the immediate to 4 bytes:

- `63 00 ab cd ef` (`PUSH4`) -> selector `0x00abcdef`,
- `62 ab cd ef` (`PUSH3`) -> selector `0x00abcdef`,
- `61 00 00` (`PUSH2 0x0000`) -> selector `0x00000000`.

Special mined zero selector (`0x00000000`): Solidity recognizes a function whose selector is zero
and emits a zero test instead of `PUSH4 0x00000000; EQ`:

```text
80 15 61 <body_pc:2> 57
DUP1; ISZERO; PUSH2 <body_pc>; JUMPI
```

`selector.rs` only classifies this as `SelectorEq { selector: [0,0,0,0] }` when the dispatcher has
already shown selector extraction (`saw_selector_extract`), preventing false positives in unrelated
guards. `PUSH0` (`0x5f`) followed by compare is also treated as selector `0x00000000`.

### 1.5 Binary-search dispatcher (`GT`/`LT` pivots)

Large selector tables are split with a binary-search pivot:

```text
80 63 <pivot:4> 11 61 <true_pc:2> 57   ; DUP1; PUSH4 <pivot>; GT; PUSH2 <true_pc>; JUMPI
80 63 <pivot:4> 10 61 <true_pc:2> 57   ; DUP1; PUSH4 <pivot>; LT; PUSH2 <true_pc>; JUMPI
```

- `GT` (`0x11`) / `LT` (`0x10`) compare the pushed pivot (top) against the selector (second):
  `GT` tests `pivot > selector`, `LT` tests `pivot < selector`. Depending on whether the compiler
  reverses the operands, the taken branch explores one half of the range and fallthrough the other;
  derive left/right from the CFG edges rather than assuming which comparison maps to which half.
- `selector::classify_dispatcher_jumpi` returns `BinaryPivot { true_pc, false_pc }` when a
  `PUSH1..PUSH3/PUSH4` constant is near the comparison and `CALLDATASIZE` (`0x36`) is absent from
  the scan window. The dispatcher walker follows both edges (`dispatcher_blocks`).
- Leaf comparisons inside binary-search dispatchers use the same linear `EQ`/`XOR`/`ISZERO`
  shapes as §1.2–§1.3, so the full walk recovers every selector entry.

### 1.6 Vyper dispatcher quirks

Vyper 0.2 often starts with a constant-true jump over internal helper code:

```text
60 00 15 61 <target:2> 57
PUSH1 0x00; ISZERO; PUSH2 <target>; JUMPI
```

`ISZERO(0) = 1`, so this always jumps to `<target>`. `selector::is_const_true_jumpi` recognizes
the tail `[PUSH(0), ISZERO, PUSH(dst), JUMPI]` (and the `PUSH0; ISZERO` variant) and follows the
true target without treating it as a selector test. Common helper code after this jump is skipped
by the dispatcher walk; the actual dispatcher follows at the target.

Vyper selector comparisons combine the memory-backed selector load (`PUSH1 0x00/0x00; MLOAD`) with
`DUP1; PUSH4 <sel>; EQ; PUSH2 <body>; JUMPI`, or an inverted variant. Example from a Vyper 0.3
runtime:

```text
60 04 36 10 61 00 40 57        ; PUSH1 4; CALLDATASIZE; LT; calldatasize < 4 -> revert
60 00 35 60 e0 1c 60 00 52     ; CALLDATALOAD(0)>>224; MSTORE(0)
60 00 51 80                    ; MLOAD(0); DUP1
63 18 16 0d dd 14 61 00 46 57  ; PUSH4 totalSupply(); EQ; PUSH2 body; JUMPI
...
```

Vyper emits either `PUSH1 0x00` (as in the 0.3 example above) or `PUSH0` (`0x5f`) for zero scratch
offsets depending on compiler version and EVM target; both forms are equivalent and the analyzer
must accept both.

### 1.7 Solidity `--via-ir` dispatcher layout

`--via-ir` commonly emits a compact sequence where each selector comparison is followed by its
inline body and mismatch jumps forward to the next comparison:

```text
60 04 36 10 61 <revert_stub:2> 57    ; PUSH1 4; CALLDATASIZE; LT; CALLDATASIZE<4 -> shared revert
5f 35 60 e0 1c                      ; selector = calldata[0] >> 224
80 63 06 fd de 03 14 15 61 <next:2> 57 ; DUP1; PUSH4 0x06fdde03; EQ; ISZERO; PUSH2 next; JUMPI
5b 34 15 61 <pass:2> 57 5f 5f fd     ; JUMPDEST; CALLVALUE; ISZERO; PUSH2 pass; JUMPI; PUSH0; PUSH0; REVERT
5b 60 00 54 50 00                    ; JUMPDEST(pass); PUSH1 0; SLOAD; POP; STOP
5b 80 63 95 d8 9b 41 14 15 61 <next2:2> 57 ; next comparison at the next JUMPDEST ...
```

Offsets are symbolic (`<next>`, `<pass>`, `<revert_stub>`) because actual PCs depend on surrounding
generated code. Note the `--via-ir` nonpayable guard uses the same pass-on-zero polarity as legacy
`solc`: `CALLVALUE; ISZERO; PUSH2 <pass>; JUMPI` jumps to the body when `msg.value == 0` and falls
through to the revert stub when `msg.value != 0`.

Key traits to expect:

- `PUSH0` (`0x5f`) for zero constants.
- `EQ; ISZERO; PUSH2 <next>; JUMPI` where mismatch jumps to the next block.
- Per-function `CALLVALUE; ISZERO; PUSH2 <pass>; JUMPI` guards (or a shared value guard)
  appear immediately after the function `JUMPDEST`; the guard jumps to the passing body on
  `msg.value == 0` and falls through to a revert block/stub, often a shared
  `JUMPDEST; PUSH0; PUSH0; REVERT` at the tail.
- `CALLDATASIZE < 4` uses the same guard shape and jumps to the shared revert stub.
- Inline bodies between comparison blocks mean block PCs are not monotonically grouped by
  "dispatcher vs. bodies"; follow CFG edges and the `--via-ir` inverted-compare rule rather than
  assuming a linear table.

Legacy Solidity 0.8 (`solc` without `--via-ir`) instead keeps a contiguous dispatcher table and
places function bodies after the fallback/revert stub:

```text
5f 35 60 e0 1c
80 63 8e aa 6a c0 14 61 00 35 57
80 63 ba 44 59 3c 14 61 00 41 57
...
```

---

## 2. `CALLVALUE` Guards and Mutability Classification

### 2.1 Guard polarity

`CALLVALUE` pushes `msg.value` (`0x34`). Nonpayable functions must revert when `msg.value != 0`
and continue when `msg.value == 0`. Two families exist:

**Solidity pass-on-zero (jump target is the pass path):**

```text
34 80 15 61 <body_or_ok:2> 57 60 00 80 fd 5b 50
CALLVALUE; DUP1; ISZERO; PUSH2 <ok>; JUMPI; PUSH1 0; DUP1; REVERT; JUMPDEST; POP
```

- `ISZERO(CALLVALUE)` is `1` when value is zero; `JUMPI` jumps to `<ok>` on zero.
- The `DUP1`/`POP` pair preserves the callvalue across the jump in older solc output; some
  versions omit them when the value is not otherwise needed.
- A shared revert stub may be at the end of the dispatcher instead of inline, e.g.
  `CALLVALUE; DUP1; ISZERO; PUSH2 <body_after_revert>; JUMPI; PUSH0; DUP1; REVERT; JUMPDEST; POP`.

**Vyper pass-on-zero (jump target is the revert path):**

```text
34 61 <revert_pc:2> 57
CALLVALUE; PUSH2 <revert_pc>; JUMPI
```

Here `JUMPI` jumps to `<revert_pc>` when `CALLVALUE != 0`; fallthrough (`CALLVALUE == 0`) is the
function body. This is what `cfa.rs` tracks with `AbsVal::CallValue`: the **false/fallthrough**
branch inherits `callvalue_guarded = true`.

**Warning about reversed synthetic shapes:** a sequence
`CALLVALUE; ISZERO; PUSH <revert>; JUMPI; <body>` actually jumps to `<revert>` when
`CALLVALUE == 0`; it is *not* a conventional nonpayable guard. `selector::detect_nonpayable_guard`
is intentionally permissive (it flags a `CALLVALUE` + `JUMPI` prologue block if either edge reaches
a reverting block within one jump) so it also recognizes synthetic/relaxed fixtures. Stage-3
structuring must use the RC-CFA-tracked exact polarity (`CallValue`/`CallValueIsZero`) when lifting
`require(msg.value == 0)` and must not invert the condition.

### 2.2 Placement: global, per-function, prologue, shared helper

- **Global fallback guard:** at PC 0, before the selector table, solc sometimes emits a
  `CALLVALUE` guard for contracts with no payable fallback. `CfaResult::callvalue_guarded_blocks`
  is computed only from PC 0 reachability (seeded from zero; extra entry roots are seeded with
  `seeded_from_zero = false` and do not update guard status) and intersects guard status across
  explored reaching paths (bounded by `MAX_VISITS_PER_KEY = 3`), so a block is in
  `callvalue_guarded_blocks` only if every explored path from PC 0 has enforced `CALLVALUE == 0`
  before reaching it.
- **Per-function prologue guard:** immediately after a function's entry `JUMPDEST` (for example
  `JUMPDEST; CALLVALUE; ISZERO; PUSH2 <ok>; JUMPI; ...`). `detect_nonpayable_guard` scans up to
  four non-reverting hops from `entry_pc`, stops upon reaching blocks containing state writes
  (`LOG0..LOG4`, `CREATE/CALL/CALLCODE/DELEGATECALL/CREATE2/SELFDESTRUCT`), and accepts either a
  direct reverting jump target or a one-hop jump trampoline to a reverting block.
- **Shared guard/revert helper:** many functions jump to a shared `JUMPDEST; PUSH0; PUSH0;
  REVERT` block or call a shared nonpayable-check helper. RC-CFA tracks `CALLVALUE` values through
  stack `DUP`/`SWAP`, `ISZERO`, and constant `EQ` across blocks; `reachable_from_context_sensitive`
  uses a context key `(block_pc, call_string, mem_rets)` so a shared internal helper reached from
  one selector does not leak its `SSTORE`/guard state into another selector's body.
- **Vyper `@nonreentrant` decorators:** a non-reentrancy lock prologue may precede the `CALLVALUE`
  guard. Vyper 0.2–0.3 uses a persistent-storage lock (`SLOAD`/`SSTORE` on a dedicated storage
  slot); newer Vyper 0.4.x on Cancun targets can use EIP-1153 transient storage (`TLOAD 0x5c` /
  `TSTORE 0x5d`), with persistent-slot fallback for older EVM targets. The four-hop straight-line
  scan (`detect_nonpayable_guard`) follows non-reverting edges without requiring the body
  immediately after the guard, handling trampolines and decorator pre-checks; its `writes_state`
  stop set covers `LOG0..LOG4`, `CREATE/CALL/CALLCODE/DELEGATECALL/CREATE2`, `SELFDESTRUCT` (not
  `SSTORE`/`TSTORE`).

### 2.3 Mutability inference rules

`selector.rs` `infer_function_mutability` (module-private today) computes `Mutability` using:

1. `has_nonpayable_guard = cfa.callvalue_guarded_blocks.contains(&entry_pc) ||
   detect_nonpayable_guard(insns, cfg, entry_pc)`.
2. Context-sensitive reachable blocks from `entry_pc` (`max_states = 2048`), collecting:
   - `modifies_state` if any reachable instruction has `OpcodeInfo::is_state_modifying`:
     `SSTORE (0x55)`, `TSTORE (0x5d)`, `CREATE (0xf0)`, `CALL (0xf1)`, `CALLCODE (0xf2)`,
     `DELEGATECALL (0xf4)`, `CREATE2 (0xf5)`, `LOG0..LOG4 (0xa0..0xa4)`, `SELFDESTRUCT (0xff)`;
   - `reads_state` if any reachable instruction has `OpcodeInfo::is_state_reading`:
     `ADDRESS (0x30)`, `BALANCE (0x31)`, `ORIGIN (0x32)`, `CALLER (0x33)`, `GASPRICE (0x3a)`,
     `EXTCODESIZE (0x3b)`, `EXTCODECOPY (0x3c)`, `EXTCODEHASH (0x3f)`, `BLOCKHASH (0x40)`,
     `COINBASE (0x41)`, `TIMESTAMP (0x42)`, `NUMBER (0x43)`, `PREVRANDAO (0x44)`,
     `GASLIMIT (0x45)`, `CHAINID (0x46)`, `SELFBALANCE (0x47)`, `BASEFEE (0x48)`,
     `BLOBHASH (0x49)`, `BLOBBASEFEE (0x4a)`, `SLOAD (0x54)`, `TLOAD (0x5c)`, `GAS (0x5a)`,
     `STATICCALL (0xfa)`. (`CALLVALUE 0x34` is deliberately not state-reading.)
3. Decision order:
   - no nonpayable guard -> `Payable`;
   - else `modifies_state` -> `Nonpayable`;
   - else `reads_state || has_unresolved_dynamic_jumps` -> `View` (an unresolved dynamic jump could
     hide a state read; conservative);
   - else -> `Pure`.

`FunctionEntry` exposes `selector`, `entry_pc`, `mutability`, `has_nonpayable_guard`,
`reachable_blocks`, and `has_dynamic_jumps`; `emit` maps `Pure -> pure`, `View -> view`,
`Payable -> payable`, `Nonpayable -> ""` (the Solidity default).

### 2.4 `CALLVALUE` bytecode edge cases

- `CALLVALUE; ISZERO; ISZERO; PUSH <revert>; JUMPI` tests `msg.value != 0` directly (double
  negation); RC-CFA handles single `ISZERO` toggling between `CallValue` and `CallValueIsZero`,
  and repeated `ISZERO` toggles back.
- `CALLVALUE; PUSH1 0x00; EQ; PUSH <ok>; JUMPI` is recognized by RC-CFA as
  `CallValueIsZero` (both `EQ(CallValue, 0)` operand orders).
- `SELFBALANCE` (`0x47`) and `BALANCE` (`0x31`) are state reads, not value guards. In a guarded
  (nonpayable) function they force `view` rather than `pure`; note that the decision order above
  classifies an unguarded function as `Payable` even if it reads state.
- `REVERT` (`0xfd`) and `INVALID` (`0xfe`) both mark `ends_with_revert` in `cfg.rs`.

---

## 3. Proxy Patterns

Constants live in `crates/evm-re/src/proxy.rs` (`ProxyKind`, `ProxyInfo { kind, static_target,
slots_to_probe, has_delegatecall }`). Detection generally requires both the pattern marker and a
`DELEGATECALL` (`0xf4`) instruction, so slot constants appearing in ordinary data or wallet code
do not alone classify a proxy.

### 3.1 EIP-1167 minimal proxy clone

Standard 45-byte runtime:

```text
363d3d373d3d3d363d73 <20-byte implementation address> 5af43d82803e903d91602b57fd5bf3
```

Byte breakdown:

| Offset | Bytes | Instructions |
|---|---|---|
| 0 | `36 3d 3d 37` | `CALLDATASIZE; RETURNDATASIZE; RETURNDATASIZE; CALLDATACOPY` |
| 4 | `3d 3d 3d 36 3d 73` | `RETURNDATASIZE; RETURNDATASIZE; RETURNDATASIZE; CALLDATASIZE; RETURNDATASIZE; PUSH20 <impl>` |
| 10 | 20-byte address | embedded implementation |
| 30 | `5a f4` | `GAS; DELEGATECALL` (gas passed through) |
| 32 | `3d 82 80 3e` | `RETURNDATASIZE; DUP3; DUP1; RETURNDATACOPY` |
| 36 | `90 3d 91 60 2b 57 fd` | `SWAP1; RETURNDATASIZE; SWAP2; PUSH1 0x2b; JUMPI; REVERT` |
| 43 | `5b f3` | `JUMPDEST; RETURN` |

`detect_proxy` returns `ProxyKind::Eip1167MinimalProxy`, `static_target = Some(0x<impl>)`,
`has_delegatecall = true`, and empty `slots_to_probe`.

Relaxed leading-zero variants (vanity/zero-padded implementation addresses) keep the same prefix
`36 3d 3d 37 3d 3d 3d 36 3d`, end with `fd 5b f3`, have total length 35..=46, and replace the
`PUSH20` at offset 9 with `PUSH1..PUSH20` (`0x60..=0x73`, typically `PUSH16..PUSH19` for leading
zero bytes). The embedded `push_len = byte[9] - 0x5f` immediate is left-padded with zeros to
20 bytes to recover `static_target`.

False-positive guard: both the prefix and suffix must match; a one-byte suffix difference (for
example ending `...5b f4` instead of `5b f3`) is rejected.

### 3.2 EIP-7702 EOA delegation designator

Exactly 23 bytes:

```text
ef0100 <20-byte delegate address>
```

- `len == 23`, prefix bytes `[0xef, 0x01, 0x00]`.
- `ProxyKind::Eip7702Delegation`, `static_target = 0x<address>`, `has_delegatecall = false`
  (there is no EVM `DELEGATECALL` opcode in the designator itself; delegation is protocol-level).
- `0xef` is EIP-3541-reserved as a leading opcode, so a valid designator cannot be confused with
  normal code; mismatch in length (22/24 bytes) or prefix byte rejects it.

### 3.3 EIP-1967 implementation, beacon, and admin slots

Slots (32-byte lowercase hex, computed as `keccak256("<label>") - 1`):

| Constant | Value | Label |
|---|---|---|
| `EIP1967_IMPL_SLOT` | `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc` | `eip1967.proxy.implementation` |
| `EIP1967_BEACON_SLOT` | `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50` | `eip1967.proxy.beacon` |
| `EIP1967_ADMIN_SLOT` | `0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103` | `eip1967.proxy.admin` |

Typical delegated read/forward sequence:

```text
7f <impl_slot:32> 54            ; PUSH32 <slot>; SLOAD
...                              ; optional admin check, DUP/mask
36 5f 5f 37                      ; CALLDATASIZE; PUSH0; PUSH0; CALLDATACOPY (before DELEGATECALL)
5a f4                            ; GAS; DELEGATECALL
3d 82 80 3e                      ; RETURNDATASIZE; DUP3; DUP1; RETURNDATACOPY (after)
90 3d 91 60 <pc> 57 fd 5b f3     ; return/revert forwarding
```

Detection rules in `proxy.rs`:

- Any `PUSH32` whose 32-byte immediate equals a slot constant sets `has_1967_impl`,
  `has_1967_beacon`, or `has_1967_admin`; those slots are added to `slots_to_probe` in the
  canonical order impl, beacon, admin, EIP-1822, ZeppelinOS impl, ZeppelinOS admin.
- Classification order (first match wins):
  1. `Eip1967BeaconProxy` when `has_delegatecall && has_1967_beacon && !has_1967_impl`: proxies
     that read the beacon slot and then call `implementation()` on the beacon; `has_1967_impl`
     presence takes precedence and is classified as transparent/UUPS.
  2. `Eip1967TransparentOrUups` when `has_delegatecall && has_1967_impl` (the bytecode alone
     cannot reliably distinguish transparent admin-restricted forwarding from UUPS upgrade
     logic; `slots_to_probe` includes admin if its constant is also present).
  3. `Eip1822Uups` when `has_delegatecall && has_1822`.
  4. `ZeppelinOsLegacyProxy` when `has_delegatecall && has_zos_impl`.
  5. `Eip2535Diamond` when `has_delegatecall && has_diamond_facets_sel`.
  6. `CustomDelegatecallProxy` when `has_delegatecall` and either a
     `CALLDATACOPY`-before/`RETURNDATACOPY`-after forwarding window exists (within 24 decoded
     instructions on each side of `DELEGATECALL`) or `raw_bytecode.len() <= 2048`.
  7. Otherwise `None` (slot constants alone with no `DELEGATECALL` do not classify as a proxy;
     `slots_to_probe` may still list the slot for on-chain inspection).

### 3.4 EIP-1822 UUPS proxiable slot

- `EIP1822_PROXIABLE_SLOT = 0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7`
  (`keccak256("PROXIABLE")`).
- Sequence: `7f <slot:32> 54 ... f4` (`PUSH32 <slot>; SLOAD; ...; DELEGATECALL`).
- Classified `ProxyKind::Eip1822Uups` when the slot constant and `DELEGATECALL` are both present;
  `slots_to_probe` contains the slot even without `DELEGATECALL` (then kind remains `None`, since
  `CustomDelegatecallProxy` also requires `DELEGATECALL`).
  In practice UUPS implementations often also reference the EIP-1967 implementation slot; the
  detection order puts EIP-1967 implementation before EIP-1822, so bytecode referencing both is
  reported as `Eip1967TransparentOrUups` with both slots probed. Use `slots_to_probe` plus
  on-chain reads to disambiguate.

### 3.5 Pre-EIP-1967 ZeppelinOS / OpenZeppelin legacy proxy

| Constant | Value | Label |
|---|---|---|
| `ZEPPELINOS_IMPL_SLOT` | `0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3` | `org.zeppelinos.proxy.implementation` |
| `ZEPPELINOS_ADMIN_SLOT` | `0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b` | `org.zeppelinos.proxy.admin` |

Common in legacy proxies such as USDC-style `FiatTokenProxy`:

```text
7f <zos_impl_slot:32> 54 ... f4   ; PUSH32 <impl slot>; SLOAD; ...; DELEGATECALL
```

- `ZeppelinOsLegacyProxy` requires `has_delegatecall && has_zos_impl`.
- If only the admin slot appears alongside `DELEGATECALL`, the admin slot is still added to
  `slots_to_probe`; the kind falls through to `CustomDelegatecallProxy` only if the forwarding
  window or `raw_bytecode.len() <= 2048` heuristic also matches, otherwise `None`.

### 3.6 EIP-2535 Diamond proxy

Diamond proxies route selectors through a facet lookup table and usually expose the Diamond Loupe
`facets()` selector:

```text
63 7a 0e d6 27   ; PUSH4 0x7a0ed627 (facets())
```

Full marker patterns:

- `PUSH4 0x7a0ed627` constant anywhere in the bytecode plus `DELEGATECALL` ->
  `ProxyKind::Eip2535Diamond`.
- Selector-table lookup derived from calldata selector plus `DELEGATECALL`, for example:

```text
60 00 35 60 e0 1c          ; selector = calldata[0] >> 224
7f <base/mask constant> 18 ; XOR selector with a 32-byte base
54                         ; SLOAD derived slot
73 ff..ff 16               ; AND with address mask
5a f4                      ; GAS; DELEGATECALL
```

Current `proxy.rs` classifies `Eip2535Diamond` from the `facets()` selector constant plus
`DELEGATECALL`; a future symbolic detector (proxy-idiom stream) should also treat a `DELEGATECALL`
plus a selector-derived storage lookup (XOR/ADD/MUL from the calldata selector feeding `SLOAD`) as
a diamond marker. The same selector lookup **without** `DELEGATECALL` is not a diamond.

### 3.7 Other proxy notes

- `ProxyInfo::has_delegatecall` is true whenever any `DELEGATECALL` (`0xf4`) appears, independent
  of classification.
- EIP-1167/EIP-7702 are detected before the instruction scan and return immediately; their
  `slots_to_probe` is empty.
- `ProxyKind` serde serialization is snake_case (`eip1967_transparent_or_uups`,
  `eip1967_beacon_proxy`, `eip1167_minimal_proxy`, `eip7702_delegation`, `eip1822_uups`,
  `zeppelin_os_legacy_proxy`, `eip2535_diamond`, `custom_delegatecall_proxy`, `none`). Note
  `emit_solidity_skeleton` currently prints the Rust `Debug` variant in its header comment
  (`Proxy detected: {:?}`), not this snake_case string.

---

## 4. Metadata Auxdata and CBOR

Trailing compiler metadata is parsed by `metadata::parse_metadata` / `strip_metadata` into
`ContractMetadata { offset, tail_len, compiler, compiler_version, ipfs_hex, swarm_hex, experimental,
keys }`. `offset` is the start of metadata (also the executable bytecode length returned by
`strip_metadata`); `tail_len` includes the 2-byte trailing length field and, for Vyper post-CBOR
trailers, the trailing immutable bytes.

### 4.1 Standard Solidity CBOR map

Layout:

```text
<executable bytecode> <CBOR payload> <2-byte big-endian CBOR payload length>
```

Example Solidity 0.8.20 IPFS tail:

```text
a2                                         ; map(2)
64 69 70 66 73                             ; text "ipfs" (len 4)
58 22 <34-byte IPFS multihash>             ; byte string len 0x22=34
64 73 6f 6c 63                             ; text "solc" (len 4)
43 00 08 14                                ; byte string len 3: [0, 8, 20] -> "0.8.20"
00 33                                      ; trailing u16 length = 0x0033 = 51 bytes
```

Recognized keys and encodings in current `metadata.rs`:

- `ipfs`: CBOR byte string; expected 34-byte CIDv0 multihash (`0x12 0x20` + 32-byte digest),
  stored as `ipfs_hex = "0x<hex>"`.
- `bzzr0` / `bzzr1`: CBOR byte string (typically 32 bytes), stored in `swarm_hex`.
- `solc`: text string (major 3) or 3-byte byte string `[major, minor, patch]` (major 2,
  rendered `"m.n.p"`); other majors are skipped.
- `vyper`: integer array (major 4, e.g. `[0, 8, 26]` -> `"0.8.26"`); other majors are skipped.
- `experimental`: CBOR boolean `0xf4` (false) / `0xf5` (true).
- Unknown keys (including `fe`, `solang`, and `huff` if encountered) are skipped structurally by the
  current parser; recognizing them is a future extension. The top-level slice must be fully
  consumed and at least one known metadata key (`ipfs`/`bzzr*`/`solc`/`vyper`/`experimental`) must
  be present. If no explicit compiler key (`solc`/`vyper`) is present but an `ipfs` or `bzzr`
  digest exists, the compiler defaults to `"solc"`.

Bounds enforced by current `metadata.rs`: the trailing u16 `cbor_len` must be in `4..=1024` and
`cbor_len + 2 <= end`; top-level map length must be `1..=16`. The hardened parser must also reject
non-canonical CBOR integer/length encodings (for example using the 1-byte extension to encode a
value `< 24`) and enforce the depth/length checks in §6.

### 4.2 Vyper 0.2–0.3 CBOR arrays

Vyper 0.2.x–0.3.3 sometimes emits a top-level CBOR **array** (`major == 4`) instead of a map,
with length `1..=8`:

- Version triple array:

  ```text
  83 00 02 04      ; [0, 2, 4] -> compiler "vyper", version "0.2.4", key "vyper_array"
  00 04            ; trailing u16 length = 4
  ```

- Array containing a map, e.g. `[{"vyper": [0, 3, 10]}]`:

  ```text
  81                 ; array(1)
  a1                 ; map(1)
  65 76 79 70 65 72  ; text "vyper" (len 5)
  83 00 03 0a        ; array(3): 0, 3, 10 -> "0.3.10"
  ```

  (The trailing 2-byte length field follows the array payload.)

Top-level arrays accept a `vyper` map or exactly three integer version parts; other shapes are
rejected rather than guessed. The top-level map path bounds map length to `1..=16`; the
array-nested map path currently lacks that explicit check and must enforce the same bound in the
hardened parser.

### 4.3 Vyper >=0.3.10 post-CBOR immutable trailers

Vyper >=0.3.10 appends constructor immutable values (32-byte words, and in newer versions sometimes
other trailing data) **after** the CBOR auxdata. As a result, the `CBOR payload || u16 length`
block is not at the very end of runtime bytecode.

`parse_metadata` handling:

1. First try `parse_metadata_at_end(bytecode, bytecode.len())`.
2. If that fails, scan backward from the end in 32-byte steps up to
   `min(2048, bytecode.len().saturating_sub(8))` bytes: `end = len - back`, try
   `parse_metadata_at_end(bytecode, end)`, and accept only when
   `meta.compiler.as_deref() == Some("vyper")`. On success, set `tail_len = bytecode.len() -
   meta.offset` so `strip_metadata` removes the CBOR block and all post-CBOR immutable bytes from
   the executable slice.
3. The current parser only tries 32-byte-aligned positions. A hardened parser should additionally
   handle bounded non-aligned trailing data by pre-filtering candidate `end` positions on a
   plausible u16 length (`4..=1024`), `cbor_len + 2 <= end`, and a top-level major 4/5 header
   before invoking the parser; still requiring `compiler == "vyper"`. This handles Vyper trailers
   whose length is not a multiple of 32.

Implications for decompilation:

- Executable bytecode is `bytecode[..meta.offset]`; immutable trailer bytes are data, not code, and
  must not be disassembled.
- Constructor immutables are embedded in the runtime bytecode, so deployments whose immutable
  values differ have different runtime bytecode and therefore different `codehash` values.
  `codehash` deduplication only collapses deployments with byte-for-byte identical runtime code
  (same immutables); do not assume one codehash covers differing immutable values.

### 4.4 Embedded factory child bytecodes

Factory contracts (for example CREATE2 deployers and account factories) embed child
creation/runtime bytecode as a `CODECOPY`/`MCOPY` data blob inside their own runtime bytecode. The
child blob may carry its own CBOR auxdata completely inside the outer bytecode.

- Trailing-only `strip_metadata` removes only the **outer** contract's tail; embedded child
  metadata remains inside `exec_len` and may appear as ordinary data bytes or `PUSH` immediates.
- A future embedded metadata scanner (`find_all_metadata`-style linear scan over candidate `end`
  positions, validating the 2-byte big-endian length `4..=1024`, bounds, and a clean CBOR parse)
  should locate every valid metadata tail, sorted and deduplicated by `offset`; it is not
  implemented in current `metadata.rs`. Each result identifies a candidate child compiler/version;
  do not treat every match as a separate deployed contract without checking that the blob is
  reachable via `CODECOPY`/`MCOPY` or constructor arguments.
- The scanner must be linear in bytecode length with a cheap pre-filter (length field and leading
  major header) before invoking the bounded CBOR parser, so malicious bytecode cannot force
  quadratic CBOR parsing.

---

## 5. Storage and Revert Patterns

### 5.1 Solidity mapping: `keccak256(key || slot)`

Memory layout before `KECCAK256(0x00, 0x40)`:

```text
mem[0x00..0x20] = key
mem[0x20..0x40] = base slot (32-byte word)
slot = keccak256(key || slot)
```

Concrete sequence using `CALLER` as key and base slot `0x03`:

```text
33                    ; CALLER                    (value: key)
5f                    ; PUSH0                     (offset 0)
52                    ; MSTORE                    -> mem[0..32] = caller
60 03                 ; PUSH1 0x03                (value: base slot)
60 20                 ; PUSH1 0x20                (offset 0x20)
52                    ; MSTORE                    -> mem[32..64] = 3
60 40                 ; PUSH1 0x40                (size 0x40)
5f                    ; PUSH0                     (offset 0)
20                    ; KECCAK256                 -> keccak256(mem[0..64])
54                    ; SLOAD
```

`ir::analyze_symbolic` currently recognizes the exact shape `KECCAK256(0x00, 0x40)` with
`mem[0x20] = base_slot` and pushes `SymExpr::MappingSlot { base_slot, key }`; `record_slot` records
`(format!("0x{base_slot:x}"), true)` and merges read/write accesses into
`StorageSlotSummary { slot, is_mapping: true, access }`.

- In packed-slot mappings, a mapping slot is never packed with other variables; struct values at
  that slot are addressed via `ADD(mapping_slot, field_offset)`.
- Solidity 0.8 with `PUSH0` often emits `PUSH1 0x00` for legacy bytecode or `PUSH0` (`0x5f`) for
  newer bytecode; both are equivalent.
- `PUSH32 <32-byte base>` with a full-word constant is used for ERC-7201 namespaces (§5.3).

### 5.2 Vyper mapping: `keccak256(slot || key)`

Vyper reverses the two words:

```text
mem[0x00..0x20] = base slot
mem[0x20..0x40] = key
slot = keccak256(slot || key)
```

Example with base slot `0x02` and a calldata key at offset `0x04`:

```text
60 02                 ; PUSH1 0x02          (value: base slot)
5f                    ; PUSH0               (offset 0)
52                    ; MSTORE              -> mem[0..32] = 2
60 04                 ; PUSH1 0x04          (calldata offset)
35                    ; CALLDATALOAD        (value: key)
60 20                 ; PUSH1 0x20          (offset 0x20)
52                    ; MSTORE              -> mem[32..64] = key
60 40                 ; PUSH1 0x40          (size 0x40)
5f                    ; PUSH0               (offset 0)
20                    ; KECCAK256
54                    ; SLOAD
```

Stage-3 generalized recognition must check both memory word orders at any constant scratch offset
`off`: `(mem[off] = key, mem[off+0x20] = const slot)` is Solidity; `(mem[off] = const slot,
mem[off+0x20] = key)` is Vyper. Both produce `MappingSlot { base_slot, key }`. Current `ir.rs` only
recognizes the Solidity order at `off = 0x00`; do not assume the scratch offset is always `0x00`,
since inline assembly and nested expressions can use other free-memory offsets.

Nested mappings hash the key together with the previous slot at each level:

```text
Solidity: slot_i = keccak256(key_i || slot_{i-1})
Vyper:    slot_i = keccak256(slot_{i-1} || key_i)
```

Model each hash as a `MappingSlot` node so nested keys remain symbolic.

### 5.3 ERC-7201 namespaced storage

ERC-7201 computes a fixed 32-byte base slot for each namespace:

```text
uint256(keccak256("example.main")) - 1
base = keccak256(abi.encode(that)) & ~bytes32(uint256(0xff))
```

Compiled access pattern:

```text
7f <base_slot:32>          ; PUSH32 <base slot>  (full 32-byte word, not small u64)
60 <field_offset>          ; PUSH1 field offset
01                         ; ADD
54                         ; SLOAD / 55 SSTORE (SSTORE also pushes value first)
```

Detection rules:

- A full 32-byte `SymExpr::Const` (64 hex digits, not `ConstU64`) used directly or under an `ADD`
  chain into `SLOAD`/`SSTORE` is an ERC-7201 namespace base candidate. Current `ir::record_slot`
  records a direct full-word `Const` as an ordinary flat slot (`is_mapping = false`) and ignores
  `ADD(full_word_const, offset)`; Stage 3 must add a dedicated `erc7201_slots` list (or typed
  namespace model) and follow the `ADD` chain. Small flat slots like `0x0`, `0x3`, `0x10` remain
  ordinary slots.
- Struct fields inside a namespace are `ADD(base, field_offset)`, analogous to mapping struct
  fields; `record_slot`/storage tracker should record the base and not mistake the ADD for an
  unknown expression.
- Namespaces are commonly used in proxy-friendly upgradeable storage; do not assume the namespace
  base is a mapping slot just because it is a keccak hash. It is a flat base with `is_mapping =
  false` unless it feeds a mapping hash.

### 5.4 Struct fields, arrays, and transient storage

- **Struct fields in mapping/namespace:** `ADD(keccak256(...), field_offset)` or `ADD(namespace_base,
  field_offset)`, where `field_offset` is a small constant (often `0`, `1`, `2`, ... for unpacked
  fields within a struct). `record_slot` recognizes `BinOp { op: "ADD" }` containing a
  `MappingSlot` child and records the mapping base; extend to 32-byte namespace constants.
- **Solidity dynamic storage arrays:** `keccak256(slot)` gives the element-0 base; elements are at
  `base + index` (or `base + index * element_words` for packed multi-slot elements); `SLOAD(slot)`
  holds the length. Distinguish mapping hashes (`keccak256(key || slot)`) from array data hashes
  (`keccak256(slot)` with a 32-byte size at `mem[0]`).
- **Vyper `DynArray` / static arrays:** Vyper uses linear slots for arrays. `DynArray[T, N]`
  stores the length at the base slot and elements contiguously at `base + 1 + i * stride`
  (bounded by the declared maximum length `N`), while static `T[N]` starts at `base + i * stride`.
  There is no `keccak256(slot)` element base as in Solidity; a mapping nested inside an array
  element hashes against that element's linear slot with Vyper's reversed word order.
- **Packed fields:** `SLOAD`/`SSTORE` with shifts and masks, e.g. `SHR 0xa0; AND 0xffff...` for an
  address packed with a bool/uint; `SIGNEXTEND` for signed small ints; `BYTE` for `bytesN`.
- **Transient storage (EIP-1153):** `TLOAD` (`0x5c`) and `TSTORE` (`0x5d`) mirror `SLOAD`/`SSTORE`
  slot rules but live in a separate transient namespace. Current `ir.rs` represents `TLOAD` as a
  distinct `SymExpr::TLoad` and drops `TSTORE` values; neither calls `record_slot`, so transient
  accesses do not appear in persistent `storage_slots` (there is also no transient summary/counter
  yet — Stage 3 must add one) and reentrancy locks are not misreported as persistent storage.
  Vyper `@nonreentrant` used persistent storage slots in 0.2/0.3 and can use `TLOAD`/`TSTORE` locks
  in 0.4.x on Cancun targets; distinguish both layouts when typing guards.

### 5.5 Revert data and error selectors

| Error | Selector bytes | Opcode pattern |
|---|---|---|
| `Error(string)` | `0x08c379a0` (`08 c3 79 a0`) | Legacy: `PUSH4 0x08c379a0; PUSH1 0xe0; SHL; PUSH1 0x00; MSTORE` (value left-aligned at `mem[0..32]`); via-ir: `PUSH32 <0x08c379a0 followed by 28 zero bytes>; PUSH0; MSTORE`. Then ABI-encode string: length at `0x04`, bytes at `0x24`, push total size (`4 + 0x20 + padded_len`) then offset `0`, `REVERT`. |
| `Panic(uint256)` | `0x4e487b71` (`4e 48 7b 71`) | `PUSH4 0x4e487b71; PUSH1 0xe0; SHL; PUSH1 0x00; MSTORE; PUSH1 <code>; PUSH1 0x04; MSTORE; PUSH1 0x24; PUSH1 0; REVERT`; via-ir may use `PUSH32 0x4e487b7100..00; PUSH0; MSTORE`. Codes include `0x01` assert failure, `0x11` arithmetic overflow/underflow, `0x12` divide/modulo by zero, `0x21` invalid enum, `0x22` incorrectly encoded storage byte array, `0x31` pop on empty array, `0x32` array index out of bounds, `0x41` out of memory/array too large, `0x51` zero-initialized variable of internal function type. |
| Custom error | `keccak256(signature)[0..4]` | Legacy: `PUSH4 <selector>; PUSH1 0xe0; SHL; PUSH1 0x00; MSTORE`; via-ir: `PUSH32 <selector followed by 28 zero bytes>; PUSH0; MSTORE`; ABI args start at offset `0x04`; push total size then offset `0` and `REVERT` (high-level `REVERT(0x00, 0x04 + args_size)`). |
| `require(cond)` / `revert()` without message | none (empty revert data) | `PUSH0; PUSH0; REVERT` (`5f 5f fd`) or `PUSH1 0; PUSH1 0; REVERT`. |
| `INVALID` assertion | none (consumes all gas) | `INVALID` (`0xfe`); `cfg.rs` marks it `ends_with_revert`. |

Error selector extraction during symbolic lifting:

- Legacy `SHL 224` of a `PUSH1..PUSH4` constant: the left-aligned word is
  `selector << 224`. Because `ir::analyze_symbolic` pushes the popped top operand as `lhs`,
  `PUSH4 <selector>; PUSH1 0xe0; SHL` yields `SymExpr::BinOp { op: "SHL", lhs: ConstU64(0xe0),
  rhs: ConstU64(selector) }` (the shift amount is top of stack).
- Via-ir right-padded 32-byte constant: `PUSH32 <selector || 28 zero bytes>` yields
  `SymExpr::Const("0x<64 hex>")`; the first 4 bytes are the selector and the remaining 28 bytes
  must be zero to accept it as an error selector.
- Ignore the zero selector `0x00000000` and empty scratch words. When the revert offset/size is
  symbolic, fall back to inspecting the ABI scratch word at memory offset `0`; only record when
  size `>= 4` so a bare `RETURN(0, 0)`/`REVERT(0, 0)` does not produce false selectors.

### 5.6 Compiler-family contrast (Solidity legacy vs `--via-ir` vs Vyper)

| Concern | Solidity legacy | Solidity `--via-ir` | Vyper 0.2–0.4 |
|---|---|---|---|
| Dispatcher layout | Contiguous selector table, bodies after the fallback/revert stub; `EQ`/`XOR`/`SUB` compare + `PUSH2 body; JUMPI` | Selector comparisons inline with bodies; `EQ; ISZERO; PUSH2 next; JUMPI` mismatch skip-forward (§1.7) | `CALLDATASIZE` guard then memory-backed selector load (`MSTORE(0x00)` / `MLOAD(0x00)`); 0.2 helper-skip const-true jump (§1.6) |
| Selector shift / Yul `SHL(224)` | 0.4–0.7 `PUSH29 0x0100..; SWAP1; DIV; PUSH4 mask; AND`; 0.8 `PUSH0; CALLDATALOAD; PUSH1 0xe0; SHR` | Same `SHR 0xe0` extraction; Yul `shl(224, selector)` in emitted code and error encoders; optimizer may fold to `PUSH32 <selector followed by 28 zero bytes>` | `CALLDATALOAD(0); SHR 0xe0; MSTORE(0x00); MLOAD(0x00)` scratch reload; either `PUSH1 0` or `PUSH0` for zero offsets |
| Custom-error / revert scratch space | `PUSH4 <sel>; PUSH1 0xe0; SHL; PUSH1 0x00; MSTORE` (Yul/Solidity `SHL(224, selector)`), ABI args at `0x04` (or `0x24` for `Error(string)` after the string length word); `REVERT(0x00, size)` | `PUSH32 <sel followed by 28 zero bytes>` or `SHL(224)` into scratch `0x00`; args at `0x04`; `PUSH0; MSTORE` common; free-memory pointer remains at `0x40` | Scratch layout differs; revert/error constructors are runtime helper code, not necessarily inline at the new-account layout; inspect memory writes relative to each function's own scratch offsets |
| Memory copy (`MCOPY`) | Pre-Cancun uses copy loops/`CALLDATACOPY`/`CODECOPY`; Cancun-targeting 0.8.24+ may emit `MCOPY 0x5e` (`PUSH size; PUSH src; PUSH dst; MCOPY`; pops destOffset top, then offset, then size) | Yul `mcopy(dest, src, len)` lowers to `MCOPY 0x5e`; commonly used for overlapping ABI/bytes copies on Cancun targets | Modern Vyper (Cancun target) may use `MCOPY 0x5e` for memory copies; older 0.2/0.3 uses loops/`CALLDATACOPY` |
| Transient storage (EIP-1153) | Only when source uses Solidity `transient` (0.8.24+, Cancun): `TLOAD 0x5c` / `TSTORE 0x5d` | Yul `tload`/`tstore` lower to `TLOAD 0x5c` / `TSTORE 0x5d`; same slot numbering as storage but distinct namespace | Vyper 0.4.x on Cancun can use `TLOAD`/`TSTORE` for `@nonreentrant` locks; Vyper 0.2–0.3 uses persistent-storage (`SLOAD`/`SSTORE`) locks |
| Storage mapping order | `keccak256(concat(key, slot))` (`mem[0x00]=key`, `mem[0x20]=slot` for base `0`) | Same `key, slot` concatenation order as legacy (storage layout is compiler-pipeline invariant) | `keccak256(concat(slot, key))` (reversed word order: base slot first) |
| Arrays | Dynamic arrays: length at `slot`, elements at `keccak256(slot) + i*stride`; static arrays at `slot + i*stride` | Same Solidity storage layout as legacy | `DynArray[T, N]`/static arrays use linear slots (length at base, elements at `base + 1 + i*stride`); no `keccak256(slot)` array base |
| Metadata tail | CBOR map (`ipfs`/`bzzr*`/`solc`/`experimental`), trailing u16 length | Same Solidity CBOR map tail | Vyper 0.2–0.3 may use CBOR array / `vyper` map; >=0.3.10 appends post-CBOR 32-byte immutables (see §4.2–§4.3) |

Key contrast points when reverse-engineering:

- Solidity legacy and `--via-ir` share ABI/storage layouts and Solidity scratch-space conventions
  (`0x00..0x3f` scratch, `0x40` free-memory pointer, `0x60` zero slot, first dynamic allocation at
  `0x80`); they mainly differ in dispatcher shape, opcode selection (Yul `shl`/`mcopy`/`tload`),
  and constant-folding/inlining. Do not infer the pipeline from storage layout alone.
- `SHL(224, selector)` is Yul notation: EVM `SHL` pops the shift amount (`0xe0`) from the top and
  the selector from the second slot, producing `selector << 224` (left-aligned 4-byte selector /
  error selector in a 32-byte word). The legacy byte pattern is `PUSH4 <sel>; PUSH1 0xe0; SHL`.
- `MCOPY 0x5e` and `TLOAD 0x5c`/`TSTORE 0x5d` require Cancun (EIP-5656/EIP-1153); seeing them
  implies a Cancun-targeting compiler/optimizer, not a specific source language.
- Vyper's reversed mapping word order (`slot || key`), linear-slot `DynArray` layout, and
  post-CBOR immutable trailers are the three highest-value storage/metadata differences to get
  right; `ir.rs` currently recognizes only the Solidity mapping order at scratch `0x00`/`0x20`.

---

## 6. Known Adversarial and DoS Edge Cases

These cases must remain panic-free and bounded in every pass and must be covered by the
deterministic adversarial stress suite (`crates/evm-re/tests/`; the tree currently contains only
the fixture-harness placeholder, so the adversarial suite itself is still to be added).

### 6.1 Deeply nested CBOR

- Crafted CBOR can nest arrays/maps/tags deeply. Current `metadata.rs` `skip_value` is recursive
  with no depth limit; hardening must enforce `MAX_DEPTH = 16` (`skip_value` rejects depth
  `> MAX_DEPTH`, tag recursion increments depth) and check remaining bytes before iterating child
  counts.
- Hardening must add map/array length sanity checks before loops (`len <= remaining / 2` for maps,
  `len <= remaining` for arrays) to prevent a header like `9f...`/`bf...` with a huge declared
  count from spinning over truncated input.
- Indefinite-length CBOR (`0x9f`, `0xbf`, `0x5f`, `0x7f`) is not valid metadata; `read_head`
  returns `None` for additional-info 31, rejecting it cleanly.
- `skip_value` must consume the full slice; trailing/overlapping values make
  `parse_metadata_at_end` return `None`, leaving metadata unstripped rather than panicking.

### 6.2 `u64::MAX` CBOR length headers

A header such as `5b ff ff ff ff ff ff ff ff` (byte string length `u64::MAX`) or
`9b ff ff ff ff ff ff ff ff` (array count `u64::MAX`) is valid CBOR syntax but hostile:

- Convert length/count with `usize::try_from` (reject overflow on 32-bit targets).
- Use `checked_add` for `pos + len` and require `end <= data.len()` before slicing.
- Check `len <= remaining` / `len <= remaining / 2` before any `for _ in 0..len` loop; never
  pre-allocate `Vec::with_capacity(len)` from an untrusted CBOR count.
- The trailing auxdata length field itself is only 16 bits (`u16`); current `parse_metadata_at_end`
  already rejects `cbor_len` outside `4..=1024` or `cbor_len + 2 > end` before slicing, so a
  trailing length of `0xffff` (65535) is rejected cleanly.
- The hardened parser must reject non-canonical (over-wide) length encodings for major types 0–6;
  major 7 simple values/floats are allowed because their payload bits are not integer lengths.

### 6.3 `0x5b` inside `PUSH` immediates

`0x5b` (`JUMPDEST`) is only a jump destination when it is decoded as an opcode, never when it
appears as a byte inside a `PUSH1..PUSH32` immediate:

```text
7f <32-byte immediate possibly containing many 0x5b bytes>
```

- `disasm::disassemble` advances `pc` by `1 + immediate_len`, so embedded `0x5b` bytes are never
  decoded as instructions.
- `cfg::ControlFlowGraph::build` inserts only decoded `JUMPDEST` instruction PCs into
  `valid_jumpdests`; it checks `valid_jumpdests.contains(&target)` after `resolve_static_jump_target`
  returns a pushed immediate.
- Never compute `JUMPDEST` addresses with `memchr`/`grep` over raw bytecode, and never use
  instruction byte offset assumptions that ignore PUSH lengths. The adversarial invariant test
  must assert every `valid_jumpdests` entry is a real decoded `0x5b` instruction PC.
- A jump to a `PUSH` payload byte (not in `valid_jumpdests`) must be treated as an invalid
  dynamic/unresolved target, not resolved to a block.

### 6.4 Truncated EOF `PUSH`

A runtime ending mid-`PUSH` (for example `61 aa` or a single `7f` at EOF) is executable under the
Yellow Paper: missing immediate bytes are zero-padded to the opcode's declared length.

- `disasm::disassemble` reads `imm_start..min(imm_start + imm_len, code.len())` and resizes the
  immediate to `imm_len` with zeros. `Instruction::byte_len()` is always `1 + imm_len`, so the
  next PC is past the truncated region.
- The padded immediate participates in selector/word interpretation (`imm_as_selector4`,
  `imm_as_word32`, `imm_as_u64`), e.g. `PUSH4 0x12` at EOF becomes `0x12000000`; do not assume the
  raw bytecode contains those trailing zero bytes.
- Disassembly must terminate cleanly and never index `code[pc]` past `code.len()`; `Instruction`
  PCs remain strictly increasing within `exec_len`.
- `PUSH32` at the very end (`... 7f`) produces one instruction with a 32-byte zero immediate, not
  an error; an empty executable slice produces an empty instruction vector and empty CFG.

### 6.5 Shared `body_pc` quadratic RC-CFA fanout

`selector::analyze_dispatch_and_events` runs `run_rc_cfa` once globally, then calls
`CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048)` once per recovered
`FunctionEntry`. Two related costs can blow up on crafted or unusual bytecode:

1. **Many selectors sharing one `body_pc`:** if a large dispatcher (thousands of `PUSH4 <sel>; EQ;
   PUSH2 <same_body>; JUMPI` blocks) maps every selector to the same entry block, the per-selector
   reachability call repeats identical work `N_selectors` times. A 24 KiB synthetic dispatcher
   with ~2,400 selectors all targeting a shared `body_pc` can take tens of seconds in debug builds;
   an ignored regression reproducer must be added to the adversarial suite (none is in the tree
   yet).
2. **Shared helper contexts / large CFG:** `run_rc_cfa` bounds work with
   `MAX_STATES_TOTAL = 24_000`, `MAX_VISITS_PER_KEY = 3`, `MAX_CALL_STRING = 8`,
   `MAX_MEM_RETS = 4`, and a 128-entry operand stack cap; `reachable_from_context_sensitive` is
   invoked independently per selector with `max_states = 2_048`.

Mitigations required in Stage-3/prerequisite work:

- Memoize `reachable_from_context_sensitive` results in `analyze_dispatch_and_events` by
  `entry_pc`: build a `BTreeMap<usize, (BTreeSet<usize>, bool)>` once for unique entry PCs and reuse
  for every selector sharing that entry. This makes the 2,400-selector shared-body case linear in
  unique entries.
- Keep `run_rc_cfa`'s exploration caps and propagate `hit_state_cap` plus the `CfaResult` state
  count into `DispatchAnalysis` (`cfa_states_explored`, `resolved_dynamic_jump_blocks`) and
  `diagnostics` so capped/partial runs are visible instead of silently wrong.
- Bound the dispatcher walk (`visited_dispatch.len() > 2048` currently stops the walk; keep a
  deterministic cap and avoid unbounded queue growth) and ensure `selector_entries` is a
  `BTreeMap` keyed by selector so duplicate selectors do not fan out further.
- When adding SSA/structuring passes, cache dominance frontiers, natural loops, and SSA per unique
  `entry_pc`; never recompute per selectors sharing a `body_pc`.

### 6.6 Other performance and safety pitfalls

- **Deep symbolic expression chains:** a long straight-line chain of `ADD`/`MUL`/`SLOAD` with
  auxiliary hashes grows expression depth linearly, and repeated `DUP1; ADD` clones recursive
  `Box<SymExpr>` trees, doubling node count per step (exponential OOM). Prefer constant folding,
  hash-consing/sharing or a flat arena with explicit total-node and depth caps that widen to
  `Unknown` with a diagnostic, and iterative traversal over recursive `format_short()`/
  serialization to avoid stack overflow on adversarial deep DAGs (see Stage-3 RFC §7).
- **Memory map growth:** scratch-memory tracking uses constant offsets; current `cfa.rs` bounds
  keys at `o <= 0x4000` and clears `const_mem` on unknown-offset writes, while current `ir.rs` has
  an unbounded `BTreeMap` and does not invalidate on unknown-offset writes. A 24 KiB block of
  `MSTORE`/`MLOAD` with distinct offsets or cloned `const_mem` across CFG edges causes quadratic
  memory/time. Stage-3 CFA/SSA must use copy-on-write/persistent memory with a cell cap and widen
  to `Unknown` with a diagnostic; never clone a full memory map per successor.
- **Stack truncation:** current `cfa.rs` caps tracked stack depth at 128 (far below EVM's 1024
  limit) and drains the oldest entries; current `ir.rs` has no cap. CFA truncation is sound for
  near-top constants and return PCs but can lose deep values; SSA must cap its frame height and
  surface truncation rather than fabricating values.
- **Unknown opcodes and malformed streams:** `decode_opcode` returns a `UNKNOWN` entry with
  `is_terminator = true` for undefined bytes; `cfg::build` creates no outgoing edges from such a
  block. Keep analysis total: every pass returns diagnostics/errors rather than panicking on
  malformed or truncated bytecode, and tests cover every single-byte opcode, truncated
  `PUSH2..PUSH32` prefixes, repeated opcode floods, and grammar-mutated pseudo-random inputs.
- **Metadata false positives:** a future embedded-metadata scanner must validate the full CBOR
  payload and known keys; a mere `0x00 0x04` length pair in random bytecode must not strip
  executable code or classify a contract. Only accept trailing metadata when parsing consumes the
  slice cleanly; for post-CBOR Vyper scans, require `compiler == "vyper"` before accepting a
  non-end position.
- **Determinism:** use ordered collections (`BTreeMap`/`BTreeSet`) in every analysis output and
  avoid hash-map iteration in serialized results; the adversarial suite must assert repeated
  `analyze_bytecode` runs serialize identically.
