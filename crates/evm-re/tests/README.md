# `evm-re` fixture tests

`cargo test -p evm-re --test fixtures` runs one test per file under `fixtures/<area>/<slug>.toml`
(named `fixture::<area>/<slug>`), plus assembler (`asm::*`) and harness (`self_test::*`) checks.
`-- --list` shows them all; pass a name substring to run a subset.

## Fixture format

```toml
id = "dispatch/solc-two-function-chain"   # must equal the path under fixtures/, without .toml
description = "What the bytecode is and why the expectations hold."
# Set exactly one of `asm` or `hex = "0x..."`.
asm = """
    PUSH0
    CALLDATALOAD
    ...
"""

[expect]                                   # partial: only the keys you set are checked
selectors = ["0x70a08231"]                 # exact set of recovered selectors
functions = [{ selector = "0x70a08231", mutability = "view", nonpayable_guard = true }]
events = ["0xddf2...b3ef"]                 # exact set of topic0 hashes
has_fallback_or_receive = false
proxy_kind = "eip1167_minimal_proxy"       # ProxyKind in snake_case
proxy_static_target = "0x..."              # "" asserts no static target
has_delegatecall = true
has_metadata = true
compiler = "solc"
compiler_version = "0.8.20"
exec_len = 6

[[known_gaps]]                             # strict xfail: must fail today
reason = "why the engine gets this wrong"
expect = { has_fallback_or_receive = true }
```

Unknown keys anywhere are errors, and `[expect]` must assert at least one thing. Do not snapshot
whole analyses; assert only what the fixture is about.

When an engine change fixes a known gap, its fixture fails with
"known gap `...` now passes: move its assertions into [expect] and delete the [[known_gaps]]
entry". Do exactly that.

## Assembler

`common/asm.rs` takes one instruction per line, with `;` comments. Mnemonics are the names from
`evm_re::opcode::decode_opcode` (case-insensitive).

| Syntax | Emits |
|---|---|
| `name:` (alone or before an instruction) | nothing; defines `name` at the current offset |
| `PUSH @name` | `PUSH2 <offset of name>` |
| `PUSHn @name` | `PUSHn <offset>`, error if it does not fit |
| `PUSHn 0x2a` | `PUSHn` with the value left-padded to `n` bytes |
| `PUSH 0x0004` | the smallest `PUSHn` holding the digits as written (`PUSH2 0x0004`) |
| `.bytes 0xa264 0x6970` | raw bytes |

Labels do not emit `JUMPDEST`; write it yourself (`loop: JUMPDEST`).

Fixture bytecode must follow the licensing policy in `ARCHITECTURE.md`: hand-assembled or
synthetic code, or mainnet code with a permissive license.
