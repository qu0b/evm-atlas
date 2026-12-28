# One byte does not tell the length of an instruction

The opcode table ended at Osaka. solc 0.8.37 and later compile `block.slotnum` to `SLOTNUM` (`0x4b`, EIP-7843) with
`--evm-version amsterdam`. The engine took it for an undefined opcode that ends a block, so

```solidity
function mark() external { last = block.slotnum; }
```

was reported as `pure`, in legacy, via-IR, and SSA-CFG builds alike.

**No score could show it.** The scored contracts are from mainnet, and Amsterdam is not active there. Compare the
table with the opcode list of the execution specs, and compile for the newest fork that a released compiler accepts.

**EIP-8024 breaks an assumption.** `DUPN`, `SWAPN`, and `EXCHANGE` (`0xe6` to `0xe8`) have an operand, but only if the
next byte is allowed. `e7 80` is one instruction, `e7 5b` is two, and the second one is a `JUMPDEST`. So:

- Step through code with `decode_first`. `decode_opcode(byte).immediate_len` alone would hide that `JUMPDEST`.
- `immediate` is no longer a pushed constant. Use `imm_as_*`, which answer only for `PUSH`.
- `DUPN` leaves 18 to 236 values, and `EXCHANGE` 3 to 30. A walker that matches only `0x80..=0x8f` and `0x90..=0x9f`
  stays correct if its arm for other opcodes pushes `outputs` unknown values, each with a name of its own. If it
  pushes one result when `outputs > 0`, every value below is off from there on. Ask `dup_depth()` and
  `swapped_depths()` instead of matching bytes.

**Checked against geth** (branch for glamsterdam-devnet-8): all 256 operands of each of the three, and none at the end of
the code, have the effect that the listing states. The interpreter in `tests/common/evm.rs` follows the text of the
EIP and not the decoder. A decoder that is off by one fails there too.
