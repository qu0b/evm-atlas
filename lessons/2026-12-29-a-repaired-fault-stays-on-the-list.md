# 2026-12-29: a repaired fault stays on the list until somebody runs it again

- Tried: every program that section 2 of `docs/security-threat-model.md` describes (metadata tails, dispatchers with
  thousands of functions, constant memory behind branches, expressions that double), against today's engine. re-core
- Scope: 33 programs of up to 64 KiB, all open engine PRs merged, release build with overflow checks; report, skeleton, and
  parameter types together
- Yield: no panic, at most 28 MB; 32 of them take up to 0.6 s of CPU, one 2 s. One point of the section still holds: a
  report did not say that a limit had cut it short
- Retry of: no
- Killed by: -
- Worth retrying: yes, whenever the document or an ignored test is about to be quoted
- Evidence: the table below; `functions_that_are_the_dispatcher_itself` in `adversarial_bytecode.rs`

| Program | What the document says | Measured |
|---|---|---|
| `CALLVALUE`, 25 times `DUP1 ADD`, `STOP` | several GB, the process ends | under 10 ms, 5 MB |
| the same 12,000 times | - | 10 ms, 8 MB |
| 24 KiB of `MLOAD ADD MSTORE` at one address | quadratic | 30 ms |
| 24 KiB of stores behind branches | quadratic | 70 ms |
| 2,200 functions with one body | tens of seconds in a debug build | 0.4 s, of which the report takes 0.04 s |
| 2,200 functions that all start at PC 0 | the same | 2 s |

- **The test for the last row was switched off as "BUG: quadratic, 70 s". It takes 0.6 s in a debug build.** The repair had
  not switched it on again, and an ignored test says nothing.
- **Switched on as it was, it would test nothing today.** Its first comparison finds one word on the stack and needs two, and
  by now the engine knows that execution ends there: no function, 28 ms. The new one asks for the selector first, so 24 KiB
  of it have 2,233 functions and take 1.7 s, and it demands every function with its entry.
- **The time for functions at PC 0 grows with their number, about 1 ms for each, up to the budget of the contract:** the
  report takes 0.4 s for 400, and 1.5 s for 1,100 as well as for 5,900. Of these 5,900, it lists 3,047.
