# 2026-12-29: Real calls ran nothing that the engine leaves out

- Tried: tracing every jump in random mainnet blocks, those of inner calls too, and comparing the blocks that ran with what the engine calls code
  (`crates/evm-re/src/lib.rs`), with what `cfa/` reaches, and with the functions that claim to know every jump
- Scope: `main` with the 28 open pull requests of the day. 153 blocks from 2016 to 2026 for whole contracts, 125 others for functions. Contracts of the blind set
  were left out by their hash
- Yield: no fault of the engine, one of a scorer (`evm-eval flow`)
- Retry of: 2026-12-29-two-walks-check-each-other.md, the direction that was open there
- Killed by: -
- Worth retrying: yes, after changes to `runnable_cfg`, to `cfa/`, or to `follow_all_paths`. The two draws take 9 and 11 minutes
- Evidence: the numbers below. The traces have 200 MB and are not in the repository

| | judged | blocks that ran | left out by the engine |
|---|---:|---:|---:|
| what counts as code | 9,803 contracts | 909,125 | 0 |
| what `cfa/` reaches from PC 0, if it knows every jump | 9,234 contracts | 808,235 | 0 |
| what a label comes from, if the function claims to know every jump | 15,289 functions | see below | 0 |

Calls entered 15,306 functions of 9,257 contracts and ran 830,935 blocks in them. The other 17 functions lack a block that ran, and each of them says that a jump
is unknown.

## Why the zeros mean something

- With one block that ran taken out of the result, every contract is reported, and so is every function of a sample (187).
- 19 % of the blocks that `cfa/` reaches ran. It leaves out 25,408 blocks that `lib.rs` keeps. If they were like the others, about 4,700 of them would have
  run, and none did. None of the 104,129 blocks that `lib.rs` calls data ran either.

## A claim has to be judged by the set that it comes from

The first run over the functions used `evm-eval flow`. It explores each function again and compares the claim of the report with what it finds. The claim comes from
another walk, `follow_all_paths`. The one false claim that it reported (among 10,048 functions) was none: with each of the missing blocks changed in the bytecode,
the block count of the report changed, so that walk had been there. The same difference can hide a false claim. Of 13,332 functions, the set of the scorer has
another size than the one of the report in 276: smaller in 232, which can raise a false alarm, and larger in 44, where a false claim would not be seen.

So the numbers above come from an engine that hands out the blocks behind each label, one line in a scratch copy.

## Faults of the harness that looked like finds

- It kept the code by address, and two addresses had been given other code between two traced blocks. A jump that starts at no `JUMP` of the code shows it.
- The first count was the sum of two parts. It counted functions twice, and it was read as "no false claim" before the run over all calls reported one.
