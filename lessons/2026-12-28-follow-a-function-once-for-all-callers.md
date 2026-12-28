# 2026-12-28: Follow a function once for all of its callers

- Tried: Giving functions that call themselves the label of their source. The walk that finds labels told the calls of
  an internal function apart by the whole list of return addresses on the stack.
- Scope: `follow_all_paths` in `crates/evm-re/src/selector/dispatcher.rs`.
- Yield: of 107,048 functions on dev, 163 were not followed to the end before and about 60 are now. 12 of the 14 wrong
  labels of the generated contracts are gone. Exact numbers are in the PR.
- Retry of: no
- Killed by: not killed
- Worth retrying: yes, for other walks that tell states apart by all return addresses.
- Evidence: `crates/evm-re/tests/recursive_functions.rs`.

## What the obvious fix would have been

A recursion adds a return address with each call, so the walk never sees the same state twice. A limit on the number of
calls with a rule "deeper ones do the same" is wrong: code can act at one depth only, and hand-written code can jump to
an address that lies below all of the recursion.

## What works

The stack is cut below the topmost return address. The code above the cut is followed once, and what lies below waits
with each caller. This is how reachability in pushdown systems is computed, and it needs no idea of what a function is:
wherever the cut is, a block that needs more goes on in all callers.

## An argument that sounded right

The first version let all callers share one frame, whatever they pass. Compilers check labels for each internal function
on its own, so a `view` function cannot call one that writes, and what is known about the arguments should not matter.
All of dev agreed. On the blind set, one `view` function lost its label. Callers that pass different constants are told
apart now, up to eight. Without a limit, a function that calls itself with one less each time would never end.

## What to look for when doing the same elsewhere

- Facts about the past that two parts of the stack share. "What this `CALL` returned when it last ran" is true for the
  part that waits only until the same `CALL` runs again.
- Entries that fall off a stack of limited size. The part of the caller moves into their place, and a return address of
  the caller looks like the one that was lost.
- Callers that come after the results are known, and entries that change after that.
