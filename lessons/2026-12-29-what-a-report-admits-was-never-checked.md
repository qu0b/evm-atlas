# 2026-12-29: No score read what a report admits not to know

- Tried: comparing every log, store, and kind of call of real transactions with the report of the code that ran, also
  those that no constant of the code explains.
- Scope: `activity-eval` (`py/evm_atlas/activity_truth.py`, `slot_trace.py`); 180 random mainnet blocks, 10,818 codes.
- Yield: one false claim. On those blocks there was none: of 9,527 logs 87 are only admitted, and of 29,855 stores 683.
  The rest is listed, except for 358 stores that no report can settle (see below). On 102 more blocks (5,064 codes), one
  token logs `Transfer` with three topics, like an ERC-20, and with four, like an ERC-721. Its report has only the
  second form, because it keeps one number of topics for each event.
- Retry of: no
- Killed by: nothing
- Worth retrying: yes, for each new field that says that something is missing.

A report counts the logs and the stores that it could not follow (`unlisted_logs`, `unresolved_storage_writes`).
Together with the lists, a zero there is a claim about the whole contract: nothing else happens. The scores looked
only at what a constant of the code explains and dropped the rest without a word, which is just the part that a report
could hide. So two verdicts are not enough: something is listed, admitted, or denied.

Rules:

- When a pass gets a field for what it does not know, let a score count at once what is neither listed nor admitted. A
  gap with a note is a gap, and without one it is a false claim.
- Test the judge with reports that are wrong on purpose. With an event, a slot, a function, or a target taken out of
  real reports, it noticed 4,328 of 4,328. Without the note about unknown writes it noticed only 20 of 105, and that
  is right: in the others, everything that the code was seen storing is listed.
- A search that ends at a limit cannot count what it did not get to, so its counters are too low as well. Only a note
  about the limit can say so (`exploration_cap` in `crates/evm-re/PASSES.md`), and the judge reads it as an admission.
- Prove the cause before writing it down. The token's report also said that its exploration had ended at a limit, which
  explained the missing log well and was wrong. The same code with a jump to `transfer` in front has little to explore,
  and its report lacked the log all the same.
- What "listed" means needs an attack of its own. The first version took the key of a mapping for a listed variable,
  and a missing member of a struct for a part of its first one. Both would have hidden a false claim, and no real
  contract showed it. An independent review did.
- Read what is denied before blaming the engine. All three denied stores of real code were faults of the judge: the hash
  of an outer list that the compiler had evaluated, mappings at `9 << 128`, a slot that no constant shows, and a mapping
  whose constant key is nowhere pushed. With few runs, solc moves a long constant that is used often behind the code and
  copies it from there. Seven of eight builds of one small contract (solc 0.5.17 to 0.8.35, both pipelines) were judged
  wrongly because of that. The engine had all of them right.
- Attack the repair as well. The first one looked for moved keys only. A second contract, with a struct at a constant
  position, has the slot of its mapping moved too in two of seven builds, and they were still judged wrongly.
- Some cases cannot be settled. No report says how long a fixed-size array is, so a store to slot 17 behind a listed
  variable at slot 9 may be an element of it. "Unclear" is a verdict of its own then. That the code has the slot as a
  constant proves nothing, because small numbers are constants of nearly any code.
