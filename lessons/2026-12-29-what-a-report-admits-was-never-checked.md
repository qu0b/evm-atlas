# 2026-12-29: No score read what a report admits not to know

- Tried: comparing every log, store, and kind of call of real transactions with the report of the code that ran, also
  those that no constant of the code explains.
- Scope: `activity-eval` (`py/evm_atlas/activity_truth.py`, `slot_trace.py`); 180 random mainnet blocks, 10,818 codes.
- Yield: no false claim. Of 9,527 logs 87 are only admitted, and of 29,855 stores 683. The rest is listed, except for
  358 stores that no report can settle (see below).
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
- What "listed" means needs an attack of its own. The first version took the key of a mapping for a listed variable,
  and a missing member of a struct for a part of its first one. Both would have hidden a false claim, and no real
  contract showed it. An independent review did.
- Read what is denied before blaming the engine. Both denied stores of real code were faults of the judge: the hash of
  an outer list that the compiler had evaluated, and mappings at `9 << 128`, a slot that no constant shows. The engine
  had both right.
- Some cases cannot be settled. No report says how long a fixed-size array is, so a store to slot 17 behind a listed
  variable at slot 9 may be an element of it. "Unclear" is a verdict of its own then. That the code has the slot as a
  constant proves nothing, because small numbers are constants of nearly any code.
