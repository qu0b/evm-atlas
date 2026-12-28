# An index that is a constant on some paths

**Tried:** `i = n < 10 ? 11 : (n - 10) / 96; .. a[i]` loses the fixed array `a` once so many paths follow that
they are explored as one. The joined number is marked as the possible variable of a loop over slots, and such a
number is no evidence for an array. The rule that was tried: a check whose other side only reverts is passed by
nothing but an index, so the number behind it counts from zero, and a range that contains a constant stays what
it was when the two are joined.

**Result:** 30 of 40 builds of two test contracts (solc 0.8.13 to 0.9.0) find all their arrays with it. On the contracts
of mainnet it found nothing new in dev or blind, and two correct reads in dev were lost. Dropped.

**Why it loses:** a number that is known better covers more states, and a covered state is not explored on its
own. One of the lost reads was a mapping whose address was known only in such a state. The report depends on which
states happen to be explored precisely, so a change that adds knowledge can still remove findings.

**What it does not reach:** with via-IR, the optimizer removes the check behind `if (i < 8)`, and no side of
that comparison reverts. The contract that showed the problem is built like this. It takes the fact that the
constant is out of bounds, which has to survive a join without ranges.

**It would also claim too much:** a search over slots that starts at a constant and reverts at its end looks the
same as a checked index.

**Worth retrying:** only if the address of a hash survives joins, so that nothing depends on the precise states.
