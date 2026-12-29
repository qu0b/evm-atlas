# 2026-12-29: a loop that ends at "equal" says nothing about "below"

- Tried: finding out why 110 of 587 dev contracts of Vyper still admit writes to unknown slots. 61 of them have such a write in
  a loop that copies a text to storage word by word.
- Scope: `cfa/`, for loops over slots that a compiler numbered
- Yield: 110 -> 60 contracts, 587 -> 364 such writes on dev, 636 -> 420 on blind. No variable of a layout is lost.
  - Vyper ends a loop with `i != n`. That bounds `i` only if `i < n` held a turn before, so this is a fact of its own between
    two blocks: one word on the stack or in memory is below another one. It begins with `0 < n`, which the code has tested.
  - That alone won one contract. The first rounds are followed one by one, so slots 1 and 2 of a text looked like variables of
    their own that the loop reaches. A write that reaches others within a tight range marks them as written now, and only one
    without such a range counts as a write to any slot.
  - The rest came from a join: exact first rounds and the range of all rounds became "one of some constants" again.
- The unknown writes hid a false claim: with Vyper 0.3.3 and 0.3.7, the variable behind a text of two words was reported as
  written. The loop never gets there, and the exploration followed a turn that cannot happen.
- Checked: 30,000 random loops next to a concrete machine, with ends that move, that are stepped over, or that lie in front of
  the start. Of the slots that are called written now, 204 are in a contract with a known layout, and all 204 lie in the
  variable or the struct that is written.
- **A bound is only as good as the number it comes from.** `n <= list.length` is assumed to make `n` small, as long as nobody can
  store a large length. The first version took the end of a loop without that condition, and two transactions could change a
  variable that the report called `read`. The auditor found it by asking for each number what it trusts.
- **A fact that moves to another field has to be read there by everybody.** A contract is explored several times: with honest
  lengths, without them, and from every block with any stack. The last two handed over their unknown writes and nothing else,
  so what an index reaches there was noted and thrown away. Two programs on a node showed it, both found by the auditor.
- Five older tests counted a write that may reach another variable. They name that variable as written now, which says more, and
  each of these programs has a twin whose index has nine bytes and still counts.
- Retry of: 2026-12-29-a-turn-costs-gas.md
- Killed by: -
- Worth retrying: an index that is checked against 10^29, in Curve's gauges. Its slots are up to 2^98 apart.
- **Print the value at the write before you change a second rule.** Each of the three causes showed in one line.
- Evidence: `crates/evm-re/tests/ends_of_loops.rs`, `a_loop_only_stays_below_its_end_if_it_does_on_every_turn`
