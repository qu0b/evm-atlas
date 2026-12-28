# 2026-12-25: Taking "no report changed" on known contracts as proof that a filter is safe

- Tried: accepting a rule that separates code from appended data because it removed nothing that runs from
  any contract in the catalogs (PR #348, audited here on dev, the holdout, active and generated sets).
- Scope: 537 contracts drawn afterwards, 282 for dev and 255 for the blind holdout.
- Yield: one Vyper contract lost 8 of 10 functions. Dead code happened to be at address 0xe0, and the rule
  took the shift amount in `PUSH1 0xe0 SHR` for a reference to it. A trial fix changes 4 of 8,046 reports
  and removes no function, event, or error from any of them.
- Retry of: no
- Killed by: faults that need a coincidence of numbers are too rare for a fixed set of contracts. A few
  thousand without one say little about the next few hundred.
- Worth retrying: no. For such a rule, list the numbers that can coincide and move code to each of them in
  a synthetic contract. Keep scoring fresh draws after an engine change has passed.
- Evidence: `corpus/idioms/codegen/dead-code-at-a-common-number.toml`
