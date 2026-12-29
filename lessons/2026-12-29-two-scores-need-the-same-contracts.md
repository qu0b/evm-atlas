# 2026-12-29: two scores need the same contracts

- Tried: scoring `main` and the merge of all open branches on whole catalogs, one after the other, with a script that listed each family of compilers in which a rate fell.
- Scope: `eval` on dev and holdout, 5,362 to 5,819 contracts each.
- Yield: a wrong table. New contracts had been added to both catalogs between the two runs, 209 and 208 of them, and the script did not look at the number of contracts. It named seven families "in which a rate falls", for no reason.
- Retry of: no. Earlier forms of the same mistake: a path that fell back to the engine of the checkout, so that both scores came from one engine; rates with four digits that hid one wrong mapping; a script for dev that printed single contracts when it ran on the holdout.
- Killed by: every comparison was a script of its own, and each one had to learn these rules again.
- Worth retrying: no, use `evm-atlas-py compare`. It freezes the catalogs first, refuses two copies of one engine, counts facts by contract, and tests if a gain on dev is missing in the holdout.
- Learned on the way: `eval` names a missed variable only if a literal in the code shows its slot. Two other variables, one lost and one found, changed no count and no name. They are named as `unattainable` now.
- Evidence: `py/tests/test_compare.py`
