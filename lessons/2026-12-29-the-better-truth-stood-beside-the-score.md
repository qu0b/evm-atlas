# 2026-12-29: the better truth stood beside the score, and nobody used it

- Tried: judge mutability in `eval` and `compare` by the ABI, with a note that most "wrong" labels are the ABI's fault and that `mutability-eval` knows better.
- Scope: both whole catalogs, every table of every engine PR since 2026-12-26.
- Yield: the tables said .93, and the engine was at .99. 9,956 dev labels and 10,094 blind ones counted as wrong. A real error among them could not be seen, and an engine that learned to see a constant would have looked worse.
- Retry of: [an ABI is not the truth about mutability](2026-12-26-an-abi-is-not-the-truth-about-mutability.md), which found the better truth and left it in a command of its own.
- Killed by: an estimate. "Hours of CPU for a whole catalog" stood in the notes for three days, and nobody had measured it. It is 0.2 s per contract, 20 minutes per catalog.
- Worth retrying: no, use `refine-labels`. It stores the labels in the catalog, once for all engines, and `eval` and `compare` read them.
- Learned on the way: the truth of a contract does not depend on the engine, so it belongs in the catalog and not in the command that scores. The same step helped storage layouts before. If a table needs a note that explains its errors away, repair the table.
- Evidence: `py/tests/test_compare.py::test_a_stricter_label_is_judged_by_the_compiler`
