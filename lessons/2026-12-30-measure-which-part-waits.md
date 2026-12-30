# 2026-12-30: two guesses about a slow command were wrong, the third was a measurement

- Tried: make `compare` faster, which takes over half an hour for both whole catalogs on a busy host. The first idea was a cache for the reports of `main`, because everybody compares with the same build. The second was a catalog in memory, because the engine stores each report in a transaction of its own.
- Scope: a run over 14,305 contracts that was just going on, and 439 dev contracts for the experiments.
- Yield: nothing for either idea. The four runs of the engines had cost 511 s of CPU time together, on as many cores as they get. In memory, one took 20.6 s instead of 19.6 s.
- Killed by: the state of the running process. No engine was left, and two Python threads had used 76 s of CPU time in 15 minutes, because only one of them can run at a time.
- Worth retrying: no. Scoring uses processes now, each with a range of codehashes: 8.7 instead of 19.3 s for the 439 contracts.
- Learned on the way: a step that is cheap for one contract is the slowest one if it is the only one that uses a single core. A commit of the day before had put threads around it and called the engine the part that keeps one core busy; nobody had looked. Also, a position in a sorted list is no name for a part of a catalog: contracts that others add move it, and a worker that counts in other steps than its caller scores contracts twice. The first version did.
- Evidence: `py/tests/test_compare.py::test_processes_score_a_large_catalog_like_a_single_one`
