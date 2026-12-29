# 2026-12-28: Whoever changes what a failure is has to look at everything that counts failures

- Tried: let `evm-atlas fetch --follow-proxy` report every address of its list that needs an implementation which could not
  be fetched. Before, the second proxy with such an implementation counted as complete, because the implementation was
  marked as visited before it was fetched (found in review).
- Scope: `crates/evm-atlas-cli/src/cmd/fetch.rs`.
- Yield: the repair passed all tests and had three faults, the first two found by reading it with lists of clones in mind.
  1. After five failures in a row, `fetch` takes the node for gone and stops. Now each clone of one broken implementation
     was a failure, so five of them next to each other ended the run, although the node had answered for every clone. In a
     list of 8 clones and 3 other contracts, 5 clones and none of the others were tried. The count starts again now with
     every address of the list that was fetched, because that is the evidence that the count is about.
  2. The repair went one level deep. For two clones of a proxy whose implementation fails, the proxy in between was
     fetched, so it counted as visited, and the second clone as complete.
  3. A chain that was cut off after four steps marked its addresses as visited, too, although nobody had looked behind the
     last one. `main` has that as well. Two readers had missed it. A model of the loop on random graphs of proxies found it
     in 286 of 200,000.
  A loop that marks nothing before the chain has come to its end replaced the recursion. It has neither of the last two
  faults, and no mark has to be taken back.
- Retry of: no
- Killed by: -
- Worth retrying: when a repair changes what counts as a failure, search for every counter, limit, and summary that uses it,
  and write down what each of them wants to know. Then try the repair with the input that repeats: many clones of one
  contract, and a chain that is one step longer than the one in the report. For code that marks what it has seen, write down
  the promise as a function of the graph and compare both on random small graphs: 40 lines of Python, five seconds.
- Evidence: `clones_of_an_implementation_that_fails_do_not_end_the_list`,
  `an_implementation_that_failed_counts_through_a_proxy_in_between`, and
  `a_proxy_within_a_long_chain_is_followed_on_its_own` in `crates/evm-atlas-cli/tests/cli_fetch.rs`.
