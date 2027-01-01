# 2026-12-29: a call of one to three bytes is not a call with zeros

- Tried: finding out if a contract accepts calls that match no function. `decide_candidates` followed calls with one, two,
  and three bytes, all of them zero (found and repaired by the `auditor` role).
- Scope: `crates/evm-re/src/selector/dispatcher.rs`; three fallbacks with commands of one or two bytes, in 15 builds of
  solc 0.4.26 to 0.8.36; seven such conditions written by hand; the reports of all dev contracts
- Yield: `require(msg.data.length == 1); if (msg.data[0] == 0x01) ..` refuses a zero, so the report denied all other calls,
  and the skeleton had no `fallback`. That was so in 14 of the 15 builds. go-ethereum ran a call of one or two bytes on
  each, and it wrote. No report of a dev contract changes with the repair.
- Now nothing is known about these bytes, except that those behind them read as zeros. Two things keep this precise.
  Short calls come last, when it is known which functions there are: without a question for the size, `00 01` calls the
  function `00010000`. And they are tried for one number of each range that the comparisons leave, as calls with other
  selectors are.
- Retry of: no
- Killed by: the random dispatchers sent zeros, too, and the execution oracle does not check this claim. **A test input
  that stands for many has to be asked what it is not.**
- Worth retrying: no
- Evidence: `crates/evm-re/tests/short_calls.rs`
