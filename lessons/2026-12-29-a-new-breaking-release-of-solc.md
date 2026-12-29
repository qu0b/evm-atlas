# 2026-12-29: solc 0.9.0 and Vyper 0.5 beta 3, before many real contracts exist

- Tried: whole random contracts from the two newest compilers. 18 of solc 0.9.0 (both pipelines) and eight of Vyper 0.5.0b3,
  with solc 0.8.39 and Vyper 0.4.3 from the same seeds next to them, scored by `eval` and `type-eval`.
- Scope: `main` with the 24 open branches of 2026-12-29. Dev has 7 real contracts of 0.9.0, the blind catalog 3.
- Yield: **0.9.0 brings no new fault.** It mostly removes things (ABI coder v1, virtual modifiers). All 352 functions, 54 events,
  50 errors, and 165 variables are right, and one label is looser than it could be. Of 345 lists of parameters none is
  wrong. Of 125 lists of results five are, all from via-IR and of the kind that is known from 0.8: a narrow value that the
  source converts to a wider type, such as `uint256(uint160(owner))`.
- **Vyper 0.5.0b3 brings one.** All 608 functions and 27 events are right, no variable is invented, two of 241 are missed. But
  22 `pure` functions of two contracts are called `view`. Both are built with Venom for `paris`, which has no `MCOPY`, so
  they copy memory with the identity precompile. **Venom pushes `GAS` and orders the arguments afterwards: `GAS SWAP4
  SWAP5 SWAP4 STATICCALL`.** The rule for labels wants the call right behind `GAS` and takes this one for `gasleft()`.
  - Of 946 via-IR contracts of dev 54 have the form, too, with up to nine instructions in between. A rule that follows the
    value to the call repairs all 22 and changes none of the 1,459 functions of these 54: their calls go to other contracts,
    so `view` is right for another reason.
- The gate had no contract of the last four releases of 0.8 or of 0.9.0, although the generator could have made one on the day
  of the release. Three are in `corpus/generated/` now, chosen by their seed. All but one of their errors are of a kind that
  another contract there has, so what they guard is mostly what works.
- What did not work: one catalog of 60 contracts in one process. It had not ended after two minutes, and it writes nothing
  before its end. Four catalogs of six next to each other took one and a half.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each breaking release, and for Vyper 0.5.0 when it is out.
- Evidence: `corpus/generated/contracts/4[789]-solc-0.9.0-*.json`; `generate-catalog --solc .. --seed 901` to `903` with
  `--count 6`, `--vyper .. --seed 911` and `912` with `--count 4`
