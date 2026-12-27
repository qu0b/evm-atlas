# 2026-12-27: The average had no old compilers in it

- Tried: ground truth for the storage of contracts whose compiler prints no `storageLayout`, which are those of solc before 0.5.13.
- Scope: 941 dev contracts, of which 842 got a layout, and 736 of the 1,103 blind ones (708 got one), scored as totals only.
- Yield: `refine-layouts` makes these layouts from the syntax trees. The slots that the merge of the open PRs finds are as good as for newer
  contracts: 1,752 of 1,752 mappings and 4,515 of 4,515 other variables whose slot is in the code and that something uses (blind: 1,347 of 1,347
  and 3,801 of 3,802). Of the values it reports, 4,554 of 4,565 are right, and 4,485 of 4,753 for `main`.
- **The declared types are not.** Of the mappings of solc 0.1 to 0.3, 47 of 109 had the right encoding on dev and 39 of 101 on blind, next to 99 %
  from 0.4 on. The score of types had shown .99 for weeks, because a contract without a layout is not in it, and nobody had asked how
  many those are. **Print next to each score how many contracts it leaves out, and which.** `eval` and
  `compile-rate` do now (`without_layout`).
- The first cause that came to mind was wrong. Old releases do not clean arguments, so every key that is an argument should be taken for a number.
  Six small programs with such keys were all right. Only a list of the contracts showed that the mappings were `public`: the getter, which the
  compiler writes itself, is the one place that does not clean the key (`corpus/idioms/storage/getter-that-does-not-clean-its-key.toml`).
- Two independent checks: solc's own layouts of 236 contracts, where all 2,449 variables are the same, and what 123 contracts did when their
  functions were called. Of 662 slots, 621 are in the layouts with the same kind, 6 are mappings with an empty text as the key, and 35 are
  elements of a mapping with a fixed address as the key: solc 0.3.1 left only the hash in the code, and the source has the addresses. The first comparison with solc differed in 33 contracts, because `address payable` was written as `address`.
- What looked like faults of the engine and was none:
  - `uint256[][15] orders;` as a local variable is a pointer to slot 0 before 0.5, and the code really writes there.
  - A made-up call passes the contract itself as the token. Then it calls itself, and its fallback accepts `balanceOf(address)`.
  - An empty text as a key hashes the slot alone, like an array.
- The trees of 0.4.12 call modifiers public, so a variable that only an unused modifier reads looked used. The last miss that was left showed it: **read
  the last one, too.** `superFunction` in the trees of 0.4.12 to 0.4.15 is always empty, and a public variable can replace a function of a base before 0.5. So overrides are
  computed from names and parameters.
- Retry of: 2026-12-26-solc-can-print-what-its-layout-omits
- Killed by: -
- Worth retrying: yes, for Vyper before 0.4.1, whose layouts Sourcify does not have. From 0.2.16 on, the compiler can print them.
- Evidence: `py/tests/test_older_layouts.py`
