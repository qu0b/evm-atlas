# 2026-12-26: a license has more than one place

- Tried: refuse a submission if one of its files states another license than the submission does,
  because accepted sources are published (`store-cli`, #347). The check knew only
  `SPDX-License-Identifier:` lines.
- Scope: 1,321 verified contracts from the dev set (1,200 Solidity, 121 Vyper), each submitted as MIT.
- Yield: 42 of 121 Vyper contracts and 7 of 1,200 Solidity contracts passed although they say AGPL,
  GPL, or "all rights reserved". Vyper contracts state it as `@license` (88 of 121), and old Solidity
  files in a notice of several lines. No Solidity contract used `@license`. Of 45 Vyper contracts that
  were also recompiled, 13 of these had reached T0 or T1, so `promote` would have published them.
- The opposite mistake: after an SPDX mark only exact identifiers counted, but 8 of 1,593 contracts
  write `Apache License, Version 2.0`, `Apache 2.0`, or `MIT License` there and were refused. solc
  checks no identifiers. Both marks have one rule now.
- Retry of: no
- Killed by: -
- Worth retrying: "all rights reserved" without a license name is still not noticed in Solidity (3 of
  1,200). The BSD licenses contain the same words, so the words alone do not decide it.
- Evidence: `contradicting_license` in `crates/evm-store/src/verify.rs` and its tests. When a check
  reads a convention, count it per language first: the rule had only been measured on Solidity.
