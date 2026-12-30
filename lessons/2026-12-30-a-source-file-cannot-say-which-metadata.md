# 2026-12-30: a source file cannot say which metadata the contract has, so its code was no proof

- Tried: finish a source from bytecode for a proxy that 43 of 29,583 random mainnet codes are, as an author would, with
  `new-submission --find-settings` and one `.sol` file. The settings took 8 seconds, and some drafts later
  167 of 167 instructions were the same. The result was T3, no proof.
- Scope: `crates/evm-store/src/verify/solc.rs` (`with_metadata_like`), used by `new-submission` and by the search.
- Cause: the contract was compiled with `appendCBOR: false`. solc then writes no metadata and no `INVALID` in front of
  it. Only a compiler input can say that, and a `.sol` file has no settings. The same is true for `bytecodeHash: none`,
  where only the release is behind the code. In 40,702 random mainnet codes, 393 since 0.8.18 are clearly from solc and
  have no metadata, and 2,059 have only the release: 6 % that no `.sol` file could prove.
- Yield: nobody has to say it, because the code shows it. The command now sets `metadata` like the contract has it.
  14 of 14 random contracts of the dev catalog of both kinds, flattened into one file, were T3 before and are T0 or T1
  now, the same as with their own settings as a compiler input. A search ends earlier, too, because a proof ends it.
- Checked on all 6,430 contracts of the dev catalog from solc and Solar: the kind that the code shows is that of their
  settings, but for two partial matches. Their code has only the release, and the settings on record say otherwise.
- Trap: the harness had 291 such contracts all the time, and gave them as compiler inputs, which carry the setting. Real
  data in the wrong form tests nothing. Every way into a command needs the real data once.
- Trap: the comparison said that the metadata is another one and named the setting. That was right, and of no use to
  whoever has a `.sol` file. An advice that its reader cannot follow is a missing feature.
- What stays open: a contract that solc before 0.4.7 made has no metadata either, and needs one of these releases.
- Retry of: 2026-12-29-settings-can-be-tried-with-a-draft.md
- Killed by: -
- Worth retrying: no.
- Evidence: branch `work/store-cli-find-settings`, `crates/evm-store/src/verify/settings_tests.rs`.
