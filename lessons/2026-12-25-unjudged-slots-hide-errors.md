# 2026-12-25: storage that no score judges

- Tried: scoring recovered storage at hashed slots (ERC-7201, diamond storage), which layouts of real
  contracts omit and `eval` therefore counts as `unlisted_slots` without judging it.
- Scope: generated Solidity with namespaced structs, 19 solc versions from 0.4.24 to 0.8.39, and slots
  accessed in traced blocks.
- Yield: two engine errors that no earlier catalog showed. The base of a namespace is lost when solc
  keeps it as the last word of the code, and a base that holds a mapping is reported as a value too.
  The first also explains 8 of the 44 value variables still missed on the active dev set.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for every other output that a report counts but does not judge. The access kind of
  a variable was one: it turned out right for all but 4 of 2897 variables seen written on dev.
- Evidence: `corpus/idioms/storage/namespaced-base-in-data-section.toml`; `eval` on `generate-catalog`.
