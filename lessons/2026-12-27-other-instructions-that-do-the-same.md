# 2026-12-27: other instructions that do the same

- Tried: a check of the engine that needs neither a compiler, nor an ABI, nor a node. Replace a few instructions by others that do the same and take as many bytes, so nothing moves, and compare the reports. A rule that knows the order in which one compiler writes its instructions shows up as a difference (re-core stream)
- Scope: 249 dev contracts, with the engine of `main` and with a local merge of all open PRs (#329 to #353). To show that the new code does the same, 60 contracts were run before and after in go-ethereum's `evm`: 672 calls, no difference, and 19 differences if one byte of a selector is changed as well
- Yield: seven forms that a compiler could have written, for example `EQ, ISZERO, JUMPI` as `SUB, JUMPI`. On the merge, 0 of 243 reports and skeletons change. On `main` 4 of 244 do, and in these the tool had also changed the metadata
- Blocks are another matter. With a `JUMPDEST` behind each zero, which nothing jumps to, 173 of 176 reports change on `main` and 6 on the merge. Four of the six lose a storage slot or the write to it. In the two of these that were read, both of Vyper, a block now ends between the row of `MSTORE`s and the hash of them. The compiler writes both in one block
- The hash in the metadata, also of embedded contracts, replaced by other bytes: in 857 of 860 dev contracts no finding changes on the merge. The other three jump to an address that #348 does not know, so their metadata counts as code that may run
- Retry of: no
- Killed by: my first version put a `JUMPDEST` in the place of each instruction that it left out. That splits blocks, and it seemed that `SUB` leads to a slot that does not exist. A wider `PUSH` takes the place now
- Worth retrying: yes, after each rule that matches a row of instructions, and with more forms. A form has to occur in the contracts: four of the first seven did not occur in `corpus/golden`
- Evidence: `crates/evm-re/tests/equal_code.rs`, for the six forms that occur in its contracts
