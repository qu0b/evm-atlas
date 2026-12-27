# 2026-12-27: Nobody had read the table that progress is measured against

- Tried: following the pipeline from its first step with real data (store-cli). The design measures progress against an index of all contracts and takes that index from Xatu. No command read Xatu. `dataset export-indexed --ref-kind xatu` only writes this word next to rows of the local catalog, and that catalog was drawn from Sourcify.
- Scope: `canonical_execution_contracts`, public parquet files of 1,000 blocks each. Seven whole files from 2017 to 2025 for the columns, three of them compared with an archive node row by row, and 1,012 files for the numbers (100 evenly spread, the others at random).
- Yield: `scripts/dev/index_xatu.py FIRST LAST OUT` writes a segment for a range of blocks, without a node: 48,713 contracts of 5,000 blocks in 4 s. `verify-segment` and `promote` take it as it is. Two runs write the same rows, so anybody can check such a segment by making it again and comparing `content_sha256`.
- The table is not what its columns say:
  - `code_hash` is the hash of the INIT code, and `init_code_hash` the one of the deployed code, in 62,134 of 62,134 rows. An index made by the names matches no contract of any catalog, and nothing would say so. The tool that reads the contracts from the node, cryo, assigns the two the wrong way round (`contracts.rs` in its `datasets`, still so on 2026-12-27), so other files made with it have the same fault. The script hashes the code itself.
  - Up to 3 % of the rows have no code, because the creation failed or left an account without code. They have a `code_hash` all the same.
  - The rows with code are right: of 3,527, the node has the same code at the end of the block for all but 2, which existed only within their transaction. 4 were destroyed later.
- What it shows about mainnet, with 95 % intervals. Sourcify's daily export has the hash of every code it knows:
  - About 98 million contracts were created with code (87 to 110).
  - 48 % (42 to 54) are exact EIP-1167 clones, and 24 % (19 to 29) are stubs of gas tokens, which only destroy themselves. 28 % (26 to 32) are anything else.
  - Of the clones and gas tokens, hardly any has a source on Sourcify. Of the others, 72 % (69 to 76) have one, and 38 % of their different codes in the sample.
  - So a contract that is no stub usually has a source, but for the whole chain progress would report 21 % (18 to 23), because it counts the stubs as open work. No source compiles to a clone or to the stub of a gas token.
- Found on the way: `gaps` in `progress.json` cannot show what is missing. A block without a new contract looks like one that nobody indexed. 5,000 complete blocks are reported with 1,191 gaps, and a complete index of the chain would have about 5 million. A segment has to say which blocks it covers, which is decision 4 for the owner in PR #347.
- Killed by: catalogs. All of them start with contracts that somebody verified, so they show neither the stubs nor how much is missing. And by small samples: contracts of one file are alike, so 100 files with 257,000 contracts gave 20.5 to 36.5 % where 1,012 give 18 to 23 %.
- Rule: run a pipeline once from its first input, with the real data, before hardening its later steps. Compare a hash column with the data next to it before using it as a key.
- Worth retrying: the numbers, after a large release of Sourcify. Reading its 44.6 million hashes takes 35 seconds, a file of Xatu one or two.
- Evidence: `scripts/dev/test_index_xatu.py`, which writes a parquet file with the two columns the wrong way round.
