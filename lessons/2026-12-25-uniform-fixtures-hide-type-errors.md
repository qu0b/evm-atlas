# 2026-12-25: fixtures that all return `uint256` cannot test recovered types

- Tried: judging inferred return types by exact ABI types, on verified contracts and on generated ones
  in which every function returned one `uint256`.
- Scope: a draft of return-type recovery on 607 verified dev contracts, the blind holdout, and three
  generated catalogs of 150 contracts whose functions return tuples, narrow types, enums, structs,
  arrays, and byte strings.
- Yield: two wrong conclusions, in opposite directions.
  - Exact types on dev gave precision 0.95. Most of the rest is not wrong: `bytes32`, `int256`, and
    `uint256` have the same encoding, and so have a static struct and its members. With those counted
    as equal, precision is 0.9975.
  - That number is too kind. On the varied catalogs it is 0.92 to 0.95, because the draft reads
    offsets of constant-size `bytes` as numbers, and array elements of the older ABI coder as
    `uint256`. Verified contracts rarely return either one next to other values.
- Retry of: no
- Killed by: a score cannot find an error that no fixture can show, and it blames the engine for what
  the bytecode does not contain.
- Worth retrying: no. Before scoring a new kind of output, vary it in the generated contracts, and
  compare up to what the encoding can show.
- The generator had errors of its own: two functions scored as wrongly `view` or `pure` only stored
  what was there already, and the optimizer had deleted the write. An unsafe label on a generated
  contract needs a look at the source before it is reported.
- Evidence: `py/evm_atlas/skeleton_abi.py`, `py/evm_atlas/generated.py`, `corpus/idioms/abi/`
