# 2026-12-29: The offset of the only text is the size of all results

- Tried: give functions a type that return one text or list next to other values, such as `(bool,bytes)`, or a struct
  with a text (standing `re-emit` role). None of them had one before, in any release of solc, and a struct with a text was
  declared as a plain `string`, which is wrong.
- Scope: `crates/evm-re/src/emit/returns.rs`; solc 0.4.6 to 0.8.28 in both pipelines; 728 contracts of the dev catalog,
  among them all 582 that have such a function.
- Yield: the encoding says it. The data follow right behind the values, so the offset of the first text or list is the
  size of all values, a constant, and it leads to the word behind the last of them.
  - Only one word may be such an offset. If two could be, for example in `(64, text)`, nothing is claimed. With a second
    text or list, nobody can tell whose data are whose.
  - If all paths return as many words, the number is a number.
  - What lies behind the offset may be a struct again. It is one if a word there leads on in the same way.
  - A length and an offset look alike in two cases. A struct whose only list is empty, `(address[],uint256,uint256)`, has
    the form of a text with 96 bytes. And a list with 64 elements has that of a struct that begins with a list. Other
    paths decide: a text with a constant length has a constant size, and such a list is too long to have a known one.
  - ABI coder v1 clears the end of a text by a store up to 31 bytes in front of its data, for all that the walk knows, and
    that takes the length away. The offset may then lead to a word that nobody knows.
- Retry of: no
- Killed by: - .
- Worth retrying: several texts, `(string,string)`. Their data would have to be followed one after the other.
- My mistake: when a rule replaced what a path had shown by "not clear", a contradiction between two paths was gone, and
  the wrong one of them won. A path that is reinterpreted has to keep denying what it denied before.
- Evidence: `only_one_text_or_list_among_the_results_is_declared` and its `among.sol`,
  `a_text_from_storage_next_to_values_is_no_number`, `a_struct_with_a_text_is_declared_as_a_struct`.
- **A second offset can be a constant.** The offset of another text or list was only known by how it is computed. If the
  first one has a constant length, solc computes the second offset while compiling, and `(bytes, address, uint256[])`
  became `(?[], address, uint256)` in five of eight builds. Where the first one ends is known then, so a constant that
  names just that place is no number, unless the result ends there. A `uint256` of the same value keeps its type.
