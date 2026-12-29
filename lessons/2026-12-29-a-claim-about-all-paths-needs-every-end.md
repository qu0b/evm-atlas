# 2026-12-29: A claim about all paths needs the end of every path

- Tried: find out why `transactions(uint256)` of an old multisig wallet, which returns `(address,uint256,bytes,bool)`, was
  declared with five numbers (standing `re-emit` role; found by the `auditor` role, which asked the chain what functions
  really return and compared it with the types).
- Scope: `crates/evm-re/src/emit/returns.rs`; solc 0.4.6 to 0.8.28; 728 contracts of the dev catalog, among them all 582
  with a function that returns a text or a list next to something else.
- Yield: a text from storage has paths of its own for no data, up to 31 bytes, and more. On the first one the result is as
  long as five values, one of them the constant `0x80`. That is the offset of the fifth word, the length, and nobody
  knows its value there. The rule for texts only knew lengths that are constants.
  - A number that leads to another word is a doubt now, unless the function always returns the same number of words, as
    values do. In the fixture, six wrong lists are gone, and three functions that really return 128 or 64 keep theirs.
  - "The same number on all paths" is a claim about all of them. The walk left out a path without a word if a jump went
    to an unknown place, if the budget was used up, or if 64 different results were known. Then the path for no data could
    be the only one, and the wrong list came back. Such a path counts as one with an unknown result now.
- Retry of: no
- Killed by: - . On dev, no right result is lost.
- Worth retrying: the type itself. No release of solc shows a type for a text or a list next to other values so far.
- Evidence: `a_number_that_leads_to_another_word_is_a_result_if_all_paths_have_the_same_size`,
  `a_text_from_storage_next_to_values_is_no_number`.
