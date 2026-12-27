# Count the values of a JSON text before a parser makes them

- **Problem:** a bundle can have 16 MiB, and that was taken for its size in memory. But `{"":0}` takes 7
  bytes in a list and more than 600 as a `serde_json::Value`, because every object gets a map of its
  own. 4 MB of such objects in `compiler_settings` took `dataset promote` 1.2 GB, for each of its threads.
  The bundle is copied when its digest is computed, and all of that happens before the first check.
  Fields that are never used, such as `outputSelection`, cost the same.
- **The same in a text:** for Vyper before 0.4 the verifier parses the ABI files among the sources. In the
  bundle such a file is one text, so counting the values of the bundle does not see it. 2.7 MB of
  bundle took 408 MB.
- **Fix:** one pass over the bytes counts `{`, `[`, `,` and `:` outside of texts, before anything is parsed.
  Every value but the first follows one of them. A bundle can have 131,072, and its ABI files share a
  second budget of that size, so it does not help to split them. The largest of 2,466 real compiler inputs
  needs 802, and the largest of 4,006 real ABIs 6,716.
- **Not needed for the output of solc:** 100,000 references to a library take 108 MB, and solc's own limit
  on CPU time comes first.
- **Rule:** a limit in bytes only limits memory if the parsed form is about as large as the text. Generic
  trees are not. Measure the smallest thing that gets an allocation of its own.
