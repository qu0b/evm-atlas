# 2026-12-26: The sources know the slots that no layout lists

- Tried: judge the precision of storage by solc's layout alone. Slots that assembly picks are not in it, so a large
  one was not judged at all and a small one counted as wrong.
- Scope: draw 17 (254 dev and 236 blind contracts), then 3,755 dev contracts; `main` and the merge of all open PRs.
- What showed it: on the new draw, the merge had a precision of .9339 for mappings and `main` had .9788. All 30 "wrong"
  mappings are in two contracts that place their storage at `1000000 + n` in assembly. The better engine finds
  more of them, so it looked worse. In the 3,501 older dev contracts, 6 have such slots, and all of them are real.
- Now: `source-eval` looks these slots up in the sources. Merge 1.0 on dev and .9994 on blind, `main` .9277 and .9172.
- Five of the reasons were not on my list. Each looked like an engine fault until I found the preimage:
  - `config["owner"]` and `roles[ROLE]`: solc hashes an element with a constant key in advance.
  - The key can be a selector or the first four bytes of a hash.
  - The mapping itself is never reported if it only has such keys, so it has to be looked for in the struct.
  - `not(0x8b78c6d8)` is a slot as well, because it takes less code than a hash.
  - Variables behind `Bid[999999999999999999999]` have large numbers that are no hashes.
- A score like this needs its own test. Generated contracts list every slot, so I hid the ones that solc omits: 559 of
  559 were found again. Of the 502 slots that `main` gets wrong there, 452 are refused. The other 50 are close to a real
  hash, so the score does not see a wrong member of a struct.
- **If a new draw makes the better engine look worse, suspect the truth first, and look for the item in the sources.**
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_source_truth.py`
