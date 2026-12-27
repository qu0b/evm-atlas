# 2026-12-25: Dismissing extra events because "the ABI just omits them"

- Tried: explaining the events that `evm-re` reports beyond the ABI by libraries and embedded creation
  code, and advising against work on them. The largest cases fit, and the rest were not checked.
- Scope: 85 extra event topics on 607 dev contracts, 32 on 488 blind ones.
- Yield: generated contracts, whose ground truth is complete, showed event precision of only .90. The
  extra topics were string literals, addresses, and topics of embedded code. A fallback in `evm-re`
  reports any `PUSH32` within 24 instructions before a `LOG`. Without it, 62 of the 85 dev extras and
  all 32 blind ones disappear, at a cost of 17 and 15 real topics. On dev, 18 of the 85 are text or an
  address and could have been recognized by reading them.
- Retry of: no
- Killed by: an ABI cannot show that an extra item is wrong, so low precision looked like a limit of
  the labels.
- Worth retrying: no. Before calling a class of errors a label limit, reproduce it where the labels are
  complete, such as with `generate-catalog`.
- Evidence: `py/evm_atlas/generated.py`; event scores of `eval` with and without the fallback
