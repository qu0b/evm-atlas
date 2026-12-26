# 2026-12-25: the data of real calls refutes types that no ABI contradicts

- Tried: judge inferred parameter and return types without an ABI, by decoding the calldata and the return
  data of traced mainnet calls with them. Every value must be in range, every offset must lead into the data,
  and every byte must belong to a value.
- Scope: 17,053 distinct calls to 10,868 functions of 6,969 contracts, 3,634 of the dev split and 3,335 of the
  blind one, whether or not anyone verified them. Engine: `main` with the open engine pull requests and
  `work/re-flow-parameter-types` at 90dbed1.
- Yield: return types hold: 6,176 of 6,178 lists fit. Of 8,295 parameter lists 76 do not decode. Most
  of these have one cause: a mask or shift on part of a word is taken for its type, so that exponentiation by
  squaring becomes `power(bool)`. A trial fix leaves 26 of the 76 (dev 45 to 15, blind 31 to 11). Verified
  ABIs hardly show this: on 843 dev contracts the same fix makes 9,764 lists right instead of 9,761.
- Yield of the control: with the parameter types of known signatures, 6 of 4,531 functions do not decode and 132
  leave bytes unread. Dropping the last parameter is noticed in 4,531 of 4,531 functions, `uint256` for
  `bytes` in 719 of 720, `bool` for `address` in 3,367 of 3,388. An integer type that is too narrow goes
  unnoticed in 90%, because most numbers are small.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each new kind of type. First measure how often true types fail and wrong ones pass. A
  check without that control cannot tell a perfect engine from a blind test.
- Not worth doing: choosing better among several known signatures of one selector. The first one is wrong for 5
  of 13,741 functions of verified dev contracts; 980 have no known signature at all.
- Evidence: #342; `corpus/idioms/abi/part-of-a-packed-parameter.toml`; `py/tests/test_call_truth.py`
