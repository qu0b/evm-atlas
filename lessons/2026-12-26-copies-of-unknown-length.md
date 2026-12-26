# 2026-12-26: Copies whose length only a run tells, and what functions wrote

- Tried: naming what an instruction reads from memory when a copy with an unknown length is part of it, or when
  another function wrote it, in the functions that `ir::ssa` lifts. The retry that `2026-12-26-what-is-read-from-memory.md` asked for.
- Scope: every function that the dispatcher analysis finds, in 1,667 dev and 1,700 blind contracts.
- Yield: 0 of 69,621 functions differ from their bytecode in 10 runs each. Bytes that are known, with internal
  functions kept apart:

  | what reads memory | dev, before | dev, now | blind, before | blind, now |
  |---|---|---|---|---|
  | hashes | 97.1% | 97.3% | 97.6% | 97.7% |
  | events | 80.7% | 86.9% | 83.6% | 88.9% |
  | results | 78.4% | 86.5% | 81.1% | 87.7% |
  | errors | 79.6% | 92.8% | 78.5% | 93.4% |
  | calls | 64.7% | 68.6% | 65.5% | 69.1% |
- Retry of: 2026-12-26-what-is-read-from-memory.md
- Killed by: -
- Count the reasons before building. Strings and arrays looked like the obvious next case. On 240 dev contracts,
  half of the unknown errors were `returndatacopy(p, 0, returndatasize())` and `revert(p, returndatasize())`, the
  error of another contract that is passed on. Proxies do the same with calldata. One copy that is read as a
  whole, with what stands before it, covers both.
- Two reads of `RETURNDATASIZE` are the same number only if no call lies between them, on any path and in any
  function that was called. Before the first call it is zero, and optimized code uses it as a short zero.
- `(p + n) - p` has to become `n`. solc computes the length of all that it writes behind a pointer this way.
- A random program is only a test if its inputs reach the case. The first generator ran 95,680 times without a
  difference, and also without a single byte of return data: the test machine takes `word % 5` as the size, and
  all of my input words were multiples of 5. Two planted mistakes that nothing noticed showed it. The
  test now counts the runs in which return data is copied, and fails if there are too few.
- What a function did is told to its callers relative to its arguments: results as short expressions, what
  memory holds in the end, and every write behind an argument. solc encodes data in functions of their own that
  return where the encoding ends, so without this, two thirds of the unknown results on those 240 contracts had
  a length of `returned - p`.
- The result itself stays `Value::Returned`, and its expression is only used to tell where in memory something
  is. With the expression in its place, functions lost their results in the output: a check that swaps two
  results of a function was noticed in 58 of 61 cases before and in 17 with that.
- An expression can stop holding while the lifter still explores, because another way out of the function is
  found later. The name of the result is the same before and after, so nothing told the blocks that had used
  it. All blocks run again now. Only generated functions with an early `return` behind a call showed this.
- That generator also found a panic that no contract had caused: a value that was taken for a free memory
  pointer came from a call in a block that is gone.
- Not known: what a loop copies (legacy strings and arrays), and where data ends behind such a copy.
- Worth retrying: yes, with loops that copy whole words recognized as copies.
