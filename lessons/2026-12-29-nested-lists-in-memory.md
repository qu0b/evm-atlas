# solc refuses a nested list in memory among 7 to 10 parameters, but only with the optimizer

A skeleton moves a list or a text from `calldata` to `memory` if the parameters need more than 11 stack slots. That
was measured without the optimizer, where it is right for all types and all releases of solc from 0.8.0 to 0.8.39.

With the optimizer, solc puts a decoder that is called once in the place of the call. A list of lists, texts, or
structs has a loop around another decoder, and the function is refused ("Stack too deep") with more parameters than
this, one of them being the list in memory and all others `uint256`:

| solc | `(uint256,address)[]` | `(uint256,string)[]` | `string[]` | `uint256[][]` | `uint256[2][]` |
|---|---|---|---|---|---|
| 0.8.0 | 8 | 6 | 7 | 6 | 7 |
| 0.8.4 | 8 | 8 | 8 | 6 | 7 |
| 0.8.13 to 0.8.39 | 9 | 7 | 9 | 8 | 9 |

- Two lists of the same type have no such limit, because their decoder is called twice.
- In `calldata`, the same function needs 12 slots, which only works with the optimizer. So no data location is right for
  both, and the skeleton asks for `--via-ir`.
- `--via-ir` without the optimizer is refused for all of these up to 0.8.20, and accepted since 0.8.21. The header says
  so now.
- Measure limits of solc with and without the optimizer. A limit that holds for one is a guess for the other.
