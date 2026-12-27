# 2026-12-27: No score of storage had a contract of Vyper

- Tried: ground truth for the storage of Vyper contracts. Releases before 0.2.16 print no layout, Sourcify has none for those before 0.4.1,
  and what it has for later ones is Vyper's own format, which `declared_variables` could not read. So each of them counted as "without layout".
- Scope: 594 dev contracts, of which 582 got a layout (the sources of 12 are not cached), and all 671 blind ones, scored as totals only.
- Yield: `refine-layouts` makes them, from what the compiler prints and the sources, or from the sources alone.
- **The slots were good all the time, the declared types were not.** Of the merge of the open PRs:

  | | slots of mappings right | other slots right | mappings with the right type | other variables |
  | --- | --- | --- | --- | --- |
  | dev | 1,322 of 1,322 | 5,103 of 5,104 | **82 of 1,276** | 2,733 of 4,928 |
  | blind | 1,404 of 1,404 | 5,483 of 5,485 | **83 of 1,301** | 2,798 of 5,250 |

  Nearly each `address` is declared as `uint256`. The emitter reads types from masks, and Vyper has none: it checks an argument once and then
  uses it as it is (`corpus/idioms/storage/types-from-checks-of-arguments.toml`). The code even says that it claims nothing for other
  compilers than solc and Solar. No score in this repository showed what that costs. Only the
  author of the waiting branch had measured it, on 348 contracts and with a script of their own.
- Two schemes, read off the code that the releases make, not from their documentation:
  - Up to 0.2.12 a variable has one slot, whatever its type. Arrays, structs, and texts lie behind the hash of that slot, and so on for what is
    in them. The locks are at `0xffffff` up to 0.2.8, and behind the variables in 0.2.11 and 0.2.12.
  - From 0.2.15 on variables lie in a row behind the locks. Until 0.3.0 each function with a lock has one of its own, and until 0.2.16 a text has a slot
    that it does not need.
- **The check that made this trustworthy is the intermediate code.** `vyper -f ir` writes the name of the variable next to each slot
  (`5 <self.b+2>`). In 127 contracts, 1,793 of 1,793 names are where the rules put them, and 122 of 122 locks. For later releases the rules give
  the printed layout in 411 of 412 contracts. The other one keeps slot 0 free for a lock that it neither has nor prints.
- Surprises, each found because two numbers differed:
  - Vyper up to 0.3.7 divides sizes as floating point numbers. Behind `Point[10**29]` the next variable is 3 * 10**13 slots too early, on chain as well.
  - **Sourcify stores slots as floating point numbers.** From 2**53 on they are rounded, and nine variables of one contract had the same slot. Such
    layouts are printed again by the compiler.
  - 0.3.10 lists `transient` variables, and locks in transient storage, as if they were in storage.
  - `flag: bool` is a variable, and `flag Roles:` declares a type. My parser took the first for the second and lost a slot. The score showed it as
    a mapping in the wrong place, in one contract of 581.
- **Run one program with a known answer through a new build before you score a catalog with it.** A branch that waits for review does declare types of
  Vyper storage. Built as it is, it scored exactly like the engine without them, because its command line does not hand the code to the skeleton. That
  nearly became the report that nobody has these types.
- Retry of: 2026-12-27-the-average-had-no-old-compilers
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_vyper_layouts.py`
