# 2026-12-26: A name costs as often as it is kept

- Tried: looking for work in the verifier that grows with the product of two things a submitter
  chooses. The bundle, the compiler's CPU time, its memory, and its output all have limits, and each
  of these inputs stays far below them.
- Scope: `verify.rs`, `verify/`, and `dataset/bundles.rs` in `crates/evm-store`; solc 0.8.28 and
  0.4.10
- Yield, five faults:
  - Each reference to a library kept its own copy of `library_<path>:<name>`, and a path had no limit.
    A call is six bytes of source, `L.g();`. A bundle of 400 KB, 500 calls and a path of 200 KB, took
    510 MB and 42 seconds of CPU time in a debug build. The compiler prints the path once, so the
    limit of its output does not help. Both factors can be ten times as large.
  - solc before 0.4.11 never sees the path, and the runner added it once for each contract. 300 empty
    contracts and a path of 1 MB took 606 MB.
  - Each byte of each declared immutable range was looked up in the list of all references. A bundle has
    room for 700,000 ranges. They are looked up in a mask now.
  - Digests of the source were searched in all compiled code, also if it had not the length of the
    target and so could not match. Metadata can contain metadata, and the search keeps every match:
    100 bytes of memory for each byte of code. The Vyper runner had this check, the solc runner had not.
  - With several jobs, results wait until the bundles before them are done. Each kept its codehash, any
    text of up to 16 MB, and a reason that quotes it. Reasons were only cut when they were counted.
- Names of files and libraries can have 1,024 bytes now. The longest path in 2,466 verified dev inputs
  has 159 bytes, the longest name of a library 51.
- A limit for the size of an input bounds a sum. Ask for each value that is copied in a loop how large
  it can be, and who chooses the number of rounds.
- Killed by: n/a. Sharing the names instead of limiting them was considered: it changes a public type
  and leaves the comparison of long names.
- Worth retrying: no
- Evidence: PR #347
