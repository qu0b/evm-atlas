# 2026-12-26: SHA-256 is the largest part of `promote`, and unrolling it gains nothing

- Tried: finding out where `dataset promote` spends its instructions on references (callgrind), and an unrolled version of `crates/evm-store/src/sha256.rs` (store-cli).
- Scope: generated segments of 1.5M rows, on a machine with other jobs.
- Yield: 54 % of the instructions are SHA-256, about 4,100 for each block of 64 bytes. The content is hashed three times on purpose: the staged file, its content, and the segment that is written. One run showed the unrolled version 1.8 times as fast (122 against 67 MB/s). Two more runs did not: 70 against 65, and 163 against 166. Dropped.
- Retry of: no
- Killed by: noise. A single run on a busy machine said more than there was.
- Worth retrying: yes, with the instructions that CPUs have for this. OpenSSL reaches 1,800 MB/s on the same machine. The `sha2` crate uses them, but it is not in `Cargo.lock`, which belongs to another role. Measure the share of the time first: a share of instructions is not a share of seconds.
