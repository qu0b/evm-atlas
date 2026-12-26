# Random bytes cannot be compressed, so rows without them are invented

- **Problem:** a comment said that every row of a segment has a hash of its own, which does not
  compress, but nothing checked it. Rows whose addresses and codehashes count up (1, 2, 3, ...) take 2
  compressed bytes each. A rollup keeps about 300 bytes for each. A file of 4.2 MB passed every check of
  `dataset promote` and took 600 MB, about 143 times its size. It was then a promoted segment, so every
  later rollup needed that memory again.
- **Why the other limits missed it:** the file expanded by less than the allowed 200 times, and memory
  grows with the number of rows, not with the length of their text.
- **Fix:** a compressed segment needs at least 8 bytes per row. This is no tuned number: 20 random bytes
  stay 20 bytes, and sorting `n` addresses only saves about `log2(n)` bits of each. The most compressible
  honest rows (sorted addresses, all with the same code, `zstd -19`) need more than 16. Real exports of
  mainnet catalogs need 62 to 70.
- **No free allowance:** the first idea was to allow some rows for free, as the limit on expansion does.
  An uploader could then split the rows over many small files. Honest files do not need it at any size.
- **Measured wrongly at first (found in review):** the 8 bytes were compared with the bytes read from the
  file, and a zstd file can have bytes without content: skippable frames, or empty blocks inside a frame.
  Both can be holes of a sparse file. 3 million rows with such padding took 7 MB of disk, `verify-segment`
  accepted them, and the first check of `promote` took 211 MB. They were never promoted, because
  `promote` compresses the content again and checks its copy. Now `verify-segment` and that first check
  compress the content as well (7 MB of memory, refused after 1,249 rows).
- **Still incomplete, found by reading the comment next to it:** the comment promised that
  `verify-segment` accepts nothing that `promote` refuses for its compression. But plain `.ndjson` files
  were not measured at all, and the other limit (200-fold expansion) still counted the bytes of the
  file, so 8 MB of padding let 30 MB of blank lines pass. The random comparison of the two commands had
  neither plain files nor blank lines in it, and agreed 180 times out of 180. Now both limits measure the
  same content for every file from outside.
- **Not for every reader:** compressing again doubles the CPU time of reading (0.7 s to 1.5 s for 400,000
  rows). A rollup reads files that `promote` wrote, without padding, so it still counts their bytes.
- **What is left:** whoever uses random bytes still gets 30 to 50 bytes of memory for each uploaded byte.
  Only a quota on uploads, or `--confirm-refs`, limits that further.
- **Rule:** write an assumption about honest input as a check, and compare what the reader keeps with what
  the sender pays, not only with the size of the text.
- **Rule:** the size of an untrusted container is no measure of its content. Measure what you would write.
- **Rule:** after fixing how one limit measures, look at every other limit that uses the same number, and
  at every form of input that skips the check. A test that compares two commands needs all of them.
