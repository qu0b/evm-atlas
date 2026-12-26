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
- **What is left:** whoever uses random bytes still gets 30 to 50 bytes of memory for each uploaded byte.
  Only a quota on uploads, or `--confirm-refs`, limits that further.
- **Rule:** write an assumption about honest input as a check, and compare what the reader keeps with what
  the sender pays, not only with the size of the text.
