# 2026-12-27: the verifier on contracts that nobody read

- Tried: scoring `verify-submission` on the blind holdout (store-cli). All its rules came from failures on dev contracts, and every number about it was measured there, so nobody knew whether it fits only those.
- Scope: 240 random contracts of the holdout and 240 of dev, with the same program, at 26a1567b. Published sources from Sourcify, compiled with the official compiler of each. The text is tried as published first, and with the license lines replaced by MIT if only the license refuses it. For the holdout, the script keeps counts only: no address, version, or message, and an exception is counted by its type.
- Yield: no fault. Of the contracts that compiled, 231 of 231 blind ones reach T0 or T1, and 236 of 237 on dev. The last one reaches T3.
  - T0 for 64 blind and 65 dev contracts, T1 for 167 and 171.
  - Not compiled, blind: 7 have an absolute source path or `..`, 2 need a compiler that was not installed. Dev: 2 have such a path, and 1 a license that the script did not recognize.
- With no failure in 231, the true rate of failed comparisons is most likely below 1.3 % (95 %).
- Killed by: -
- Worth retrying: after a change of the comparison or of the settings that are passed on, with another seed. Not for more digits.
- My mistakes: I counted refused paths in the cached compiler inputs and got 16 instead of 65. Half of the files keep the sources in another field, and `get("sources") or {}` made "no such field" look like "no bad names". And two questions of this day had been answered before, which one search in the PR text and in the log would have shown.
- Evidence: PR #347.
