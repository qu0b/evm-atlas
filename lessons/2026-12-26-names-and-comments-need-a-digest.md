# 2026-12-26: names and comments need a digest

- Tried: true code with a false text, against `verify-submission` and `dataset promote` (found by the auditor role, fixed by store-cli): a comment that says "nobody can mint", and an import line for a false `Token.sol`, which makes the file count as used.
- Scope: solc 0.6.12 and 0.8.28 with `bytecodeHash: none` or `appendCBOR: false`, and Vyper 0.2.16, 0.3.10, and 0.4.0.
- Yield: T0 ("exact") each time, and the report named only the constructor as not checked. Names, comments, and unused imports have no effect on the code. Only the digest of the source, which solc writes at its end since 0.4.7, can confirm them.
- The fix: `not_checked` has `names_and_comments` unless the target has the same digest as the compiled code. That is about the digest and not about the tier: a contract with immutables never gets more than T1, and still confirms its text if the digest is the same. The published records have `not_checked`, too, because whoever reads a segment has no report.
- How common: 941 of 4,243 verified dev contracts have no digest at the end (all 582 of Vyper, 359 for solc). Sourcify calls none of them an exact match, by the same rule.
- Found on the way: the reason said "except for the source digest" even if the digest was the same.
- Retry of: no
- Killed by: nothing. What is left: of two submissions with the same tier, the first one stays, as the design document says. If T1 is the best that a contract can get, a decompiled source keeps out the original one, although the digest would prove it. Of 915 dev contracts with a digest that reached T1 in a sample, 142 have immutables or libraries. Whether the original should replace it is a decision for the owner, and the records now have what such a rule needs.
- With the code that created a contract (`--creation-bytecode`), Vyper since 0.4.1 can confirm its text, too: a digest of all files that the contract uses follows the constructor. A second compilation of the same source with other line ends tells whether it is one, because the end of the code can also be a constant.
- Worth retrying: yes. Ask of each proof which parts of the submission could change without breaking it.
- Evidence: `only_the_digest_confirms_names_and_comments`, `a_record_says_what_nobody_checked`, and `cli_verify_report.rs`. All fail without the change.
