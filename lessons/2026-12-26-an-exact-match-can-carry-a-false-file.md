# 2026-12-26: an exact match can carry a false file

- Tried: a submission with the true source in `src/impl/Token.sol` and a false `Token.sol` next to it, where nobody can mint (found by the auditor role, fixed by store-cli).
- Scope: `verify-submission` and `dataset promote` with solc 0.4.16, 0.4.18, and 0.8.28.
- Yield: accepted as T0 each time, and `promote` published both files. The digest of the source in the metadata covers only the files that the contract uses, and compilers accept others without a word. Whoever opens the published bundle finds the false file first.
- The fix: compile again without the files that the contract may not use. If the code is the same, they are named in the report (`unused_files`) and not published. Since 0.4.14, solc names the files that it used in its metadata. Older versions name all, and Vyper none, so there all but the file of the contract are tried at once.
- Why not refuse such bundles: 5 of 66 dev contracts with several files have some that they do not use, up to 246. These are honest copies of a whole repository.
- Why not just drop them: with `viaIR`, the code can depend on a file that nothing imports, because functions are named after numbers that count all declarations. Such a file stays, and the report says that it was not checked.
- Retry of: no
- Killed by: nothing. What is left: a Vyper contract with a real import and a false file next to it. Its compiler does not say which is which, so both are published and the report says so. So do T3 submissions, whose functions nobody compared either.
- Worth retrying: for Vyper 0.4.1 and later, yes. The digest at the end of the creation code covers exactly the files that were used.
- Evidence: `files_that_the_contract_does_not_use_are_found` for both languages, and `only_what_was_checked_is_published`.
