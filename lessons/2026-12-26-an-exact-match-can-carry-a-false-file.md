# 2026-12-26: an exact match can carry a false file

- Tried: a submission with the true source in `src/impl/Token.sol` and a false `Token.sol` next to it, where nobody can mint (found by the auditor role, fixed by store-cli).
- Scope: `verify-submission` and `dataset promote` with solc 0.4.16, 0.4.18, and 0.8.28.
- Yield: accepted as T0 each time, and `promote` published both files. The digest of the source in the metadata covers only the files that the contract uses, and compilers accept others without a word. Whoever opens the published bundle finds the false file first.
- The fix: compile again without the files that the contract may not use. If the code is the same, they are named in the report (`unused_files`) and not published. Since 0.4.14, solc names the files that it used in its metadata. Older versions name all, and Vyper none, so there all but the file of the contract are tried at once.
- Why not refuse such bundles: 5 of 66 dev contracts with several files have some that they do not use, up to 246. These are honest copies of a whole repository.
- Why not just drop them: with `viaIR`, the code can depend on a file that nothing imports, because functions are named after numbers that count all declarations. Such a file stays, and the report says that it was not checked.
- Retry of: no
- A false file next to a real import: without both, nothing compiles, so trying all at once does not tell which is which. If the compiler names no files (Vyper, and solc before 0.4.14), they are left out one at a time, and the ones that the code needs stay. The largest of the 75 dev contracts of Vyper with several files has 22, so this takes seconds. Reading the `import` lines instead would mean to repeat how each release looks for files.
- Three traps in that search. A file is only needed for sure if nothing compiles without it: Vyper 0.3.4 to 0.3.7 do not always give the same code, so other code without a file proves nothing, and the report keeps the doubt. The bar is the best result so far: with solc 0.4.11 to 0.4.13, one file less can turn T1 into T0, and the next one back into T1. And the digest of these versions covers files that nothing uses, so leaving one out can take away the proof of the text at the same tier.
- Killed by: nothing. What is left: with `viaIR`, a file that is not imported can be needed, and any other with as many declarations would do as well. The report says so. T3 submissions are not looked at, because nobody compared what their functions do either.
- Worth retrying: no.
- Evidence: `files_that_the_contract_does_not_use_are_found` for both languages, `each_file_that_the_contract_does_not_import_is_found`, and `only_what_was_checked_is_published`.
