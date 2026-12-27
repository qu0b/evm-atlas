# 2026-12-26: Vyper 0.3.1 tells the size of the immutables, at the end of a text

- Tried: verifying every Vyper contract of the dev catalog instead of a sample (store-cli).
- Scope: contracts compiled with 0.3.1, the first version with immutables; `crates/evm-store/src/verify/vyper.rs`.
- Yield: all of its contracts with immutables stopped at T3, although compiler, settings and source were right. The deployed code is longer than the compiled one, and an earlier lesson called the size "not reported", because the IR of this version is text and not JSON. The text always ends with `[return, <memory>, [add, <size>, _lllsz]]`; `old_codegen/parser.py` of that release writes it so. Read from there, the size is right for random contracts with 0 to 9 immutables of all types, compared with what the creation code returns when go-ethereum runs it.
- Retry of: 2026-12-25-vyper-output-depends-on-the-environment.md
- Killed by: "the compiler does not say" was concluded from the format of the output. Nobody had read what is in it.
- Why the text can be trusted: names and lines of the source are in it, so searching it would let a submission choose the size. Only its very end counts, and all text from the source is followed by `>` or `*/`.
- Worth retrying: no.
- Evidence: branch `work/store-cli-vyper-verify`; `only_the_end_of_ir_text_tells_the_size_of_the_immutables`.
