# Adding Passes, Idioms, and Fixtures to `evm-re`

`crates/evm-re` uses **zero-touch registries** (`crates/evm-re/build.rs`) and **one-file-per-case
TOML fixtures** (`crates/evm-re/tests/fixtures/`) so parallel contributors do not collide on shared
lists or inline `#[cfg(test)]` blocks.

## Zero-Touch Registry Convention (`build.rs`)

Any directory under `crates/evm-re/src/` named `passes` or `idioms` is automatically scanned at
build time:
- Every `<name>.rs` file (other than `mod.rs`) or `<name>/mod.rs` directory becomes a compiled
  module.
- `<name>` must be a lowercase `snake_case` Rust identifier.
- Each member exports `pub(crate) const ENTRY: super::Entry;`.
- `build.rs` generates `$OUT_DIR/registry__<path>.rs` exporting the `mod` declarations,
  `pub(crate) const NAMES: &[&str]`, and `pub(crate) fn all() -> Vec<Entry>`, sorted
  deterministically by name.
- Adding a new pass or idiom creates one file/directory and edits **no** shared registration list.

## Recipes

### 1. Add a Dispatcher or Guard Idiom
1. Create `crates/evm-re/src/selector/idioms/<id>.rs` (or `selector/mutability/idioms/<id>.rs`)
   exporting `pub(crate) const ENTRY: super::Entry`.
2. Add ≥ 1 positive and ≥ 1 negative unit test inside the new file, plus a fixture under
   `crates/evm-re/tests/fixtures/<area>/<slug>.toml`.
3. Optionally document the pattern in `corpus/idioms/<category>/<slug>.toml`.
4. Run `cargo test -p evm-re --locked`. Idiom exclusivity tests verify no two idioms produce
   conflicting matches on the same block.

### 2. Add a Stage 3/4 Analysis Pass
1. Create `crates/evm-re/src/passes/<id>/mod.rs` implementing `pipeline::Pass` (`id() == "<id>"`,
   declaring `requires()` dependencies, writing its typed output via `SectionData` into
   `ContractAnalysis.sections["<id>"]`).
2. Never panic on malformed/truncated bytecode; return `PassError` or emit a `Diagnostic`.
3. Add fixtures under `crates/evm-re/tests/fixtures/passes/<slug>.toml` asserting JSON pointers into
   `sections.<id>`.
4. Promoting a section into a typed core field on `ContractAnalysis` is a deliberate `stream:re-core`
   task that bumps `ANALYSIS_VERSION`, adds a migration step, and commits a frozen schema sample.

### 3. Add a Regression Fixture
Create `crates/evm-re/tests/fixtures/<area>/<slug>.toml` with `asm` (using the label-resolving
test assembler) or `hex` input and partial `[expect]` assertions (no whole-analysis snapshots).
Known engine misses belong in `known_gaps` (strict xfail: once the engine fixes a gap, the harness
prompts moving it to `[expect]`).
