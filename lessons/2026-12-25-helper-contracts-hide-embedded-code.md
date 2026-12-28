# 2026-12-25: Deploying a trivial helper contract to test factories

- Tried: covering factories in generated catalogs with `new Child()`, where every `Child` was the same
  few lines with one event, no storage, and no custom error.
- Scope: `generate-catalog` seeds with 1.0 precision for events and errors; engine = `main` plus the
  open engine PRs.
- Yield: that precision was an artifact. With children generated like the contracts themselves, error
  precision was .77 to .78, that of value slots .88 to .90, and that of mappings .89 to .93 on three new
  seeds. With the children's code blanked out, errors and value slots were back at 1.0.
- Retry of: no
- Killed by: a helper cannot reveal errors in what it does not contain. The rule that keeps embedded
  code out of the event search had been added, and nothing showed that errors and storage need it too.
- Worth retrying: no. When a rule about reachability is fixed for one kind of result, check the others.
  Dev had shown the same all along: 35 of its 96 undeclared errors disappear when that code is skipped.
- Evidence: `corpus/idioms/codegen/embedded-creation-code.toml`, `py/evm_atlas/generated.py`

Related: losing a declared item is not always a loss. All 3 declared errors that the holdout loses with
the fix occur only in embedded code; the ABI of the deploying contract happens to list them too. That
can be checked on a blind set with counts alone.
