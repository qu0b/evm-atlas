# 2026-12-25: Ranking failure classes on a dev set with few contracts per stratum

- Tried: ranking `evm-re` failures by their count on the 297-contract dev catalog. Constants that solc
  moves into a data section cost 9 event topics there and were listed as a small item.
- Scope: event recall on solc 0.8 via-ir, 40 dev contracts with 166 recoverable events. Recovery was
  .976 on dev, .926 on the holdout in use, and .863 on a fresh holdout draw of the same size.
- Yield: 120 more via-ir dev contracts reproduced the gap (.925). 47 of the 59 events missed in that
  sample were data-section constants; 121 of 607 dev contracts contain such constants. A trial rule
  raised via-ir recovery on the fresh draw to .964 without lowering any metric.
- Retry of: no
- Killed by: contracts, not events, are the sample. Events cluster, so 166 events came from few
  contracts and a mechanism present in a quarter of them looked rare.
- Worth retrying: no. Compare each stratum with a fresh blind draw, and if it is weaker there,
  enlarge that stratum of dev before ranking causes.
- Evidence: `corpus/idioms/codegen/solc-data-section-constants.toml`
