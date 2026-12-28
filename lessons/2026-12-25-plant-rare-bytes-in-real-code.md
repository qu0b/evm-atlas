# 2026-12-25: Waiting for a rare coincidence to show up in a catalog

- Tried: judging the rules that tell code from appended data by the contracts at hand. On 6,800 dev and
  generated contracts and 4,900 blind ones, fixing two faults of these rules changed 7 reports.
- Scope: `runnable_cfg` on the merge of all open engine PRs; 220 generated contracts with rare settings.
- Yield: both faults came from 220 contracts compiled with settings that hardly anybody uses. One is that
  data beginning with the byte 0x5b counted as a jump target. By chance that is 1 constant in 256, so a
  catalog has only a few. Writing 0x5b over the first byte of the data that 1,149 dev contracts copy
  gave 227 of them findings that they do not have. The fix leaves 46.
- Retry of: no
- Killed by: the number of changed reports says how often a coincidence occurs in one catalog. It does
  not say how many contracts are exposed to it.
- Worth retrying: no. If a rule depends on the value of bytes that a compiler does not choose (hashes,
  constants, addresses, lengths), write the unlucky value into real contracts and compare the reports
  with those of the originals.
- Evidence: `corpus/idioms/codegen/embedded-creation-code.toml`, `generate-catalog --rare-settings`

Related: a loop that draws again after each rejected program never ends if the compiler rejects all of
them, as solc 0.8.4 does for an optimizer setting added in 0.8.5. Such loops need a limit and must
name the last reason.
