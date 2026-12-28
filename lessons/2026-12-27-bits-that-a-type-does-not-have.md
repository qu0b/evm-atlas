# 2026-12-27: The bits that a type does not have are chosen by the caller, too

- Tried: judging function bodies with calls whose words have bits outside of their type, such as the upper 96 of an `address`.
  Another agent had found bodies that lose `if (raw >> 160 == 0x1234) owner = msg.sender;`, and the scorer called them right.
- Scope: 14 conditions on such bits, written by hand, in five releases of solc (0.4.26 to 0.8.28), each against its twin
  without the condition, all run on a node. For false alarms: 31 natural functions in the same releases, and the bodies
  that an unfinished branch writes for 240 real dev contracts (solc 0.4 to 0.7, and Vyper).
- **Yield: 70 of 70 noticed, 0 of them by usual calls, and no false alarm in 70 twins.** 242 functions of the real contracts take
  such calls, and each body still does the same, so nothing was hidden there.
- Retry of: 2026-12-27-the-caller-also-chooses-the-place (listed there as still unseen)
- What made it simple:
  - **A build of the skeleton that takes such calls.** A decoder of solc 0.8 refuses them, so the body never ran, and "refuses what
    the original accepts" is true for harmless and for harmful code alike. With `pragma abicoder v1;` the same body runs. It did
    what the five old releases do with random bits: results, events, mappings, lists, hashes, and calls to others. Three of
    the 31 functions differ, and they do with usual calls, too: old releases fail there without a `Panic`.
  - **Random bits first.** A zero does not show where it came from. A random number does, so the steering
    that existed already finds the part of the word that the code compares.
- Traps:
  - With via-IR, solc 0.8.28 takes the new coder in spite of the pragma. It only warns, so every body would look wrong there.
  - If the original code refuses one of several calls and this build takes it, all calls behind it see another state. So only
    the calls that the original code accepts are run with both.
  - Looking for parts of a word in usual calls finds `0xff` inside of a `bytes4`. It is only done for words with random bits.
- Still unseen: bytes between the values of dynamic arguments, a sum of two places, and skeletons with a struct among
  their parameters, which the old coder cannot compile (34 of 499 functions with a body on dev have no such build).
- Evidence: `replay_unused_bits` in `py/evm_atlas/behavior_truth.py`, `with_unused_bits` in `py/evm_atlas/abi_calls.py`,
  `py/tests/test_unused_bits.py`, `corpus/idioms/abi/bits-outside-of-an-argument.toml`
