# A function without a name still shows its parameters, and that is enough for its body

- **Area:** `emit/functions.rs` (skeletons of contracts whose signatures nobody knows)
- **What was missing:** a function whose selector is in no database was declared as `unresolved_<selector>()`. A body
  needs the arguments, so only functions without any had one. That is the usual case for an unverified contract, and
  for verified ones, too: of 1,451 functions of 70 dev contracts, 425 have no name in a database with 916,000
  signatures.
- **What works:** declare the types that `ir::parameter_types` reads from the decoder, and let the body be checked
  against them like against any other signature. A name adds nothing to that. On four fixtures with 123 builds, 1,739 of
  1,869 functions have the same parameters and the same body as with their names. The others fail with errors whose
  names are missing as well, have a type with the same encoding (`uint256` for `int256`), or one that old code does not
  show.
- **A wrong type does not make a wrong body.** The body describes calls that are encoded as the *declared* types say.
  If they are not the real ones, it still says what the code does with such a call, or it stays empty. So the types
  may come from a guess, and the body may not. This would break if a body took over anything from the types without
  asking the code, for example that a `bool` is 0 or 1 where nothing checks it.
- **What does not pay:** ranking several names of one selector by the parameters that the code shows. In the same
  sample one single function has two names, and the first name was never wrong.
- **How to apply:** to judge bodies without names, call the skeleton with *its* selectors and the original with the
  real ones, on the same storage. The arguments have to be encoded as the skeleton declares them, not as the ABI does.
