# An answer that may be missing is three answers, not a hundred sizes

Some tokens return a flag from `transfer`, and some return nothing. So nearly every contract that moves tokens looks at
how many bytes came back. The other contract chooses that number, and a jump that depends on it ended the walk for a
body: 66 of about 785 functions without a body stopped there (140 contracts of the dev set).

- **Ask for each kind, and prove it for all sizes of that kind.** A `CALL` is followed for no answer, for 1 to 31 bytes,
  and for a word or more. In each kind the size is a sum with a bound, and every jump and every effect has to be the same
  for all of its values. If one is not, there is no body. An earlier prototype tried a list of sizes instead, and half
  of the bodies that it added looked wrong.
- **A second check of the same claim can be a waste.** Behind that proof, each size from 1 to 38 and around each
  turning point was tried as well. That took 93 % of the steps, so two such functions used up the budget of a contract.
  The comparison that settled it: with all sizes and no limit on the work, not one of the 41 bodies was refused that a
  few sizes let pass. The few stay, as an alarm.
- **Each new group needs a budget of its own.** Functions with many jumps had one already. The first version took the
  work for optional answers from there, and one function of 5,746 lost its body to another one. Look at what is lost,
  and not only at the balance (44 to 1).
- **A test that demands "no body" can hold a function that is right now.** Sixteen programs in four test files were
  counter-examples only because nothing could say what they do, such as `require(other.code.length != 0)` in front of a
  call. Run the new body against the code first, and then demand its exact text, instead of taking the case out.
- **An interpreter that is looser than the EVM raises false alarms.** 6 of 50 new bodies of real contracts seemed wrong.
  The interpreter gave `ADDRESS` more than 160 bits, and looked at all bits of the word that `EXTCODESIZE` gets, although
  solc leaves some of them set in assembly. With real addresses, 0 of 50 differed.
- **In Yul, arguments are computed from the last to the first.** `and(call(..), iszero(eq(returndatasize(), 96)))` reads
  the size before the call. A counter-example that was written without that in mind looked like a fault of the engine.
- What is not followed: `staticcall` with an optional answer, and code that uses the size as a number.
