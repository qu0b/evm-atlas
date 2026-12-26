# 2026-12-25: the bytes behind the code are not code

- Tried: giving all passes a CFG of the blocks that can run, instead of teaching each pass to skip data
  (re-core stream, no issue).
- Scope: 607 dev, 721 blind holdout, 210 generated contracts with ground truth; 4,868 contracts with
  traced jumps; 1,217 random deployments.
- Yield: about half of the contracts reported to create or selfdestruct did neither. Now nearly all
  such reports are right, and none of the 673,292 traced jump sources and targets is hidden.
- Dropped on the way:
  - Believing addresses in creation code. They are relative to its own start. Applied to the contract
    around it, they hide real code, so data must lie behind the code that mentions it.
  - Taking every constant for a possible jump target. The length of a deployed contract often equals
    the address of a `JUMPDEST` in it, and then all of it was kept. Numbers do not count where the code
    states start and length of the data.
  - Taking every constant for a possible start of data. Dead code can lie at an address that equals a
    distance to shift by, and then the live code behind it was hidden: 8 of 10 functions of one Vyper
    contract. It showed only when new contracts were drawn. Now only a number that may get to the source
    of a `CODECOPY` counts.
  - Taking every number that may name data for a possible end of data. Return addresses stay on the stack
    too, and with hundreds of them some number always fits as a length, so live code was hidden. An end
    is now an address where no block starts. Catalogs did not show this either: both rules gave the same
    10,491 mainnet reports. Two programs of 11 and 18 bytes did, written after reading the rule.
  - Letting data go on up to the next address that a `PUSH` holds, although a copy states its length. The
    address of the code behind it can come from a table or a calculation, and then that code was hidden,
    in 6 to 18% of small generated programs with such jumps. No real contract had it. Ending data at the
    stated length alone brought false events back in 137 of 1,921 compiled contracts: data that follows
    directly may not start a block, because the data in front of it can end in what reads as a `PUSH`.
  - Letting data of unknown length go on up to the next address that a `PUSH` holds. It hid code that runs
    in 72 to 92 of 500 small programs that take the length from the calldata. Hiding nothing instead
    brought false findings back in 57 of 1,921 compiled contracts, but not because compilers leave the
    length open: it was in the code, and the rule did not read it. The bound of the index and the size of
    an entry say where a table ends, and an address that only a copy uses says where the data before it
    ends. Before keeping a guess because its removal costs something, look at what the cases have in
    common.
  - Taking any number in the code for the length of data if it leads to an end. It was meant for lengths
    that another block pushes, and hid code that runs in 70 of 10,500 small programs that do this. The
    review found it by reading, one version after the stricter rules for ends. Following the operands of
    the copy back, along static paths and over calls, finds the same lengths in all 13,735 contracts
    compared, so the guess is gone. The number of results of a call stays open, and only there the length
    has to lead to an end. The search has to go nearest blocks first: depth first, it used up 10,000 steps
    on wrong numbers of results and found less than the guess.
  - Writing such rules into tests as `PUSH length; POP`. Those programs copy nothing, so all their bytes
    could run, and the tests demanded a wrong answer.
  - Asking only code that something mentions where data is. solc keeps internal functions that nothing
    calls, and one of them was the only place that named the second of two embedded contracts.
    corpus-eval then found crowdsales where such a function holds the only copy at all: solc 0.4.6 to
    0.4.21 keep it after the constructor used it to deploy the token, whose events were reported for the
    sale. So these functions may also say where the first data starts, but only if a computed jump can
    land there. Without that condition, two instructions that never run cancelled the rule.
  - Trusting the catalogs alone. Both mistakes changed at most 4 of 6,085 real contracts. Small
    compiled factories and the tests of the open pull requests showed them at once.
  - Taking a filtered CFG for enough. Event recovery also searches the instructions directly, so about
    1,300 events in 6,475 reports still came from data. They are now dropped by the address of their
    `LOG`. When input is filtered, look for each pass that also reads the unfiltered one.
- Checked by running: an interpreter with storage, arguments, and results of calls drawn from likely
  values ran 4,379 real contracts 4.0 million times. It got to 60 to 66% of their instructions, and
  none of these is hidden. Traces only show what somebody did; this also covers what nobody did yet.
- Ignoring every constant that points into copied data. It was meant for lengths that equal an address by
  chance, but it ignored the target of a jump too: a copy of 5 bytes and `PUSH1 to; PUSH0; POP; JUMP` hid a
  selfdestruct that anyone can call. Nothing had shown it. No compiler writes this, the generated programs
  never copied code that runs, and 23 tests demanded it: their computed jump took its target from the
  calldata, so a caller could land in the "data". Now the targets of all running jumps are followed back,
  and if one may land in data, none of it counts as data. No report of 11,814 mainnet contracts changes.
  Before a rule relies on "this never happens", check for each contract that it does not.
- The first version of that check looked only for jumps that it could follow to the data, and took every other
  target for harmless. 15 small programs whose target comes from calldata over a branch or a call, from a
  table, from copied memory, or from a function all hid a selfdestruct. Now it is the other way round: a jump
  whose target is not known may land anywhere. Counting first showed that this is cheap: 439 of 11,814 mainnet
  contracts have code in data to hide. Of 13,703, 4 reports change, by one operation each.
- Two exceptions seemed to be needed for compiled code, and both are gone now, see below. solc keeps function
  pointers in storage, so a target from there counted as one of the constants that the code stores. And after a
  legacy `try`, some static paths cannot run and have another stack height, so one constant was enough to know a
  target. Without the second exception, 89 of 1,921 generated contracts got false findings then.
- Vyper since 0.3.10 jumps to `table[selector % n]`, and that counted as a target that is not known. It is
  known: the table is in the code, and the bound of the index says where it ends. Reading the entries took back
  the 4 operations. It holds only if the word that the jump takes ends exactly where the last write to memory in
  the block did, and if an entry has as many bytes as an address in this contract. 180,000 random programs with
  such jumps, run by an interpreter: 0 hidden; 286 of 60,000 if `MSTORE8` is not taken for a write. Not read:
  the table of `--optimize codesize`, whose entries are found through a second table, and jumps to
  `BYTE(31, GAS) << 6`. One dev contract each, with no false finding.
- Following jump targets back was the wrong direction. It has to guess how many results a function returns, and
  it sees paths that cannot run, which needed the exception that one constant is enough. That exception hid a
  jump that takes a constant on one path and calldata on another. Now the stack is followed forward from PC 0,
  with what each branch says about the value that it tests. A target that is not known on any such path counts
  as doubt. All 201 dev contracts that get to this check keep their report, and the generated contract that
  reported its embedded contracts no longer does.
- The representation of the stacks decided whether this works, tried on 199 dev contracts. A copy of the stack
  per state: 184 finish. Stacks that share their lower part: all, but recursion fills the stack up to its limit
  of 1,024 in 5 of 772 generated ones. One graph with a node for each value that a block leaves: small, but the
  results of a function lose their caller, because solc puts them below the return address, and 157 get false
  doubt. A node for each row of values that a block leaves: all finish, none gets false doubt.
- Arithmetic on the low 64 bits of constants was wrong for `SHR`, `DIV`, `MOD`, and for the amount of a shift or
  exponent: the bits above count there. `PUSH9 to << 64; PUSH1 64; SHR; JUMP` hid a selfdestruct.
- The exception for storage was wrong, too. The constructor can store any address, and the runtime code does not
  show it, so `SLOAD; JUMP` alone hid a selfdestruct. Nothing in the runtime code can prove such a target.
  Counting showed that the exception was for nothing: in 16,810 mainnet and generated contracts, no jump that
  gets to this check takes its target from storage, and no report changes without it. Only our own fixture did.
  Its price is known: a legacy build of solc that jumps to a pointer in storage and also deploys a contract is
  reported with the findings of that contract, as before this change. `--via-ir` never jumps to a pointer.
- An earlier rule relied on what compilers do, so it failed for bytes changed at random, in 7 of 36,000
  programs, and the tests avoided such changes. With the walk and without exceptions, 0 of 96,000 such programs
  run code that is hidden. The tests now change any byte, and storage can hold any address.
- Solar computes jump targets from a bounded index: `row + 5 * (selector & 15)`, or a byte of a constant. These
  counted as not known, so its factories were reported with the findings of what they deploy. All values that
  such an index can lead to are looked at now. Keeping a list of values for each instruction worked, but costs 2
  KB for 3 bytes of code. `plus + times * index` says the same and has one size. 240,000 random programs, of
  which 195,553 run the copied code: 0 hidden; 5,512 with two planted mistakes (a remainder is taken to be one
  lower than it can be, and no factor is above 4).
- A limit has to count work when it is queued. The walk counted a state when its turn came, so a table with
  4,000 entries that is reached with 1,200 stacks queued 4.8 million states first: 3.4 s and 346 MB for 22 KB of
  code. Jumps to states that were seen before were free as well, 6.3 s. The first two versions of that program
  were harmless and showed nothing: in one all stacks were equal, in the other the walk came to the entries
  before it came to the next stack.
- All rules that find data by what the code says about it are gone: where it starts, how long it is, where a
  table ends, which numbers name it. Mutation testing led to it: 13 of 51 mutants in these rules
  went unnoticed, and reading them showed why. The walk over the stack from PC 0 has the last word: what it does
  not reach cannot run, and what it cannot follow keeps everything. So the walk alone decides now, with 373 lines
  less. 12,610 mainnet and 2,081 generated reports: 174 change and nothing is added. On mainnet, 82 calls, 40 delegate calls, 34
  static calls, 10 creates, 19 slots, 7 events and 2 errors that no call can get to are gone. They were in
  functions that nothing calls, and in data whose length the code does not state.
  - The tests of these rules demanded reports of code behind a jump that always fails. They asked how the rule works,
    and not what can run.
  - The walk for every contract costs 1.69 times the instructions. It is skipped if the code pushes the address of
    each `JUMPDEST`, which costs some precision and no soundness: on dev, 5 slots, 7 calls, and 2 static calls stay
    that a walk for every contract would drop.
  - The operands of a `CODECOPY` must not count as such addresses. Without that, one generated contract got three
    findings of the contract that it deploys, because its length is the address of a `JUMPDEST` in it.
  - The price on dev: 2 of the 5 lost events are in the ABI. No code that can run names the functions that
    log them. One diamond counts as a custom proxy now, because only
    such functions, compiled in from its library, showed what it is.
  - When a rule gets an exact check behind it, ask what the rule is still for.
  - The same question removed `runnable_code`, the special case for contracts that start with a halting instruction.
- Not done: a walk for every contract. The profile has no single expensive place: hashing, allocation, and
  the stacks of a block share the cost. It would need another design to save 14 findings in 6,154 contracts.
- Lost on purpose: 10 errors that one diamond throws only in its constructor. The ABI lists them, but
  all jumps in the 210 bytes that can run are static, and none leads there.
- Retry of: 2026-12-25-scored-sets-miss-data-contracts.md
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-core-runnable-blocks`, `crates/evm-re/tests/appended_data.rs`
