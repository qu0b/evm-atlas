# Evaluation corpora and the dev / holdout split

| Set | Where | Who may look at individual contracts |
|---|---|---|
| Golden | `corpus/golden/` (in git, CI gate) | everyone |
| Dev | off-git catalog | everyone: diagnose failures here |
| Blind holdout | off-git catalog marked `holdout` | nobody: aggregate scores only |
| Generated | made on demand by `generate-catalog`, and 45 contracts in `corpus/generated/` (in git, CI gate) | everyone |

An engine change generalizes when dev **and** holdout improve. If golden or dev improves while the
holdout stays flat or loses precision, treat the change as overfit. `compare` measures both at once.

## Comparing two engines

Run from `py/`. Build the engine of `main` and yours, keep both binaries, and give both catalogs:

```bash
uv run evm-atlas-py compare --before /path/to/main/evm-atlas --after /path/to/yours/evm-atlas --db "$DEV" "$HOLDOUT"
```

It prints Markdown tables for the description of a PR (`--json`: everything) and exits with 1 if there is a finding.

- **Both engines analyze one copy of each catalog,** made before the first engine starts. Shared catalogs grow, and
  two runs of `eval` an hour apart have scored other contracts more than once.
- It counts right and wrong facts, because a precision with four digits hides one fact in ten thousand. `right` is a
  found variable for storage, also if several slots of an array were found, so its precision can differ from `eval`.
- **`WORSE`: a contract lost something right or got something wrong,** also if others make up for it. `mixed` contracts
  count too: one variable lost and another one found leaves every total as it was. For dev it names the facts, so read
  each one. A "wrong" fact can be right, see the notes below.
- **`NO TRANSFER`: dev contracts got better, and fewer of the holdout than chance explains** (exact binomial test, 5 %).
  With catalogs of the same size, 5 better dev contracts and no blind one are a finding, 4 are not. So a silent test
  says nothing about a rare form, and such a rule needs its reason from the compiler's code generator all the more.
- **`NOT JUDGED`: how many contracts have no truth for a part of the report.** A catalog has no storage layout for Vyper and
  for solc before 0.5.13 until `refine-layouts` has made one. A lost variable of such a contract is in no count, only in the
  field `symbolic.storage_slots`.
- **`BY THE ABI ONLY`: how many contracts have no labels from `refine-labels`, and how many of the wrong labels are theirs.**
  Most of those are the fault of the ABI. Those of Vyper and of solc before 0.4.17 are always among them. If there are
  clearly more, labels are missing: a run that had ended early left out 16 % of the dev contracts and 18 % of the blind
  ones, and the table looked complete.
- **`parameters` and `results`: inferred types, only with `--scorers /path/to/main/evm-eval /path/to/yours/evm-eval`** from
  the same two builds. No report contains these types, so without the option a rule for them changes no row, whether it
  is right or overfit. A function is right if all its types are known and right, and wrong if one is wrong or if their
  number is.
- Fields that differ are listed with the number of reports. No score reads all of them, so look at those that
  the change should not touch.
- A finding is a question, not a verdict. Example: two functions of a token from solc 0.3 refuse ether, an engine that
  had seen this was `WORSE`, and the expected label was wrong, because it is derived from the release alone.
- Two copies of the same program are refused. That happens if a build did not finish or a path falls back to another one.
- A holdout shows sums over published strata, and no metric for which fewer than 5 of its contracts can be judged.

## Scoring

Run from `py/`:

```bash
uv run evm-atlas-py eval --fresh --db "$CATALOG"            # P/R/F1, mutability, per stratum
uv run evm-atlas-py compile-rate --fresh --db "$CATALOG" --solc /path/to/solc-0.8.28  # and declared ABI
uv run evm-atlas-py type-eval --db "$CATALOG"               # needs evm-eval; types of parameters and results
uv run evm-atlas-py proxy-eval --fresh --db "$CATALOG"      # needs debug_traceCall at ETH_RPC_URL
uv run evm-atlas-py activity-eval --fresh --db "$ACTIVE"    # catalogs made by sample-active, or trace-activity run once
uv run evm-atlas-py flow-eval --db "$ACTIVE"                # needs evm-eval, and trace-flow run once
uv run evm-atlas-py call-eval --fresh --no-sigs --db "$ACTIVE"  # needs trace-calls run once
uv run evm-atlas-py behavior-eval --fresh --db "$ACTIVE"    # needs debug_traceCall with stateOverrides
uv run evm-atlas-py behavior-eval --fresh --db "$CATALOG"   # the same with calls made from the ABI
uv run evm-atlas-py dispatch-eval --fresh --db "$CATALOG"   # the same node; also for "$ACTIVE"
uv run evm-atlas-py cost-eval --db "$CATALOG" --baseline /path/to/other/evm-atlas  # CPU time and crashes
```

- `--fresh` re-analyzes a private copy with this checkout's `evm-atlas` binary. Without it,
  both commands use whatever analyses are stored, which in a shared catalog may come from another
  build.
- `compile-rate` compiles with default settings, except that a skeleton whose header asks for `--via-ir`
  gets it. `need_via_ir` counts these.
- Pass `compile-rate` an explicit solc. A `solc-select` shim can resolve to another version inside
  a virtualenv; a compiler that rejects the emitted pragma is an error, not a 0% rate.
- Custom errors are scored like events. Errors the ABI does not list are not always wrong: they can
  come from inline assembly or from embedded creation code.
- Before solc 0.8.4 there is no `error`, so no ABI lists one, but libraries encode and throw them all the
  same. `precision` counts these as wrong. `unlistable` is their number, and `listable_precision` leaves them
  out. If an engine change lowers only `precision`, check the new errors in the bytecode or by running it
  before you call the change overfit.
- `attainable` counts the declared events or errors that are recovered or whose constant occurs in
  the bytecode. ABIs also list ones the code never uses, so compare `attainable_recall`, not
  `recall`, with 1.0. It is an upper bound: a constant can occur for another reason. If the end of the
  contract's own code is known, a constant that is only pushed behind it does not count, because that is the
  code of a contract that this one deploys.
- `fallback` scores whether the contract accepts calls that match no function: declared `fallback` or
  `receive` against the analysis' `has_fallback_or_receive`. Precision can reach 1.0. Recall cannot,
  because a declared fallback may do nothing but revert, which is common in solc 0.4.
- `compiler` and `version` compare the compiler that the analysis names with the one that built the contract. Rules
  that hold for one compiler only run if it is named, so a gain on compiled contracts, which have metadata, may not
  reach deployed ones, which often have none. The version of Solar is its own, not the one of solc it is compatible
  with. A version is only judged if Sourcify says `exact_match`. With a `match`, it got the same code, maybe with
  another version than the authors, whose version is in the metadata. All 21 versions that once counted as wrong
  were of that kind (8 on dev and 13 on blind), and none of the 3,909 that an exact match proves.
- Before solc 0.4.0, every function accepted ether, and so did a call that matches no function. The ABIs of
  that time do not say so and do not list a declared fallback. So `payable` is the expected label for these
  functions, and their fallbacks are not judged. Tried on the chain for 75 contracts: 580 of 582 functions that
  work without ether also work with it, and the two others look at the amount themselves.
- **Mutability is compared to the strictest label that solc's own check accepts, if `refine-labels` has stored it.**
  `by_compiler` says for how many labels, and `compare` marks them with `(solc)`. The others are compared to the ABI,
  which only says what authors declared: 7 % of those labels are looser than the code, such as that of each getter of a
  constant. There a better engine can look worse, and one that sees less can look better. Contracts of Vyper and of
  solc before 0.4.17 have only an ABI.
  - A label that is too loose can be all that the code shows. A call to a `view` function of a linked library is a
    `DELEGATECALL`, and before 0.5 any call to a `view` function is a `CALL`. Both may write.
  - A label that is stricter than what solc accepts counts as wrong, because that is the dangerous kind. Read each one
    on dev. Without a fault it comes from a function that a derived contract replaces with a stricter one (most of 25),
    a check that always fails, `if (false)` around a write, a constant argument that switches the write off, or an
    immutable in an expression.
  - It is `unproven`, neither right nor wrong, if only the rule for immutable variables refuses it, or rarely another
    function's label: nobody knows then what the body needs. `compare` still reports the change, so that somebody looks.
  - Rarely, solc accepts too much: `pure` for a function that returns a struct from storage.
- Storage slots are scored against solc's `storageLayout` (printed from solc 0.5.13 on, and made by `refine-layouts` for
  older releases and for Vyper; generated Vyper contracts have one too). **`without_layout` counts the contracts that this score leaves
  out,** for each compiler. Before it was there, a third of the catalogs was missing without a word. Mappings and all
  other variables are scored separately. A slot of the wrong kind is wrong. Layouts omit slots that inline assembly picks: undeclared hashes, such as EIP-1967
  slots, are therefore counted as `unlisted_slots` and not judged, while an undeclared small slot counts
  as wrong although it can be real. **Judge the precision of storage by `source-eval`**, which looks both
  kinds up in the sources.
- Do not aim for a storage `attainable_recall` of 1.0. Small numbers occur in any code, so it still counts
  low slots that no deployed code accesses: unused variables, those that only the constructor sets,
  and those that are only handed to external libraries. Take recall from `activity-eval`, or run `refine-layouts`.
- **`refine-layouts` completes the layouts of a real catalog** from the syntax trees of its sources. It
  changes the catalog, so use a copy if others compare scores on it:

```bash
uv run evm-atlas-py refine-layouts --db "$COPY" --sources "$SOURCES" \
  --solc /path/to/solc-0.4.1[2-9] /path/to/solc-0.4.2* /path/to/solc-0.[5-8].* \
  --vyper /path/to/vyper-0.2.16 /path/to/vyper-0.3.* /path/to/vyper-0.4.*
uv run evm-atlas-py eval --fresh --db "$COPY"
```

  - **It makes the layouts that solc before 0.5.13 does not print,** a quarter of the solc contracts in both catalogs. The
    syntax tree lists the variables, and a contract that declares the same ones makes a current release print their
    layout. For 236 contracts of 0.5.13 to 0.5.17, which have a layout to compare with, all 2,449 variables get the same
    names, slots, offsets, and types. No release before 0.4.12 prints a tree that can be read here, so the sources of
    those go through a later one of 0.4, which refused 30 of 198 on dev. From 0.4.12 on, 1 of 675 was refused.
  - Such a layout cannot show what a local variable without a data location does: before 0.5 it is a pointer to
    slot 0, and writing to it changes other variables. One dev contract has eight "wrong" slots for this reason.
  - **It makes the layouts of Vyper contracts.** From 0.2.16 on, Vyper prints slots and names of types. What a struct
    contains is taken from the sources. Older releases print nothing, and their rules are applied to the sources: up to
    0.2.12 each variable has one slot, and an array, a struct, or a text lies behind its hash; later they lie in a row.
    The intermediate code of these compilers names the variable next to each slot, and in 127 contracts all 1,793 names and all
    122 locks are where the rules put them. Sourcify rounds slots from 2**53 on, so those are printed again.
  - It adds the structs that assembly places at a constant slot, as diamonds and ERC-7201 do. solc prints their layouts
    for a small contract that declares them. Then each member counts, and an undeclared slot up to 255 behind the start
    of such a struct is wrong. This is the only score of real contracts that notices a wrong or a missed member.
  - It marks structs whose slot assembly hashes together with more bytes, such as Solady's sets. A mapping there is
    neither right nor wrong, because the layout cannot tell a key from a constant. It counts as `unlisted_slots`.
  - It marks variables and members that no function mentions which the contract can run. They no longer count as
    attainable, so **read each miss that is left.** Some are still no fault: the optimizer removes an access behind a
    constant condition, and `roles[ROLE]` may be hashed in advance.
  - Places that are no constant are counted as `slots_not_constant` and left out. It prints totals only, so it can run on
    a blind holdout. Each contract needs its own release of solc, or a later one of the same line.
- A deployed library has no variables. The small slots it reads belong to its callers, so `activity-eval`
  lists them as observed but not as attainable. Libraries built with via-IR are not recognized.
- Layouts of generated Solidity contracts list every slot, so there undeclared hashes are wrong too. They
  add two scores: `namespaces` for `erc7201_slots`, and `writes` for the `access` of each recovered
  variable. A variable reported as read-only although some function writes it is a missed write.
- `code` scores what a contract can do: whether its own code has a `CALL`, `STATICCALL`, `DELEGATECALL`,
  `CREATE` or `CREATE2`, and `SELFDESTRUCT`, against the counters in `symbolic`. Bytecode also holds
  constants and the creation code of deployed contracts, whose bytes are no instructions of this contract.
  The source maps of solc and Solar have one entry per instruction, so their length tells where the contract's own
  code ends. Without a separator behind it, that code must be closed: it ends in a halt or a jump, and all static
  jumps stay inside.
  This covers every solc version, but not Vyper. Both precision and recall can reach 1.0. A contract
  counts once per operation. solc also leaves functions in the code that nothing calls. An operation that only
  occurs there is `undecided` and does not count: it cannot run, unless the constructor stored a pointer to the
  function, which the runtime code does not show. Solar takes addresses from tables too, so there everything counts. `misplaced_functions` and `misplaced_events` were reported at an address
  in the data, and must be 0.
- `proxy-eval` labels a contract by tracing a call with an unknown selector: it is a proxy if it
  delegates that calldata, or routes `facets()` like a diamond. Factories, routers, and libraries
  that merely contain a `DELEGATECALL` or a proxy's creation code are not. Some proxies only serve their
  owner, so the addresses in the code and in the storage that it reads call too. If another contract decides
  who may call, the proxy is missed and lowers `precision`: look at each one on dev. `targets` counts the
  proxies whose current implementation can be found from the analysis: embedded in the code, in a
  slot to probe, or behind a beacon in such a slot.
- `compile-rate` also scores what the compiled skeletons declare, because a skeleton without a single
  name, parameter, or return type compiles too:
  - `interface` compares solc's ABI of the skeleton with the verified ABI by full signature. An
    `unresolved_<selector>()` declaration is a wrong signature. `wrong_name` counts names that share
    the right selector but are not the declared function. Skeletons that do not compile declare nothing.
  - `returns` covers every function, `unnamed_parameters` only those without a name. A signature
    database cannot supply either, so these two measure type recovery from bytecode. Two empty type
    lists are not counted as a match.
  - `fallbacks` compares `fallback` and `receive` by kind and mutability. Recall cannot reach 1.0, because
    a declared fallback may do nothing but revert, and newer solc merges the two if both are empty. A
    fallback of solc 0.4 or 0.5 that refuses calldata acts like a `receive` and counts as wrong.
  - `functions`, `events`, and `errors` depend on the signature database in `EVM_ATLAS_SIGS_DB`. A
    database that contains the evaluated contracts' own verified signatures makes these scores
    circular. Always state which database was used.
  - `returns.mostly_wrong_contracts` counts contracts in which most declared results (of at least four) have
    another encoding. Anything above zero is one fault per contract, such as a walk that takes one function
    for another, and disappears among the totals of all functions.
  - `storage_types` compares the types of the declared variables with solc's `storageLayout`, in slots that the
    analysis found with the right kind. `eval` only scores the slots, so a skeleton that declares
    `uint256` and `mapping(uint256 => uint256)` everywhere passes there. Its scores go from strict to lenient:
    `exact`, `same_encoding` (types that no bytecode can tell apart are equal; **judge by this one**),
    `same_bytes` (only the place and size, and for mappings the size of what they contain), and for
    mappings `same_keys` (the keys and the nesting, whatever the value). Variables that share a slot count
    one by one. `mostly_wrong_contracts` counts, for values and for mappings, the contracts in which most
    types (of at least four) have another encoding. `wrong_storage_types` lists the wrong slots, on dev
    only. **Vyper is judged after `refine-layouts`.** Solidity can declare what Vyper stores: with a gap behind a
    `bool` or an `address` whose neighbour would fit into the same slot, and with a struct of one member as the element
    of an array. A variable that the skeleton calls `__gap_..` is not counted if nothing is there.
  - `consistency` needs no ground truth: declared events must have the topic count of their `LOG`, and
    recovered slots must hold a variable. Anything below 100% is an emitter error.
- `activity-eval` compares analyses with what the code was seen doing in traced mainnet blocks, so it
  also covers unverified contracts and cannot be wrong about what a declaration implies. Every entry
  in `failures` is something that happened on chain and that the analysis misses or rules out:
  - `selectors`, `events`, `errors`: called, logged, or raised, and not found. Again compare
    `attainable_recall` with 1.0. `observed` also counts calls to contracts that do not dispatch on a
    selector, whose first four bytes mean something else.
  - `mappings`, `values`: storage variables that were accessed, and not found with the right kind. The
    slot number comes from the preimages of the hashes that the code computed, so this works for every
    compiler, Vyper too. Only slots that are constants of the code
    count, and members of a struct at a large constant such as an ERC-7201 base. An element of a fixed-size array can still be counted as a variable of its own, when its
    slot happens to equal some other constant.
  - `writers`: functions that stored, logged, created, or sent value, but are labelled `view` or `pure`.
  - `readers`: functions that accessed storage, but are labelled `pure`.
  - `paid`: functions that accepted value in a CALL but are not labelled `payable`.
  - `stored`: recovered variables that were stored to, but whose `access` is `read`. Zero in catalogs that
    were sampled before stores were recorded.
  - `fallbacks`: contracts that accepted a call without a selector, or with one that is not in their code,
    although the analysis says that they accept no such call.
  - There is no precision, because functions nobody called are unknown. A selector that the code uses
    for an outgoing call or an expected callback can be counted as missed by mistake.
  - **`trace-activity` gives other catalogs such facts,** also those from `sample-created`, where nothing else says
    which events, errors, and variables are missed. It calls each function on the state of a recent block, like
    `behavior-eval`, and stores what the code does. The engine under test only chooses the types of the arguments if
    there is no ABI. Another run adds to what is known. Most functions that change something refuse a stranger, so
    this shows few events: read the counts, not only the rates.
  - **`trace-activity --steered` gets behind the conditions,** so use it if time allows. More calls lead each function
    the other ways, as in `behavior-eval`: with other arguments, callers, and storage, with stand-ins in place of the contracts
    that it asks, and with calls that fail. On 62 functions of 25 random dev contracts, 59 instead of 41 accepted a call,
    26 instead of 9 were seen writing, and 20 instead of 8 events were logged. No state on the chain has to lead there, but
    the code can do it, and an analysis claims no more than that. It takes several times as long.
    An empty text as a key makes `keccak(key . slot)` the start of an array at that slot, so a mapping with `string` keys
    can be listed under missed `values`.
- `flow-eval` compares the code that the engine reaches from each function's entry with the jumps that
  traced calls took. Everything else is recovered from reached code only, so look here first when several
  scores drop together. `trace-flow` records the jumps, in seconds for 60 blocks.
  - `claimed_complete_wrongly` counts functions for which the analysis reports no unknown jump although
    a block that ran is missing. It must be 0: mutability relies on that claim.
  - `misses` holds the points where a path is lost, not everything behind them. `unknown_target` is a
    jump whose target was not derived, `out_of_states` a block that a larger budget reaches, and
    `not_decoded` an address without a block. `excluded_branch` is a branch whose condition is constant
    on every path that was followed: usually another path was lost earlier, else the condition was
    evaluated wrongly.
  - `computed_jump_recall` is about the exploration of the whole contract, which events and errors come
    from, and `out_of_states` counts the contracts where that was cut short. 1.0 is not reachable: jump
    tables that only the dispatcher analysis reads count as unresolved here.
  - It scores the `evm-re` that `evm-eval` was built with: `EVM_EVAL_BIN`, or the one next to the
    `evm-atlas` in use. Blocks that no traced call ran are unknown, so there is no precision.
- `type-eval` scores the types that the engine infers for parameters and results against the ABIs. The emitter
  needs them for functions whose signature is in no database, and no report contains them. `compile-rate` sees the
  results in skeletons, but parameters only where a function has no name, which are few.
  - `right` and `wrong` count functions. One wrong type makes a list wrong, and so does a wrong number of words.
    The rest is not known, also where the engine says nothing but `?`: that is about the whole list. `precision` is `right` over both, and `recall` is `right` over `declared`. Functions that
    neither take nor return anything do not count, unless the engine claims something about them.
  - `words_*` count single words, in functions with the right number of them. Types that no code tells apart are
    equal, by the same rules as in `known-errors`, so a perfect score is possible for them.
  - Some types leave no trace. A member of a struct in the calldata that nobody reads is not known, and Vyper before
    0.3.4 does not show parameters at the end that nobody reads. So do not aim for a `recall` of 1.0.
  - **On dev, `patterns` counts equal differences of one compiler, those in most contracts first.** Many contracts
    with one pattern have one cause: `versions` shows since when, and `example` is a function to start with.
  - Like `flow-eval`, it scores the `evm-re` that `evm-eval` was built with.
- `call-eval` checks the parameter and return types that skeletons declare against the data of calls that
  succeeded. This needs no ABI, so it also judges types on code that nobody verified. `trace-calls` records up to
  16 distinct calls per function, in seconds for 60 blocks. Each list of types gets the worst result of its calls:
  - `unfit`: the data does not decode: a value is out of range or an offset leads nowhere. With the types of
    known signatures this happens to 6 of 4531 functions, so nearly every one is a wrong type.
  - `unread`: it decodes, but some bytes belong to no value. A missing parameter does this, but so do callers
    that append a tag to their calldata, and contracts with their own format: 2.9% with the types of known
    signatures. Compare this rate between engines, not with 0.
  - `fit`: nothing contradicts the types, which does not prove them. Small numbers fit any integer type, and
    types with the same encoding always fit. `compile-rate` is the score for exact types.
  - `coverage` is `fit` over the functions that were seen with any data (`seen`). Always pass `--no-sigs`, or
    the parameters of functions with a known name come from the signature database.
- `behavior-eval` runs the function bodies that skeletons have. It takes up to 4 calls per function from the
  traced blocks, and repeats each on the state in front of its block, with the same sender and value: once with
  the original code and once with the compiled skeleton in its place. This is the only score of what
  functions do: all others can be perfect for a skeleton with empty functions.
  - `same`: success, returned data, logs, all changes of the state, and the calls to other contracts that could
    change something are equal: target, value, and data. Gas is not compared.
  - Only the function under test comes from the skeleton. If the code asks another contract and that one calls
    back, all other functions are the original ones, under their own selectors. So a verdict never depends on
    whether other functions have bodies or known names.
  - `wrong`: a call differs. On dev, `failures` shows one for each function.
  - `misfit`: the data cannot be read as the parameters that the skeleton declares, and it refuses the call. Some
    contracts give a well-known selector to a function that reads packed data. No body can be right there, so
    this is not `wrong`, but look at `misfits` on dev: an inferred type can be the reason as well (`call-eval`).
  - `failed` skeletons do not compile, with code generation. On dev, `not_compiled` says which and why.
  - `idle`: equal, but an empty body would do the same in these calls, so this shows nothing. `not_replayed`:
    the node could not run the calls.
  - `calls` counts the `replayed` calls, and the `refused` ones by error code. Read it before any verdict: with
    too many calls at once a node refuses some, and a score of the rest looks as good as a full one. A
    function can be `same` although some of its calls were refused. Calls `before Byzantium` are not run, because
    the code that puts the skeleton in place needs `RETURNDATACOPY`.
  - That code can change what a call does, for example if the contract gets ether with 2300 gas. So before a
    difference counts, the original code runs behind it as well. If it does not do there what it does at its own
    place, the call is refused as `changed by the code in front`.
  - `empty`: the function was called, and the skeleton has no body for it.
  - `precision` is `same` over `same` and `wrong`. **It has to be 1.0**, because an empty body is the honest
    answer if the code was not understood. `coverage` is `same` over all functions that were called.
  - Names come from the signature database, and a wrong one can make a body wrong. Score with and without
    `--no-sigs`.
  - Skeletons are compiled for the EVM of the block. Otherwise all of them fail at `PUSH0` in old blocks.
  - `same` covers the arguments and the state of real calls only. Random calls, as in differential fuzzing,
    reach other states, but only calls that seem well-formed: use both.
  - On a catalog from `sample-catalog` there are no traced calls, so it makes up 3 to 6 calls per function from
    the verified ABI, on the state of one recent block (`--block` repeats an earlier run). This covers old
    contracts and Vyper, which real traffic hardly touches. Owners and tokens that the contract names in its
    own getters are callers and arguments. One call has data behind its arguments, and one sends ether.
    It runs contracts from `generate-catalog` as well, although nobody deployed them, because the code is put in
    place for each call. **Every new seed tests function bodies on programs that nobody has seen.**
    If the original code accepts the ether although the ABI does not say `payable`, as functions of
    libraries do, the calls are repeated without it: no declaration can match that.
  - Nobody verified most contracts from `sample-created`, so calls to them are made from the types that the
    skeleton declares. A wrong type makes unusual calls, but both codes have to do the same with them.
  - Calls that the original code accepted are repeated with something in the empty slots that it read, the same
    for both codes. Without this, nearly every mapping getter looks right, whatever it reads, and so does a body
    that forgot to add a variable that happens to be zero.
    If the original code refuses that, the call is left out, because no list is as long as the ones say.
    `stored` in `failures` lists the slots that differ from the chain.
  - What goes into empty slots are ones, which are valid for each type. A body that reads a number as a `bool` looks
    right then, as both are 1. So functions that are the `same` run again in up to 2 states, with a 2 for each byte
    that was 1. No `bool` is ever 2, so a difference only counts if the original code does something else with this
    2 than with the 1, for a single byte: solc cleans a `bool` before it returns, compares, stores, hashes, or logs
    it. `doubled` counts these functions, and `wrong` ones are also in the total. In `refused`, `only a flag` counts
    calls in which the skeleton read a real flag as a number, which does no harm.
    - Not noticed: two numbers that are only compared with each other, and numbers that the original code refuses to
      be 2. Left out: Vyper, which returns and logs a `bool` as it
      is stored, solc before 0.4.4 and Solar, which were hardly tried, code that does not name its compiler, and traced
      calls.
    - False alarm: inline assembly that uses a `bool` from storage as it is, as in `mul(amount, isOpen)`.
  - A condition like `block.timestamp >= slot_4` hardly ever changes its answer with such calls. So each
    function gets up to 8 more rounds: the operands that the **original** code compares are
    traced, and the value on one side is written into the argument or slot where the other side came from, also
    one more and one less. Comparisons that nothing reached before are steered in turn. This does not depend on
    the body: one that lost its condition looks as if there was nothing to steer.
  - Where the number came from is known if calldata, storage, or the answer of another contract has a part in it: the
    tracer follows each word on the stack, and in memory, back to where it was read, and writes down how the code
    computes it. In `SUB(S(),ADD(24,C(4)))`, `S` is the size of the calldata and `C` the word at a place in it, and
    `ADD(L(7),15180)` is slot 7 plus one day. What a stand-in answers is written there before the call like a slot, so
    its words are slots with numbers above 2**256. This formula is then solved for the word, length, place, or size that
    the caller chooses, or for the slot or answer, and only calldata that every decoder can read is sent. A formula counts
    only if it gives the number that the code compared. Numbers that no formula describes are found by their value. A
    slot or answer is only solved for if no argument turns the condition, and no value that is tried anyway. These states
    come last, in up to 4 more rounds, so that they take none from the others.
  - The same is done for sizes, where a body is easily right for the few that somebody tried: the lengths of texts
    and lists in the arguments, also if the code compares a multiple or a sum of them, the size of all calldata, the
    length of a text in storage (as solc stores it), and how much a call returned. The first call gives each text and
    list a length of its own, so that a comparison shows whose it is. Values that are equal change together and
    alone, and all equalities that the code asked for become true at once, because
    `and(eq(a.length, b.length), eq(b.length, c.length))` has no branch in between. Lengths go up to 32 KB, and
    256 items for a list. Storage is only changed for comparisons behind a read, and answers for those behind a call.
    A branch on a plain value, such as `require(isOpen)`, counts as a comparison with zero.
    A zero that is packed with other values is replaced where the code took it from. Code that several checks
    share, such as `isAdmin(a)` and `isAdmin(b)`, counts as a new place up to 4 times in a call.
    `conditional` counts the verdicts of these functions. Only made-up calls are steered, not traced ones.
  - The same is done for places. A text or list is where its offset points to, and solc's decoder takes any place in the
    calldata, so whoever calls can choose it like a length. If the code compares the offset, the place of the length,
    or that of the data, the text goes to where the other side of the comparison says, and two of them also to the same
    place. Functions that are the `same` then get up to 12 more calls: each text and list further behind, in front of the
    others, where the first one is, and in the head, where other arguments are its length and data. Only data that
    every decoder can read is sent. `moved` counts these functions, and `wrong` ones are also in the total.
    The body has to do the same there: it is compiled with a decoder that takes such calls, too.
    - Traced calls stay as they were made.
    - Not noticed: conditions on what an operation without a known way back makes of the calldata, of storage, or of an
      answer, such as a hash or a signed division, those on what a library returns, and those that need two numbers to
      change at once, which is only tried with empty texts and lists.
  - The same is done for the bits of a word that its type does not have, such as the upper 96 of an `address`. Decoders of
    solc before 0.8 ignore them, so code that reads the word can do something else at one value of them. Functions that
    are the `same` get calls with random bits there, in all words and in one at a time, also in lists. Then these
    bits, or a part of them, become what the original code compares with them, for up to 8 rounds. A skeleton refuses such calls, so
    its body runs in a second build, with `pragma abicoder v1;`, whose decoder ignores the bits as well.
    `unused_bits` counts the functions whose original code took such a call, and `wrong` ones are also in the total.
    - What the original code refuses is left out, so most contracts of solc from 0.8 on do not count here. Neither
      do skeletons that the old coder cannot compile: those with a struct or a nested list in any function, and
      those that need the via-IR pipeline.
    A caller that the code compares with a constant or an immutable, as in `msg.sender == VESTER`, is steered
    too: the calls are made by that account. So is the ether that is sent to a `payable` function.
  - A function that calls other contracts mostly ends there: they refuse a stranger, or the address is a made-up
    argument without code. So the first call to each address and selector puts a stand-in there, for both
    codes. In turn it returns ones, returns numbers that all differ, returns a valid text or list with three items,
    refuses, and has no code. After that, its
    answers are steered like storage. There are up to 6 more rounds. The caller accepts or refuses ether, and the
    contract gets some to send. An argument that names address zero or the contract itself names somebody else
    then. `answers` in `failures` lists all this as address, selector, words, and the
    number of bytes that are returned.
  - All calls that are new in a round get the same kind of answer. So a function that needs a flag from one contract
    and a text from another can stay out of reach, and so does one that expects two texts, or a list of texts.
  - Nobody notices a slot that is read or written behind a call instead of in front of it, unless somebody looks
    at the storage and changes it during the call. So functions that are the `same` run again in up to 2 states, and
    now everybody who is called first logs and changes the slots that the original code uses, and sends one wei.
    The code in front of both versions does that when it gets a message that no caller sends, so no function that
    writes to these slots is needed. `rewritten` in `failures` lists them. If the original code refuses that, the
    slots change one at a time.
  - `called_back` counts these functions. `wrong` ones are also in the total. They are `unseen` if the call never
    went on after such a change, for example because `transfer` leaves no gas for it.
  - A stand-in gives the same answer to the same question, so a body that asks once and uses the answer twice looks
    right. Nobody promises that, not even for a `STATICCALL`: reading a slot costs less gas the second time in a
    transaction, so whoever is asked can tell. Functions that are the `same` and call others run again in up to 4
    states, and now everybody says something else when asked the same again: zero, or one in place of a zero.
    `asked_again` counts these functions, `wrong` ones are also in the total, and `waver` in `failures` marks such a
    call. Not noticed: a repeated question whose answer is a text, which stays the same.
  - Calls can fail, and a body that ignores that looks right as long as every stand-in answers. The rounds above try it
    last, so a function with many comparisons never gets there. Functions that are the `same` and call others run again
    in the state in which they did the most, and one kind of question after the other fails: it is refused, then answered
    with nothing at all, and then nobody stands at the address, up to 12 times. `address.call` takes the last two for a
    success. The caller can only refuse ether. `failing` counts these functions, and `wrong` ones are also in the total.
  - `calling` counts the functions that are `same` or `wrong` and were seen calling others in a way that could
    change something.
  - `writing` counts functions whose body can emit an event or change a state. They are steered as well, and
    most of them refuse a stranger. If all calls are refused, both codes give the same reason, and the function
    is `same` although nothing that it writes was compared. Here that is `unseen`. So read `writing` for
    bodies that write: `same` means that some call showed an event, a changed slot, or a call to another contract. Dev reports list the
    others in `unseen_writes`. Functions that write and those that only read take turns in what is run.
  - `malformed` says what happens to arguments that no ABI encoder writes. Only functions that are the `same`
    for good calls are asked, with made-up calls. In `dirty` data one bit outside of an `address`, `bool`, or
    other narrow value is set, `short` data ends inside the arguments. A skeleton `refuses` what the original
    code accepts, `accepts` what it refuses, or `differs` in another way. This does not count as `wrong`,
    because no caller that knows the types sends such data, but it changes who can call: solc before 0.8
    ignores unused bits. Whether the original code does something else with them is a matter of `unused_bits`. Words
    behind an offset are not changed. `malformed_failures` lists the calls on dev.
  - It takes `--contracts` of them, equally many of each compiler, so totals are not those of the catalog:
    read `by_stratum`. At most 3 bodies per contract are run, those with conditions
    first, then those with arguments. The others are `not_chosen`, and `coverage` is then null. `have_body` is
    the share of functions with a body, run or not.
  - These calls are made by a small contract in the place of the caller, one after the other. So `msg.sender`
    is not `tx.origin`, and a call sees what the ones before it changed. A caller that is itself a contract
    in the original state does not answer if it is called back.
- `dispatch-eval` calls the functions that the ABI does not list, and the ABI's functions that were missed, on
  the state of one recent block. ABIs omit functions: those of a library that change state or take storage
  pointers, and those that a proxy compares with by hand. So `eval` counts them as wrong although they exist.
  The code itself decides: it knows a selector if the call takes a jump that no call with an unknown one takes.
  - `confirmed`: not in the ABI, but the code knows it. `not_in_code`: in the ABI, but the code does not tell it
    from unknown ones, for example because it does the same as the fallback and solc dropped the comparison.
  - `unconfirmed` functions lower `precision`, which is a lower bound. Look at each one on dev: some code only
    compares a selector in the middle of its own transaction, or for certain arguments. Calls are made by a
    stranger, by each address that the code or its storage names, in transactions that those started, and
    with the empty slots filled.
  - A contract without an ABI has all its functions called, up to `--contracts` of them, spread over compilers.
  - `overlooked` functions are in no ABI and not reported, but the code has the selector as a constant and knows
    it. They lower `recall`. For a contract without an ABI this is the only sign that a function is missing. Only
    a stranger calls them, with empty storage, so one that needs the owner's address or a set flag is not noticed, nor a
    selector in a table, as Vyper has them. `constants_not_judged` counts contracts that the node did not try,
    mostly because of its rate limit. On dev, `not_judged_contracts` names them. Run nothing else on the node.
  - What a call does after it passes its selector on does not count, as that can depend on the implementation of
    a proxy. A selector that only the storage knows, as in a diamond, is not overlooked.
  - Vyper chooses a list by the remainder of the selector, and jumping to a list that no unknown selector reached
    looks like a comparison. So 256 unknown selectors in a row are called too, which reach each of up to 256 lists.
- `source-eval` looks for the events and errors that an ABI does not list in the contract's sources (`--sources`,
  see [Sources of a catalog](#sources-of-a-catalog)). ABIs omit some: solc lists events of libraries only since 0.8.20,
  and never an error that is encoded by hand. So `eval` counts them as wrong although the authors wrote them down.
  **Judge the precision of errors by this score.**
  - A Vyper contract can hand an error to `raw_revert` itself, and no ABI lists that one. `vyper_errors` counts it as
    `raised` if such a statement has it, else as `absent`. Nothing else of Vyper contracts is judged.
  - `slots` does the same for storage slots that solc's layout does not list, because assembly picks them:
    those of proxies, of diamond storage, and of ERC-7201 namespaces. Right are a `constant` that is a hash or is
    used as a slot, a `text` that hashes to it (EIP-1967 and ERC-7201 included), and an `element` of a mapping
    whose key is in the sources, such as `config["owner"]`, which solc hashes in advance. A member of a struct is
    up to 255 slots behind. Without a layout, only slots that must be hashes are judged. An element behind two such
    keys, `allowance[address(0)][address(0)]`, is not recognized and counts as `absent`.
  - **Read the source of an `absent` slot before you call it wrong.** On 2026-12-29 the merge of all open engine branches had
    32 of them among 58,500 slots of dev, and all 32 were right: 12 are written through a pointer without a value, which solc before
    0.5 accepts (`Message m; m.time = 1;` writes slot 0), 11 lie more than 255 slots into a struct, 5 are hashed twice with
    the value of an immutable, and 4 are elements behind several constant keys.
  - Measured on generated contracts, whose layouts list all: every one of 559 right slots was found, and 452 of
    502 wrong ones were `absent`. The other 50 were near a real hash, so **a wrong member of a struct passes** here. `eval` notices it after
    `refine-layouts`.
  - Right: `declared`, `text` (the signature is spelled out, as in `keccak256("E(uint256)")`), and `constant`.
  - Wrong: `embedded` lies behind the contract's own code, so it belongs to a contract that this one deploys.
    `function` is the selector of a function: a call taken for a revert. `absent` is nowhere.
  - `control` looks for the items that the ABI does list. As far as `declared` is below `listed` there, the
    parser misses declarations, and `absent` proves nothing. The ones that are `embedded` there show
    how often that rule hits an item that the ABI does list.
  - `unjudged` items are in contracts without sources (`no_sources`), or that could not be asked for at the API
    (`not_fetched`). Repeat the run if there are any of the latter.
- `mutability-eval` lists the labels that differ from those of `refine-labels`, with the reason why solc refuses a
  stricter one. `eval` and `compare` judge by the same labels.
  - `reported` is the analysis, `declared` is the ABI, both compared to the same truth.
  - `too_loose`: solc accepts a stricter label. Not always in the reach of an analysis: a call to a linked
    library is a `DELEGATECALL`, which may write, and before 0.5 a call to a `view` function is a `CALL`.
  - `unproven`: stricter than what solc accepts, which is the dangerous kind if it is wrong. Look at each
    `check` on dev. Code that never runs, a value that is not used, or a hook that another contract of the
    sources overrides explain it without a fault. An `immutable` of 32 bytes looks like a constant.
    `override` says nothing about the body, only that a function which this one overrides, or which overrides
    this one, needs the label. It is rare, because solc judges such a body once more without the others.
  - `without_labels` counts the contracts that are left out. Functions with `payable` are not compared.
- `cost-eval` analyzes each contract in a process of its own and reports CPU milliseconds, crashes, and
  timeouts. Compare engines only within one run, with `--baseline`: times from different runs also
  differ by what else the machine was doing, and small differences stay noise even then. Look at
  `p99`, `max`, and `slowest`, not only at `cpu_ratio`: a search that runs into its limit costs the same
  on 500 bytes of code as on 24,000, and hardly shows in a total. `max_peak_mb` is never less than what
  Python itself uses. `EVM_ATLAS_BIN` selects the engine; there is no `--fresh`, because stored analyses
  are not used.
  - Time limits are in wall time, so on a busy machine a slow contract can count as a timeout. Look at
    `over_1s`, which counts by CPU time, and measure again before you call it an endless loop.
  - `--command emit` measures the analysis and the skeleton together, without names. Run it, too, when the
    emitter changes: an endless loop there does not show in `analyze`.
- Scores that need skeletons give up on `emit` after 30 seconds. `compile-rate` counts it as `EmitTimeout`,
  `behavior-eval` and `call-eval` as `failed`. Look at such a contract with `cost-eval --command emit`.
- Strata are compiler family, minor version, and pipeline (`solidity 0.8` vs `solidity 0.8 via-ir`). Some settings
  ask solc 0.4 for the IR pipeline. It has none and ignores that, so these contracts count as ordinary ones.

On a holdout these commands omit per-contract output and pool strata smaller than five contracts,
and `llm-lift` / `llm-diagnose` refuse to run. This prevents accidental leaks. It is not access
control: `evm-atlas disasm` or `sqlite3` can still open the file, so don't.

## Building a catalog

```bash
uv run --with duckdb evm-atlas-py sample-catalog --split holdout --db "$HOLDOUT" --exclude-db "$DEV"
uv run --with duckdb evm-atlas-py sample-catalog --split dev --db "$DEV" --exclude-db "$HOLDOUT"
uv run evm-atlas-py check-split --db "$HOLDOUT" --against "$DEV"     # exits 1 on any overlap or damaged code
```

Draw the splits one after the other. Two runs at the same time cannot exclude what the other one takes: this
once put 2 of 244 contracts into both. Remove such contracts from the holdout, not from dev, where they may
have been looked at.

`without_layout` in the output counts the contracts that no score of storage can judge until `refine-layouts` has made
a layout. The shared catalogs did without this for 28 draws, so a third of them was in no such score, and no Vyper
contract at all. Do it for each draw, with the sources of the next section.

Contracts come from [Sourcify's Parquet export](https://docs.sourcify.dev/docs/repository/download-dataset/),
read in place with DuckDB, and their bytecode from the archive RPC. Do not loop over the Sourcify
API to collect contracts: it is for single lookups, and Sourcify asks bulk users to use the export.

### Sources of a catalog

```bash
uv run --with duckdb evm-atlas-py fetch-sources --db "$DEV" --to "$SOURCES"
```

`refine-layouts`, `refine-labels`, `source-eval`, and `recompile-catalog` need what the authors compiled. This
command reads it from the export and keeps it in a file next to the catalog, each source once: 6,403 dev contracts
took 3 minutes and 76 MB. Hand it to the others as `--sources`. After a new draw run it again, it adds what is missing.

- Without `--sources` the four commands ask Sourcify's API once for each contract, and refuse to do that for more than
  100. On 2026-12-29 the API itself refused after about a thousand ("not for bulk collection").
- The inputs are those that the API gives: of 4,462 answers kept from earlier runs, 4,445 are the same in every source,
  setting, and name. The others are contracts that were verified in several ways. Here the one counts whose name and
  version the catalog has.
- An input is kept only with all of its sources, each checked against its hash. `incomplete` and `not_in_export` count
  the rest, and the next run looks for them again.
- The file belongs to the split of its catalog. That of a holdout holds the sources of blind contracts, so do not open it.

```bash
uv run evm-atlas-py refine-labels --db "$DEV" --sources "$SOURCES" --solc ~/.solc-select/artifacts/*/solc-*
```

This stores the strictest mutability of each function in the catalog, once for all engines. Every function starts as
`pure`, and what solc's own check refuses is loosened until nothing is. A function also gets the label of those that it
overrides or that override it, 16 % of all from solc 0.4 to 0.6. So solc then judges its body alone, in a copy with a name
of its own. That takes four runs without code generation for most contracts and nine for those with copies, half a second
of CPU time on average, and the release that the contract was built with. The command only looks at contracts that have no
labels yet, keeps what it has when it is stopped, and prints totals, with the reasons why some have none. So run it after
each draw, like `refine-layouts`.

### Other catalogs

Unique proxies are rare among random contracts, so measure them on their own catalogs, built with
`sample-catalog --proxies`. Those contain no other contracts: take precision from the general
catalogs and recall from these. Pass every catalog of the other split to `--exclude-db`.

```bash
uv run evm-atlas-py sample-active --split dev --db "$ACTIVE_DEV" --exclude-db "$HOLDOUT"
uv run evm-atlas-py sample-active --split holdout --db "$ACTIVE_HOLDOUT" --exclude-db "$DEV"
```

`sample-active` instead takes all code that ran in random blocks (`--blocks`) and records what it
did. It needs `debug_traceBlockByNumber` and no other source. The hash of its opcode skeleton assigns
each code to one split, so the splits are equally distributed and new draws never overlap. Run
`trace-flow --db "$ACTIVE"` and `trace-calls --db "$ACTIVE"` after each draw: they trace the same blocks
again for `flow-eval` and `call-eval`. `behavior-eval` traces them itself.

```bash
uv run evm-atlas-py sample-created --split dev --db "$CREATED_DEV" --exclude-db "$DEV" "$HOLDOUT"
uv run evm-atlas-py sample-created --split holdout --db "$CREATED_HOLDOUT" --exclude-db "$DEV" "$HOLDOUT"
```

`sample-created` takes the code that random blocks created, verified or not, and needs `trace_block`. Most
creations are clones, so 1,500 blocks give 90 to 160 new contracts for a split. Clones with other data behind
their code, such as the arguments of a minimal proxy, count as one. As these have no ABI, score them with
`dispatch-eval`, `proxy-eval`, `behavior-eval`, and `cost-eval`, and with `activity-eval` after `trace-activity`. The
others find nothing to compare with.
Do not add them to a catalog from `sample-active`: scores that repeat its traced calls leave out what has none.

Each run of `sample-catalog` takes candidates from the whole export in random order until each stratum's
quota is full. That takes about 45 seconds and 3 GB of memory. `--ranges N` reads only N random 1M-row
ranges, which mostly miss the compilers that few contracts use. `without_quota` in the output lists strata that
no quota asks for, with at most 5,000 candidates each. **Look at it:** no score can show a compiler that is
never drawn. Contracts in plain Yul have no ABI in the export and cannot be scored. Rerunning tops up. Raising a `--quota`
adds fresh contracts, which is how the holdout is rotated. Before adding a new draw to the holdout,
sample it into its own catalog and score it once: a gap between the two draws shows what the old one
no longer measures. If a stratum is weaker there than on dev, enlarge that stratum of dev and
diagnose on dev.

### Generated contracts

```bash
uv run evm-atlas-py generate-catalog --db "$GENERATED" --seed 1 --solc /path/to/solc-0.5.17 /path/to/solc-0.8.28
uv run evm-atlas-py generate-catalog --db "$GENERATED_VYPER" --seed 1 --vyper /path/to/vyper-0.2.8 /path/to/vyper-0.4.3
uv run evm-atlas-py eval --fresh --db "$GENERATED"
uv run evm-atlas-py behavior-eval --fresh --no-sigs --db "$GENERATED"   # needs the node, and an engine that writes bodies
uv run evm-atlas-py abi-names --db "$GENERATED" > names.txt             # one signature per line, for a signature database
```

The names of generated functions are in no signature database. An engine that takes the types of parameters from
there writes hardly any body without them, so import `abi-names` first and leave out `--no-sigs`. It works on every
dev catalog with ABIs, and refuses blind ones.

`--solc` also takes [Solar](https://github.com/paradigmxyz/solar), another compiler for Solidity with its own code
generator. Its contracts get the stratum `solar 0.8`.

`generate-catalog` writes random Solidity and Vyper and compiles it with random settings: optimizer off
or at extreme `runs`, via-ir, and old EVM versions, for any solc from 0.4.22 on, and every optimizer
mode and Venom for any Vyper from 0.2.4 on. Real contracts rarely use most of these. The ground truth is exact: every declared event, error, and variable is used, and
every mutability is as strict as possible. A miss, an extra event, or a wrong mutability is therefore
an engine error, not a limit of the ABI, and 1.0 is reachable. It needs no network and takes
about a minute for 400 Solidity contracts on an idle machine. Vyper starts slowly: allow 2 CPU seconds per contract.

- The Solidity programs also cover what makes control flow and storage hard to follow: recursion, calls
  through function pointers, `try`/`catch`, loops with `break` and `continue`, reentrancy locks in
  persistent and transient storage, and libraries that receive storage by reference.
- From solc 0.7 on, 40% of them use inline assembly the way gas-saving libraries do: they build errors,
  events, and mapping slots in scratch memory, and leave the selector of an outgoing call there when they
  pass on its revert data. That selector is not an error of the contract.
- Their storage also lies in structs at ERC-7201 and `keccak256("...")` slots, and behind `layout at` from
  solc 0.8.29 on. solc prints no layout for such structs, so a second contract in the same source declares
  them as ordinary variables, and their slots are moved to the base.
- About half of the Solidity contracts deploy others, with or without `CREATE2`, and thus contain their
  creation code. These are generated the same way and can deploy further ones. Nothing in that code
  belongs to the deploying contract, so every event, error, slot, or operation reported from it lowers
  precision.
- Contracts accept unmatched calls through every kind of `fallback`, `receive`, and `__default__`.
- The layouts of Vyper are stored in solc's format, see `refine-layouts`, with the lock slots that 0.2.16 and 0.3.0 leave
  out. Up to 0.2.15 it prints none, and they come from the source.
- `--rare-settings` also draws revert strings (`debug` or `strip`), single optimizer steps, pipelines for the
  Yul optimizer (`optimizerSteps`, from solc 0.6.7 on: `u`, none, or steps in any order), metadata without a
  hash or with one of Swarm (from solc 0.6.0 on) or no metadata at all (from 0.8.18 on), and from solc 0.8.35
  on the experimental SSA code generator. Few contracts use these, but they lay out code and data in ways that
  ordinary settings do not. Some contracts also keep two error selectors in one constant and
  choose one by where they store it, as Solady does. With via-IR, half of them have functions with more variables
  than fit on the stack. solc then keeps some in memory in front of the heap, sometimes a 0 that it later uses
  as an address. Such contracts take solc several seconds each. Half of the string keys are `abi.encode(..)` of
  one to three words. Some contracts read slots at `keccak256(abi.encode(text))` of a string in storage, which
  no variable has, and some have no mapping, which would tell an engine how to read other hashes. Without the
  option, a seed gives the same contracts as before.
- `--sizes` writes another kind of contract, for `behavior-eval`: small functions that do something else at a certain
  size, or if a text or list stands at a certain place in the calldata, such as `odd_exact0(bytes a)` and
  `odd_shared1(bytes a, bytes b)`, each next to the same one without the condition, `plain_exact0`. If only the
  plain one has a body, the engine knew what it could not tell. If both have the same body, that is wrong, and
  `behavior-eval` has to say so. The name says which kind of condition it is. Needs solc 0.7 or newer.
- `--flags` writes contracts for the types of storage: each small number (`uint8`, `uint16`, or an enum) stands next to
  a flag that is used in the same way, such as `number0_divisor` and `flag0_divisor`. Many functions share code,
  as in real contracts. `compile-rate` compares the declared types, offline, and `behavior-eval` the bodies.
  Needs solc 0.5 or newer, and 0.5.13 for the types.
- After fixing what one seed shows, measure with a new seed.
- The scores do not say how often a construct occurs on mainnet. Check that on dev before ranking
  causes, and use the holdout, not generated code, to judge whether a change generalizes.

### Real contracts with other settings

```bash
uv run evm-atlas-py recompile-catalog --origin "$DEV" --db "$RECOMPILED" --sources "$SOURCES" --seed 1 \
  --solc /path/to/solc-0.8.* /path/to/solar
uv run evm-atlas-py eval --fresh --db "$RECOMPILED"
uv run evm-atlas-py source-eval --fresh --db "$RECOMPILED" --sources "$SOURCES"
```

`recompile-catalog` compiles the sources of a dev catalog again, with settings drawn as for generated contracts
(`--rare-settings` too) and often with a newer release of the same line. Real programs are larger than generated ones,
and most of them use a few common settings. With Solar alone, 404 of 409 contracts compile, while mainnet has a handful.

- The truth is as good as for other real contracts, not as for generated ones: sources declare variables that
  nothing uses. **Compare each contract with its original** (`sourcesOf` in `sources_json` is the address). What only one
  of the two builds shows is due to the settings.
- Read each difference before calling it a fault. Constants that the optimizer moves into a function can make an error
  unreachable, `roles[ROLE]` may be hashed in advance, and immutables have made-up values.
- `--no-metadata` leaves out what names the compiler and changes nothing else. **Score both.** 30 of 32 real contracts of
  Solar have no metadata, and an analysis that asks it for the compiler finds almost no types there.
- `$SOURCES` is the file of the dev catalog. A blind holdout is refused.

### Known errors

`corpus/generated/` holds 45 of these contracts, with their sources, for CI: `cargo test` compares what the
engine reports about them with `known-errors.json`, which lists every error that it still makes. Any other
error fails, whatever else improves. See the list, or shorten it after an improvement, from the root:

```bash
cargo run --release -p evm-eval -- known-errors
cargo run --release -p evm-eval -- known-errors --record
```

- A fixed error passes without `--record`, so branches that fix different errors do not conflict.
- An item that was `missed` may get any other error without failing: finding it is an improvement.
- Items named `parameter` and `result` are words of what a function takes and returns, compared up to types that no
  code tells apart, such as `uint256` and `bytes32`; `(uint8*2)[]` is a list of pairs. For them it is the other way
  around: a wrong type or a wrong number of words may become `missed`, and a `missed` one must not become wrong,
  because whoever reads the emitted source believes the type. Once the number of words is right, a wrong type that
  the wrong list already had in the same place is not new.
- Items named `type of` are the values in storage, by the same rules and by their place: `type of value 0x5.16` is
  byte 16 of slot 5, and `type of mapping 0x2/value+1.20` is byte 20 of the second word behind a key. `/key` and
  `/element` (of a list) work alike. They are read from the text of the skeleton, which says `uint256` where it does
  not know a type, so that counts as `missed`. **A false `uint256` therefore only shows in a result,** such as that of
  the variable's getter. Slots from 2^64 up are not judged, because no skeleton can declare them.
- `--record` never adds an error to a contract that it knows. If a change is right and still causes one, add
  the line by hand and explain it in the pull request. This happens when the old answer was right by accident.
- Do not aim changes at these contracts. They catch what breaks; whether a change generalizes shows on the
  holdout and on a new seed.
- To replace them all, with one contract per compiler given, run `generate-suite` from `py/`, then `--record`.
  Do so for new constructs, never because of what an engine gets wrong. The first 20 are the first draw of seed
  20261225, with the compilers that the file names show:

```bash
uv run evm-atlas-py generate-suite --seed 20261225 --solc /path/to/solc-0.4.26 .. --vyper /path/to/vyper-0.2.8 ..
```

- For a new compiler, `--add` keeps the contracts that are there. The eight of Solar are the first draw of seed
  20261226, with 0.3.1 and 0.3.0 in turns. Look at the bytecode, not at an engine's report, to decide how many are
  needed: these have both ways to write a zero, both kinds of jump tables, and contracts that deploy others.
- Six more are from seed 20261228, one for each release of Vyper that was there already. The generator had learned
  values that nothing compares after they were computed: `-x`, `convert(block.timestamp, int128)`, and
  `unsafe_add(x, y)`. An engine that reads types off checks takes them for `uint256`. It was changed twice after the
  first draw: a function that always fails tests nothing, and the sources had too few of these values.
- The last five are the first draw of seed 20261229, with Vyper 0.2.4, 0.2.16, 0.3.10, 0.4.0, and 0.4.3. Each stores
  every kind of narrow value in a public variable of its own: a loop counter, one word as it is and converted, a number
  for two addresses (`a ^ b`), and an entry whose key is a default argument. Vyper 0.2.4 returns a hash that was
  converted to an `address` as it is, so the engine is right about four words of that contract that count as wrong.
- Six more are from the first draw of seed 20261230 with solc 0.7.6 (twice), 0.8.12, and 0.8.28 (twice), Solar 0.3.1,
  and Vyper 0.3.7 and 0.3.10. `type-eval` had shown two mistakes on real contracts whose forms no contract here had:
  a function that reads a text or a list that belongs to an element of a list, as each batch of calls does, and one
  that reads a word behind its arguments (`slice(msg.data, 36, 32)`). The generator writes the first into every
  contract with structs now, and the second into every one for Vyper 0.3.3 and later. The two of solc 0.7.6 are left
  out: they drew the older ABI coder, which knows no structs.

Totals weight strata by quota, not by mainnet frequency; compare strata, or the same catalog across
engine versions.

Distinct codehashes do not make two sets independent, because clones differ only in immutables or
metadata. A candidate is rejected if it matches the other split, the golden corpus, or an already
sampled contract on any of:

1. codehash;
2. opcode skeleton (opcodes without PUSH immediates or the metadata trailer);
3. contract name plus ABI, which catches the same source rebuilt with other compiler settings.

The third test needs an ABI, so `sample-active` and `sample-created` apply only the first two.

Known limits: the population of `sample-catalog` is Sourcify-verified contracts, and that of
`sample-active` is code in use, neither of which is all deployments. `sample-created` covers those, but the
contracts of one block often belong together, so its numbers vary more than their count suggests; a fork that
renames the contract and changes its opcodes is not recognized as a clone.
