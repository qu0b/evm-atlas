"""Score the function bodies in emitted skeletons by running them next to the original code.

Every other score judges declarations, which say nothing about what a function does: a skeleton whose
functions are all empty can pass them. Here calls that a traced block made are run twice on the state
of the chain in front of that block, once with the original code and once with the compiled skeleton
in its place. A body is right if both give the same result, the same logs, and the same changes.

A catalog of verified contracts has no traced calls. There the calls are made up from the ABI and run
on the state of one recent block, which also covers contracts that nobody calls any more. Without an
ABI, as in a catalog from `sample-created`, they are made up from what the skeleton declares: a wrong
type makes unusual calls, but both codes still have to do the same with them.

This needs no local EVM, only a node that replaces code in `debug_traceCall`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from functools import cache, partial
from heapq import heappop, heappush
from itertools import chain, islice, zip_longest
from pathlib import Path
from threading import Lock
from typing import Any, NamedTuple

import httpx

from .abi_calls import (
    MAX_TOGETHER,
    TOTAL_GAS,
    driver,
    forwarder,
    is_address,
    make_calls,
    moved,
    spoil,
    widened,
    with_unused_bits,
    words_in,
)
from .activity_truth import CALLS, embedded_compiler, frames
from .arguments import is_plain
from .call_truth import Shape, compare, shape
from .compile_rate import Compiled, EmitError, compile_skeleton, emit, needs_via_ir
from .eval_loop import (
    VIA_IR_SQL,
    as_hashed,
    compiler_stratum,
    normalize_abi_mutability,
    with_implied_payable,
)
from .formulas import Spot, State, solved
from .rpc import ArchiveRpcClient, RpcError
from .skeleton_abi import declared_types, original_selector
from .slot_trace import is_library
from .small_numbers import Place, doubled, places_of_ones, tells_apart
from .split import blind_strata, decompress_code, is_blind, keccak_hex, with_rate_limit_backoff
from .stand_ins import (
    PRESENT,
    Answer,
    failing,
    is_contract,
    new_answers,
    other_answers,
    saying,
    stand_in,
    words_said,
)
from .steering import (
    MAX_CHANGES,
    can_write,
    comparison_tracer,
    has_condition,
    other_amounts,
    other_arguments,
    other_callers,
    other_storage,
    stored_text,
)

_WORKERS = 12
_MAX_CALLS = 4  # per function
_MAX_DATA = 1 << 15
_MAX_SHOWN = 200
_MAX_STATES = 8  # to which calls to a function with conditions are steered
_MAX_ASKING = 6  # more of them, if the function calls other contracts
_MAX_SOLVED = 4  # and more, for numbers that are computed from storage or from answers
_MAX_CALLED_BACK = 2  # states in which those who are called change the storage
_MAX_REWRITTEN = 6  # slots
_MAX_WAVERING = 4  # states in which those who are called answer the same question in two ways
_MAX_FAILING = 12  # rounds in which a question fails that was answered before
_MAX_STATIC = 6  # states in which accepted calls are asked for with `STATICCALL`
# Ignores bits that belong to no value, as decoders did before solc 0.8.
_OLD_CODER = "pragma abicoder v1;\n"
_MAX_UNUSED = 8  # rounds of calls with bits that belong to no value
_MAX_DOUBLED = 2  # states in which each 1 in storage is a 2 as well
_MAX_PARTS = 16  # of the ones in such a state, to find the one that matters
_MAX_BODIES = 3  # per verified contract, so that a few large ones do not take all the time
# What a skeleton does with malformed arguments, compared with the original code.
_DECODING = ("same", "refuses", "accepts", "differs")
_WRITING = ("same", "wrong", "unseen", "not_replayed")
# Providers serve the last 128 blocks from other nodes, which may not have all tracers.
_DEPTH = 256
# Who starts a transaction that makes several calls, and who makes them unless the contract knows
# somebody. No code ever ran at either.
_ORIGIN, _STRANGER = "0x" + "a7" * 20, "0x" + "5e" * 20
# Who is asked if an argument that names nobody says who should be.
_SOMEBODY = "0x" + "c0" * 20
# Where the two codes are while a body is tested. No code ever ran there either.
_SKELETON, _ORIGINAL = "0x" + "5c" * 20, "0x" + "0d" * 20
# Clean for a `bool`, a number, or an address anywhere in the slot, and never zero.
_FILLING = "0x" + "01" * 32
_TEXT = f"0x{stored_text(31):064x}"
_MAX_BEHIND = 1 << 10  # slots that a text can have
# Enough for any value that a caller sends, whatever it owned in front of the block.
_BALANCE = hex(1 << 120)
# What a contract owns while stand-ins answer it, so that it can send any amount that is not absurd.
_OWN_BALANCE = hex(3 << 90)
_MAX_SENT = 1 << 90  # with a call, of which a caller makes several
# The first mainnet block of each version of the EVM that solc 0.8 can compile for.
_FORKS = (
    (0, "homestead"),
    (2_463_000, "tangerineWhistle"),
    (2_675_000, "spuriousDragon"),
    (4_370_000, "byzantium"),
    (7_280_000, "petersburg"),
    (9_069_000, "istanbul"),
    (12_244_000, "berlin"),
    (12_965_000, "london"),
    (15_537_394, "paris"),
    (17_034_870, "shanghai"),
    (19_426_587, "cancun"),
)
_VERIFIED = (
    "SELECT gt.codehash, gt.abi_json, gt.compiler_version, gt.compiler, "
    f"{VIA_IR_SQL} FROM verified_ground_truth gt"
)
_ADDRESSES = "SELECT codehash, MIN(address) FROM addresses GROUP BY codehash"
# Such a contract says "Ether sent to non-payable function" where others just fail.
_WITH_DEBUG_STRINGS = (
    "SELECT codehash FROM verified_ground_truth WHERE json_valid(sources_json) "
    "AND json_extract(sources_json, '$.compilerSettings.debug.revertStrings') = 'debug'"
)
# The code in front of a skeleton needs `RETURNDATACOPY` and `REVERT`.
_BYZANTIUM = 4_370_000
# From here on it costs 2600 gas to call an account for the first time in a transaction, unless the
# transaction lists it. `transfer` only sends 2300 along.
_BERLIN = 12_244_000
OUTCOME_TRACER = {
    "tracer": "muxTracer",
    "tracerConfig": {
        "callTracer": {"withLog": True},
        "prestateTracer": {"diffMode": True},
    },
}


class Execution(NamedTuple):
    """A call as the called code saw it. `account` is whose storage it used.

    `stored` slots of it hold other words than on the chain, and what `answers` lists is said by
    stand-ins, not by the contracts that are there. The `rewritten` slots get new words as soon as one
    of them, or the sender, is called. If they `waver`, they say something else when they are asked the
    same again. If it `is_static`, nothing that runs in it can change a state.
    """

    block: int
    account: str
    sender: str
    value: int
    data: bytes
    stored: tuple[tuple[str, str], ...] = ()
    answers: tuple[Answer, ...] = ()
    rewritten: tuple[tuple[str, str], ...] = ()
    waver: bool = False
    is_static: bool = False


class Skeleton(NamedTuple):
    """One function of a skeleton, which takes the place of the original one.

    All others stay as they were, because the code under test may ask a contract that calls back. These
    calls must not depend on whether the skeleton has bodies and names for other functions.
    """

    runtime: bytes
    called: str
    own: str
    original: bytes


Code = bytes | Skeleton
"""What runs at the account of a call: the original code, or that with one function replaced."""


def place(
    code: Code, account: str, rewritten: Sequence[tuple[str, str]] = ()
) -> dict[str, dict[str, Any]]:
    """Return the state overrides that let the account run this code."""
    if isinstance(code, bytes):
        if not rewritten:
            return {account: {"code": "0x" + code.hex()}}
        code = Skeleton(code, "0x00000000", "0x00000000", code)  # one like the other
    front = forwarder(code.called, code.own, _SKELETON, _ORIGINAL, rewritten)
    return {
        account: {"code": "0x" + front.hex()},
        _SKELETON: {"code": "0x" + code.runtime.hex()},
        _ORIGINAL: {"code": "0x" + code.original.hex()},
    }


class Outcome(NamedTuple):
    succeeded: bool
    output: str
    logs: list[Any]
    changes: dict[str, Any]
    calls: Sequence[Any] = ()

    @property
    def is_idle(self) -> bool:
        """Whether an empty body would do the same, so that an equal outcome shows nothing."""
        if self.logs or self.changes or self.calls:
            return False  # also for a failed call, if it is the last one of several
        return not self.output.strip("0x") if self.succeeded else self.output == "0x"

    @property
    def shows_writes(self) -> bool:
        """Whether it has an event, a changed slot, or a call that could change something.

        Ether that came with the call is none of them.
        """
        return bool(self.logs or self.calls) or any(
            before or after.get("storage") for before, after in self.changes.values()
        )


def executions_in(
    root: dict[str, Any], codehashes: dict[str, str], block: int
) -> Iterator[tuple[str, Execution]]:
    """Yield `(codehash, execution)` of each call to code at one of the addresses."""

    def walk(frame: dict[str, Any], sender: str, account: str, value: int) -> Iterator[Any]:
        kind, target = frame["type"], (frame.get("to") or "").lower()
        if kind != "DELEGATECALL":  # which keeps all three
            caller = (frame.get("from") or "").lower()
            sender, value = caller, int(frame.get("value") or "0x0", 16)
            account = caller if kind == "CALLCODE" else target
        codehash = codehashes.get(target)
        data = bytes.fromhex((frame.get("input") or "0x")[2:])
        if codehash and kind in CALLS and 4 <= len(data) <= _MAX_DATA:
            yield codehash, Execution(block, account, sender, value, data)
        for call in frame.get("calls") or ():
            yield from walk(call, sender, account, value)

    yield from walk(root, "", "", 0)


def evm_version(block: int) -> str:
    """The EVM of a block. Code for a later one fails there, e.g. on its first `PUSH0`."""
    return [name for first, name in _FORKS if first <= block][-1]


class Refusal:
    """Why the node did not run a call. It is false, as there is no outcome."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def __bool__(self) -> bool:
        return False


NO_ANSWER = "no answer in time"


class Unanswered(RpcError):
    """The node said nothing, so the message is our own."""


class OneFunction:
    """Asks the node about the calls to one function, until it does not answer in time.

    That is a long loop, and what follows would take the node as long. So all of it is refused for the
    same reason, without asking, and what was found before still counts.
    """

    def __init__(self, rpc: ArchiveRpcClient) -> None:
        self.rpc, self.is_late = rpc, False

    def call_batch(self, requests: list[tuple[str, list[Any]]]) -> list[Any]:
        if not self.is_late:
            try:
                return self.rpc.call_batch(requests)
            except httpx.ReadTimeout:
                self.is_late = True
        raise Unanswered("batch", NO_ANSWER)


Pairs = list[tuple[Execution, list[Outcome] | Refusal]]
"""Calls with what the original code and the skeleton did, or why the node could not tell."""
Tracer = dict[str, Any]
Runner = Callable[[Sequence[Execution], Sequence[Tracer]], tuple[Pairs, list[Any] | Refusal]]
"""Makes calls that differ only in value and data one after the other, and returns how they ended, and
what the tracers say about the original code. All of that is one request to the node."""


class Body(NamedTuple):
    """What a skeleton has for a function: its own selector for it, and how much code."""

    selector: str = ""
    exists: bool = False
    has_condition: bool = False
    writes: bool = False


Function = tuple[Body, str, list[Execution]]
"""What the skeleton has for a function, its selector, and the calls to it."""


def functions_in(ast: Any) -> dict[str, Body]:
    """Map each selector of the original to what the skeleton has for it."""
    found = {}
    for contract in ast["nodes"]:
        variables = {node["id"] for node in contract.get("nodes", ()) if node.get("stateVariable")}
        for node in contract.get("nodes", ()):
            if selector := node.get("functionSelector"):
                # A public variable has a getter, which is a body.
                has_body = node["nodeType"] != "FunctionDefinition" or bool(
                    (node.get("body") or {}).get("statements")
                )
                own = "0x" + selector
                code = node.get("body") if has_body else None
                body = Body(own, has_body, has_condition(code), can_write(code, variables))
                found[original_selector(node["name"]) or own] = body
    return found


def _calls_made(frame: dict[str, Any], account: str) -> Iterator[Any]:
    """Yield the calls out of the storage of the account that another contract could notice.

    Those that fail, or that cannot change anything, leave no trace anywhere.
    """
    for call in frame.get("calls") or ():
        if "error" in call:
            continue
        kind, target = call["type"], (call.get("to") or "0x0").lower()
        if (
            kind in ("CALL", "CALLCODE", "DELEGATECALL")
            and (call.get("from") or "").lower() == account
            and target not in (_SKELETON, _ORIGINAL)
            and is_contract(target)
        ):
            yield kind, target, int(call.get("value") or "0x0", 16), call.get("input") or "0x"
        yield from _calls_made(call, account)


def _seen_by_caller(frame: dict[str, Any]) -> Outcome:
    logs = [log for inner in frames(frame) for log in inner.get("logs") or ()]
    logs.sort(key=lambda log: int(log["index"], 16))
    return Outcome(
        "error" not in frame,
        frame.get("output") or "0x",
        [(log["address"], log.get("topics"), log.get("data")) for log in logs],
        {},
        () if "error" in frame else tuple(_calls_made(frame, (frame.get("to") or "").lower())),
    )


def _changes(state: dict[str, Any], sender: str) -> dict[str, Any]:
    changes = {}
    for address in state["pre"].keys() | state["post"].keys():
        # A slot that is set to zero is only listed in `pre`. The rest of `pre` holds the code.
        before = state["pre"].get(address, {}).get("storage", {})
        after = dict(state["post"].get(address, {}))
        if address.lower() == sender:
            after.pop("nonce", None)  # counts the call itself
        if address not in state["pre"] and int(after.get("codeHash", "0x1"), 16) == 0:
            del after["codeHash"]  # nobody has this address, and the code only looked at it
        if before or after:
            changes[address] = [before, after]
    return changes


def outcome_of(trace: dict[str, Any], sender: str) -> Outcome:
    """Take what a caller or anyone else could notice from a `OUTCOME_TRACER` result, except for gas."""
    outcome = _seen_by_caller(trace["callTracer"])
    if not outcome.succeeded:
        return outcome  # what the tracer lists then was only touched
    return outcome._replace(changes=_changes(trace["prestateTracer"], sender))


def outcomes_of(trace: dict[str, Any], count: int) -> list[Outcome] | None:
    """The same for each call of a `driver`. The last one gets the changes that all of them made."""
    calls = trace["callTracer"].get("calls") or []
    if "error" in trace["callTracer"] or len(calls) != count:
        return None
    outcomes = [_seen_by_caller(call) for call in calls]
    if any(outcome.succeeded for outcome in outcomes):
        changes = _changes(trace["prestateTracer"], _ORIGIN)
        outcomes[-1] = outcomes[-1]._replace(changes=changes)
    return outcomes


def _message(block: int, **message: str) -> dict[str, Any]:
    """Return the call, which has looked at the replaced codes before if that would cost gas."""
    if block - 1 < _BERLIN:
        return message
    seen = [{"address": code, "storageKeys": []} for code in (_SKELETON, _ORIGINAL)]
    return {**message, "accessList": seen}


def _request(call: Execution, code: Code) -> tuple[str, list[Any]]:
    accounts = place(code, call.account)
    accounts.setdefault(call.sender, {})["balance"] = _BALANCE
    message = _message(
        call.block,
        **{"from": call.sender},
        to=call.account,
        value=hex(call.value),
        data="0x" + call.data.hex(),
    )
    options = {**OUTCOME_TRACER, "stateOverrides": accounts}
    return "debug_traceCall", [message, hex(call.block - 1), options]


def refusal_of(error: RpcError) -> Refusal:
    """The code only: messages differ between nodes, and can name the contract."""
    if isinstance(error, Unanswered):
        return Refusal(error.message)
    return Refusal("no error code" if error.code is None else f"error {error.code}")


def _too_old(block: int, codes: Sequence[Code]) -> bool:
    """Whether a skeleton would fail on the state in front of this block, whatever is in it."""
    return block - 1 < _BYZANTIUM and any(isinstance(code, Skeleton) for code in codes)


def _run(rpc: ArchiveRpcClient, call: Execution, codes: Sequence[Code]) -> list[Outcome] | Refusal:
    if _too_old(call.block, codes):
        return Refusal("before Byzantium")
    requests = [_request(call, code) for code in codes]
    try:
        traces = with_rate_limit_backoff(partial(rpc.call_batch, requests))
    except RpcError as error:
        return refusal_of(error)
    return [outcome_of(trace, call.sender) for trace in traces]


def _blame(pairs: Pairs, other: Code, run: Callable[[Code], list[Outcome] | Refusal]) -> Pairs:
    """Take back differences that come from the code in front of a skeleton.

    It takes some gas, and the contract has another code than its own. If the original code also does
    something else behind it, the call says nothing about the skeleton. `run` makes the same calls.
    """
    if isinstance(other, bytes) or not any(pair and pair[0] != pair[1] for _, pair in pairs):
        return pairs
    alone = run(Skeleton(other.original, other.called, other.called, other.original))
    blamed: Pairs = []
    for at, (call, pair) in enumerate(pairs):
        if pair and pair[0] != pair[1]:
            if isinstance(alone, Refusal):
                pair = alone
            elif alone[at] != pair[0]:
                pair = Refusal("changed by the code in front")
        blamed.append((call, pair))
    return blamed


def replay(
    rpc: ArchiveRpcClient, call: Execution, code: Code, other: Code
) -> list[Outcome] | Refusal:
    """Run a call with both codes."""
    pairs = [(call, _run(rpc, call, (code, other)))]
    return _blame(pairs, other, lambda control: _run(rpc, call, (control,)))[0][1]


def trace_together(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], codes: Sequence[Code], *tracers: Tracer
) -> list[Any] | Refusal:
    """Trace calls that differ only in value and data one after the other, with each of the codes."""
    return _trace_each(rpc, calls, [(code, tracer) for code in codes for tracer in tracers])


def _trace_each(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], wanted: Sequence[tuple[Code, Tracer]]
) -> list[Any] | Refusal:
    first = calls[0]
    if _too_old(first.block, [code for code, _ in wanted]):
        return Refusal("before Byzantium")
    answers: dict[str, dict[str, bytes | None]] = {}
    for answer in first.answers:
        answers.setdefault(answer.address, {})[answer.selector] = answer.data
    # The sender makes the calls, so it can only accept ether or not.
    refuses = None in answers.pop(first.sender, {}).values()
    answers.pop(first.account, None)  # which looked at its own ether
    made = [(call.value, call.data) for call in calls]
    rewrites = len(first.rewritten)
    start = driver(first.account, made, refuses, rewrites, is_static=first.is_static)
    requests = []
    for code, tracer in wanted:
        accounts = place(code, first.account, first.rewritten)
        for address, answered in answers.items():
            answering = stand_in(answered, first.account, rewrites, wavers=first.waver)
            accounts[address] = {"code": "0x" + answering.hex()}
            if rewrites:
                accounts[address]["balance"] = _BALANCE  # to send some of it back
        accounts[first.account]["stateDiff"] = dict(first.stored)
        if first.answers:
            accounts[first.account]["balance"] = _OWN_BALANCE
        accounts[_ORIGIN] = {"balance": _BALANCE}
        accounts[first.sender] = {"balance": _BALANCE, "code": "0x" + start.hex()}
        gas = hex(TOTAL_GAS)
        message = _message(first.block, **{"from": _ORIGIN}, to=first.sender, gas=gas, data="0x")
        options = {**tracer, "stateOverrides": accounts}
        requests.append(("debug_traceCall", [message, hex(first.block - 1), options]))
    try:
        return with_rate_limit_backoff(partial(rpc.call_batch, requests))
    except RpcError as error:
        return refusal_of(error)


def _run_together(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], codes: Sequence[Code]
) -> list[list[Outcome]] | Refusal:
    """Return the outcome of each call with each of the codes."""
    return _outcomes(trace_together(rpc, calls, codes, OUTCOME_TRACER), len(calls))


def _outcomes(traces: list[Any] | Refusal, count: int) -> list[list[Outcome]] | Refusal:
    if not traces:
        return traces
    outcomes = [found for trace in traces if (found := outcomes_of(trace, count))]
    return outcomes if len(outcomes) == len(traces) else Refusal("calls did not finish")


def _filled(storage: dict[str, str], texts: Container[str]) -> dict[str, str]:
    """Return something valid for each empty slot. `texts` are those that hold a `string`.

    What a short text has behind the hash of its slot stays empty, as compilers do not agree on it.
    """
    empty = [slot for slot, word in storage.items() if int(word, 16) == 0]
    starts = [int(keccak_hex(bytes.fromhex(slot[2:])), 16) for slot in empty if slot in texts]
    return {
        slot: _TEXT if slot in texts else _FILLING
        for slot in empty
        if not any(0 <= int(slot, 16) - start < _MAX_BEHIND for start in starts)
    }


def fill(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], code: Code
) -> list[Execution] | Refusal:
    """Return the calls with the empty slots filled that the code reads in them, if there are any."""
    account = calls[0].account
    tracers = ({"tracer": comparison_tracer(account)}, {"tracer": "prestateTracer"})
    traces = trace_together(rpc, calls, [code], *tracers)
    if not traces:
        return traces
    found, accounts = traces
    texts = {f"0x{slot.zfill(64)}" for slot in found["texts"]}
    stored = _filled(accounts.get(account, {}).get("storage", {}), texts)
    return [call._replace(stored=tuple(sorted(stored.items()))) for call in calls] if stored else []


def _pairs(calls: Sequence[Execution], found: list[list[Outcome]] | Refusal) -> Pairs:
    """Put what `_run_together` found for each call behind it."""
    if not found:
        return [(call, found) for call in calls]
    return [(call, list(pair)) for call, *pair in zip(calls, *found, strict=True)]


def _compare(rpc: ArchiveRpcClient, calls: Sequence[Execution], code: Code, other: Code) -> Pairs:
    """Run the calls one after the other, once with each code."""
    return _compare_and_trace(rpc, code, other, calls, ())[0]


def _compare_and_trace(
    rpc: ArchiveRpcClient,
    code: Code,
    other: Code,
    calls: Sequence[Execution],
    tracers: Sequence[Tracer],
) -> tuple[Pairs, list[Any] | Refusal]:
    """The same, and what the tracers say about the first code. See `Runner`."""

    def control(front: Code) -> list[Outcome] | Refusal:
        found = _run_together(rpc, calls, [front])
        return found if isinstance(found, Refusal) else found[0]

    wanted = [(code, OUTCOME_TRACER), (other, OUTCOME_TRACER), *((code, t) for t in tracers)]
    traces = _trace_each(rpc, calls, wanted)
    if isinstance(traces, Refusal):
        return _pairs(calls, traces), traces
    pairs = _pairs(calls, _outcomes(traces[:2], len(calls)))
    return _blame(pairs, other, control), traces[2:]


def replay_together(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], code: Code, other: Code
) -> Pairs:
    """Like `replay` for each of the calls, but the changes that one makes stay for the next.

    Most mappings are empty at made-up keys, and then any body that returns zero looks right, or one
    that forgot what it should add. So they are repeated with something in the empty slots that the
    original code read.
    """
    pairs = _compare(rpc, calls, code, other)
    accepted = [call for call, pair in pairs if pair and pair[0].succeeded]
    if accepted:
        again = fill(rpc, accepted, code)
        if again:
            # No list is that long, so refusing it says nothing. Some compilers do, and others do not.
            made = _compare(rpc, again, code, other)
            pairs += [(call, pair) for call, pair in made if not pair or pair[0].succeeded]
        elif isinstance(again, Refusal):
            pairs += _pairs(accepted, again)
    return pairs


def replay_steered(
    rpc: ArchiveRpcClient,
    calls: Sequence[Execution],
    members: Sequence[Shape],
    code: Code,
    other: Code,
    *,
    is_payable: bool = False,
) -> Pairs:
    """Repeat calls so that they lead the code other ways, and run both codes. See `steer`."""
    both = partial(_compare_and_trace, rpc, code, other)
    return steer(rpc, calls, members, code, both, is_payable=is_payable)


def steer(
    rpc: ArchiveRpcClient,
    calls: Sequence[Execution],
    members: Sequence[Shape],
    code: Code,
    run: Runner,
    *,
    is_payable: bool = False,
) -> Pairs:
    """Let `run` make calls with other arguments, storage, answers, or callers, which lead the code other ways.

    A place in the code that such a call is the first to reach leads further, until `_MAX_STATES`
    were tried. The first call to another contract puts a stand-in there. Words that only a formula finds
    for storage or an answer come last, as each needs a state of its own, and others open more of a large
    function. The `calls` that are given have been made already.
    """
    tracers = ({"tracer": comparison_tracer(calls[0].account)}, {"tracer": "prestateTracer"})
    # The best change for each comparison first, and of those the one furthest into the function.
    waiting = [(0, 0, 0, list(calls))]
    later: list[tuple[int, int, int, list[Execution]]] = []
    seen, known, known_asked = {tuple(calls)}, set(), set()
    turned: set[Spot] = set()  # where a formula was solved
    named: set[str] = set()  # by arguments, although nothing can stand there
    texts: set[str] = set()  # slots
    pairs: Pairs = []
    limit = _MAX_STATES
    for tried in range(_MAX_STATES + _MAX_ASKING + _MAX_SOLVED + 1):
        queue = waiting if waiting and tried <= limit else later
        if not queue:
            break
        _, depth, _, group = heappop(queue)
        is_last = tried == limit + _MAX_SOLVED or tried == limit and not later
        made, traces = run(group, () if is_last else tracers) if tried else ([], None)
        if not traces and not is_last:
            # Nobody has asked yet, or all at once is too much for the node.
            made = run(group, ())[0] if tried else made
            traces = trace_together(rpc, group, [code], *tracers)
        pairs += made
        if is_last:
            break
        if not traces:
            pairs += _pairs(group, traces)  # it is not known where these calls could lead
            continue
        found, accounts = traces
        asked = [
            (address, selector)
            for address, selector in found["asked"]
            if (address, selector) not in known_asked
            and (address != calls[0].account or selector == PRESENT)
            and is_contract(address)
        ]
        known_asked.update(asked)
        if asked:
            limit = _MAX_STATES + _MAX_ASKING
        first, stored = group[0], dict(group[0].stored)
        compared = [item for item in found["compared"] if (item[0], item[4]) not in known]
        # What the code compares turns elsewhere once somebody answers, or it has some ether.
        if not asked:
            known.update((item[0], item[4]) for item in compared)
        storage = accounts.get(first.account, {}).get("storage", {})
        answered = new_answers(asked, first.answers, first.sender, first.account)
        if answered:
            # Whatever else changes now, what is behind these calls should be reached as well.
            group = [call._replace(answers=answered[0]) for call in group]
            first = group[0]
        # Nothing can stand at zero, or in place of the contract itself.
        nobody = [
            (0, "EQ", address[2:], _SOMEBODY[2:], 1, 0)
            for address, _ in found["asked"]
            if (address == first.account or int(address, 16) == 0) and address not in named
        ]
        named.update(f"0x{address}" for _, _, address, *_ in nobody)
        datas = [call.data for call in group]
        texts.update(f"0x{slot.zfill(64)}" for slot in found["texts"])
        # Few words are a valid text, and only `other_storage` knows them.
        of_texts = [f"L({int(slot, 16):x})" for slot in texts]
        formulas = [
            item
            for item in found["formulas"]
            if (item[1], item[2]) not in turned
            and not any(text in item[4] or text in item[5] for text in of_texts)
        ]
        readable = {int(slot, 16): int(word, 16) for slot, word in storage.items()}
        readable |= words_said(found["asked"], first.answers)
        words = tuple(sorted(readable.items()))
        states = [State(data, words) for data in datas]
        changed_slots = other_storage(compared, storage, texts)
        changed_answers = other_answers(compared, first.answers)
        changed_words = [{int(slot, 16): int(word, 16)} for _, slot, word in changed_slots]
        changed_words += [words_said(found["asked"], said) for _, said in changed_answers]
        storages = [tuple(sorted({**readable, **changed}.items())) for changed in changed_words]
        turning, turned_anyway = solved(formulas, members, states, MAX_CHANGES, storages)
        turned.update(turned_anyway, *turning.values())
        exact = [state.data for state in turning if state.storage == words]
        elsewhere = [state for state in turning if state.storage != words]
        # Neither pushes out the other, as what is cut off here never comes back. They share the rounds.
        guessed = other_arguments([*nobody, *compared], members, datas)
        guessed = [data for data in guessed if data not in exact]
        datas = [data for pair in zip_longest(exact, guessed) for data in pair if data is not None]
        changes = [
            (at, [first._replace(data=data) for data in datas[at : at + MAX_TOGETHER]])
            for at in range(0, len(datas), MAX_TOGETHER)
        ]
        # Those that a stand-in gave without being told are among them by now.
        changes += [
            (rank, [call._replace(answers=said) for call in group])
            for rank, said in chain(enumerate(answered), changed_answers)
        ]
        sent = max(call.value for call in group)
        if is_payable and sent:
            changes += [
                (rank, [call._replace(value=value) for call in group])
                for rank, value in enumerate(other_amounts(compared, sent, _MAX_SENT))
            ]
        changes += [
            (0, [call._replace(sender=sender) for call in group])
            for sender in other_callers(compared, first.sender, storage)
            if is_contract(sender) and sender != first.account
        ]
        empty = _filled(storage, texts)
        is_idle = any(pair and pair[0].succeeded and pair[0].is_idle for _, pair in made)
        asks_nobody = any(int(address, 16) == 0 for address, _ in found["asked"])
        if empty and (is_idle or asks_nobody):
            # What it returns is in a slot that nobody has set, or whom it calls.
            filled = tuple(sorted({**empty, **stored}.items()))
            changes.append((int(not asks_nobody), [call._replace(stored=filled) for call in group]))
        only_solved = []
        for rank, state in enumerate(elsewhere):
            by_solver = {*state.storage} - {*words}
            slots = [(slot, word) for slot, word in by_solver if slot < 1 << 256]
            new = {f"0x{slot:064x}": f"0x{word:064x}" for slot, word in slots}
            answers = saying(found["asked"], first.answers, dict(by_solver))
            is_given = any(call.data == state.data for call in group)
            who = group if is_given else [first._replace(data=state.data)]
            for around in (empty, {}):
                changed = tuple(sorted({**around, **stored, **new}.items()))
                told = [call._replace(stored=changed, answers=answers) for call in who]
                only_solved.append((rank, told))
        for rank, slot, word in changed_slots:
            # A condition is easy to miss if what is returned then is empty.
            for around in (empty, {}):
                changed = tuple(sorted({**around, **stored, slot: word}.items()))
                changes.append((rank, [call._replace(stored=changed) for call in group]))
        for queue, found_changes in (waiting, changes), (later, only_solved):
            for rank, changed_group in found_changes:
                if tuple(changed_group) not in seen:
                    seen.add(tuple(changed_group))
                    heappush(queue, (rank, depth - 1, len(seen), changed_group))
    return pairs


def _telling(pairs: Pairs, *, refused: bool = False) -> list[Execution]:
    """Return calls that the original code accepted, or refused. All of them see the same storage."""
    found = [(c, p[0]) for c, p in pairs if p and p[0].succeeded != refused and not c.value]
    if not found:
        return []
    # Best one where the result shows something.
    best = min(found, key=lambda item: item[1].is_idle)[0]
    return [call for call, _ in found if call[5:] == best[5:]]


def replay_moved(
    rpc: ArchiveRpcClient, pairs: Pairs, members: Sequence[Shape], code: Code, other: Code
) -> Pairs:
    """Repeat calls with their texts and lists in other places.

    The arguments are the same to anybody who reads them as the ABI says. Whoever hides something can ask
    where they stand, as the caller chooses that, and no test with ordinary calls shows it. A function
    that refused all of them may only want another place.
    """
    calls = _telling(pairs) or _telling(pairs, refused=True)
    # Those that `replay_steered` has moved already stand anywhere.
    datas = moved([call.data for call in calls if is_plain(members, call.data)], members)
    found: Pairs = []
    for at in range(0, len(datas), MAX_TOGETHER):
        group = [calls[0]._replace(data=data) for data in datas[at : at + MAX_TOGETHER]]
        found += _compare(rpc, group, code, other)
    return found


def replay_unused_bits(
    rpc: ArchiveRpcClient,
    pairs: Pairs,
    members: Sequence[Shape],
    code: Code,
    lenient: Callable[[], Code | None],
) -> Pairs:
    """Repeat calls with bits in their arguments that belong to no value, and steer these bits.

    Decoders before solc 0.8 ignore them, so code that looks at them does something that no usual call shows.
    `lenient` returns the skeleton with such a decoder, or None if there is none for its types. What the
    original code refuses is left out: a body says nothing about it.
    """
    calls = _telling(pairs)
    refused = not calls
    calls = [c for c in calls or _telling(pairs, refused=True) if is_plain(members, c.data)]
    waiting = with_unused_bits([call.data for call in calls], members, "unused")
    wide = [widened(member) for member in members]
    known: set[tuple[int, int]] = set()
    turned: set[Spot] = set()
    found: Pairs = []
    for _ in range(_MAX_UNUSED):
        if not waiting:
            break
        group = [calls[0]._replace(data=data) for data in waiting.pop(0)]
        traces = trace_together(
            rpc, group, [code], OUTCOME_TRACER, {"tracer": comparison_tracer(calls[0].account)}
        )
        outcomes = outcomes_of(traces[0], len(group)) if traces else None
        if outcomes is None:
            found += _pairs(group, traces if not traces else Refusal("calls did not finish"))
            continue
        accepted = [call for call, o in zip(group, outcomes, strict=True) if o.succeeded]
        if accepted:
            other = lenient()
            if other is None:
                return []
            made = _compare(rpc, accepted, code, other)
            found += [(call, pair) for call, pair in made if not pair or pair[0].succeeded]
        if accepted or refused:
            compared = [item for item in traces[1]["compared"] if (item[0], item[4]) not in known]
            known.update((item[0], item[4]) for item in compared)
            datas = [call.data for call in group]
            formulas = [item for item in traces[1]["formulas"] if (item[1], item[2]) not in turned]
            turning, _ = solved(formulas, wide, [State(data) for data in datas], MAX_CHANGES)
            turned.update(*turning.values())
            exact = [state.data for state in turning]
            datas = [call.data for call in accepted or group]
            guessed = other_arguments(compared, wide, datas, in_parts=True)
            datas = [*exact, *(data for data in guessed if data not in exact)]
            waiting += [datas[at : at + MAX_TOGETHER] for at in range(0, len(datas), MAX_TOGETHER)]
    return found


def replay_malformed(
    rpc: ArchiveRpcClient,
    pairs: Pairs,
    members: Sequence[Shape],
    code: Code,
    other: Code,
) -> dict[str, Pairs]:
    """Repeat calls that the original code accepted with arguments that no ABI encoder writes."""
    calls = _telling(pairs)
    if not calls:
        return {}
    made = {}
    for kind, datas in spoil([c.data for c in calls], members, calls[0].account).items():
        group = [calls[0]._replace(data=data) for data in datas]
        if group:
            made[kind] = _compare(rpc, group, code, other)
    return made


def _turned(word: str) -> str:
    """Return another word, whose bytes are all valid for a `bool`, and zero where they were not."""
    return "0x" + bytes(int(not byte) for byte in int(word, 16).to_bytes(32, "big")).hex()


def rewrites_shown(call: Execution, outcome: Outcome) -> bool:
    """Whether the call went on after somebody had written to the `rewritten` slots."""
    before, after = outcome.changes.get(call.account, ({}, {}))
    changed = before.keys() | after.get("storage", {}).keys()
    return any(slot in changed for slot, _ in call.rewritten)


def replay_called_back(rpc: ArchiveRpcClient, pairs: Pairs, code: Code, other: Code) -> Pairs:
    """Repeat calls that called others, who now look at the storage and change it before they answer.

    Whether a body uses a slot in front of a call or behind it makes no difference as long as nobody
    calls back. All slots change at once, and one after the other if the original code refuses that.
    """
    made: dict[tuple[Any, ...], list[Execution]] = {}
    # Those that call the most lead the furthest.
    for call, pair in sorted(pairs, key=lambda found: -len(found[1][0].calls) if found[1] else 0):
        # Only stand-ins call back, and the sender if it accepts ether. Failed calls list no `calls`.
        if pair and pair[0].calls and call.answers:
            whom = tuple((kind, target, data[:10]) for kind, target, _, data in pair[0].calls)
            made.setdefault(whom, []).append(call)
    # Other calls are a sign of another way through the code.
    calling = [group[0] for group in made.values()]
    calling += [call for group in made.values() for call in group[1:] if call != group[0]]
    found: Pairs = []
    for call in calling[:_MAX_CALLED_BACK]:
        traces = trace_together(rpc, [call], [code], {"tracer": "prestateTracer"})
        if not traces:
            found.append((call, traces))
            continue
        storage = traces[0].get(call.account, {}).get("storage", {})
        slots = [(slot, _turned(word)) for slot, word in sorted(storage.items())][:_MAX_REWRITTEN]
        if not slots:
            continue
        together = _compare(rpc, [call._replace(rewritten=tuple(slots))], code, other)
        found += together
        if len(slots) > 1 and any(pair and not pair[0].succeeded for _, pair in together):
            for slot in slots:
                found += _compare(rpc, [call._replace(rewritten=(slot,))], code, other)
    return found


def _most_telling(states: dict[Any, dict[Execution, str]], most: int) -> Iterator[list[Execution]]:
    """Yield the calls of a state, next always those that do the most that no others did before.

    `states` has for each what its calls did.
    """
    left, shown = dict(states), set[str]()
    for _ in range(min(most, len(states))):
        best = max(left, key=lambda state: len({*left[state].values()} - shown))
        calls = left.pop(best)
        shown.update(calls.values())
        yield list(calls)[:MAX_TOGETHER]


def _by_state(pairs: Pairs) -> dict[tuple[Any, ...], dict[Execution, str]]:
    """Return what each call did that the original code accepted, by what the calls find there."""
    states: dict[tuple[Any, ...], dict[Execution, str]] = {}
    for call, pair in pairs:
        if pair and pair[0].succeeded:
            states.setdefault((call.sender, *call[5:]), {})[call] = repr(pair[0])
    return states


def replay_asked_again(rpc: ArchiveRpcClient, pairs: Pairs, code: Code, other: Code) -> Pairs:
    """Repeat calls that asked others, who now say something else when they are asked the same again.

    Nobody has to give the same answer twice, not even in a `STATICCALL`: whoever is asked can tell by
    the gas. So a body that asks once and uses the answer twice is wrong, although it looks right as
    long as the answers stay the same.
    """
    asking = {state: calls for state, calls in _by_state(pairs).items() if state[2]}
    found: Pairs = []
    for calls in _most_telling(asking, _MAX_WAVERING):
        found += _compare(rpc, [call._replace(waver=True) for call in calls], code, other)
    return found


def replay_failing(rpc: ArchiveRpcClient, pairs: Pairs, code: Code, other: Code) -> Pairs:
    """Repeat calls that asked others, and let one kind of question after the other fail."""
    return [pair for group in failing_calls(pairs) for pair in _compare(rpc, group, code, other)]


def failing_calls(pairs: Pairs) -> Iterator[list[Execution]]:
    """Yield calls that asked others, with one kind of question after the other that fails.

    `steer` tries that behind everything else, so a function with many comparisons never gets there, and
    a body that ignores a call that failed looks right. Here all other questions are answered as in the
    state in which the function did the most.
    """
    states, known = _by_state(pairs), {call for call, _ in pairs}

    def groups() -> Iterator[list[Execution]]:
        for calls in _most_telling(states, len(states)):
            for answers in failing(calls[0].answers, calls[0].sender, calls[0].account):
                group = [call._replace(answers=answers) for call in calls]
                # States that only differ in the answer that fails are the same now.
                if group := [call for call in group if call not in known]:
                    known.update(group)
                    yield group

    return islice(groups(), _MAX_FAILING)


def replay_static(rpc: ArchiveRpcClient, pairs: Pairs, code: Code, other: Code) -> Pairs:
    """Repeat calls that the original code accepted with `STATICCALL`, in which every write fails.

    `x = x` changes nothing that a usual call shows, so a body without it looks right. But whoever asks
    with `STATICCALL`, like a contract whose interface says `view`, gets an answer from it, and none from
    the original.
    """
    found: Pairs = []
    for calls in _most_telling(_by_state(pairs), _MAX_STATIC):
        asked = [call._replace(is_static=True) for call in calls if not call.value]
        found += _compare(rpc, asked, code, other) if asked else []
    return found


def _double(rpc: ArchiveRpcClient, calls: Sequence[Execution], code: Code, other: Code) -> Pairs:
    """Repeat accepted calls with a 2 for each 1 that they read.

    If that makes a difference, or the original code refuses it, the place that does it alone is
    searched. Then the others are tried without it, until a number shows that the body is wrong.
    """
    first = calls[0]
    traces = trace_together(rpc, calls, [code], OUTCOME_TRACER, {"tracer": "prestateTracer"})
    if not traces:
        return _pairs(calls, traces)
    before = outcomes_of(traces[0], len(calls))
    storage = traces[1].get(first.account, {}).get("storage", {})
    places = places_of_ones(storage, [int(answer.address, 16) for answer in first.answers])
    found: Pairs = []
    left = _MAX_PARTS

    def attempt(some: Sequence[Place]) -> tuple[str, Pairs]:
        nonlocal left
        left -= 1
        stored = tuple(sorted({**dict(first.stored), **doubled(storage, some)}.items()))
        made = _compare(rpc, [call._replace(stored=stored) for call in calls], code, other)
        if any(pair and pair[0] != pair[1] for _, pair in made):
            return "differs", made
        return "refused" if any(p and not p[0].succeeded for _, p in made) else "same", made

    while before and places and left:
        part = places
        state, made = attempt(part)
        while state != "same" and len(part) > 1 and left:
            half = part[: len(part) // 2]
            now, halved = attempt(half)
            if now == "same":  # so it is in the other half
                part = part[len(half) :]
                if len(part) == 1:
                    if not left:
                        return found  # nobody has tried it alone
                    state, made = attempt(part)
            else:
                part, state, made = half, now, halved
        if state == "same" or len(part) > 1:
            return found + made if state == "same" else found
        for one, (call, pair) in zip(before, made, strict=True):
            if pair and pair[0] != pair[1]:
                if tells_apart(one, pair[0], first.account, part[0]):
                    return [*found, (call, pair)]
                pair = Refusal("only a flag")
            found.append((call, pair))
        places = [place for place in places if place != part[0]]
    return found


def replay_doubled(rpc: ArchiveRpcClient, pairs: Pairs, code: Code, other: Code) -> Pairs:
    """Repeat calls that both codes accepted with a 2 wherever the storage held a 1.

    That shows a body that reads a number as a `bool`. See `small_numbers`.
    """
    found: Pairs = []
    for calls in _most_telling(_by_state(pairs), _MAX_DOUBLED):
        found += _double(rpc, calls, code, other)
    return found


def compare_decoding(original: Outcome, skeleton: Outcome) -> str:
    """Return what the skeleton does with malformed arguments, seen from the original code."""
    if original == skeleton:
        return "same"
    if original.succeeded == skeleton.succeeded:
        return "differs"
    return "refuses" if original.succeeded else "accepts"


def judge(pairs: Iterable[list[Outcome] | Refusal]) -> str:
    """Return what the calls to one function say about its body."""
    outcomes = [pair for pair in pairs if pair]
    if not outcomes:
        return "not_replayed"
    if any(original != other for original, other in outcomes):
        return "wrong"
    return "idle" if all(original.is_idle for original, _ in outcomes) else "same"


def is_misfit(shapes: list[Shape], call: Execution, pair: list[Outcome] | Refusal) -> bool:
    """Whether a skeleton with these parameters refuses data that cannot be read as such.

    Some contracts give a well-known selector to a function that reads packed data. A skeleton that
    declares the parameters cannot take such a call, whatever the body does.
    """
    if not pair or pair[0] == pair[1] or pair[1].succeeded or pair[1].output != "0x":
        return False
    return compare(shapes, call.data[4:]) == "unfit"


def judge_writes(pairs: Iterable[list[Outcome] | Refusal]) -> str:
    """The same for a body that can write, where equal refusals say nothing about what it writes."""
    pairs = list(pairs)
    verdict = judge(pairs)
    if verdict not in ("same", "idle"):
        return verdict
    return "same" if any(pair and pair[0].shows_writes for pair in pairs) else "unseen"


def cleans_flags(stratum: str, release: str | None = None) -> bool:
    """Whether this compiler makes any `bool` that it has read 0 or 1 before it uses it.

    Vyper does not. Solc before 0.4.4 was not tried, and Solar with few functions. Code that names its own compiler
    is from 0.5.9 or later.
    """
    version = tuple(map(int, re.findall(r"\d+", release or "")[:3]))
    return stratum.startswith("solidity 0.") and (release is None or version >= (0, 4, 4))


def take_turns(functions: list[Function]) -> list[Function]:
    """Put functions that write and those that do not in turn, so that neither kind is left out."""
    turns: Counter[bool] = Counter()
    order = []
    for function in functions:
        order.append((turns[function[0].writes], not function[0].writes, function))
        turns[function[0].writes] += function[0].exists
    return [function for *_, function in sorted(order, key=lambda item: item[:2])]


def observe_executions(
    rpc: ArchiveRpcClient, by_block: dict[int, dict[str, str]]
) -> dict[str, dict[str, list[Execution]]]:
    """Return up to `_MAX_CALLS` calls by codehash and selector, from the given blocks."""

    def trace(block: int) -> list[tuple[str, Execution]]:
        params = [hex(block), {"tracer": "callTracer", "timeout": "120s"}]
        traces = with_rate_limit_backoff(lambda: rpc.call("debug_traceBlockByNumber", params))
        roots = [t["result"] for t in traces if t.get("result")]  # none if the node failed
        return [found for root in roots for found in executions_in(root, by_block[block], block)]

    seen: dict[str, dict[str, set[Execution]]] = {}
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        for found in pool.map(trace, by_block):
            for codehash, call in found:
                functions = seen.setdefault(codehash, {})
                functions.setdefault("0x" + call.data[:4].hex(), set()).add(call)
    return {
        codehash: {
            # By hash: a choice that depends on neither the order nor the size of the calls.
            selector: sorted(calls, key=lambda c: keccak_hex(repr(c).encode()))[:_MAX_CALLS]
            for selector, calls in sorted(functions.items())
        }
        for codehash, functions in seen.items()
    }


def payable_functions(abi: Any) -> set[str]:
    """Return the selectors of the functions that an ABI declares `payable`."""
    entries = [item for item in abi if normalize_abi_mutability(item) == "payable"]
    return set(declared_types(entries))


def calls_from_abi(
    rpc: ArchiveRpcClient, contracts: dict[str, tuple[str, Any, bytes]], block: int
) -> dict[str, dict[str, list[Execution]]]:
    """Make up calls to each function by codehash, given `(address, ABI, code)`."""

    def make(item: tuple[str, tuple[str, Any, bytes]]) -> dict[str, list[Execution]]:
        codehash, (address, abi, code) = item
        types = declared_types(abi)
        # Results of functions like `owner()` or `token()`, and `totalSupply()`.
        getters = sorted(
            (outputs != "address", selector)
            for selector, ((inputs, _), (outputs, _)) in types.items()
            if not inputs and outputs in ("address", "uint256")
        )
        asked = [
            Execution(block, address, _STRANGER, 0, bytes.fromhex(selector[2:]))
            for _, selector in getters[:MAX_TOGETHER]
        ]
        answers = (_run_together(OneFunction(rpc), asked, [code]) if asked else None) or [[]]
        known = words_in([bytes.fromhex(a.output[2:]) for a in answers[0] if a.succeeded])
        people = [w for w in known if is_address(w) and f"0x{w:040x}" != address]
        made = {}
        for selector, ((_, inputs), _) in types.items():
            choice = int(keccak_hex((codehash + selector).encode())[2:], 16)
            sender = f"0x{people[choice % len(people)]:040x}" if people else _STRANGER
            if choice >> 128 & 1:
                sender = _STRANGER
            words = [*known, int(address, 16), int(sender, 16)]
            try:
                calls = make_calls(selector, inputs, words, codehash)
            except ValueError:  # ABIs of libraries have types like `Set.Data storage`
                continue
            # Functions of a library accept ether, but none can be declared `payable`. Others that do,
            # such as those of libraries built with via-IR, show it when they are called.
            made[selector] = [
                Execution(block, address, sender, value, data)
                for value, data in calls
                if not (value and is_library(code))
            ]
        return made

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        return dict(zip(contracts, pool.map(make, contracts.items()), strict=True))


def choose_evenly(strata: dict[str, str], count: int) -> list[str]:
    """Choose contracts, as many of each compiler as possible. The order is that of the hashes."""
    ranked: Counter[str] = Counter()
    order = []
    for codehash in sorted(strata):
        order.append((ranked[strata[codehash]], codehash))
        ranked[strata[codehash]] += 1
    return [codehash for _, codehash in sorted(order)[:count]]


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    names = ("same", "wrong", "idle", "not_replayed", "not_chosen", "misfit", "empty")
    functions = {name: counts[name] for name in names}
    return {
        "contracts": counts["contracts"],
        "failed": counts["failed"],
        "functions": sum(functions.values()),
        **functions,
        "precision": _ratio(counts["same"], counts["same"] + counts["wrong"]),
        "coverage": _ratio(
            # Of the functions with a body, only some were run.
            counts["same"],
            0 if counts["not_chosen"] else sum(functions.values()),
        ),
        "have_body": _ratio(sum(functions.values()) - counts["empty"], sum(functions.values())),
        # Those of the bodies that were run whose result depends on a comparison.
        "conditional": {name: counts[f"conditional_{name}"] for name in names[:4]},
        # Those that can emit an event or change storage: `unseen` if no call ever did.
        "writing": {name: counts[f"writing_{name}"] for name in _WRITING},
        # Those that were seen calling other contracts in a way that could change something.
        "calling": {name: counts[f"calling_{name}"] for name in ("same", "wrong")},
        # Of those that are the `same`, how many still are if whoever is called changes the storage. No
        # call went on after that if they are `unseen`.
        "called_back": {
            name: counts[f"called_back_{name}"] for name in ("same", "wrong", "unseen")
        },
        # Of those that are the `same`, how many still are with a 2 wherever a 1 was in storage. They
        # are `not_replayed` if the original code reads each of these as a flag.
        "doubled": {name: counts[f"doubled_{name}"] for name in names[:4]},
        # Of those that are the `same`, how many still are if texts and lists stand in other places.
        "moved": {name: counts[f"moved_{name}"] for name in names[:4]},
        # Of those that are the `same`, how many still are with bits that belong to no value of an
        # argument, if the original code takes them.
        "unused_bits": {name: counts[f"unused_bits_{name}"] for name in names[:4]},
        # Of those that are the `same` and call others, how many still are if whoever is asked the same
        # again says something else.
        "asked_again": {name: counts[f"asked_again_{name}"] for name in names[:4]},
        # The same if a question fails that was answered before.
        "failing": {name: counts[f"failing_{name}"] for name in names[:4]},
        # Of those that are the `same`, how many still are if nothing may change a state.
        "static": {name: counts[f"static_{name}"] for name in names[:4]},
        # Of the functions that are the `same` for good calls: what happens to malformed arguments.
        "malformed": {
            kind: {name: counts[f"{kind}_{name}"] for name in _DECODING}
            for kind in ("dirty", "short")
        },
    }


def shown(codehash: str, call: Execution, pair: Sequence[Outcome]) -> dict[str, Any]:
    """Describe a call that shows a difference, so that it can be repeated."""
    original, skeleton = (repr(tuple(outcome))[:_MAX_SHOWN] for outcome in pair)
    return {
        "codehash": codehash,
        "selector": "0x" + call.data[:4].hex(),
        "block": call.block,
        "account": call.account,
        "sender": call.sender,
        "value": call.value,
        "stored": dict(call.stored),
        "answers": [list(answer) for answer in call.answers],
        "rewritten": dict(call.rewritten),
        "waver": call.waver,
        "is_static": call.is_static,
        "data": "0x" + call.data.hex()[:_MAX_SHOWN],
        "original": original,
        "skeleton": skeleton,
    }


class MadeUp(NamedTuple):
    """Calls that nobody made, to contracts by codehash."""

    codes: dict[str, bytes]
    strata: dict[str, str]
    contracts: dict[str, tuple[str, Any, bytes]]
    """Address, ABI, and code of each contract. If nobody published an ABI, it is that of the skeleton."""
    calls: dict[str, dict[str, list[Execution]]]
    """By codehash and selector."""
    block: int
    releases: dict[str, str]
    """What the compiler of each verified contract calls itself."""


def make_up_calls(
    db_path: Path,
    cli_bin: Path,
    rpc: ArchiveRpcClient,
    solc: str,
    *,
    no_sigs: bool,
    jobs: int,
    contracts: int,
    block: int | None,
) -> MadeUp:
    """Choose contracts, equally many of each compiler, and make up calls to their functions."""
    conn = sqlite3.connect(db_path)
    try:
        stored = dict(conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes"))
        addresses = dict(conn.execute(_ADDRESSES))
        verified = {codehash: row for codehash, *row in conn.execute(_VERIFIED)}
    finally:
        conn.close()

    def compiler_of(codehash: str) -> str:
        if codehash in verified:
            return compiler_stratum(*verified[codehash][1:])
        return embedded_compiler(decompress_code(stored[codehash]))

    strata = {codehash: compiler_of(codehash) for codehash in addresses}
    chosen = choose_evenly(strata, contracts)
    codes = {codehash: decompress_code(stored[codehash]) for codehash in chosen}
    block = block or rpc.block_number() - _DEPTH
    version = evm_version(block - 1)
    # Before #338, processes that look names up at the same time lose them.
    names = nullcontext() if no_sigs else Lock()

    def interface(codehash: str) -> list[Any]:
        if codehash in verified:
            abi, *compiler, _ = verified[codehash]
            return with_implied_payable(as_hashed(json.loads(abi), codes[codehash]), *compiler)
        # Nobody published an ABI, so the calls are made from what the skeleton declares.
        try:
            with names:
                source = emit(cli_bin, db_path, codehash, no_sigs)
        except EmitError:
            return []  # `behavior-eval` counts it as failed
        return compile_skeleton(solc, source, ("abi",), version).abi or []

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        abis = zip(chosen, pool.map(interface, chosen), strict=True)
        known = {c: (addresses[c].lower(), abi, codes[c]) for c, abi in abis}
    calls = calls_from_abi(rpc, known, block)
    releases = {c: verified[c][1] for c in chosen if c in verified}
    return MadeUp(codes, {c: strata[c] for c in chosen}, known, calls, block, releases)


def evaluate_behavior(
    db_path: Path,
    cli_bin: Path,
    rpc: ArchiveRpcClient,
    solc: str = "solc",
    *,
    no_sigs: bool = False,
    jobs: int = 4,
    contracts: int = 240,
    block: int | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Score the bodies in the skeletons of a catalog; blind ones yield totals only.

    `contracts` and `block` are for catalogs without traced calls.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    by_block: dict[int, dict[str, str]] = {}
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        for address, codehash, number in conn.execute(
            "SELECT address, codehash, block_number FROM addresses WHERE source = 'trace'"
        ):
            by_block.setdefault(number, {})[address.lower()] = codehash
        stored = dict(conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes"))
        made_up = not by_block
        debug = {c for (c,) in conn.execute(_WITH_DEBUG_STRINGS)} if made_up else set()
    finally:
        conn.close()

    # Before #338, processes that look names up at the same time lose them.
    names = nullcontext() if no_sigs else Lock()
    if made_up:
        codes, strata, known, calls, block, releases = make_up_calls(
            db_path,
            cli_bin,
            rpc,
            solc,
            no_sigs=no_sigs,
            jobs=jobs,
            contracts=contracts,
            block=block,
        )
        progress(f"calls to {len(calls)} contracts made up in front of block {block}")
    else:
        calls = observe_executions(rpc, by_block)
        codes = {codehash: decompress_code(stored[codehash]) for codehash in calls}
        strata = {codehash: embedded_compiler(code) for codehash, code in codes.items()}
        progress(f"{len(calls)} contracts called in {len(by_block)} blocks")
    published = blind_strata(list(strata.values())) if blind else {s: s for s in strata.values()}

    def compiled(codehash: str, coder: str = "") -> Compiled:
        try:
            with names:
                source = coder + emit(cli_bin, db_path, codehash, no_sigs)
        except EmitError as error:
            return Compiled(str(error))
        if coder and needs_via_ir(source):
            return Compiled("NoOldCoder")  # solc warns and takes the new one
        blocks = [call.block for seen in calls[codehash].values() for call in seen]
        first = min(blocks or [block or 1])
        version = evm_version(first - 1)  # the state is that of the block before
        strings = "debug" if codehash in debug else None
        parsed = compile_skeleton(solc, source, ("ast", "abi"), version, strings)
        functions = {} if parsed.error else functions_in(parsed.ast)
        if not any(functions.get(selector, Body()).exists for selector in calls[codehash]):
            return parsed  # nothing to run, and generating code takes most of the time
        return compile_skeleton(
            solc, source, ("ast", "abi", "evm.deployedBytecode.object"), version, strings
        )

    turns = {codehash: Lock() for codehash in calls}  # its functions are judged at the same time

    @cache
    def lenient(codehash: str) -> bytes:
        made = compiled(codehash, _OLD_CODER)
        return b"" if made.error else made.runtime

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        skeletons = dict(zip(calls, pool.map(compiled, calls), strict=True))

    totals: dict[str | None, Counter[str]] = {None: Counter()}

    def count(codehash: str, **counts: int) -> None:
        for key in (None, published[strata[codehash]]):
            totals.setdefault(key, Counter()).update(counts)

    # `(codehash, selector, what the skeleton has, calls that are made together)`
    pending: list[tuple[str, str, Body, list[Execution]]] = []
    for codehash, skeleton in skeletons.items():
        count(codehash, contracts=1, failed=int(skeleton.error is not None))
        functions = {} if skeleton.error else functions_in(skeleton.ast)
        bodies = 0
        # Not those that a proxy forwards, or that a fallback accepts.
        declared = [(functions[k], k, v) for k, v in calls[codehash].items() if k in functions]
        # Those with conditions first, and then with arguments, which can go wrong in more ways.
        declared.sort(key=lambda f: (not f[0].has_condition, len(f[2][0].data) == 4, f[1]))
        for body, selector, seen in take_turns(declared):
            bodies += body.exists
            if not body.exists:
                count(codehash, empty=1)
            elif not made_up:
                pending += [(codehash, selector, body, [call]) for call in seen]
            elif bodies <= _MAX_BODIES:
                pending.append((codehash, selector, body, seen))
            else:
                count(codehash, not_chosen=1)
    progress(f"{sum(len(seen) for *_, seen in pending)} calls to functions with a body")
    if not pending and totals[None]["empty"]:
        # Nothing would be wrong in the report, as nothing was compared.
        raise ValueError(
            f"none of {totals[None]['empty']} functions has a body; the engine may not write any, "
            "or its `emit` does not pass the code on"
        )

    def run(
        rpc: OneFunction, job: tuple[str, str, Body, list[Execution]]
    ) -> tuple[Pairs, dict[str, Pairs], Pairs, Pairs, Pairs, Pairs, Pairs, Pairs, Pairs]:
        codehash, selector, body, seen = job
        code = codes[codehash]
        other = Skeleton(skeletons[codehash].runtime, selector, body.selector, code)
        if not made_up:
            pairs = [(call, replay(rpc, call, code, other)) for call in seen]
            return pairs, {}, [], [], [], [], [], [], []
        pairs = replay_together(rpc, seen, code, other)
        is_payable = selector in payable_functions(known[codehash][1])
        if any(call.value and pair and pair[0].succeeded for call, pair in pairs):
            # Without `payable` no declaration accepts ether, but functions of any library do.
            if not is_payable:
                seen = [call for call in seen if not call.value]
                pairs = replay_together(rpc, seen, code, other)
        members = [shape(param) for param in declared_types(known[codehash][1])[selector][0][1]]
        # Always: a body that lost its condition looks as if there was nothing to steer.
        pairs += replay_steered(rpc, seen, members, code, other, is_payable=is_payable)
        if judge(pair for _, pair in pairs) != "same":
            return pairs, {}, [], [], [], [], [], [], []
        malformed = replay_malformed(rpc, pairs, members, code, other)
        is_clean = cleans_flags(strata[codehash], releases.get(codehash))
        twos = replay_doubled(rpc, pairs, code, other) if is_clean else []
        elsewhere = replay_moved(rpc, pairs, members, code, other)

        def taking_all() -> Skeleton | None:
            with turns[codehash]:
                runtime = lenient(codehash)
            return other._replace(runtime=runtime) if runtime else None

        unused = replay_unused_bits(rpc, pairs, members, code, taking_all)
        called_back = replay_called_back(rpc, pairs, code, other)
        again = replay_asked_again(rpc, pairs, code, other)
        fails = replay_failing(rpc, pairs, code, other)
        static = replay_static(rpc, pairs, code, other)
        return pairs, malformed, called_back, twos, elsewhere, unused, again, fails, static

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        made = pool.map(run, (OneFunction(rpc) for _ in pending), pending)
        results = list(zip(pending, made, strict=True))
    judged: dict[tuple[str, str], Pairs] = {}
    replayed, refused = 0, Counter[str]()
    misread = []
    for (codehash, selector, *_), (pairs, malformed, called_back, *more) in results:
        judged.setdefault((codehash, selector), []).extend(pairs)
        kinds = ("doubled", "moved", "unused_bits", "asked_again", "failing", "static")
        for kind, others in zip(kinds, more, strict=True):
            if others:
                verdict = judge(pair for _, pair in others)
                if verdict == "wrong":
                    judged[codehash, selector] += others
                count(codehash, **{f"{kind}_{verdict}": 1})
        if called_back:
            verdict = judge(pair for _, pair in called_back)
            if verdict == "wrong":
                # Otherwise they are left out, as the storage always changes in them.
                judged[codehash, selector] += called_back
            elif not any(pair and rewrites_shown(call, pair[0]) for call, pair in called_back):
                verdict = "unseen"
            count(codehash, **{f"called_back_{verdict}": 1})
        for _, pair in chain(pairs, called_back, *more, *malformed.values()):
            if isinstance(pair, Refusal):
                refused[pair.reason] += 1
            else:
                replayed += 1
        for kind, others in malformed.items():
            found = [(compare_decoding(*pair), call, pair) for call, pair in others if pair]
            if not found:
                continue
            # One call that differs is enough, whatever the others do.
            verdict, call, pair = next((f for f in found if f[0] != "same"), found[0])
            count(codehash, **{f"{kind}_{verdict}": 1})
            if verdict != "same":
                misread.append({"kind": kind, "verdict": verdict, **shown(codehash, call, pair)})
    # A call that takes too long says nothing about what the node can do.
    if results and not replayed and NO_ANSWER not in refused:
        raise ValueError(
            "the node could not replay any call; it needs debug_traceCall with "
            "muxTracer and stateOverrides"
        )
    conditional = {(codehash, k) for codehash, k, body, _ in pending if body.has_condition}
    writing = {(codehash, k) for codehash, k, body, _ in pending if body.writes}
    failures, unseen, misfits = [], [], []
    for (codehash, selector), pairs in judged.items():
        if not made_up and judge(pair for _, pair in pairs) == "wrong":
            (_, inputs), _ = declared_types(skeletons[codehash].abi)[selector]
            shapes = [shape(param) for param in inputs]
            others = [(c, pair) for c, pair in pairs if not is_misfit(shapes, c, pair)]
            if len(others) < len(pairs):
                misfits.append({"codehash": codehash, "selector": selector})
            if not any(pair for _, pair in others):
                count(codehash, misfit=1)
                continue
            pairs = others
        verdict = judge(pair for _, pair in pairs)
        count(codehash, **{verdict: 1})
        if (codehash, selector) in writing:
            written = judge_writes(pair for _, pair in pairs)
            count(codehash, **{f"writing_{written}": 1})
            if written == "unseen":
                unseen.append({"codehash": codehash, "selector": selector})
        if verdict in ("same", "wrong") and any(pair and pair[0].calls for _, pair in pairs):
            count(codehash, **{f"calling_{verdict}": 1})
        if (codehash, selector) in conditional:
            count(codehash, **{f"conditional_{verdict}": 1})
        if verdict == "wrong":
            call, pair = next((c, p) for c, p in pairs if p and p[0] != p[1])
            failures.append(shown(codehash, call, pair))

    summary = _summarize(totals.pop(None))
    summary["calls"] = {"replayed": replayed, "refused": dict(sorted(refused.items()))}
    summary["by_stratum"] = {s: _summarize(totals[s]) for s in sorted(totals, key=str)}
    if made_up:
        summary["block"] = block
    if blind:
        summary["blind"] = True
    else:
        summary["failures"] = failures
        summary["malformed_failures"] = misread
        summary["unseen_writes"] = unseen
        summary["misfits"] = misfits
        summary["not_compiled"] = {c: s.error for c, s in skeletons.items() if s.error is not None}
    return summary
