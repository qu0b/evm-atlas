"""Score the function bodies in emitted skeletons by running them next to the original code.

Every other score judges declarations, which say nothing about what a function does: a skeleton whose
functions are all empty can pass them. Here calls that a traced block made are run twice on the state
of the chain in front of that block, once with the original code and once with the compiled skeleton
in its place. A body is right if both give the same result, the same logs, and the same changes.

A catalog of verified contracts has no traced calls. There the calls are made up from the ABI and run
on the state of one recent block, which also covers contracts that nobody calls any more.

This needs no local EVM, only a node that replaces code in `debug_traceCall`.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from threading import Lock
from typing import Any, NamedTuple

from .abi_calls import MAX_TOGETHER, TOTAL_GAS, driver, is_address, make_calls, words_in
from .activity_truth import CALLS, embedded_compiler, frames
from .compile_rate import Compiled, compile_skeleton, emit
from .eval_loop import VIA_IR_SQL, compiler_stratum
from .rpc import ArchiveRpcClient, RpcError
from .skeleton_abi import declared_types, original_selector
from .slot_trace import is_library
from .split import blind_strata, decompress_code, is_blind, keccak_hex, with_rate_limit_backoff

_WORKERS = 12
_MAX_CALLS = 4  # per function
_MAX_DATA = 1 << 15
_MAX_SHOWN = 200
_MAX_BODIES = 3  # per verified contract, so that a few large ones do not take all the time
# Providers serve the last 128 blocks from other nodes, which may not have all tracers.
_DEPTH = 256
# Who starts a transaction that makes several calls, and who makes them unless the contract knows
# somebody. No code ever ran at either.
_ORIGIN, _STRANGER = "0x" + "a7" * 20, "0x" + "5e" * 20
# Clean for a `bool`, a number, or an address anywhere in the slot, and never zero.
_FILLING = "0x" + "01" * 32
# Enough for any value that a caller sends, whatever it owned in front of the block.
_BALANCE = hex(1 << 120)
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
    "SELECT gt.codehash, MIN(a.address), gt.abi_json, gt.compiler_version, gt.compiler, "
    f"{VIA_IR_SQL} FROM verified_ground_truth gt JOIN addresses a USING (codehash) "
    "GROUP BY gt.codehash"
)
_TRACER = {
    "tracer": "muxTracer",
    "tracerConfig": {
        "callTracer": {"withLog": True},
        "prestateTracer": {"diffMode": True},
    },
}


class Execution(NamedTuple):
    """A call as the called code saw it. `account` is whose storage it used.

    `filled` slots of it, which were empty, hold `_FILLING` instead.
    """

    block: int
    account: str
    sender: str
    value: int
    data: bytes
    filled: tuple[str, ...] = ()


class Outcome(NamedTuple):
    succeeded: bool
    output: str
    logs: list[Any]
    changes: dict[str, Any]

    @property
    def is_idle(self) -> bool:
        """Whether an empty body would do the same, so that an equal outcome shows nothing."""
        if self.succeeded:
            return not (self.output.strip("0x") or self.logs or self.changes)
        return self.output == "0x"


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


def functions_in(ast: Any) -> dict[str, tuple[str, bool]]:
    """Map each selector of the original to the skeleton's own one and whether there is a body."""
    found = {}
    for contract in ast["nodes"]:
        for node in contract.get("nodes", ()):
            if selector := node.get("functionSelector"):
                # A public variable has a getter, which is a body.
                has_body = node["nodeType"] != "FunctionDefinition" or bool(
                    (node.get("body") or {}).get("statements")
                )
                own = "0x" + selector
                found[original_selector(node["name"]) or own] = own, has_body
    return found


def _seen_by_caller(frame: dict[str, Any]) -> Outcome:
    logs = [log for inner in frames(frame) for log in inner.get("logs") or ()]
    logs.sort(key=lambda log: int(log["index"], 16))
    return Outcome(
        "error" not in frame,
        frame.get("output") or "0x",
        [(log["address"], log.get("topics"), log.get("data")) for log in logs],
        {},
    )


def _changes(state: dict[str, Any], sender: str) -> dict[str, Any]:
    changes = {}
    for address in state["pre"].keys() | state["post"].keys():
        # A slot that is set to zero is only listed in `pre`. The rest of `pre` holds the code.
        before = state["pre"].get(address, {}).get("storage", {})
        after = dict(state["post"].get(address, {}))
        if address.lower() == sender:
            after.pop("nonce", None)  # counts the call itself
        if before or after:
            changes[address] = [before, after]
    return changes


def outcome_of(trace: dict[str, Any], sender: str) -> Outcome:
    """Take what a caller or anyone else could notice from a `_TRACER` result, except for gas."""
    changes = _changes(trace["prestateTracer"], sender)
    return _seen_by_caller(trace["callTracer"])._replace(changes=changes)


def outcomes_of(trace: dict[str, Any], count: int) -> list[Outcome] | None:
    """The same for each call of a `driver`. The last one gets the changes that all of them made."""
    calls = trace["callTracer"].get("calls") or []
    if "error" in trace["callTracer"] or len(calls) != count:
        return None
    outcomes = [_seen_by_caller(call) for call in calls]
    outcomes[-1] = outcomes[-1]._replace(changes=_changes(trace["prestateTracer"], _ORIGIN))
    return outcomes


def _request(call: Execution, code: bytes, selector: str) -> tuple[str, list[Any]]:
    accounts = {call.sender: {"balance": _BALANCE}}
    accounts.setdefault(call.account, {})["code"] = "0x" + code.hex()
    message = {
        "from": call.sender,
        "to": call.account,
        "value": hex(call.value),
        "data": selector + call.data[4:].hex(),
    }
    options = {**_TRACER, "stateOverrides": accounts}
    return "debug_traceCall", [message, hex(call.block - 1), options]


def replay(
    rpc: ArchiveRpcClient, call: Execution, code: bytes, other: bytes, selector: str
) -> list[Outcome] | None:
    """Run a call with both codes, or return None if the node cannot.

    `selector` calls the function in the other code, where one without a known name has its own.
    """
    requests = [
        _request(call, code, "0x" + call.data[:4].hex()),
        _request(call, other, selector),
    ]
    try:
        traces = with_rate_limit_backoff(partial(rpc.call_batch, requests))
    except RpcError:
        return None
    return [outcome_of(trace, call.sender) for trace in traces]


def _trace_together(
    rpc: ArchiveRpcClient,
    calls: Sequence[Execution],
    codes: Sequence[tuple[bytes, str | None]],
    tracer: dict[str, Any],
) -> list[dict[str, Any]] | None:
    """Trace calls that differ only in value and data one after the other, with each of the codes."""
    first = calls[0]
    requests = []
    for code, selector in codes:
        prefix = bytes.fromhex(selector[2:]) if selector else None
        made = [(c.value, (prefix or c.data[:4]) + c.data[4:]) for c in calls]
        accounts = {
            _ORIGIN: {"balance": _BALANCE},
            first.sender: {"balance": _BALANCE, "code": "0x" + driver(first.account, made).hex()},
            first.account: {
                "code": "0x" + code.hex(),
                "stateDiff": dict.fromkeys(first.filled, _FILLING),
            },
        }
        message = {"from": _ORIGIN, "to": first.sender, "gas": hex(TOTAL_GAS), "data": "0x"}
        options = {**tracer, "stateOverrides": accounts}
        requests.append(("debug_traceCall", [message, hex(first.block - 1), options]))
    try:
        return with_rate_limit_backoff(partial(rpc.call_batch, requests))
    except RpcError:
        return None


def _run_together(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], codes: Sequence[tuple[bytes, str | None]]
) -> list[list[Outcome]] | None:
    """Return the outcome of each call with each of the codes."""
    traces = _trace_together(rpc, calls, codes, _TRACER) or []
    outcomes = [found for trace in traces if (found := outcomes_of(trace, len(calls)))]
    return outcomes if len(outcomes) == len(codes) else None


def _fill(rpc: ArchiveRpcClient, calls: Sequence[Execution], code: bytes) -> list[Execution]:
    """Return the calls with the empty slots filled that the code reads in them, if there are any."""
    traces = _trace_together(rpc, calls, [(code, None)], {"tracer": "prestateTracer"})
    if not traces:
        return []
    account = traces[0].get(calls[0].account, {})
    slots = (slot for slot, word in account.get("storage", {}).items() if int(word, 16) == 0)
    filled = tuple(sorted(slots))
    return [call._replace(filled=filled) for call in calls] if filled else []


def replay_together(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], code: bytes, other: bytes, selector: str
) -> list[tuple[Execution, list[Outcome] | None]]:
    """Like `replay` for each of the calls, but the changes that one makes stay for the next.

    Most mappings are empty at made-up keys, and then any body that returns zero looks right. So calls
    that only returned zeros are repeated with something in the slots that the original code read.
    """
    codes = [(code, None), (other, selector)]
    found = _run_together(rpc, calls, codes)
    if found is None:
        return [(call, None) for call in calls]
    pairs = [(call, list(pair)) for call, *pair in zip(calls, *found, strict=True)]
    empty = [call for call, (original, _) in pairs if original.succeeded and original.is_idle]
    if empty and (again := _fill(rpc, empty, code)):
        filled = _run_together(rpc, again, codes)
        if filled:
            pairs += [(call, list(pair)) for call, *pair in zip(again, *filled, strict=True)]
    return pairs


def judge(pairs: Iterable[list[Outcome] | None]) -> str:
    """Return what the calls to one function say about its body."""
    outcomes = [pair for pair in pairs if pair]
    if not outcomes:
        return "not_replayed"
    if any(original != other for original, other in outcomes):
        return "wrong"
    return "idle" if all(original.is_idle for original, _ in outcomes) else "same"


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
        answers = (_run_together(rpc, asked, [(code, None)]) if asked else None) or [[]]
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
            # Functions of a library accept ether, but none can be declared `payable`.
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
    names = ("same", "wrong", "idle", "not_replayed", "not_chosen", "empty")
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
    }


def _shown(outcome: Outcome) -> str:
    return repr(tuple(outcome))[:_MAX_SHOWN]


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

    `contracts` and `block` are for catalogs of verified contracts, without traced calls.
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
        verified = {
            codehash: (address.lower(), abi, compiler_stratum(*compiler))
            for codehash, address, abi, *compiler in (conn.execute(_VERIFIED) if made_up else ())
        }
    finally:
        conn.close()

    if made_up:
        chosen = choose_evenly({codehash: row[2] for codehash, row in verified.items()}, contracts)
        codes = {codehash: decompress_code(stored[codehash]) for codehash in chosen}
        strata = {codehash: verified[codehash][2] for codehash in chosen}
        block = block or rpc.block_number() - _DEPTH
        known = {c: (verified[c][0], json.loads(verified[c][1]), codes[c]) for c in chosen}
        calls = calls_from_abi(rpc, known, block)
        progress(f"calls to {len(calls)} contracts made up in front of block {block}")
    else:
        calls = observe_executions(rpc, by_block)
        codes = {codehash: decompress_code(stored[codehash]) for codehash in calls}
        strata = {codehash: embedded_compiler(code) for codehash, code in codes.items()}
        progress(f"{len(calls)} contracts called in {len(by_block)} blocks")
    published = blind_strata(list(strata.values())) if blind else {s: s for s in strata.values()}

    # Before #338, processes that look names up at the same time lose them.
    names = nullcontext() if no_sigs else Lock()

    def compiled(codehash: str) -> Compiled:
        with names:
            source = emit(cli_bin, db_path, codehash, no_sigs)
        if source is None:
            return Compiled("EmitFailed")
        blocks = [call.block for seen in calls[codehash].values() for call in seen]
        first = min(blocks or [block or 1])
        version = evm_version(first - 1)  # the state is that of the block before
        parsed = compile_skeleton(solc, source, ("ast", "abi"), version)
        functions = {} if parsed.error else functions_in(parsed.ast)
        if not any(functions.get(selector, ("", False))[1] for selector in calls[codehash]):
            return parsed  # nothing to run, and generating code takes most of the time
        return compile_skeleton(solc, source, ("ast", "evm.deployedBytecode.object"), version)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        skeletons = dict(zip(calls, pool.map(compiled, calls), strict=True))

    totals: dict[str | None, Counter[str]] = {None: Counter()}

    def count(codehash: str, **counts: int) -> None:
        for key in (None, published[strata[codehash]]):
            totals.setdefault(key, Counter()).update(counts)

    # `(codehash, selector, its own selector in the skeleton, calls that are made together)`
    pending: list[tuple[str, str, str, list[Execution]]] = []
    for codehash, skeleton in skeletons.items():
        count(codehash, contracts=1, failed=int(skeleton.error is not None))
        functions = {} if skeleton.error else functions_in(skeleton.ast)
        bodies = 0
        # Those with arguments first, which can go wrong in more ways. Selectors say nothing.
        order = sorted((len(v[0].data) == 4, k, v) for k, v in calls[codehash].items())
        for _, selector, seen in order:
            if selector not in functions:  # forwarded by a proxy, or accepted by a fallback
                continue
            own, has_body = functions[selector]
            bodies += has_body
            if not has_body:
                count(codehash, empty=1)
            elif not made_up:
                pending += [(codehash, selector, own, [call]) for call in seen]
            elif bodies <= _MAX_BODIES:
                pending.append((codehash, selector, own, seen))
            else:
                count(codehash, not_chosen=1)
    progress(f"{sum(len(seen) for *_, seen in pending)} calls to functions with a body")

    def run(
        job: tuple[str, str, str, list[Execution]],
    ) -> list[tuple[Execution, list[Outcome] | None]]:
        codehash, _, own, seen = job
        code, other = codes[codehash], skeletons[codehash].runtime
        if made_up:
            return replay_together(rpc, seen, code, other, own)
        return [(call, replay(rpc, call, code, other, own)) for call in seen]

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        results = list(zip(pending, pool.map(run, pending), strict=True))
    if results and not any(pair for _, pairs in results for _, pair in pairs):
        raise ValueError(
            "the node could not replay any call; it needs debug_traceCall with "
            "muxTracer and stateOverrides"
        )
    judged: dict[tuple[str, str], list[tuple[Execution, list[Outcome] | None]]] = {}
    for (codehash, selector, *_), pairs in results:
        judged.setdefault((codehash, selector), []).extend(pairs)
    failures = []
    for (codehash, selector), pairs in judged.items():
        verdict = judge(pair for _, pair in pairs)
        count(codehash, **{verdict: 1})
        if verdict == "wrong":
            call, pair = next((c, p) for c, p in pairs if p and p[0] != p[1])
            failures.append(
                {
                    "codehash": codehash,
                    "selector": selector,
                    "block": call.block,
                    "account": call.account,
                    "sender": call.sender,
                    "value": call.value,
                    "filled_slots": list(call.filled),
                    "data": "0x" + call.data.hex()[:_MAX_SHOWN],
                    "original": _shown(pair[0]),
                    "skeleton": _shown(pair[1]),
                }
            )

    summary = _summarize(totals.pop(None))
    summary["by_stratum"] = {s: _summarize(totals[s]) for s in sorted(totals, key=str)}
    if made_up:
        summary["block"] = block
    if blind:
        summary["blind"] = True
    else:
        summary["failures"] = failures
    return summary
