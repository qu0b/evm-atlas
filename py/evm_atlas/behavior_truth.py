"""Score the function bodies in emitted skeletons by running them next to the original code.

Every other score judges declarations, which say nothing about what a function does: a skeleton whose
functions are all empty can pass them. Here calls that a traced block made are run twice on the state
of the chain in front of that block, once with the original code and once with the compiled skeleton
in its place. A body is right if both give the same result, the same logs, and the same changes.

This needs no ABI and no local EVM, only a node that replaces code in `debug_traceCall`.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from functools import partial
from pathlib import Path
from threading import Lock
from typing import Any, NamedTuple

from .activity_truth import CALLS, embedded_compiler, frames
from .compile_rate import Compiled, compile_skeleton, emit
from .rpc import ArchiveRpcClient, RpcError
from .skeleton_abi import original_selector
from .split import blind_strata, decompress_code, is_blind, keccak_hex, with_rate_limit_backoff

_WORKERS = 12
_MAX_CALLS = 4  # per function
_MAX_DATA = 1 << 15
_MAX_SHOWN = 200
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
_TRACER = {
    "tracer": "muxTracer",
    "tracerConfig": {
        "callTracer": {"withLog": True},
        "prestateTracer": {"diffMode": True},
    },
}


class Execution(NamedTuple):
    """A call as the called code saw it. `account` is whose storage it used."""

    block: int
    account: str
    sender: str
    value: int
    data: bytes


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


def outcome_of(trace: dict[str, Any], sender: str) -> Outcome:
    """Take what a caller or anyone else could notice from a `_TRACER` result, except for gas."""
    root, state = trace["callTracer"], trace["prestateTracer"]
    logs = [log for frame in frames(root) for log in frame.get("logs") or ()]
    logs.sort(key=lambda log: int(log["index"], 16))
    changes = {}
    for address in state["pre"].keys() | state["post"].keys():
        # A slot that is set to zero is only listed in `pre`. The rest of `pre` holds the code.
        before = state["pre"].get(address, {}).get("storage", {})
        after = dict(state["post"].get(address, {}))
        if address.lower() == sender:
            after.pop("nonce", None)  # counts the call itself
        if before or after:
            changes[address] = [before, after]
    return Outcome(
        "error" not in root,
        root.get("output") or "0x",
        [(log["address"], log.get("topics"), log.get("data")) for log in logs],
        changes,
    )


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


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    names = ("same", "wrong", "idle", "not_replayed", "empty")
    functions = {name: counts[name] for name in names}
    return {
        "contracts": counts["contracts"],
        "failed": counts["failed"],
        "functions": sum(functions.values()),
        **functions,
        "precision": _ratio(counts["same"], counts["same"] + counts["wrong"]),
        "coverage": _ratio(counts["same"], sum(functions.values())),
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
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Score the bodies in skeletons of a `sample-active` catalog; blind ones yield totals only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    by_block: dict[int, dict[str, str]] = {}
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        for address, codehash, block in conn.execute(
            "SELECT address, codehash, block_number FROM addresses WHERE source = 'trace'"
        ):
            by_block.setdefault(block, {})[address.lower()] = codehash
        stored = dict(conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes"))
    finally:
        conn.close()

    calls = observe_executions(rpc, by_block)
    codes = {codehash: decompress_code(stored[codehash]) for codehash in calls}
    strata = {codehash: embedded_compiler(code) for codehash, code in codes.items()}
    published = blind_strata(list(strata.values())) if blind else {s: s for s in strata.values()}
    progress(f"{len(calls)} contracts called in {len(by_block)} blocks")

    # Before #338, processes that look names up at the same time lose them.
    names = nullcontext() if no_sigs else Lock()

    def compiled(codehash: str) -> Compiled:
        with names:
            source = emit(cli_bin, db_path, codehash, no_sigs)
        if source is None:
            return Compiled("EmitFailed")
        first = min(call.block for seen in calls[codehash].values() for call in seen)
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

    pending = []
    for codehash, skeleton in skeletons.items():
        count(codehash, contracts=1, failed=int(skeleton.error is not None))
        functions = {} if skeleton.error else functions_in(skeleton.ast)
        for selector, seen in calls[codehash].items():
            if selector not in functions:  # forwarded by a proxy, or accepted by a fallback
                continue
            own, has_body = functions[selector]
            if has_body:
                pending += [(codehash, selector, own, call) for call in seen]
            else:
                count(codehash, empty=1)
    progress(f"{len(pending)} calls to functions with a body")

    def run(job: tuple[str, str, str, Execution]) -> list[Outcome] | None:
        codehash, _, own, call = job
        return replay(rpc, call, codes[codehash], skeletons[codehash].runtime, own)

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        results = list(zip(pending, pool.map(run, pending), strict=True))
    judged: dict[tuple[str, str], list[tuple[Execution, list[Outcome] | None]]] = {}
    for (codehash, selector, _, call), pair in results:
        judged.setdefault((codehash, selector), []).append((call, pair))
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
                    "data": "0x" + call.data.hex()[:_MAX_SHOWN],
                    "original": _shown(pair[0]),
                    "skeleton": _shown(pair[1]),
                }
            )

    summary = _summarize(totals.pop(None))
    summary["by_stratum"] = {s: _summarize(totals[s]) for s in sorted(totals, key=str)}
    if blind:
        summary["blind"] = True
    else:
        summary["failures"] = failures
    return summary
