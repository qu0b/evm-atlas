"""Record what contracts do when they are called with made-up arguments, for `activity-eval`.

`sample-active` records what contracts did in random blocks, but most code does not run in any of them. If
nobody verified it either, nothing says which events, errors, and variables an analysis misses. Here each
function is called on the state of a recent block, and again with something in the empty slots that it read.

Most functions that change something refuse a stranger, so these calls show little. If they are `steered`,
more follow that lead each function the other ways of its conditions, with other arguments, callers, and
storage, and with stand-ins that answer in place of other contracts. No such state has to exist on the chain:
what the code does there it can do, and that is all that an analysis claims.

As with traced blocks, what is seen is a lower bound.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from .activity_truth import CALLS, Activity, frames, observe_transaction, store_activity
from .behavior_truth import (
    OUTCOME_TRACER,
    Execution,
    Pairs,
    Refusal,
    Tracer,
    failing_calls,
    fill,
    make_up_calls,
    outcomes_of,
    payable_functions,
    steer,
    trace_together,
)
from .call_truth import Shape, shape
from .rpc import ArchiveRpcClient
from .skeleton_abi import declared_types
from .slot_trace import TRACER, only_computed

_WORKERS = 6


class Watch:
    """What `code` was seen doing in calls to one of its functions."""

    def __init__(self, rpc: ArchiveRpcClient, code: bytes) -> None:
        self.rpc, self.code, self.activity = rpc, code, Activity()
        self.places: dict[int, set[int]] = {}  # small slots by the instruction that accessed them

    def run(
        self, calls: Sequence[Execution], tracers: Sequence[Tracer] = ()
    ) -> tuple[Pairs, list[Any] | Refusal]:
        """Make the calls one after the other. See `Runner`."""
        account = calls[0].account
        wanted = (OUTCOME_TRACER, {"tracer": TRACER}, *tracers)
        traces = trace_together(self.rpc, calls, [self.code], *wanted)
        if isinstance(traces, Refusal):
            return [(call, traces) for call in calls], traces
        root = traces[0]["callTracer"]
        for frame, used in zip(frames(root), traces[1], strict=True):
            frame["slots"] = used
            if (frame.get("to") or "").lower() == account and frame["type"] in CALLS:
                for pc, slots in used["at"]:
                    self.places.setdefault(pc, set()).update(int(slot, 16) for slot in slots)
        done = observe_transaction(root, {account: self.code}).get(account, Activity())
        # The contract can also be the token or the oracle that it was given. Then it calls itself, and the
        # fallback may accept what none of its functions does.
        asked = {f"0x{call.data[:4].hex()}" for call in calls}
        for name in ("selectors", "writers", "readers", "paid", "forwarded"):
            getattr(done, name).intersection_update(asked)
        self.activity.update(done)
        outcomes = outcomes_of(traces[0], len(calls))
        if outcomes is None:  # what ran before the gas was gone still counts
            return [(call, Refusal("calls did not finish")) for call in calls], traces[2:]
        pairs = [(call, [outcome]) for call, outcome in zip(calls, outcomes, strict=True)]
        return pairs, traces[2:]


def observe_calls(
    rpc: ArchiveRpcClient,
    calls: Sequence[Execution],
    code: bytes,
    members: Sequence[Shape] | None = None,
    *,
    is_payable: bool = False,
) -> tuple[Activity, Refusal | None]:
    """Return what `code` does in calls to one of its functions, and why the node did not run them all.

    With the `members` of its parameters, the calls are steered.
    """
    watch = Watch(rpc, code)
    pairs: Pairs = []
    try:
        made, traces = watch.run(calls)
        pairs += made
        again = [] if isinstance(traces, Refusal) else fill(rpc, calls, code)
        if isinstance(again, Refusal):
            pairs += [(call, again) for call in calls]
        elif again:
            pairs += watch.run(again)[0]
        if members is not None:
            pairs += steer(rpc, calls, members, code, watch.run, is_payable=is_payable)
            for group in failing_calls(pairs):
                pairs += watch.run(group)[0]
    except httpx.ReadTimeout:
        # A long loop, and the next calls of the function would take the node as long.
        pairs.append((calls[0], Refusal("no answer in time")))
    computed = {hex(slot) for slot in only_computed(watch.places.values())}
    watch.activity.values -= computed
    watch.activity.stored_values -= computed
    return watch.activity, next((pair for _, pair in pairs if isinstance(pair, Refusal)), None)


def trace_activity(
    db_path: Path,
    cli_bin: Path,
    rpc: ArchiveRpcClient,
    solc: str = "solc",
    *,
    no_sigs: bool = False,
    jobs: int = 4,
    contracts: int = 240,
    block: int | None = None,
    steered: bool = False,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Call the functions of a catalog's contracts, and add what they do to what is known already.

    The arguments have the types of the ABI, or of the skeleton if nobody published one. Prints counts only.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    made = make_up_calls(
        db_path, cli_bin, rpc, solc, no_sigs=no_sigs, jobs=jobs, contracts=contracts, block=block
    )
    pending = [(c, s, seen) for c, functions in made.calls.items() for s, seen in functions.items()]
    if made.codes and not pending:
        raise ValueError(
            "no ABI and no skeleton declares a function; is --solc a release that accepts the skeletons?"
        )
    progress(f"{len(pending)} functions of {len(made.codes)} contracts to call")

    def observe(job: tuple[str, str, list[Execution]]) -> tuple[Activity, Refusal | None]:
        codehash, selector, calls = job
        code = made.codes[codehash]
        if not steered:
            return observe_calls(rpc, calls, code)
        abi = made.contracts[codehash][1]
        members = [shape(param) for param in declared_types(abi)[selector][0][1]]
        payable = selector in payable_functions(abi)
        return observe_calls(rpc, calls, code, members, is_payable=payable)

    refused: Counter[str] = Counter()
    found = {codehash: Activity() for codehash in made.codes}
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        observed = pool.map(observe, pending)
        for (codehash, *_), (activity, refusal) in zip(pending, observed, strict=True):
            found[codehash].update(activity)
            if refusal is not None:
                refused[refusal.reason] += 1
    if pending and not any(found.values()) and refused.total() == len(pending):
        raise ValueError(
            "the node could not run any call; it needs debug_traceCall with JavaScript tracers and "
            "stateOverrides"
        )
    for codehash, activity in found.items():
        activity.fold_slots(made.codes[codehash])
    conn = sqlite3.connect(db_path)
    try:
        store_activity(conn, found)
    finally:
        conn.close()
    return {
        "block": made.block,
        "contracts": len(found),
        "active": sum(map(bool, found.values())),
        "functions": len(pending),
        "refused": dict(sorted(refused.items())),
    }
