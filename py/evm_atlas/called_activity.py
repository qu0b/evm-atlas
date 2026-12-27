"""Record what contracts do when they are called with made-up arguments, for `activity-eval`.

`sample-active` records what contracts did in random blocks, but most code does not run in any of them. If
nobody verified it either, nothing says which events, errors, and variables an analysis misses. Here each
function is called on the state of a recent block, and again with something in the empty slots that it read.

As with traced blocks, what is seen is a lower bound, and here it is a low one: most functions that change
something refuse a stranger.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .activity_truth import Activity, frames, observe_transaction, store_activity
from .behavior_truth import Execution, Refusal, fill, make_up_calls, trace_together
from .rpc import ArchiveRpcClient
from .slot_trace import TRACER

_WORKERS = 6
_TRACERS = ({"tracer": "callTracer", "tracerConfig": {"withLog": True}}, {"tracer": TRACER})


def observe_calls(
    rpc: ArchiveRpcClient, calls: Sequence[Execution], code: bytes
) -> tuple[Activity, Refusal | None]:
    """Return what `code` does in calls to one of its functions, and why the node did not run them all."""
    account, seen = calls[0].account, Activity()
    asked = {f"0x{call.data[:4].hex()}" for call in calls}
    for attempt in (lambda: calls, lambda: fill(rpc, calls, code)):
        made = attempt()
        traces = trace_together(rpc, made, [code], *_TRACERS) if made else made
        if isinstance(traces, Refusal):
            return seen, traces
        if not traces:  # it read no empty slot
            break
        root, slots = traces
        for frame, used in zip(frames(root), slots, strict=True):
            frame["slots"] = used
        done = observe_transaction(root, {account: code}).get(account, Activity())
        # The contract can also be the token or the oracle that it was given. Then it calls itself, and the
        # fallback may accept what none of its functions does.
        for name in ("selectors", "writers", "readers", "paid", "forwarded"):
            getattr(done, name).intersection_update(asked)
        seen.update(done)
    return seen, None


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
    pending = [(c, seen) for c, functions in made.calls.items() for seen in functions.values()]
    if made.codes and not pending:
        raise ValueError(
            "no ABI and no skeleton declares a function; is --solc a release that accepts the skeletons?"
        )
    progress(f"{len(pending)} functions of {len(made.codes)} contracts to call")
    refused: Counter[str] = Counter()
    found = {codehash: Activity() for codehash in made.codes}
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        observed = pool.map(lambda job: observe_calls(rpc, job[1], made.codes[job[0]]), pending)
        for (codehash, _), (activity, refusal) in zip(pending, observed, strict=True):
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
