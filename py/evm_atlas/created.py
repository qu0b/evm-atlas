"""Sample the code that random blocks create, whether or not anybody verified it.

Catalogs from Sourcify hold only what somebody published, and those of `sample-active` only what is
still used in a random block. Neither shows much of what most of the chain consists of: bots and
wallets written by hand, data stored as code, and contracts from compilers that nobody verifies.
Every creation is in the trace of its block, also those by other contracts.

Such a catalog has no ABIs. Score it with `dispatch-eval`, which asks the code itself, `proxy-eval`,
`cost-eval`, `behavior-eval`, and with `activity-eval` after `trace-activity`.
"""

from __future__ import annotations

import random
import sqlite3
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .activity_truth import known_code, split_of
from .dispatch_truth import jump_targets
from .rpc import ArchiveRpcClient
from .sourcify import find_rust_cli, ingest_verified_contracts
from .split import (
    decompress_code,
    instructions,
    opcode_skeleton,
    parse_code,
    with_rate_limit_backoff,
)

# STOP, JUMP, RETURN, REVERT, INVALID, SELFDESTRUCT: the next instruction only runs after a jump.
_ENDS = {0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF}

DEFAULT_BLOCKS = 1500
_WORKERS = 6
# The first block with a transaction.
_FIRST_BLOCK = 46_147


def runnable_part(code: bytes) -> bytes:
    """Return the code up to an end behind which no earlier constant points to a `JUMPDEST`.

    Many proxies have arguments behind their code. Read as instructions, those make each of them
    look like other code. This can cut off code whose position is computed or loaded, so it is for
    comparing contracts only.
    """
    targets, last, pc = jump_targets(code), 0, 0
    for opcode, immediate in instructions(code):
        if 1 <= len(immediate) <= 3:
            value = int.from_bytes(immediate, "big")
            last = max(last, value if value in targets else 0)
        pc += 1 + len(immediate)
        if opcode in _ENDS and last < pc:
            return code[:pc]
    return code


def parts_in(db_path: Path) -> set[str]:
    """Return the skeletons of the runnable parts of all code in a catalog."""
    conn = sqlite3.connect(db_path)
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'bytecodes'").fetchone():
            return set()  # marked, but still empty
        blobs = conn.execute("SELECT bytecode_zstd FROM bytecodes").fetchall()
    finally:
        conn.close()
    return {opcode_skeleton(runnable_part(decompress_code(blob))) for (blob,) in blobs}


def created_code(traces: list[dict[str, Any]]) -> list[tuple[str, bytes]]:
    """Return `(address, code)` of each contract in the result of `trace_block`.

    A creation can succeed inside a call that is undone later, and then there is no such contract. The
    trace says so only at the call that failed, and a position starts with that of its caller.
    """
    failed = {
        (trace.get("transactionHash"), tuple(trace["traceAddress"]))
        for trace in traces
        if trace.get("error")
    }
    found = []
    for trace in traces:
        if trace.get("type") != "create" or not trace.get("result"):
            continue
        at = trace["traceAddress"]
        above = {(trace.get("transactionHash"), tuple(at[:n])) for n in range(len(at) + 1)}
        code = parse_code(trace["result"].get("code"))
        if code and not above & failed:
            found.append((trace["result"]["address"].lower(), code))
    return found


def sample_created(
    db_path: Path,
    split: str,
    exclude_dbs: list[Path],
    golden_dir: Path,
    *,
    rpc: ArchiveRpcClient,
    blocks: int = DEFAULT_BLOCKS,
    seed: int | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Add the code that randomly chosen blocks created to a catalog.

    As in `sample_active`, the opcode skeleton decides the split, each one is taken once, the output
    contains counts only, and `seed` is for tests, since a holdout's seed reveals it. Here it is the
    skeleton of the runnable part.
    """
    cli_bin = find_rust_cli()
    prints = known_code(db_path, split, exclude_dbs, golden_dir)
    parts = set().union(*map(parts_in, [*exclude_dbs, db_path]))
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    chosen = rng.sample(range(_FIRST_BLOCK, rpc.block_number()), blocks)

    def trace(block: int) -> list[tuple[str, bytes]]:
        return created_code(
            with_rate_limit_backoff(lambda: rpc.call("trace_block", [hex(block)])) or []
        )

    stats: Counter[str] = Counter(blocks=blocks)
    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        for block, created in zip(chosen, pool.map(trace, chosen), strict=True):
            for address, code in created:
                stats["contracts"] += 1
                part = runnable_part(code)
                skeleton = opcode_skeleton(part)
                if split_of(part) != split:
                    stats["other_split"] += 1
                elif prints.has_code(code) or skeleton in parts:
                    stats["duplicate"] += 1
                else:
                    prints.add(code)
                    parts.add(skeleton)
                    row = {"address": address, "bytecode": "0x" + code.hex(), "block_number": block}
                    rows.append(row)
    progress(f"{stats['contracts']} contracts were created in {blocks} blocks")
    if rows:
        ingest_verified_contracts(rows, {}, db_path, cli_bin, source="created")
    stats["ingested"] = len(rows)
    return {"split": split, "stats": dict(sorted(stats.items()))}
