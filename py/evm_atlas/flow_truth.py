"""Record the jumps that traced calls took, and score recovered control flow against them.

Mutability, events, errors, and storage can only be recovered from code that the analysis reaches, so
a block that ran and is not reached explains errors in all of them. Traces need no source or ABI.
`evm-eval flow` does the comparison, because the engine's report has no list of reached blocks.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .activity_truth import CALLS, embedded_compiler, frames
from .rpc import ArchiveRpcClient
from .sourcify import find_rust_cli
from .split import blind_strata, decompress_code, is_blind, with_rate_limit_backoff

# Concurrent requests. Most of the time goes into the node executing the blocks.
_WORKERS = 12
_COUNTS = (
    "functions",
    "entered",
    "covered",
    "claimed_complete",
    "claimed_complete_wrongly",
    "blocks",
    "blocks_reached",
    "computed_jumps",
    "computed_jumps_resolved",
    "out_of_states",
)
_DETAILS = ("misses", "unresolved_jumps", "not_entered")

# Per call frame, in the order in which `callTracer` lists them: every distinct `pc:next pc` of a
# JUMP or JUMPI. They are ordered by when they were last seen, so that those after a function's entry
# are the ones that ran in it, even if the dispatcher shares a helper with the body.
JUMP_TRACER = """{
  all: [], open: [], clock: 0,
  push: function() { var f = {}; this.all.push(f); this.open.push(f); return f; },
  enter: function(call) { if (!this.all.length) this.push(); this.push(); },
  exit: function(res) { this.open.pop(); },
  step: function(log, db) {
    var op = log.op.toNumber();
    if (op != 0x56 && op != 0x57) return;
    var f = this.all.length ? this.open[this.open.length - 1] : this.push();
    var pc = log.getPC();
    var falls = op == 0x57 && log.stack.peek(1).toString(16) == '0';
    f[pc + ':' + (falls ? pc + 1 : log.stack.peek(0).toString(10))] = ++this.clock;
  },
  fault: function(log, db) {},
  result: function(ctx, db) {
    if (!this.all.length) this.push();
    return this.all.map(function(f) {
      return Object.keys(f).sort(function(a, b) { return f[a] - f[b]; }).join(' ');
    });
  }
}"""


def _trace(rpc: ArchiveRpcClient, block: int, tracer: str) -> list[Any]:
    """Result per transaction, None if the node failed to trace it."""
    params = [hex(block), {"tracer": tracer, "timeout": "120s"}]
    traces = with_rate_limit_backoff(lambda: rpc.call("debug_traceBlockByNumber", params))
    return [t.get("result") for t in traces]


def _calls_in_block(
    roots: list[Any], jumps_by_transaction: list[Any], codehashes: dict[str, str]
) -> list[tuple[str, str, str]]:
    """Return `(codehash, selector, jumps)` of each call in a block to one of the addresses."""
    found = []
    for root, jumps in zip(roots, jumps_by_transaction, strict=True):
        if root is None or jumps is None:
            continue
        for frame, taken in zip(frames(root), jumps, strict=True):
            codehash = codehashes.get((frame.get("to") or "").lower())
            # Any other error can stop a block halfway, before it runs into the next one.
            completed = frame.get("error") in (None, "execution reverted")
            if codehash and completed and taken and frame["type"] in CALLS:
                data = frame.get("input") or "0x"
                found.append((codehash, data[:10].lower() if len(data) >= 10 else "", taken))
    return found


def distinct_calls(calls: Iterable[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    """Drop calls that take no jump which an earlier, longer one to the same function did not."""
    seen: dict[tuple[str, str], set[str]] = {}
    kept = []
    for call in sorted(set(calls), key=lambda c: (-len(c[2]), c)):
        jumps = seen.setdefault(call[:2], set())
        taken = set(call[2].split())
        if not taken <= jumps:
            jumps |= taken
            kept.append(call)
    return kept


def trace_flow(
    db_path: Path, rpc: ArchiveRpcClient, progress: Callable[[str], None] = lambda _: None
) -> dict[str, int]:
    """Trace the blocks that a `sample-active` catalog was drawn from and store the jumps."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        by_block: dict[int, dict[str, str]] = {}
        for address, codehash, block in conn.execute(
            "SELECT address, codehash, block_number FROM addresses WHERE source = 'trace'"
        ):
            by_block.setdefault(block, {})[address.lower()] = codehash
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            requests = [
                [pool.submit(_trace, rpc, block, tracer) for tracer in ("callTracer", JUMP_TRACER)]
                for block in by_block
            ]
            calls = distinct_calls(
                call
                for (roots, jumps), codehashes in zip(requests, by_block.values(), strict=True)
                for call in _calls_in_block(roots.result(), jumps.result(), codehashes)
            )
        progress(f"{len(calls)} distinct calls in {len(by_block)} blocks")
        with conn:
            conn.execute("DROP TABLE IF EXISTS observed_jumps")
            conn.execute(
                "CREATE TABLE observed_jumps"
                " (codehash TEXT NOT NULL, selector TEXT NOT NULL, jumps TEXT NOT NULL)"
            )
            conn.executemany("INSERT INTO observed_jumps VALUES (?, ?, ?)", calls)
    finally:
        conn.close()
    return {
        "blocks": len(by_block),
        "contracts": len({codehash for codehash, _, _ in calls}),
        "calls": len(calls),
    }


def find_scorer() -> Path:
    """Locate `evm-eval`: `EVM_EVAL_BIN`, or next to the `evm-atlas` that would be used."""
    override = os.environ.get("EVM_EVAL_BIN", "").strip()
    binary = Path(override) if override else find_rust_cli().with_name("evm-eval")
    if not binary.is_file():
        raise FileNotFoundError(f"{binary} not found: run `cargo build --release -p evm-eval`")
    return binary


def run_scorer(
    scorer: Path, command: str, contracts: list[dict[str, Any]], jobs: int, blind: bool
) -> list[dict[str, Any]]:
    """The reports of `evm-eval <command>` about `contracts`, ordered by codehash."""
    run = subprocess.run(
        [str(scorer), command, "--jobs", str(jobs)],
        input="\n".join(map(json.dumps, contracts)),
        capture_output=True,
        text=True,
        check=False,
    )
    if run.returncode:
        # Its message names a contract.
        detail = "details withheld for a holdout" if blind else run.stderr.strip()
        raise RuntimeError(f"evm-eval {command} failed: {detail}")
    return [json.loads(line) for line in run.stdout.splitlines()]


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _summarize(counts: Counter[str], kinds: Counter[str]) -> dict[str, Any]:
    return {
        "contracts": counts["contracts"],
        **{name: counts[name] for name in _COUNTS},
        "function_coverage": _ratio(counts["covered"], counts["entered"]),
        "block_recall": _ratio(counts["blocks_reached"], counts["blocks"]),
        "computed_jump_recall": _ratio(counts["computed_jumps_resolved"], counts["computed_jumps"]),
        "misses": dict(sorted(kinds.items())),
    }


def evaluate_flow(db_path: Path, scorer: Path, jobs: int = 4) -> dict[str, Any]:
    """Score the engine that `scorer` was built with; blind catalogs yield aggregates only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        calls: dict[str, list[dict[str, str]]] = {}
        for codehash, selector, jumps in conn.execute("SELECT * FROM observed_jumps"):
            calls.setdefault(codehash, []).append({"selector": selector, "jumps": jumps})
        codes = {
            codehash: decompress_code(blob)
            for codehash, blob in conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes")
            if codehash in calls
        }
    finally:
        conn.close()
    contracts = [
        {"codehash": h, "bytecode": "0x" + code.hex(), "calls": calls[h]}
        for h, code in codes.items()
    ]
    reports = run_scorer(scorer, "flow", contracts, jobs, blind)

    strata = {codehash: embedded_compiler(code) for codehash, code in codes.items()}
    published = blind_strata(list(strata.values())) if blind else {s: s for s in strata.values()}
    totals: dict[str | None, tuple[Counter[str], Counter[str]]] = {None: (Counter(), Counter())}
    failures = []
    for report in reports:
        stratum = strata[report["codehash"]]
        for key in (None, published[stratum]):
            counts, kinds = totals.setdefault(key, (Counter(), Counter()))
            counts.update(report["counts"], contracts=1)
            kinds.update(miss["kind"] for miss in report["misses"])
        details = {name: report[name] for name in _DETAILS if report[name]}
        if details:
            failures.append({"codehash": report["codehash"], "compiler": stratum, **details})
    summary = _summarize(*totals.pop(None))
    summary["by_stratum"] = {s: _summarize(*totals[s]) for s in sorted(totals, key=str)}
    if blind:
        summary["blind"] = True
    else:
        summary["failures"] = failures
    return summary
