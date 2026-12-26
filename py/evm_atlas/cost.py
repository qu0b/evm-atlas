"""CPU time and memory that each contract of a catalog takes, for one engine or two.

Accuracy metrics cannot see an analysis that became slower, and a total hides the few contracts that
cost a hundred times more than others of their size. Every contract gets a process of its own, so
that the kernel accounts for it and a crash or an endless loop is a result instead of the end of the
run. CPU time depends on the machine and on what else runs there. To compare two engines, measure
both in the same run: each contract is given to one right after the other.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sqlite3
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .split import decompress_code, is_blind

DEFAULT_TIMEOUT_SECONDS = 30.0
# What can be measured. `emit` analyzes, too, and then writes the skeleton, without looking up names.
COMMANDS = {"analyze": ("analyze",), "emit": ("emit", "--no-sigs", "--bytecode")}
_FLOOR_RUNS = 5
_SLOWEST = 20
# The slowest contracts of the dev catalogs take about this long.
_SLOW_MS = 1000.0
_MILLISECONDS = 1000


@dataclass(frozen=True)
class Cost:
    cpu_ms: float
    # At least the memory of this Python process, which Linux counts for the children it starts.
    peak_mb: float
    # None on success, else `timeout` or `crash`.
    failure: str | None = None


def measure(
    cli_bin: Path,
    code_file: Path,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    command: str = "analyze",
) -> Cost:
    """Run `command` on the hex code in `code_file` and return what the whole process used."""
    process = subprocess.Popen(
        [str(cli_bin), *COMMANDS[command], f"@{code_file}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        # `Popen.kill` polls first, which could collect the child before `wait4` does.
        with contextlib.suppress(ProcessLookupError):
            os.kill(process.pid, signal.SIGKILL)

    timer = threading.Timer(timeout, stop)
    timer.start()
    try:
        # Unlike `Popen.wait`, this reports the usage of this one child.
        _, status, usage = os.wait4(process.pid, 0)
    finally:
        timer.cancel()
    process.returncode = os.waitstatus_to_exitcode(status)
    failure = "crash" if process.returncode else None
    if process.returncode and timed_out.is_set():
        failure = "timeout"
    cpu = (usage.ru_utime + usage.ru_stime) * _MILLISECONDS
    return Cost(cpu, usage.ru_maxrss / 1024, failure)


def _quantile(ordered: list[float], q: float) -> float:
    return round(ordered[min(len(ordered) - 1, int(len(ordered) * q))], 1)


def summarize_costs(costs: list[Cost], *, blind: bool) -> dict[str, Any]:
    """Summarize one engine. Extremes describe single contracts, so blind catalogs omit them."""
    summary: dict[str, Any] = {
        "crashes": sum(cost.failure == "crash" for cost in costs),
        "timeouts": sum(cost.failure == "timeout" for cost in costs),
        "over_1s": sum(cost.cpu_ms > _SLOW_MS for cost in costs),
        "cpu_s": round(sum(cost.cpu_ms for cost in costs) / _MILLISECONDS, 2),
    }
    if costs:
        times = sorted(cost.cpu_ms for cost in costs)
        summary["cpu_ms"] = {"p50": _quantile(times, 0.5), "p90": _quantile(times, 0.9)}
        if not blind:
            summary["cpu_ms"] |= {"p99": _quantile(times, 0.99), "max": _quantile(times, 1)}
            summary["max_peak_mb"] = round(max(cost.peak_mb for cost in costs), 1)
    return summary


def measure_costs(
    db_path: Path,
    cli_bin: Path,
    baseline: Path | None = None,
    *,
    jobs: int = 4,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    command: str = "analyze",
) -> dict[str, Any]:
    """Measure `cli_bin`, and `baseline` if given, on every contract of a catalog.

    CPU times exclude the start of the process, measured on code that is a single `STOP`. Blind
    catalogs report aggregates only.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT codehash, raw_len, bytecode_zstd FROM bytecodes ORDER BY codehash"
        ).fetchall()
    finally:
        conn.close()
    engines = {"engine": cli_bin} | ({"baseline": baseline} if baseline else {})

    with tempfile.TemporaryDirectory(prefix="evm-atlas-cost-") as tmp:
        stop = Path(tmp) / "stop.hex"
        stop.write_text("0x00")
        floors = {}
        for name, path in engines.items():
            runs = [measure(path, stop, timeout, command) for _ in range(_FLOOR_RUNS)]
            if any(run.failure for run in runs):
                raise ValueError(f"{path} cannot {command} a single STOP")
            floors[name] = min(run.cpu_ms for run in runs)

        def measure_row(numbered: tuple[int, tuple[str, int, bytes]]) -> dict[str, Cost]:
            index, (_, _, blob) = numbered
            code_file = Path(tmp) / f"{index}.hex"
            code_file.write_text("0x" + decompress_code(blob).hex())
            costs = {}
            for name, path in engines.items():
                cost = measure(path, code_file, timeout, command)
                cpu = max(0.0, cost.cpu_ms - floors[name])
                costs[name] = Cost(cpu, cost.peak_mb, cost.failure)
            code_file.unlink()
            return costs

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            measured = list(pool.map(measure_row, enumerate(rows)))

    report: dict[str, Any] = {"command": command, "contracts": len(rows)}
    for name in engines:
        report[name] = summarize_costs([costs[name] for costs in measured], blind=blind)
    if baseline and report["baseline"]["cpu_s"]:
        ratio = report["engine"]["cpu_s"] / report["baseline"]["cpu_s"]
        report["cpu_ratio"] = round(ratio, 2)
    if blind:
        report["blind"] = True
        return report

    def describe(row: tuple[str, int, bytes], costs: dict[str, Cost]) -> dict[str, Any]:
        details = {f"{name}_cpu_ms": round(cost.cpu_ms, 1) for name, cost in costs.items()}
        return {"codehash": row[0], "bytes": row[1], **details}

    pairs = list(zip(rows, measured, strict=True))
    slowest = sorted(pairs, key=lambda pair: -pair[1]["engine"].cpu_ms)[:_SLOWEST]
    report["slowest"] = [describe(*pair) for pair in slowest]
    report["failures"] = {
        name: {
            row[0]: costs[name].failure for row, costs in pairs if costs[name].failure is not None
        }
        for name in engines
    }
    return report
