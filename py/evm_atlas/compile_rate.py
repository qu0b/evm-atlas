"""How often `evm-atlas emit` output compiles with solc, by compiler stratum and error class."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .eval_loop import VIA_IR_SQL, compiler_stratum
from .split import blind_strata, is_blind

_SOLC_TIMEOUT_SECONDS = 180
_PRAGMA_MISMATCH = "ParserError 5333"


def solc_error_class(solc: str, source: str) -> str | None:
    """Compile through code generation; return None on success, else `<type> <errorCode>`.

    The class deliberately excludes the message, which can quote identifiers from the source.
    """
    request = {
        "language": "Solidity",
        "sources": {"emitted.sol": {"content": source}},
        "settings": {"outputSelection": {"*": {"*": ["evm.bytecode.object"]}}},
    }
    try:
        result = subprocess.run(
            [solc, "--standard-json"],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=_SOLC_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return "Timeout"
    try:
        output = json.loads(result.stdout)
    except ValueError:
        return "SolcCrash"
    for error in output.get("errors", []):
        if error.get("severity") == "error":
            if "stack too deep" in str(error.get("message", "")).lower():
                return "StackTooDeep"
            return f"{error.get('type', 'Error')} {error.get('errorCode', '')}".strip()
    return None


def _emit(cli_bin: Path, db_path: Path, codehash: str, no_sigs: bool) -> str | None:
    command = [str(cli_bin), "emit", "--codehash", codehash, "--db", str(db_path)]
    if no_sigs:
        command.append("--no-sigs")
    result = subprocess.run(command, capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def measure_compile_rate(
    db_path: Path, cli_bin: Path, solc: str = "solc", *, no_sigs: bool = False, jobs: int = 4
) -> dict[str, Any]:
    """Emit and compile every verified contract; blind catalogs report aggregates only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    version = subprocess.run([solc, "--version"], capture_output=True, text=True, check=True)
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            f"SELECT gt.codehash, gt.compiler_version, gt.compiler, {VIA_IR_SQL} "
            "FROM verified_ground_truth gt ORDER BY gt.codehash"
        ).fetchall()
    finally:
        conn.close()

    strata = [compiler_stratum(*row[1:]) for row in rows]
    published = blind_strata(strata) if blind else {stratum: stratum for stratum in strata}

    # `sigs.redb` is exclusively locked and contention silently loses names, so emit serially.
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = []
        for row in rows:
            source = _emit(cli_bin, db_path, row[0], no_sigs)
            pending.append(None if source is None else pool.submit(solc_error_class, solc, source))
        outcomes = ["EmitFailed" if job is None else job.result() for job in pending]

    if _PRAGMA_MISMATCH in outcomes:
        # Otherwise every contract "fails" and the rate silently measures the wrong compiler.
        raise ValueError(f"{solc} does not satisfy the emitted pragma; pass a matching --solc")

    totals: dict[str, Counter[str]] = {}
    errors: Counter[str] = Counter()
    for stratum, outcome in zip(strata, outcomes, strict=True):
        bucket = totals.setdefault(published[stratum], Counter())
        bucket["contracts"] += 1
        bucket["compiled"] += outcome is None
        if outcome is not None:
            errors[outcome] += 1

    compiled = outcomes.count(None)
    report: dict[str, Any] = {
        "solc": version.stdout.strip().splitlines()[-1],
        "contracts": len(rows),
        "compiled": compiled,
        "rate": round(compiled / len(rows), 4) if rows else 0.0,
        "errors": dict(errors.most_common()),
        "by_stratum": {
            stratum: {
                "contracts": bucket["contracts"],
                "compiled": bucket["compiled"],
                "rate": round(bucket["compiled"] / bucket["contracts"], 4),
            }
            for stratum, bucket in sorted(totals.items())
        },
    }
    if blind:
        report["blind"] = True
    else:
        report["failures"] = {
            row[0]: outcome
            for row, outcome in zip(rows, outcomes, strict=True)
            if outcome is not None
        }
    return report
