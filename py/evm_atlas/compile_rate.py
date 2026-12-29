"""How often `evm-atlas emit` output compiles with solc, and what the compiled skeletons declare."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .eval_loop import (
    STORAGE_LAYOUT_SQL,
    VIA_IR_SQL,
    as_hashed,
    compiler_stratum,
    lacks_labels,
    predates_payable,
    with_implied_payable,
)
from .skeleton_abi import (
    score_consistency,
    score_interface,
    summarize_consistency,
    summarize_interface,
    type_differences,
)
from .skeleton_storage import (
    score_storage_types,
    storage_type_differences,
    summarize_storage_types,
)
from .split import MIN_BLIND_STRATUM, blind_strata, decompress_code, is_blind

_SOLC_TIMEOUT_SECONDS = 180
# Real contracts take up to a second. A walk without an end also fills the memory until it is stopped.
_EMIT_TIMEOUT_SECONDS = 30.0
# The emitter says so in the header of a skeleton that the legacy code generator cannot compile.
_NEEDS_VIA_IR = "// Compile with `solc --via-ir`"
_MAX_DIFFERENCES = 30
_PRAGMA_MISMATCH = "ParserError 5333"


@dataclass(frozen=True)
class Compiled:
    # None on success, else `<type> <errorCode>`. Messages can quote the source, so they are dropped.
    error: str | None
    abi: Any = None
    storage_layout: Any = None
    runtime: bytes = b""
    ast: Any = None


class EmitError(Exception):
    """There is no skeleton to score. The text is the outcome, like `Compiled.error`."""


def needs_via_ir(source: str) -> bool:
    """Whether the header, which ends at the contract, asks for the via-IR pipeline."""
    header = source.partition("\ncontract ")[0]
    return any(line.startswith(_NEEDS_VIA_IR) for line in header.splitlines())


def compile_skeleton(
    solc: str,
    source: str,
    outputs: Sequence[str] = ("abi", "storageLayout", "evm.bytecode.object"),
    evm_version: str | None = None,
    revert_strings: str | None = None,
) -> Compiled:
    """Compile through code generation, which "stack too deep" errors need to show up.

    A skeleton gets no other setting than the one it asks for. To run it, `evm_version` is that of an old block,
    and `revert_strings` is `debug` if the original was built to say more than the sources about failures.
    """
    # The syntax tree belongs to the file, everything else to a contract in it.
    settings: dict[str, Any] = {
        "outputSelection": {
            "*": {
                "*": [name for name in outputs if name != "ast"],
                "": [name for name in outputs if name == "ast"],
            }
        }
    }
    if needs_via_ir(source):
        settings["viaIR"] = True
    if evm_version:
        settings["evmVersion"] = evm_version
    if revert_strings:
        settings["debug"] = {"revertStrings": revert_strings}
    request = {
        "language": "Solidity",
        "sources": {"emitted.sol": {"content": source}},
        "settings": settings,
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
        return Compiled("Timeout")
    try:
        output = json.loads(result.stdout)
    except ValueError:
        return Compiled("SolcCrash")
    for error in output.get("errors", []):
        if error.get("severity") == "error":
            if "stack too deep" in str(error.get("message", "")).lower():
                return Compiled("StackTooDeep")
            return Compiled(f"{error.get('type', 'Error')} {error.get('errorCode', '')}".strip())
    contracts = output.get("contracts", {}).get("emitted.sol", {})
    if len(contracts) != 1:
        raise ValueError(f"expected a skeleton to be one contract, solc reports {len(contracts)}")
    (contract,) = contracts.values()
    runtime = contract.get("evm", {}).get("deployedBytecode", {}).get("object", "")
    return Compiled(
        None,
        contract.get("abi"),
        contract.get("storageLayout"),
        bytes.fromhex(runtime),
        output.get("sources", {}).get("emitted.sol", {}).get("ast"),
    )


def emit(cli_bin: Path, db_path: Path, codehash: str, no_sigs: bool) -> str:
    """Return the skeleton of a stored contract, or raise `EmitError`."""
    command = [str(cli_bin), "emit", "--codehash", codehash, "--db", str(db_path)]
    if no_sigs:
        command.append("--no-sigs")
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=_EMIT_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired:
        raise EmitError("EmitTimeout") from None
    if result.returncode != 0:
        raise EmitError("EmitFailed")
    return result.stdout


def measure_compile_rate(
    db_path: Path, cli_bin: Path, solc: str = "solc", *, no_sigs: bool = False, jobs: int = 4
) -> dict[str, Any]:
    """Emit and compile every verified contract, and score what the skeletons declare.

    Blind catalogs report aggregates only.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    version = subprocess.run([solc, "--version"], capture_output=True, text=True, check=True)
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            f"SELECT gt.codehash, gt.compiler_version, gt.compiler, {VIA_IR_SQL}, gt.abi_json, "
            f"b.analysis_json, {STORAGE_LAYOUT_SQL}, b.bytecode_zstd FROM verified_ground_truth gt "
            "JOIN bytecodes b USING (codehash) ORDER BY gt.codehash"
        ).fetchall()
    finally:
        conn.close()

    strata = [compiler_stratum(*row[1:4]) for row in rows]
    published = blind_strata(strata) if blind else {stratum: stratum for stratum in strata}

    # `sigs.redb` is exclusively locked and contention silently loses names, so emit serially.
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending: list[Compiled | Future[Compiled]] = []
        via_ir = 0
        for row in rows:
            try:
                source = emit(cli_bin, db_path, row[0], no_sigs)
            except EmitError as error:
                pending.append(Compiled(str(error)))
                continue
            via_ir += needs_via_ir(source)
            pending.append(pool.submit(compile_skeleton, solc, source))
        skeletons = [job if isinstance(job, Compiled) else job.result() for job in pending]
    outcomes = [skeleton.error for skeleton in skeletons]

    if _PRAGMA_MISMATCH in outcomes:
        # Otherwise every contract "fails" and the rate silently measures the wrong compiler.
        raise ValueError(f"{solc} does not satisfy the emitted pragma; pass a matching --solc")

    totals: dict[str, Counter[str]] = {}
    interfaces: dict[str, Counter[str]] = {}
    storage: dict[str, Counter[str]] = {}
    consistency: Counter[str] = Counter()
    errors: Counter[str] = Counter()
    differences: Counter[str] = Counter()
    storage_differences: Counter[str] = Counter()
    for row, stratum, skeleton in zip(rows, strata, skeletons, strict=True):
        outcome = skeleton.error
        code = decompress_code(row[7]) if row[7] else None
        abi = as_hashed(json.loads(row[4]), code)
        labels = not lacks_labels(code, *row[1:3])
        if labels:
            abi = with_implied_payable(abi, *row[1:3])
        analysis = json.loads(row[5])
        layouts = json.loads(row[6] or "null"), skeleton.storage_layout, analysis
        interfaces.setdefault(published[stratum], Counter()).update(
            score_interface(
                abi, skeleton.abi, fallbacks=not predates_payable(*row[1:3]), labels=labels
            )
        )
        storage.setdefault(published[stratum], Counter()).update(score_storage_types(*layouts))
        differences.update(type_differences(abi, skeleton.abi))
        storage_differences.update(storage_type_differences(*layouts))
        if outcome is None:
            consistency.update(score_consistency(analysis, skeleton.abi, skeleton.storage_layout))
        bucket = totals.setdefault(published[stratum], Counter())
        bucket["contracts"] += 1
        bucket["compiled"] += outcome is None
        if outcome is not None:
            errors[outcome] += 1

    compiled = outcomes.count(None)
    min_judged = MIN_BLIND_STRATUM if blind else 1
    report: dict[str, Any] = {
        "solc": version.stdout.strip().splitlines()[-1],
        "contracts": len(rows),
        "compiled": compiled,
        "rate": round(compiled / len(rows), 4) if rows else 0.0,
        "need_via_ir": via_ir,
        "errors": dict(errors.most_common()),
        "interface": summarize_interface(sum(interfaces.values(), Counter()), min_judged),
        "storage_types": summarize_storage_types(sum(storage.values(), Counter())),
        "consistency": summarize_consistency(consistency),
        "by_stratum": {
            stratum: {
                "contracts": bucket["contracts"],
                "compiled": bucket["compiled"],
                "rate": round(bucket["compiled"] / bucket["contracts"], 4),
                "interface": summarize_interface(interfaces[stratum], min_judged),
                # A few judged contracts would not be anonymous in a large stratum either.
                **(
                    {"storage_types": summarize_storage_types(storage[stratum])}
                    if storage[stratum]["contracts"] >= min_judged
                    else {}
                ),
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
        report["wrong_types"] = dict(differences.most_common(_MAX_DIFFERENCES))
        report["wrong_storage_types"] = dict(storage_differences.most_common(_MAX_DIFFERENCES))
    return report
