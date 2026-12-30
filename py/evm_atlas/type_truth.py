"""Score the types that the engine infers for parameters and results against verified ABIs.

The emitter needs them for functions whose signature is in no database, and no report contains them.
`compile-rate` sees the results in skeletons, and parameters only where a function has no name. `evm-eval
types` infers both for every function, and judges them like the gate over generated contracts.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from .eval_loop import VIA_IR_SQL, as_hashed, compiler_stratum, precision_recall_f1
from .flow_truth import run_scorer
from .skeleton_abi import declared_types, elementary_type
from .split import blind_strata, decompress_code, is_blind

_WORDS = ("parameters", "results")


def _resolved(param: Any) -> dict[str, Any]:
    """A parameter without names of enums, structs, and contracts, which ABIs of libraries have."""
    param = param if isinstance(param, dict) else {}
    members = param.get("components")
    return {
        "type": str(elementary_type(param) or ""),
        "components": [_resolved(p) for p in members] if isinstance(members, list) else [],
    }


def declared_functions(abi: Any, code: bytes) -> dict[str, dict[str, Any]]:
    """The types that `evm-eval types` compares with, by the selector that the code has."""
    return {
        selector: {
            "inputs": [_resolved(p) for p in inputs],
            "outputs": [_resolved(p) for p in outputs],
        }
        for selector, ((_, inputs), (_, outputs)) in declared_types(as_hashed(abi, code)).items()
    }


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {"contracts": counts["contracts"]}
    for words in _WORDS:
        found = {
            name: counts[f"{words}.{name}"]
            for name in (
                "declared",
                "right",
                "wrong",
                "words_right",
                "words_unknown",
                "words_wrong",
            )
        }
        right, claimed = found["right"], found["right"] + found["wrong"]
        summary[words] = {**found, **precision_recall_f1(right, claimed, found["declared"])}
    return summary


def _patterns(differences: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Count equal differences, those in most contracts first: many with one cause look the same.

    A wrong number of words is different in each function, so these are not told apart.
    """
    groups: dict[tuple[str, ...], list[dict[str, str]]] = {}
    for found in differences:
        types = (found["declared"], found["inferred"]) if found["problem"].endswith("_type") else ()
        key = (found["words"], found["problem"], found["compiler"], *types)
        groups.setdefault(key, []).append(found)
    patterns = [
        {
            **dict(
                zip(("words", "problem", "compiler", "declared", "inferred"), key, strict=False)
            ),
            "count": len(group),
            "contracts": len({found["codehash"] for found in group}),
            "versions": sorted({found["version"] for found in group}),
            "example": {name: group[0][name] for name in ("codehash", "selector")},
        }
        for key, group in groups.items()
    ]
    return sorted(patterns, key=lambda p: (-p["contracts"], -p["count"], str(p)))


def declared_contracts(
    db_path: Path,
) -> tuple[bool, list[dict[str, Any]], dict[str, tuple[str, str]]]:
    """The input of `evm-eval types` for a catalog, whether that is blind, and who compiled each contract."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            f"SELECT gt.codehash, gt.compiler, gt.compiler_version, {VIA_IR_SQL}, gt.abi_json,"
            " b.bytecode_zstd FROM verified_ground_truth gt JOIN bytecodes b USING (codehash)"
        ).fetchall()
    finally:
        conn.close()
    contracts, compilers = [], {}
    for codehash, compiler, version, via_ir, abi, blob in rows:
        code = decompress_code(blob)
        functions = declared_functions(json.loads(abi), code)
        contracts.append(
            {"codehash": codehash, "bytecode": "0x" + code.hex(), "functions": functions}
        )
        release = str(version or "").lstrip("v").partition("+")[0]
        compilers[codehash] = (compiler_stratum(version, compiler, via_ir), release)
    return blind, contracts, compilers


def evaluate_types(db_path: Path, scorer: Path, jobs: int = 4) -> dict[str, Any]:
    """Score the engine that `scorer` was built with; blind catalogs yield aggregates only."""
    blind, contracts, compilers = declared_contracts(db_path)
    reports = run_scorer(scorer, "types", contracts, jobs, blind)

    strata = [stratum for stratum, _ in compilers.values()]
    published = blind_strata(strata) if blind else {s: s for s in strata}
    totals: dict[str | None, Counter[str]] = {None: Counter()}
    differences = []
    for report in reports:
        codehash = report["codehash"]
        stratum, version = compilers[codehash]
        for key in (None, published[stratum]):
            counts = totals.setdefault(key, Counter())
            counts["contracts"] += 1
            for words in _WORDS:
                counts.update({f"{words}.{name}": n for name, n in report[words].items()})
        differences += [
            {**found, "codehash": codehash, "compiler": stratum, "version": version}
            for found in report["differences"]
        ]
    summary = _summarize(totals.pop(None))
    summary["by_stratum"] = {s: _summarize(totals[s]) for s in sorted(totals, key=str)}
    if blind:
        summary["blind"] = True
    else:
        summary["patterns"] = _patterns(differences)
    return summary
