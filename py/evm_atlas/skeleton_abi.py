"""Score the interface that an emitted skeleton declares, as solc reports it, against the truth.

`eval` scores the analysis and `compile-rate` only shows that the emitted Solidity is valid. A
skeleton whose functions are all called `unresolved_<selector>()` passes both. Here a declaration
counts when its signature, not just its selector, equals one in the verified ABI.

Names come from the signature database, so signature scores depend on it. Return types cannot come
from there: a selector does not cover them.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .eval_loop import (
    abi_signature,
    canonical_abi_type,
    keccak256_hex,
    normalize_abi_mutability,
    precision_recall_f1,
)
from .storage_truth import FIRST_HASHED_SLOT, declared_variables, recovered_slots

# The emitter's name for a function whose selector is in no signature database.
_PLACEHOLDER = re.compile(r"unresolved_([0-9a-f]{8})(?:_\d+)?")
_SCORES = ("functions", "events", "errors", "returns", "unnamed_parameters", "fallbacks")


def _declared(abi: Any, kind: str) -> dict[str, dict[str, Any]]:
    """Map signature to ABI entry. Anonymous events have no topic0 to recover them by."""
    return {
        abi_signature(item): item
        for item in (abi if isinstance(abi, list) else [])
        if isinstance(item, dict) and item.get("type") == kind and not item.get("anonymous")
    }


def _fallbacks(abi: Any) -> set[tuple[str, str]]:
    """The declared `fallback` and `receive`, each with its mutability."""
    return {
        (item["type"], normalize_abi_mutability(item))
        for item in (abi if isinstance(abi, list) else [])
        if isinstance(item, dict) and item.get("type") in ("fallback", "receive")
    }


def _types(item: dict[str, Any], key: str) -> list[str]:
    params = item.get(key)
    return [canonical_abi_type(p) for p in params] if isinstance(params, list) else []


def _indexed(item: dict[str, Any]) -> list[bool]:
    return [bool(p.get("indexed")) for p in item["inputs"]]


def _score_types(counts: Counter[str], name: str, truth: list[str], skeleton: list[str]) -> None:
    """Score one type list. Two empty lists are no evidence of recovery and count for nothing."""
    counts[f"gt_{name}"] += bool(truth)
    counts[f"pred_{name}"] += bool(skeleton)
    counts[f"tp_{name}"] += bool(truth) and truth == skeleton


def score_interface(truth_abi: Any, skeleton_abi: Any) -> Counter[str]:
    """Count the declarations of one skeleton that match the verified ABI.

    Pass an empty `skeleton_abi` if the skeleton does not compile: it then declares nothing.
    """
    counts: Counter[str] = Counter()
    accepted, declared = _fallbacks(truth_abi), _fallbacks(skeleton_abi)
    counts["gt_fallbacks"], counts["pred_fallbacks"] = len(accepted), len(declared)
    counts["tp_fallbacks"] = len(accepted & declared)
    for kind in ("function", "event", "error"):
        truth, skeleton = _declared(truth_abi, kind), _declared(skeleton_abi, kind)
        matched = truth.keys() & skeleton.keys()
        counts[f"gt_{kind}s"] = len(truth)
        counts[f"pred_{kind}s"] = len(skeleton)
        counts[f"tp_{kind}s"] = len(matched)
        if kind == "event":
            counts["indexed_exact"] = sum(
                _indexed(truth[sig]) == _indexed(skeleton[sig]) for sig in matched
            )
        if kind != "function":
            continue

        by_selector = {keccak256_hex(sig)[:10]: item for sig, item in truth.items()}
        # Every ABI function is a chance to recover a return type, even one the skeleton lacks.
        counts["gt_returns"] = sum(bool(_types(item, "outputs")) for item in truth.values())
        for sig, item in skeleton.items():
            placeholder = _PLACEHOLDER.fullmatch(item["name"])
            selector = "0x" + placeholder[1] if placeholder else keccak256_hex(sig)[:10]
            expected = by_selector.get(selector)
            if placeholder:
                counts["unnamed"] += 1
            if expected is None:
                counts["pred_returns"] += bool(_types(item, "outputs"))
                continue
            if placeholder:
                _score_types(
                    counts,
                    "unnamed_parameters",
                    _types(expected, "inputs"),
                    _types(item, "inputs"),
                )
            elif sig not in truth:
                counts["wrong_name"] += 1
            outputs = _types(item, "outputs")
            counts["pred_returns"] += bool(outputs)
            counts["tp_returns"] += bool(outputs) and outputs == _types(expected, "outputs")
            counts["mutability_checked"] += 1
            counts["mutability_exact"] += normalize_abi_mutability(
                expected
            ) == normalize_abi_mutability(item)
    return counts


def score_consistency(analysis: Any, skeleton_abi: Any, skeleton_layout: Any) -> Counter[str]:
    """Count where a compiled skeleton contradicts the analysis it was emitted from.

    This needs no ground truth, and anything short of a perfect score is an emitter error.
    """
    counts: Counter[str] = Counter()
    dispatch = analysis.get("dispatch") if isinstance(analysis, dict) else None
    events = dispatch.get("events") if isinstance(dispatch, dict) else None
    # One topic0 can be logged with several topic counts; the skeleton may declare any of them.
    topics: dict[str, set[int]] = {}
    for event in events if isinstance(events, list) else []:
        topics.setdefault(event["topic0"].lower(), set()).add(event["log_arity"])
    for sig, item in _declared(skeleton_abi, "event").items():
        counts["events"] += 1
        counts["events_consistent"] += 1 + sum(_indexed(item)) in topics.get(
            keccak256_hex(sig), set()
        )

    # The analysis can see one slot both as a value and as a mapping, but only one can be declared.
    kinds: dict[int, set[str]] = {}
    for kind, slots in recovered_slots(analysis).items():
        for slot in slots:
            if slot < FIRST_HASHED_SLOT:  # larger ones cannot be laid out, only named
                kinds.setdefault(slot, set()).add(kind)
    variables = declared_variables(skeleton_layout) or set()
    counts["slots"] = len(kinds)
    counts["slots_consistent"] = sum(
        any(v.kind in seen and slot in v.slots for v in variables) for slot, seen in kinds.items()
    )
    return counts


def summarize_interface(counts: Counter[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for name in _SCORES:
        tp, pred, gt = (counts[f"{count}_{name}"] for count in ("tp", "pred", "gt"))
        summary[name] = {"tp": tp, "pred": pred, "gt": gt, **precision_recall_f1(tp, pred, gt)}
    summary["functions"]["unnamed"] = counts["unnamed"]
    summary["functions"]["wrong_name"] = counts["wrong_name"]
    summary["events"]["indexed_exact"] = counts["indexed_exact"]
    summary["mutability"] = {
        "exact": counts["mutability_exact"],
        "checked": counts["mutability_checked"],
    }
    return summary


def summarize_consistency(counts: Counter[str]) -> dict[str, Any]:
    return {
        name: {"consistent": counts[f"{name}_consistent"], "checked": counts[name]}
        for name in ("events", "slots")
    }
