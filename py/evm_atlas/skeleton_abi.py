"""Score the interface that an emitted skeleton declares, as solc reports it, against the truth.

`eval` scores the analysis and `compile-rate` only shows that the emitted Solidity is valid. A
skeleton whose functions are all called `unresolved_<selector>()` passes both. Here a declaration
counts when its signature, not just its selector, equals one in the verified ABI.

Names come from the signature database, so signature scores depend on it. Return types cannot come
from there: a selector does not cover them. They have to be inferred from how the code encodes them,
and that is the same for some types, so each list of types is also compared by its encoding.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from typing import Any

from .eval_loop import (
    abi_signature,
    canonical_abi_type,
    keccak256_hex,
    normalize_abi_mutability,
    precision_recall_f1,
    says_payable,
)
from .storage_truth import FIRST_HASHED_SLOT, declared_variables, recovered_slots

# The emitter's name for a function whose selector is in no signature database.
_PLACEHOLDER = re.compile(r"unresolved_([0-9a-f]{8})(?:_\d+)?")
_SCORES = ("functions", "events", "errors", "returns", "unnamed_parameters", "fallbacks")
# Scores of inferred types, which also count the lists with the same encoding.
_INFERRED = ("returns", "unnamed_parameters")
# Declarations that a contract needs before most of them being wrong counts as a pattern.
_FEWEST_JUDGED = 4
# Types whose values have the same encoding, checks, and cleanup, by the most common one.
SAME_ENCODING = {
    "int256": "uint256",
    "bytes32": "uint256",
    "uint160": "address",
    "string": "bytes",
    "function": "bytes24",
}
_ARRAY = re.compile(r"(.*?)((?:\[\d*\])*)", re.DOTALL)
_MAX_UNROLLED = 1024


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


def _joined(runs: list[tuple[str, int]]) -> str:
    """Write a sequence of words and pointers down, with the length of each run of equal ones."""
    merged: list[tuple[str, int]] = []
    for name, count in runs:
        if merged and merged[-1][0] == name:
            count += merged.pop()[1]
        merged.append((name, count))
    return ",".join(name if count == 1 else f"{name}*{count}" for name, count in merged)


def _repeated(runs: list[tuple[str, int]], times: int) -> list[tuple[str, int]]:
    if len(runs) == 1:
        return [(runs[0][0], runs[0][1] * times)]
    if len(runs) * times > _MAX_UNROLLED:  # only an artificial ABI has one
        return [(f"<{_joined(runs)}>", times)]
    return runs * times


def elementary_type(param: dict[str, Any]) -> Any:
    """The type of a parameter, also of a library, where contracts, enums, and pointers have names.

    `as_hashed` adds the names of structs.
    """
    declared, internal = param.get("type"), param.get("internalType")
    if not isinstance(declared, str):
        return declared
    if declared.endswith(" storage"):
        return "uint256"
    kinds = [("contract", "address"), ("enum", "uint8")]
    kinds += [("struct", "tuple")] * ("components" in param)
    for kind, name in kinds:
        if internal == f"{kind} {declared}":
            return name + _ARRAY.fullmatch(declared)[2]
    return declared


def _encoded(param: Any) -> tuple[list[tuple[str, int]], bool]:
    """Return what one parameter puts into the sequence it is part of, and whether it is dynamic."""
    base, dimensions = _ARRAY.fullmatch(
        canonical_abi_type({**param, "type": elementary_type(param), "components": []})
    ).groups()
    if base == "()":
        members = [_encoded(member) for member in param.get("components") or []]
        runs = [run for member, _ in members for run in member]
        dynamic = any(is_dynamic for _, is_dynamic in members)
        if dynamic:
            runs = [(f"({_joined(runs)})", 1)]
    else:
        name = SAME_ENCODING.get(base, base)
        runs, dynamic = [(name, 1)], name == "bytes"
    for length in re.findall(r"\[(\d*)\]", dimensions):
        if not length:
            runs, dynamic = [(f"[{_joined(runs)}]", 1)], True
        else:
            runs = _repeated(runs, int(length))
            if dynamic:
                runs = [(f"({_joined(runs)})", 1)]
    return runs, dynamic


def encoding(params: Any) -> str:
    """Return a text that is the same for two lists of types if values of both are encoded alike.

    `f() returns (bytes32)` and `f() returns (uint256)` differ in the ABI only, and a static struct
    or array is encoded like its members one after another.
    """
    params = params if isinstance(params, list) else []
    return _joined([run for p in params if isinstance(p, dict) for run in _encoded(p)[0]])


def _indexed(item: dict[str, Any]) -> list[bool]:
    return [bool(p.get("indexed")) for p in item["inputs"]]


def _score_types(counts: Counter[str], name: str, expected: Any, item: Any, key: str) -> None:
    """Score one type list. Two empty lists are no evidence of recovery and count for nothing."""
    truth, skeleton = _types(expected, key), _types(item, key)
    counts[f"pred_{name}"] += bool(skeleton)
    if truth and skeleton:
        counts[f"tp_{name}"] += truth == skeleton
        counts[f"same_encoding_{name}"] += encoding(expected[key]) == encoding(item[key])


def original_selector(name: str) -> str | None:
    """The selector in a placeholder name, which differs from the one that the name hashes to."""
    placeholder = _PLACEHOLDER.fullmatch(name)
    return "0x" + placeholder[1] if placeholder else None


def _functions(abi: Any) -> Iterator[tuple[str, str, dict[str, Any], bool]]:
    """Yield each function of a skeleton by selector and signature, and whether it has no name."""
    for sig, item in _declared(abi, "function").items():
        selector = original_selector(str(item.get("name")))
        yield selector or keccak256_hex(sig)[:10], sig, item, selector is not None


def _pairs(truth_abi: Any, skeleton_abi: Any) -> Iterator[tuple[str, dict[str, Any], bool, Any]]:
    """Yield each function of the skeleton by signature, whether it has no name, and its truth."""
    truth = _declared(truth_abi, "function")
    by_selector = {keccak256_hex(sig)[:10]: item for sig, item in truth.items()}
    for selector, sig, item, is_unnamed in _functions(skeleton_abi):
        yield sig, item, is_unnamed, by_selector.get(selector)


def declared_types(abi: Any) -> dict[str, list[tuple[str, list[dict[str, Any]]]]]:
    """Map each selector to its parameters and its results, both also written as text."""
    return {
        selector: [
            (",".join(_types(item, key)), item.get(key) or []) for key in ("inputs", "outputs")
        ]
        for selector, _, item, _ in _functions(abi)
    }


def type_differences(truth_abi: Any, skeleton_abi: Any) -> Counter[str]:
    """Count the inferred type lists whose encoding is wrong, as `list: truth -> skeleton`."""
    found: Counter[str] = Counter()
    for _, item, is_unnamed, expected in _pairs(truth_abi, skeleton_abi):
        keys = [("returns", "outputs"), *[("unnamed_parameters", "inputs")] * is_unnamed]
        for name, key in keys if expected else []:
            truth, skeleton = encoding(expected.get(key)), encoding(item.get(key))
            if skeleton and truth != skeleton:
                found[f"{name}: {truth or 'nothing'} -> {skeleton}"] += 1
    return found


def is_mostly_wrong(right: int, judged: int) -> bool:
    """Whether the declarations of one contract are wrong so often that they may share a cause."""
    return judged >= _FEWEST_JUDGED and 2 * right < judged


def score_interface(
    truth_abi: Any, skeleton_abi: Any, fallbacks: bool = True, labels: bool = True
) -> Counter[str]:
    """Count the declarations of one skeleton that match the verified ABI.

    Pass an empty `skeleton_abi` if the skeleton does not compile: it then declares nothing. Without
    `fallbacks` they are not judged, for ABIs that cannot list them. Without `labels` a mutability is only
    judged where the ABI says if the function takes ether.
    """
    counts = Counter[str](labelled_contracts=int(labels))
    if fallbacks:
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

        # Every ABI function is a chance to recover a return type, even one the skeleton lacks.
        counts["gt_returns"] = sum(bool(_types(item, "outputs")) for item in truth.values())
        unjudged = 0
        for sig, item, is_unnamed, expected in _pairs(truth_abi, skeleton_abi):
            counts["unnamed"] += is_unnamed
            if expected is None:
                counts["pred_returns"] += bool(_types(item, "outputs"))
                unjudged += bool(_types(item, "outputs"))
                continue
            if is_unnamed:
                counts["gt_unnamed_parameters"] += bool(_types(expected, "inputs"))
                _score_types(counts, "unnamed_parameters", expected, item, "inputs")
            elif sig not in truth:
                counts["wrong_name"] += 1
            _score_types(counts, "returns", expected, item, "outputs")
            if labels or says_payable(expected):
                counts["mutability_checked"] += 1
                counts["mutability_exact"] += normalize_abi_mutability(
                    expected
                ) == normalize_abi_mutability(item)
        judged = counts["pred_returns"] - unjudged
        counts["mostly_wrong_returns"] = is_mostly_wrong(counts["same_encoding_returns"], judged)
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


def summarize_interface(counts: Counter[str], min_judged: int = 0) -> dict[str, Any]:
    """Turn summed counts into scores, without the labels if fewer than `min_judged` contracts have any."""
    summary: dict[str, Any] = {}
    for name in _SCORES:
        tp, pred, gt = (counts[f"{count}_{name}"] for count in ("tp", "pred", "gt"))
        summary[name] = {"tp": tp, "pred": pred, "gt": gt, **precision_recall_f1(tp, pred, gt)}
        if name in _INFERRED:
            same = counts[f"same_encoding_{name}"]
            summary[name]["same_encoding"] = {"tp": same, **precision_recall_f1(same, pred, gt)}
    # Contracts, not functions: many wrong types in one of them have one cause.
    summary["returns"]["mostly_wrong_contracts"] = counts["mostly_wrong_returns"]
    summary["functions"]["unnamed"] = counts["unnamed"]
    summary["functions"]["wrong_name"] = counts["wrong_name"]
    summary["events"]["indexed_exact"] = counts["indexed_exact"]
    is_judged = counts["labelled_contracts"] >= min_judged
    summary["mutability"] = {
        "exact": counts["mutability_exact"] if is_judged else 0,
        "checked": counts["mutability_checked"] if is_judged else 0,
    }
    return summary


def summarize_consistency(counts: Counter[str]) -> dict[str, Any]:
    return {
        name: {"consistent": counts[f"{name}_consistent"], "checked": counts[name]}
        for name in ("events", "slots")
    }
