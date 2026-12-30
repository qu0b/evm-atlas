"""Reverse-engineering ground-truth evaluation loop.

Scores `evm-re` predictions stored in SQLite against verified Sourcify ABIs:
- 4-byte function selector precision, recall, and F1
- 32-byte event topic0 precision, recall, and F1
- 4-byte custom-error selector precision, recall, and F1
- Attainable recall for events and errors, since ABIs also list ones the bytecode never uses
- Function state-mutability accuracy and confusion matrix
- Whether calls that match no function are accepted, by a declared `fallback` or `receive`
- The compiler family and version that the analysis names, since some passes depend on them
- Storage slots, for contracts whose compiler `storageLayout` is known (see `storage_truth`)
- Calls, creations, and self-destructs, for contracts whose source map is known (see `code_truth`)
- Per-contract and per-compiler failure diagnostics to guide the next `evm-re` pass
"""

from __future__ import annotations

import json
import multiprocessing
import re
import sqlite3
import subprocess
import tempfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

from Crypto.Hash import keccak

from .code_truth import OPERATIONS, own_length, score_code
from .slot_trace import is_library
from .split import (
    MIN_BLIND_STRATUM,
    blind_strata,
    decompress_code,
    is_blind,
    push_constants,
    require_not_blind,
    split_instructions,
    strip_trailing_zero_bits,
)
from .storage_truth import declared_variables, score_storage, summarize_storage

_ABI_TYPE_RE = re.compile(r"^(?P<base>[A-Za-z0-9_]+)(?P<suffix>(?:\[\d*\])*)$")
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
LEGACY_TYPE_ALIASES = {
    "uint": "uint256",
    "int": "int256",
    "ufixed": "ufixed128x18",
    "fixed": "fixed128x18",
    "byte": "bytes1",
}
_CALLVALUE = b"\x34"
# Sourcify's new and old name for the same code with other metadata.
_PARTIAL_MATCHES = ("match", "partial_match")
# A process scores this many in a few seconds. For fewer, starting others takes longer than it saves.
_CONTRACTS_AT_ONCE = 300
_SCORING_PROCESSES = 4
# `Error(string)` and `Panic(uint256)` are built in and never listed in an ABI.
_BUILTIN_ERRORS = {"0x08c379a0", "0x4e487b71"}
_COMPILER_FAMILY_TOKENS = (
    ("vyper", "vyper"),
    ("solar", "solar"),
    ("solc", "solidity"),
    ("solidity", "solidity"),
    ("yul", "yul"),
)
# Compilers that can write their name into the metadata.
_METADATA_FAMILIES = {"solc", "vyper", "solar", "fe"}


def keccak256_hex(text: str) -> str:
    k = keccak.new(digest_bits=256)
    k.update(text.encode("utf-8"))
    return "0x" + k.hexdigest()


def canonical_abi_type(param: dict[str, Any]) -> str:
    """Return the canonical Solidity ABI type for a parameter dict.

    Normalizes legacy shorthand aliases (`uint`, `int`, `fixed`, `ufixed`, `byte`) while
    preserving explicit widths and recursively expanding nested tuple arrays.
    """
    if not isinstance(param, dict):
        return ""
    raw = param.get("type")
    if not isinstance(raw, str):
        return ""
    t = raw.strip()
    match = _ABI_TYPE_RE.fullmatch(t)
    if match is None:
        return t
    base = match.group("base")
    suffix = match.group("suffix")
    if base == "tuple":
        components = param.get("components", [])
        if not isinstance(components, list):
            components = []
        inner = ",".join(canonical_abi_type(c) for c in components)
        return f"({inner}){suffix}"
    return f"{LEGACY_TYPE_ALIASES.get(base, base)}{suffix}"


def abi_signature(item: dict[str, Any]) -> str:
    if not isinstance(item, dict):
        return "()"
    name = item.get("name", "")
    if not isinstance(name, str):
        name = ""
    inputs = item.get("inputs", [])
    if not isinstance(inputs, list):
        inputs = []
    args = ",".join(canonical_abi_type(p) for p in inputs)
    return f"{name}({args})"


def abi_names(db_path: Path) -> list[str]:
    """Return the signatures of all functions, events, and errors in the ABIs of a dev catalog."""
    require_not_blind(db_path, "abi-names")
    names = set()
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        for (abi,) in conn.execute("SELECT abi_json FROM verified_ground_truth"):
            names |= {
                abi_signature(item)
                for item in json.loads(abi or "[]")
                if item.get("type") in ("function", "event", "error")
            }
    return sorted(names)


def _safe_text(value: Any, default: str) -> str:
    return value if isinstance(value, str) and value.strip() else default


LABELS = ("pure", "view", "nonpayable")  # from strict to loose


def expected_label(declared: str, reported: str, strictest: Any) -> str | None:
    """The label that a reported one is compared to, or None if it is unproven.

    An ABI says what authors declared, which is often looser than the code. So the strictest label that the
    compiler accepts counts where it is known, as a label and what refuses the one before it. If that is a
    function that this one overrides, or how the language sees immutable variables, it says nothing about the
    body, so nobody knows whether a stricter label is right.
    """
    if declared == "payable" or not strictest:
        return declared
    label, reason = strictest
    is_unproven = reason != "check" and reported in LABELS[: LABELS.index(label)]
    return None if is_unproven else label


def normalize_abi_mutability(item: dict[str, Any]) -> str:
    if not isinstance(item, dict):
        return "nonpayable"
    state_mutability = item.get("stateMutability")
    if isinstance(state_mutability, str) and state_mutability.strip():
        return state_mutability.strip().lower()
    if item.get("payable"):
        return "payable"
    if item.get("constant"):
        return "view"
    return "nonpayable"


@dataclass
class ContractEvalResult:
    codehash: str
    contract_name: str
    compiler_version: str
    gt_selectors: int
    pred_selectors: int
    tp_selectors: int
    missed_selectors: list[str] = field(default_factory=list)
    extra_selectors: list[str] = field(default_factory=list)
    gt_events: int = 0
    pred_events: int = 0
    tp_events: int = 0
    missed_events: list[str] = field(default_factory=list)
    extra_events: list[str] = field(default_factory=list)
    gt_errors: int = 0
    pred_errors: int = 0
    tp_errors: int = 0
    missed_errors: list[str] = field(default_factory=list)
    extra_errors: list[str] = field(default_factory=list)
    # Extra errors that this compiler has no way to list in an ABI, so they are not known to be wrong.
    unlistable_errors: int = 0
    # Declared events/errors whose constant occurs in the code; None without bytecode.
    attainable_events: int | None = None
    attainable_errors: int | None = None
    # 1 if calls that match no function are accepted, else 0.
    gt_fallback: int = 0
    pred_fallback: int = 0
    tp_fallback: int = 0
    # 1 if the compiler, or its version, is known, is named by the analysis, and both agree.
    gt_compiler: int = 0
    pred_compiler: int = 0
    tp_compiler: int = 0
    gt_version: int = 0
    pred_version: int = 0
    tp_version: int = 0
    mut_checked: int = 0
    mut_exact: int = 0
    # Of these, how many the compiler's own check decides, and not the ABI.
    mut_by_compiler: int = 0
    # Whether only the ABI says which labels are right, which is often looser than the code.
    labels_by_abi: bool = True
    # Found functions with a stricter label than anything proves. They are neither right nor wrong.
    unproven_mutability: int = 0
    # Declared functions for which the ABI does not say if they take ether.
    unlabelled_functions: int = 0
    # Found functions whose label is not the expected one, or unproven.
    wrong_mutability: list[str] = field(default_factory=list)
    # None if the compiler's storage layout is unknown.
    storage: dict[str, Any] | None = None
    without_layout: bool = True
    # None if it is unknown where the contract's own code ends.
    code: dict[str, Any] | None = None


def _increment_confusion(
    confusion: dict[str, dict[str, int]], expected: str, predicted: str
) -> None:
    bucket = confusion.setdefault(expected, {})
    bucket[predicted] = bucket.get(predicted, 0) + 1


def _merge_confusion(target: dict[str, dict[str, int]], source: dict[str, dict[str, int]]) -> None:
    for expected, bucket in source.items():
        dest = target.setdefault(expected, {})
        for predicted, count in bucket.items():
            dest[predicted] = dest.get(predicted, 0) + count


def precision_recall_f1(tp: int, pred: int, gt: int) -> dict[str, float]:
    # Treat undefined precision/recall (zero denominator) as 0.0 so empty and
    # one-sided reports are consistent, finite, and have f1 == 0.0.
    p = tp / pred if pred else 0.0
    r = tp / gt if gt else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)}


def _sorted_confusion(confusion: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    return {
        expected: {
            predicted: confusion[expected][predicted] for predicted in sorted(confusion[expected])
        }
        for expected in sorted(confusion)
    }


def _compiler_group(compiler_version: Any, compiler: Any = None) -> str:
    """Group compiler metadata into `<family> <major>.<minor>`.

    The explicit `compiler` family column takes precedence over tokens parsed
    from the version string (important for bare-semver Vyper versions).
    """
    version_raw = compiler_version.strip() if isinstance(compiler_version, str) else ""
    compiler_raw = compiler.strip() if isinstance(compiler, str) else ""
    version_lower = version_raw.lower()
    compiler_lower = compiler_raw.lower()

    # Not a token to search for: "fe" is also in many commit hashes.
    family = "fe" if compiler_lower == "fe" else "unknown"
    for source in (compiler_lower, version_lower):
        if family != "unknown":
            break
        for token, candidate in _COMPILER_FAMILY_TOKENS:
            if token in source:
                family = candidate
                break
    if family == "unknown" and (version_lower[:1].isdigit() or compiler_lower[:1].isdigit()):
        family = "solidity"

    match = _SEMVER_RE.search(version_lower) or _SEMVER_RE.search(compiler_lower)
    if match:
        return f"{family} {match.group(1)}.{match.group(2)}"
    return family


def _abi_can_list_errors(compiler_version: Any, compiler: Any = None) -> bool:
    """False for solc before 0.8.4, which has no `error`. Contracts throw custom errors there too:
    libraries encode them with `abi.encodeWithSelector` and revert in assembly."""
    if not _compiler_group(compiler_version, compiler).startswith("solidity"):
        return True
    match = _SEMVER_RE.search(compiler_version) if isinstance(compiler_version, str) else None
    # Without a patch version, 0.8 counts as listable: extra errors then stay errors.
    patch = match.group(3) or "999" if match else None
    return patch is None or (int(match[1]), int(match[2]), int(patch)) >= (0, 8, 4)


def predates_payable(compiler_version: Any, compiler: Any = None) -> bool:
    """True for solc before 0.4.0. Every function accepted ether there unless its own code refused it, and so
    did a call that matches no function if there was no fallback. Its ABIs say neither, and do not list a
    declared fallback."""
    if not _compiler_group(compiler_version, compiler).startswith("solidity"):
        return False
    match = _SEMVER_RE.search(compiler_version) if isinstance(compiler_version, str) else None
    return match is not None and (int(match[1]), int(match[2])) < (0, 4)


def says_payable(item: dict[str, Any]) -> bool:
    """Whether an entry of an ABI tells if the function takes ether."""
    return not item.keys().isdisjoint(("payable", "stateMutability"))


def lacks_labels(code: bytes | None, compiler_version: Any, compiler: Any = None) -> bool:
    """Whether functions may refuse ether although their ABI is silent about it.

    `if (msg.value > 0) throw;` was the way to do so before solc 0.4.0. Code that never asks for the value
    cannot, and without the code nobody knows.
    """
    may_ask = code is None or _CALLVALUE in split_instructions(code)
    return may_ask and predates_payable(compiler_version, compiler)


def with_implied_payable(abi: Any, compiler_version: Any, compiler: Any = None) -> Any:
    """Return an ABI that says `payable` where solc before 0.4.0 implied it, see `lacks_labels`."""
    if not isinstance(abi, list) or not predates_payable(compiler_version, compiler):
        return abi
    return [
        {**item, "payable": True}
        if isinstance(item, dict) and item.get("type") == "function" and not says_payable(item)
        else item
        for item in abi
    ]


def true_compiler(compiler_version: Any, compiler: Any = None) -> tuple[str | None, str | None]:
    """Family and version as the metadata of a contract spells them, `None` where unknown.

    Solar's version string starts with the solc version it is compatible with. The metadata has its own.
    """
    family = _compiler_group(compiler_version, compiler).split()[0].replace("solidity", "solc")
    if family not in _METADATA_FAMILIES:
        return None, None
    text = compiler_version if isinstance(compiler_version, str) else ""
    if family == "solar":
        text = text.partition(".solar.")[2]
    match = _SEMVER_RE.search(text)
    return family, match[0] if match and match[3] else None


def score_compiler(
    analysis: Any, compiler_version: Any, compiler: Any = None, *, is_exact: bool = True
) -> dict[str, int]:
    """Compare the compiler that the analysis names with the one that built the contract.

    A version only counts as right together with its family. It is not judged if the match is not exact:
    then the verifier got the same code, maybe with another version than the authors.
    """
    family, version = true_compiler(compiler_version, compiler)
    if not is_exact:
        version = None
    metadata = analysis.get("metadata") if isinstance(analysis, dict) else None
    named = metadata if family and isinstance(metadata, dict) else {}
    pred, pred_version = named.get("compiler"), named.get("compiler_version")
    match = _SEMVER_RE.search(pred_version) if isinstance(pred_version, str) else None
    same = pred == family and family is not None
    return {
        "gt_compiler": int(family is not None),
        "pred_compiler": int(bool(pred)),
        "tp_compiler": int(same),
        "gt_version": int(version is not None),
        "pred_version": int(version is not None and bool(pred_version)),
        "tp_version": int(
            same and version is not None and match is not None and match[0] == version
        ),
    }


def compiler_stratum(compiler_version: Any, compiler: Any = None, via_ir: Any = False) -> str:
    """Compiler group refined by codegen pipeline, which changes idioms more than versions do.

    solc 0.4 ignores a setting that it does not know. Later releases without this pipeline refuse it.
    """
    group = _compiler_group(compiler_version, compiler)
    has_setting = group.startswith("solidity") and group != "solidity 0.4"
    return f"{group} via-ir" if via_ir and has_setting else group


# `sources_json` is absent from minimal catalogs and may be malformed.
VIA_IR_SQL = (
    "CASE WHEN json_valid(gt.sources_json) "
    "THEN json_extract(gt.sources_json, '$.compilerSettings.viaIR') END"
)
STORAGE_LAYOUT_SQL = (
    "CASE WHEN json_valid(gt.sources_json) "
    "THEN json_extract(gt.sources_json, '$.storageLayout') END"
)
# Of each function by selector, what solc's own check accepts and why not less (see `mutability_truth`).
STRICTEST_LABELS_SQL = (
    "CASE WHEN json_valid(gt.sources_json) "
    "THEN json_extract(gt.sources_json, '$.strictestLabels') END"
)
OWN_INSTRUCTIONS_SQL = (
    "CASE WHEN json_valid(gt.sources_json) "
    "THEN json_extract(gt.sources_json, '$.ownInstructions') END"
)


def _load_json(raw: Any, default: Any) -> Any:
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def attainable_hashes(declared: set[str], code: bytes, end: int | None = None) -> set[str]:
    """Those of `declared` that occur as a constant in `code`.

    The raw search finds constants that solc moves to a data section and loads with CODECOPY. The
    data can also hold contracts that this one deploys. If it is known where the own code ends, what
    is only pushed behind it does not count: that is code of another contract.
    """
    own, data = code[:end], b"" if end is None else code[end:]
    constants = push_constants(own)
    return {
        h
        for h in declared
        if strip_trailing_zero_bits(int(h, 16)) in constants
        or (raw := bytes.fromhex(h[2:])) in own
        or _is_stored(raw, data)
    }


def _is_stored(constant: bytes, data: bytes) -> bool:
    """Whether `constant` is in `data` without a PUSH of its own length or of a whole word before."""
    pushes = {0x5F + len(constant), 0x7F}
    found = re.finditer(b"(?=" + re.escape(constant) + b")", data)
    return any(m.start() == 0 or data[m.start() - 1] not in pushes for m in found)


def _with_struct_names(item: Any) -> Any:
    """Write the struct parameters of a function like the ABI of a library writes its enums."""
    if not isinstance(item, dict) or item.get("type") != "function":
        return item
    inputs = item.get("inputs")
    if not isinstance(inputs, list):
        return item
    named = []
    for param in inputs:
        internal = param.get("internalType") if isinstance(param, dict) else None
        if canonical_abi_type(param).startswith("(") and str(internal).startswith("struct "):
            param = {**param, "type": internal.removeprefix("struct ")}
        named.append(param)
    return item if named == inputs else {**item, "inputs": named}


def as_hashed(abi: Any, code: bytes | None) -> Any:
    """Return an ABI whose functions hash to the selectors that the code has.

    A library's functions are hashed with the names of structs, `total(Orders.Order)`, for which its
    ABI lists the members. Contracts, and the events and errors of libraries, hash the members.

    Libraries built with via-IR do not start like others. They are known by a selector: the code has
    the one with the name, and not the one with the members.
    """
    if not isinstance(abi, list) or code is None:
        return abi
    named = [_with_struct_names(item) for item in abi]
    changed = [(old, new) for old, new in zip(abi, named, strict=True) if old is not new]
    if not changed:
        return abi
    selectors = [[keccak256_hex(abi_signature(f))[:10] for f in pair] for pair in changed]
    present = attainable_hashes({s for pair in selectors for s in pair}, code)
    if is_library(code) or any(new in present and old not in present for old, new in selectors):
        return named
    return abi


def _attainable(
    declared: set[str], found: set[str], code: bytes | None, end: int | None
) -> int | None:
    """Count declared hashes that analysis could recover: already found, or a constant in `code`."""
    return None if code is None else len(attainable_hashes(declared, code, end) | found)


def evaluate_contract(
    abi: list[dict[str, Any]],
    analysis: dict[str, Any],
    *,
    codehash: str = "",
    contract_name: str = "Unknown",
    compiler_version: str = "unknown",
    compiler: str = "",
    code: bytes | None = None,
    storage_layout: Any = None,
    own_instructions: Any = None,
    strictest_labels: Any = None,
    is_exact: bool = True,
) -> tuple[ContractEvalResult, dict[str, dict[str, int]]]:
    """Score one contract offline without touching SQLite.

    Runtime bytecode is only needed for the attainable counts, for the selectors of libraries, and
    for scoring operations, which also takes the number of `own_instructions`. Scoring storage takes
    the compiler's `storageLayout`. Without `strictest_labels`, the ABI says which mutability is expected.
    `is_exact` says whether the verifier also got the same metadata.

    Returns the per-contract result and a mutability confusion matrix mapping
    `expected_mutability -> {predicted_mutability: count}` over matched selectors.
    """
    gt_fn_map: dict[str, tuple[str, str | None]] = {}
    gt_ev_map: dict[str, str] = {}
    gt_err_map: dict[str, str] = {}
    gt_fallback = False

    abi = as_hashed(abi, code)
    unlabelled = lacks_labels(code, compiler_version, compiler)
    if not unlabelled:
        abi = with_implied_payable(abi, compiler_version, compiler)
    if isinstance(abi, list):
        for item in abi:
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if kind == "function":
                name = item.get("name")
                inputs = item.get("inputs", [])
                if not isinstance(name, str) or not name or not isinstance(inputs, list):
                    continue
                sig = abi_signature(item)
                sel = keccak256_hex(sig)[:10]
                is_known = says_payable(item) or not unlabelled
                gt_fn_map[sel] = (sig, normalize_abi_mutability(item) if is_known else None)
            elif kind == "event" and not item.get("anonymous", False):
                name = item.get("name")
                inputs = item.get("inputs", [])
                if not isinstance(name, str) or not name or not isinstance(inputs, list):
                    continue
                sig = abi_signature(item)
                topic0 = keccak256_hex(sig)
                gt_ev_map[topic0] = sig
            elif kind == "error":
                name = item.get("name")
                inputs = item.get("inputs", [])
                if not isinstance(name, str) or not name or not isinstance(inputs, list):
                    continue
                sig = abi_signature(item)
                gt_err_map[keccak256_hex(sig)[:10]] = sig
            elif kind in ("fallback", "receive"):
                gt_fallback = True

    dispatch: Any = analysis.get("dispatch") if isinstance(analysis, dict) else None
    if not isinstance(dispatch, dict):
        dispatch = {}

    raw_functions = dispatch.get("functions", [])
    if not isinstance(raw_functions, list):
        raw_functions = []
    pred_fn_map: dict[str, str] = {}
    for entry in raw_functions:
        if not isinstance(entry, dict):
            continue
        selector = entry.get("selector")
        if not isinstance(selector, str) or not selector.strip():
            continue
        mutability = entry.get("mutability")
        if isinstance(mutability, str) and mutability.strip():
            predicted_mutability = mutability.strip().lower()
        else:
            predicted_mutability = "unknown"
        pred_fn_map[selector.strip().lower()] = predicted_mutability

    raw_events = dispatch.get("events", [])
    if not isinstance(raw_events, list):
        raw_events = []
    pred_ev_set: set[str] = set()
    for entry in raw_events:
        if not isinstance(entry, dict):
            continue
        topic0 = entry.get("topic0")
        if isinstance(topic0, str) and topic0.strip():
            pred_ev_set.add(topic0.strip().lower())

    symbolic: Any = analysis.get("symbolic") if isinstance(analysis, dict) else None
    raw_errors = symbolic.get("revert_selectors") if isinstance(symbolic, dict) else None
    pred_err_set = {
        entry.strip().lower()
        for entry in (raw_errors if isinstance(raw_errors, list) else [])
        if isinstance(entry, str) and entry.strip()
    } - _BUILTIN_ERRORS

    pred_fallback = dispatch.get("has_fallback_or_receive") is True
    if predates_payable(compiler_version, compiler):
        pred_fallback = False  # Not judged: the ABI cannot list it.

    gt_s_set = set(gt_fn_map)
    pred_s_set = set(pred_fn_map)
    tp_s = gt_s_set & pred_s_set

    gt_e_set = set(gt_ev_map)
    tp_e = gt_e_set & pred_ev_set
    gt_err_set = set(gt_err_map)
    errors_listed = bool(gt_err_set) or _abi_can_list_errors(compiler_version, compiler)
    tp_err = gt_err_set & pred_err_set

    mut_confusion: dict[str, dict[str, int]] = {}
    wrong_mutability = []
    labels = {sel: label for sel, (_, label) in gt_fn_map.items() if label is not None}
    strictest = strictest_labels if isinstance(strictest_labels, dict) else {}
    exact = by_compiler = unproven = 0
    for sel in sorted(tp_s & labels.keys()):
        predicted = pred_fn_map[sel]
        expected = expected_label(labels[sel], predicted, strictest.get(sel))
        if expected is None:
            unproven += 1
            wrong_mutability.append(f"{sel} {predicted} is unproven")
            continue
        is_checked = sel in strictest and labels[sel] != "payable"
        by_compiler += is_checked
        exact += predicted == expected
        if predicted != expected:
            source = " (solc)" if is_checked else ""  # and not the ABI
            wrong_mutability.append(f"{sel} {predicted} for {expected}{source}")
        _increment_confusion(mut_confusion, expected, predicted)

    end = own_length(code or b"", own_instructions)

    missed = [f"{sel} ({gt_fn_map[sel][0]})" for sel in sorted(gt_s_set - pred_s_set)]
    extra = sorted(pred_s_set - gt_s_set)

    result = ContractEvalResult(
        codehash=codehash if isinstance(codehash, str) else "",
        contract_name=_safe_text(contract_name, "Unknown"),
        compiler_version=_safe_text(compiler_version, "unknown"),
        gt_selectors=len(gt_s_set),
        pred_selectors=len(pred_s_set),
        tp_selectors=len(tp_s),
        missed_selectors=missed,
        extra_selectors=extra,
        gt_events=len(gt_e_set),
        pred_events=len(pred_ev_set),
        tp_events=len(tp_e),
        missed_events=[f"{topic0} ({gt_ev_map[topic0]})" for topic0 in sorted(gt_e_set - tp_e)],
        extra_events=sorted(pred_ev_set - gt_e_set),
        gt_errors=len(gt_err_set),
        pred_errors=len(pred_err_set),
        tp_errors=len(tp_err),
        missed_errors=[f"{sel} ({gt_err_map[sel]})" for sel in sorted(gt_err_set - tp_err)],
        extra_errors=sorted(pred_err_set - gt_err_set),
        unlistable_errors=0 if errors_listed else len(pred_err_set - gt_err_set),
        attainable_events=_attainable(gt_e_set, tp_e, code, end),
        attainable_errors=_attainable(gt_err_set, tp_err, code, end),
        gt_fallback=int(gt_fallback),
        pred_fallback=int(pred_fallback),
        tp_fallback=int(gt_fallback and pred_fallback),
        **score_compiler(analysis, compiler_version, compiler, is_exact=is_exact),
        mut_checked=len(tp_s & labels.keys()) - unproven,
        mut_exact=exact,
        mut_by_compiler=by_compiler,
        labels_by_abi=not strictest,
        unproven_mutability=unproven,
        unlabelled_functions=len(gt_fn_map) - len(labels),
        wrong_mutability=wrong_mutability,
        storage=score_storage(storage_layout, analysis, code),
        without_layout=declared_variables(storage_layout) is None,
        code=score_code(
            analysis, code, own_instructions, pushes_targets=compiler.lower() != "solar"
        ),
    )
    return result, mut_confusion


_COUNTERS = ("selectors", "events", "errors", "fallback", "compiler", "version")


def _new_bucket() -> dict[str, Any]:
    return {"counts": Counter(), "confusion": {}, "storage": Counter(), "code": Counter()}


def _add_to_group(
    totals: dict[str, dict[str, Any]],
    group: str,
    result: ContractEvalResult,
    confusion: dict[str, dict[str, int]],
) -> None:
    bucket = totals.setdefault(group, _new_bucket())
    counts = bucket["counts"]
    counts["contracts"] += 1
    counts["mut_checked"] += result.mut_checked
    counts["mut_exact"] += result.mut_exact
    counts["mut_by_compiler"] += result.mut_by_compiler
    counts["unproven_labels"] += result.unproven_mutability
    counts["with_strictest"] += result.mut_by_compiler > 0
    counts["unlabelled_functions"] += result.unlabelled_functions
    counts["with_unlabelled"] += result.unlabelled_functions > 0
    counts["without_labels"] += 0 < result.unlabelled_functions == result.gt_selectors
    for kind in _COUNTERS:
        for count in ("tp", "pred", "gt"):
            counts[f"{count}_{kind}"] += getattr(result, f"{count}_{kind}")
        attainable = getattr(result, f"attainable_{kind}", None)
        if attainable is not None:
            counts[f"attainable_{kind}"] += attainable
            counts[f"with_code_{kind}"] += 1
    counts["unlistable_errors"] += result.unlistable_errors
    counts["without_layout"] += result.without_layout
    if result.storage is not None:
        bucket["storage"].update(result.storage["counts"])
    if result.code is not None:
        bucket["code"].update(result.code["counts"])
    _merge_confusion(bucket["confusion"], confusion)


def _summarize_code(counts: Counter[str]) -> dict[str, Any]:
    """Score each operation over contracts, which count once however often they use it."""
    names = ("contracts", "undecided", "misplaced_functions", "misplaced_events")
    summary: dict[str, Any] = {name: counts[name] for name in names}
    for operation in OPERATIONS:
        tp, pred, gt = (counts[f"{count}_{operation}"] for count in ("tp", "pred", "gt"))
        summary[operation] = {"tp": tp, "pred": pred, "gt": gt, **precision_recall_f1(tp, pred, gt)}
    return summary


def _summarize(bucket: dict[str, Any], min_known: int) -> dict[str, Any]:
    counts = bucket["counts"]
    summary: dict[str, Any] = {}
    for kind in _COUNTERS:
        tp, pred, gt = (counts[f"{count}_{kind}"] for count in ("tp", "pred", "gt"))
        summary[kind] = {"tp": tp, "pred": pred, "gt": gt, **precision_recall_f1(tp, pred, gt)}
        # A partial ceiling would be misleading, so report it only if every contract had code.
        if counts["contracts"] and counts[f"with_code_{kind}"] == counts["contracts"]:
            attainable = counts[f"attainable_{kind}"]
            summary[kind]["attainable"] = attainable
            summary[kind]["attainable_recall"] = round(tp / attainable, 4) if attainable else 0.0
    errors, unlistable = summary["errors"], counts["unlistable_errors"]
    judged = precision_recall_f1(errors["tp"], errors["pred"] - unlistable, errors["gt"])
    errors.update(unlistable=unlistable, listable_precision=judged["precision"])
    exact, checked, confusion = counts["mut_exact"], counts["mut_checked"], bucket["confusion"]
    # The labels of a few contracts would not be anonymous in a large group either.
    if counts["without_labels"] and counts["contracts"] - counts["without_labels"] < min_known:
        exact, checked, confusion = 0, 0, {}
    summary["mutability"] = {
        "exact": exact,
        "checked": checked,
        "accuracy": round(exact / checked, 4) if checked else 0.0,
    }
    if counts["with_strictest"] >= min_known:
        summary["mutability"]["by_compiler"] = counts["mut_by_compiler"]
        summary["mutability"]["unproven"] = counts["unproven_labels"]
    if counts["with_unlabelled"] >= min_known:
        summary["mutability"]["unlabelled"] = counts["unlabelled_functions"]
    summary["mutability_confusion"] = _sorted_confusion(confusion)
    # A group without any layout has no `storage`, and nobody misses it. So say how many it leaves out.
    if not 0 < counts["without_layout"] < min_known:
        summary["without_layout"] = counts["without_layout"]
    if bucket["storage"]["contracts"] >= min_known:
        summary["storage"] = summarize_storage(bucket["storage"])
    if bucket["code"]["contracts"] >= min_known:
        summary["code"] = _summarize_code(bucket["code"])
    return summary


def _summarize_groups(
    totals: dict[str, dict[str, Any]], min_known: int
) -> dict[str, dict[str, Any]]:
    return {
        group: {
            "contracts": totals[group]["counts"]["contracts"],
            **_summarize(totals[group], min_known),
        }
        for group in sorted(totals)
    }


@contextmanager
def fresh_catalog(db_path: Path, cli_bin: Path) -> Iterator[Path]:
    """Yield a private copy of `db_path` re-analyzed by `cli_bin`; the catalog is not modified.

    Stored analyses belong to whichever engine build ran last, so measuring a catalog shared by
    several checkouts otherwise reports some other build.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    with tempfile.TemporaryDirectory(prefix="evm-atlas-eval-") as tmp:
        copy = Path(tmp) / "catalog.db"
        src, dst = sqlite3.connect(db_path), sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        subprocess.run(
            [str(cli_bin), "reanalyze", "--db", str(copy)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        yield copy


class ScoredContract(NamedTuple):
    stratum: str
    compiler: str
    result: ContractEvalResult
    confusion: dict[str, dict[str, int]]


def score_store(db_path: Path) -> tuple[bool, list[ScoredContract]]:
    """Score each stored analysis against its verified ABI, and tell if the catalog is blind.

    The strata of a blind catalog are those that may be published. Everything else about a single
    contract of it may only leave the caller as a sum over a stratum.
    """
    with closing(sqlite3.connect(db_path)) as conn:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT codehash FROM verified_ground_truth JOIN bytecodes USING (codehash) ORDER BY 1"
        )
        hashes = [codehash for (codehash,) in rows]
    # By codehash and not by position, because others may add contracts to the catalog meanwhile.
    starts = range(0, len(hashes), _CONTRACTS_AT_ONCE)
    ranges = [
        (part[0], part[-1]) for start in starts if (part := hashes[start:][:_CONTRACTS_AT_ONCE])
    ]
    score = partial(_score_range, db_path)
    if len(ranges) < 2:
        parts = [score(codehashes) for codehashes in ranges]
    else:
        # Not threads: Python runs one at a time. Not forks: `compare` has threads that may hold a lock.
        spawn = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(min(_SCORING_PROCESSES, len(ranges)), spawn) as pool:
            parts = list(pool.map(score, ranges))
    scored = [contract for part in parts for contract in part]
    if blind:
        published = blind_strata([contract.stratum for contract in scored])
        scored = [c._replace(stratum=published[c.stratum]) for c in scored]
    return blind, scored


def _score_range(db_path: Path, codehashes: tuple[str, str]) -> list[ScoredContract]:
    """Score the contracts from the first to the last of `codehashes`, in order, with their own strata."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        gt_columns = {
            str(row["name"]).lower()
            for row in conn.execute("PRAGMA table_info(verified_ground_truth)")
        }
        compiler_expr = "gt.compiler" if "compiler" in gt_columns else "NULL AS compiler"
        match_expr = "gt.match_type" if "match_type" in gt_columns else "NULL"
        has_sources = "sources_json" in gt_columns
        via_ir_expr = VIA_IR_SQL if has_sources else "NULL"
        layout_expr = STORAGE_LAYOUT_SQL if has_sources else "NULL"
        own_expr = OWN_INSTRUCTIONS_SQL if has_sources else "NULL"
        strictest_expr = STRICTEST_LABELS_SQL if has_sources else "NULL"
        bytecode_columns = {row["name"] for row in conn.execute("PRAGMA table_info(bytecodes)")}
        code_expr = "b.bytecode_zstd" if "bytecode_zstd" in bytecode_columns else "NULL"
        rows = conn.execute(
            f"""
            SELECT gt.codehash, gt.contract_name, {compiler_expr}, {via_ir_expr} AS via_ir,
                   gt.compiler_version, {match_expr} AS match_type, gt.abi_json, b.analysis_json,
                   {code_expr} AS bytecode_zstd, {layout_expr} AS storage_layout,
                   {own_expr} AS own_instructions, {strictest_expr} AS strictest_labels
            FROM verified_ground_truth gt
            JOIN bytecodes b ON b.codehash = gt.codehash
            WHERE gt.codehash BETWEEN ? AND ?
            ORDER BY gt.codehash
            """,
            codehashes,
        ).fetchall()
    finally:
        conn.close()

    scored: list[ScoredContract] = []
    for row in rows:
        stratum = compiler_stratum(row["compiler_version"], row["compiler"], row["via_ir"])
        abi = _load_json(row["abi_json"], [])
        analysis = _load_json(row["analysis_json"], {})

        codehash = row["codehash"] if isinstance(row["codehash"], str) else ""
        contract_name = _safe_text(row["contract_name"], "Unknown")
        compiler_version = _safe_text(row["compiler_version"], "unknown")
        compiler = _safe_text(row["compiler"], "")
        result, contract_confusion = evaluate_contract(
            abi,
            analysis,
            codehash=codehash,
            contract_name=contract_name,
            compiler_version=compiler_version,
            compiler=compiler,
            code=decompress_code(row["bytecode_zstd"]) if row["bytecode_zstd"] else None,
            storage_layout=_load_json(row["storage_layout"], None),
            own_instructions=row["own_instructions"],
            strictest_labels=_load_json(row["strictest_labels"], None),
            is_exact=row["match_type"] not in _PARTIAL_MATCHES,
        )
        group = _compiler_group(compiler_version, compiler)
        scored.append(ScoredContract(stratum, group, result, contract_confusion))
    return scored


def evaluate_store(db_path: Path) -> dict[str, Any]:
    """Score stored analyses against verified ABIs.

    A blind holdout catalog yields aggregates only: no `per_contract` or `by_compiler`, strata too
    small to stay anonymous are pooled, and storage and operations are omitted where too few
    contracts are judged.
    """
    blind, scored = score_store(db_path)
    overall: dict[str, dict[str, Any]] = {"all": _new_bucket()}
    compiler_totals: dict[str, dict[str, Any]] = {}
    stratum_totals: dict[str, dict[str, Any]] = {}
    for stratum, compiler, result, confusion in scored:
        _add_to_group(overall, "all", result, confusion)
        _add_to_group(compiler_totals, compiler, result, confusion)
        _add_to_group(stratum_totals, stratum, result, confusion)

    min_known = MIN_BLIND_STRATUM if blind else 1
    report: dict[str, Any] = {
        "contracts_evaluated": len(scored),
        **_summarize(overall["all"], min_known),
        "by_stratum": _summarize_groups(stratum_totals, min_known),
    }
    if blind:
        report["blind"] = True
    else:
        report["by_compiler"] = _summarize_groups(compiler_totals, min_known)
        report["per_contract"] = [s.result.__dict__ for s in scored]
    return report
