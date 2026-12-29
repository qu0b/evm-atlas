"""Score recovered storage slots against the compiler's own `storageLayout` output.

A layout lists every declared state variable, so it answers two questions per contract: does each
recovered slot belong to a variable of the same kind (precision), and was each variable recovered
(recall)? Mappings and all other variables ("values") are scored separately, because a mapping's
slot is never read directly and a value's slot is never hashed with a key.

A layout does not list slots that inline assembly picks, so an undeclared slot can be real, unless
`layout_truth` has added what lies there. The layouts of generated contracts list them all. They say so
(`exact`), list the ERC-7201 namespaces, and tell for each variable whether some function writes it.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .split import split_instructions, strip_cbor_metadata

KINDS = ("mappings", "values")
# Undeclared slots from here on are taken for hashes such as EIP-1967 or ERC-7201 slots. Unless a
# layout is exact it omits those, so they are neither right nor wrong. Declared slots can be this
# large too, after an array.
FIRST_HASHED_SLOT = 1 << 64
# Marks a struct that assembly places, see `layout_truth`. Nothing else lies that close behind a hash.
PLACED = "placedByAssembly"
# Marks a variable or a member that no function mentions which the contract can run.
UNUSED = "unused"
# Marks a struct whose slot assembly hashes together with more bytes. If they are a key, the struct is a mapping
# that no layout can show, and if they are a constant, it is none. So a mapping there is neither right nor wrong.
KEYED = "keyedByAssembly"
_NEAR = 256
# Upgradeable contracts reserve slots for later versions with arrays such as `uint256[50] __gap`.
_RESERVED_NAME = re.compile(r"_+gap", re.IGNORECASE)


@dataclass(frozen=True)
class Slots:
    """The slots of one variable: several inside fixed-size arrays, with those of others between."""

    start: int
    # Number of elements and slots per element of each array around it, from the outside in.
    arrays: tuple[tuple[int, int], ...] = ()

    def __contains__(self, slot: int) -> bool:
        offset = slot - self.start
        for count, size in self.arrays:
            if offset // size not in range(count):
                return False
            offset %= size
        return offset == 0


@dataclass(frozen=True)
class Variable:
    kind: str
    # Slots an access to this variable may be attributed to.
    slots: Slots
    # First slot of the state variable that contains it.
    root: int
    used: bool = True


def _members(
    types: dict[str, Any],
    type_id: str,
    slot: int,
    arrays: tuple[tuple[int, int], ...] = (),
    used: bool = True,
) -> Iterator[tuple[str, Slots, bool]]:
    """Yield the variables inside a type at `slot`, which the fixed-size `arrays` repeat."""
    kind = types[type_id]
    if kind["encoding"] == "mapping":
        yield "mappings", Slots(slot, arrays), used
    elif "members" in kind:
        for member in kind["members"]:
            place = slot + int(member["slot"])
            yield from _members(
                types, member["type"], place, arrays, used and not member.get(UNUSED)
            )
    elif kind["encoding"] == "inplace" and "base" in kind:
        # Elements smaller than a slot share it.
        size = max(int(types[kind["base"]]["numberOfBytes"]) // 32, 1)
        count = int(kind["numberOfBytes"]) // 32 // size
        yield from _members(types, kind["base"], slot, (*arrays, (count, size)), used)
    else:
        yield "values", Slots(slot, arrays), used


def _keyed_slots(types: dict[str, Any], type_id: str, slot: int) -> Iterator[int]:
    """Where a type at `slot` has structs that assembly uses with keys. In arrays only the first ones."""
    kind = types[type_id]
    if kind.get(KEYED):
        yield slot
    for member in kind.get("members", ()):
        yield from _keyed_slots(types, member["type"], slot + int(member["slot"]))
    if kind["encoding"] == "inplace" and "base" in kind:
        yield from _keyed_slots(types, kind["base"], slot)


def declared_variables(layout: Any) -> set[Variable] | None:
    """Flatten a solc `storageLayout`; variables packed into one slot count once.

    None if there is no usable layout, which is not the same as declaring no variables.
    """
    try:
        found: dict[tuple[str, Slots, int], bool] = {}
        for entry in layout["storage"]:
            root = int(entry["slot"])
            mentioned = not entry.get(UNUSED)
            for kind, slots, used in _members(layout["types"], entry["type"], root, (), mentioned):
                found[kind, slots, root] = used or found.get((kind, slots, root), False)
        return {Variable(*place, used) for place, used in found.items()}
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def _symbolic(analysis: Any, name: str) -> list[Any]:
    symbolic = analysis.get("symbolic") if isinstance(analysis, dict) else None
    entries = symbolic.get(name) if isinstance(symbolic, dict) else None
    return entries if isinstance(entries, list) else []


def recovered_slots(analysis: Any, *, written: bool = False) -> dict[str, set[int]]:
    """Slots per kind; with `written` only those that the analysis reports as written."""
    found: dict[str, set[int]] = {kind: set() for kind in KINDS}
    for entry in _symbolic(analysis, "storage_slots"):
        try:
            if not written or entry["access"] in ("write", "read_write"):
                found["mappings" if entry["is_mapping"] else "values"].add(int(entry["slot"], 16))
        except (KeyError, TypeError, ValueError):
            continue
    return found


def _hex(slots: set[int]) -> list[str]:
    return [hex(slot) for slot in sorted(slots)]


def _score_writes(layout: Any, analysis: Any, counts: Counter[str]) -> dict[str, list[str]]:
    """Compare which of the recovered variables are written, if the layout tells."""
    writable: dict[str, dict[Slots, bool]] = {kind: {} for kind in KINDS}
    for entry in layout["storage"]:
        if "written" in entry:
            for kind, slots, _ in _members(layout["types"], entry["type"], int(entry["slot"])):
                # Variables packed into one slot are written together.
                writable[kind][slots] = entry["written"] or writable[kind].get(slots, False)
    missed, extra = set(), set()
    reported = recovered_slots(analysis, written=True)
    for kind, slots in recovered_slots(analysis).items():
        for slot in slots:
            truth = [written for places, written in writable[kind].items() if slot in places]
            counts["access_checked"] += bool(truth)
            if truth and any(truth) != (slot in reported[kind]):
                (missed if any(truth) else extra).add(slot)
    counts["missed_writes"], counts["extra_writes"] = len(missed), len(extra)
    return {"missed_writes": _hex(missed), "extra_writes": _hex(extra)}


def _score_namespaces(layout: Any, analysis: Any, counts: Counter[str]) -> dict[str, list[str]]:
    if "namespaces" not in layout:
        return {}
    declared = {int(slot, 16) for slot in layout["namespaces"]}
    found = {int(slot, 16) for slot in _symbolic(analysis, "erc7201_slots")}
    counts["with_namespaces"] = 1
    counts["gt_namespaces"], counts["pred_namespaces"] = len(declared), len(found)
    counts["found_namespaces"] = counts["correct_namespaces"] = len(declared & found)
    return {
        "extra_namespaces": _hex(found - declared),
        "missed_namespaces": _hex(declared - found),
    }


def _reserved_roots(layout: Any) -> set[int]:
    """Slots where fixed-size arrays start that only keep room, so no code accesses them."""
    return {
        int(entry["slot"])
        for entry in layout["storage"]
        if _RESERVED_NAME.match(str(entry.get("label", "")))
        and layout["types"][entry["type"]]["encoding"] == "inplace"
        and "base" in layout["types"][entry["type"]]
    }


def _occurs(variable: Variable, literals: set[int], code: bytes) -> bool:
    if not variable.used:
        return False
    slot, root = variable.slots.start, variable.root
    # solc moves long constants that it needs repeatedly to a data section.
    long = {s for s in (slot, root) if s >= FIRST_HASHED_SLOT and s.to_bytes(32, "big") in code}
    return slot in literals | long or {root, slot - root} <= literals | long


def score_storage(layout: Any, analysis: Any, code: bytes | None) -> dict[str, Any] | None:
    """Count matches per kind and name the errors; None if the layout cannot judge the contract.

    That includes layouts without variables: any slot such a contract uses comes from assembly.

    `attainable` counts variables that were found or whose slot occurs in the code, as one literal
    or as the state variable's slot plus an offset. Arrays such as `uint256[50] __gap` only count if
    they were found. It needs the runtime bytecode, and it is an upper bound: small numbers occur in
    any code, so unused variables at low slots count, and so do those that only the constructor or
    an external library accesses. In a catalog that `refine-layouts` has completed, functions have to
    mention them too.
    """
    variables = declared_variables(layout)
    if not variables:
        return None
    recovered = recovered_slots(analysis)
    literals = (
        {0}
        | {  # zero has many encodings, such as PUSH0 and RETURNDATASIZE
            int.from_bytes(instruction[1:], "big")
            for instruction in set(split_instructions(strip_cbor_metadata(code or b"")))
        }
    )
    reserved = _reserved_roots(layout)
    placed = {int(entry["slot"]) for entry in layout["storage"] if entry.get(PLACED)}
    # Of a contract without variables of its own, assembly picks the small slots too.
    judged = range(FIRST_HASHED_SLOT if len(placed) < len({v.root for v in variables}) else 0)

    def is_judged(slot: int) -> bool:
        near = any(start <= slot < start + _NEAR for start in placed)
        return slot in judged or near or bool(layout.get("exact"))

    keyed = {
        slot
        for entry in layout["storage"]
        for slot in _keyed_slots(layout["types"], entry["type"], int(entry["slot"]))
    }
    counts = Counter(contracts=1, with_code=int(code is not None))
    errors: dict[str, list[str]] = {}
    for kind in KINDS:
        slots = recovered[kind]
        declared = [v for v in variables if v.kind == kind]
        unmatched = {slot for slot in slots if not any(slot in v.slots for v in declared)}
        extra = set(filter(is_judged, unmatched)) - (keyed if kind == "mappings" else set())
        missed = [v for v in declared if not any(slot in v.slots for slot in slots)]
        unused = [v for v in missed if v.root in reserved or not _occurs(v, literals, code or b"")]
        counts[f"correct_{kind}"] = len(slots) - len(unmatched)
        counts[f"pred_{kind}"] = len(slots) - len(unmatched) + len(extra)
        counts[f"gt_{kind}"] = len(declared)
        counts[f"found_{kind}"] = len(declared) - len(missed)
        counts[f"attainable_{kind}"] = len(declared) - len(unused)
        counts["unlisted"] += len(unmatched) - len(extra)
        errors[f"extra_{kind}"] = [hex(slot) for slot in sorted(extra)]
        missed.sort(key=lambda v: v.slots.start)
        errors[f"missed_{kind}"] = [hex(v.slots.start) for v in missed if v not in unused]
        errors[f"unattainable_{kind}"] = [hex(v.slots.start) for v in missed if v in unused]
    errors |= _score_writes(layout, analysis, counts)
    errors |= _score_namespaces(layout, analysis, counts)
    return {"counts": dict(counts), **errors}


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def score_ratios(correct: int, pred: int, found: int, gt: int) -> dict[str, float]:
    """Return P/R/F1 where precision and recall count different things."""
    precision, recall = _ratio(correct, pred), _ratio(found, gt)
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(_ratio(2 * precision * recall, precision + recall), 4),
    }


def summarize_storage(counts: Counter[str]) -> dict[str, Any]:
    """Turn summed counts into P/R/F1.

    `correct` counts slots and `found` counts variables; they differ for fixed-size arrays.
    """
    contracts = counts["contracts"]
    summary: dict[str, Any] = {"contracts": contracts, "unlisted_slots": counts["unlisted"]}
    if counts["access_checked"]:
        summary["writes"] = {
            "checked": counts["access_checked"],
            "missed": counts["missed_writes"],
            "extra": counts["extra_writes"],
        }
    for kind in (*KINDS, "namespaces") if counts["with_namespaces"] else KINDS:
        pred, correct, gt, found, attainable = (
            counts[f"{name}_{kind}"] for name in ("pred", "correct", "gt", "found", "attainable")
        )
        summary[kind] = {
            "correct": correct,
            "pred": pred,
            "found": found,
            "gt": gt,
            **score_ratios(correct, pred, found, gt),
        }
        if kind in KINDS and counts["with_code"] == contracts:
            summary[kind]["attainable"] = attainable
            summary[kind]["attainable_recall"] = round(_ratio(found, attainable), 4)
    return summary
