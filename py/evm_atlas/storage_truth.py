"""Score recovered storage slots against the compiler's own `storageLayout` output.

A layout lists every declared state variable, so it answers two questions per contract: does each
recovered slot belong to a variable of the same kind (precision), and was each variable recovered
(recall)? Mappings and all other variables ("values") are scored separately, because a mapping's
slot is never read directly and a value's slot is never hashed with a key.

A layout does not list slots that inline assembly picks, so an undeclared slot can be real.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .split import instructions, strip_cbor_metadata

KINDS = ("mappings", "values")
# Undeclared slots from here on are taken for hashes such as EIP-1967 or ERC-7201 slots. Layouts omit
# those, so they are neither right nor wrong. Declared slots can be this large too, after an array.
FIRST_HASHED_SLOT = 1 << 64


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


def _members(
    types: dict[str, Any], type_id: str, slot: int, arrays: tuple[tuple[int, int], ...] = ()
) -> Iterator[tuple[str, Slots]]:
    """Yield the variables inside a type at `slot`, which the fixed-size `arrays` repeat."""
    kind = types[type_id]
    if kind["encoding"] == "mapping":
        yield "mappings", Slots(slot, arrays)
    elif "members" in kind:
        for member in kind["members"]:
            yield from _members(types, member["type"], slot + int(member["slot"]), arrays)
    elif kind["encoding"] == "inplace" and "base" in kind:
        # Elements smaller than a slot share it.
        size = max(int(types[kind["base"]]["numberOfBytes"]) // 32, 1)
        count = int(kind["numberOfBytes"]) // 32 // size
        yield from _members(types, kind["base"], slot, (*arrays, (count, size)))
    else:
        yield "values", Slots(slot, arrays)


def declared_variables(layout: Any) -> set[Variable] | None:
    """Flatten a solc `storageLayout`; variables packed into one slot count once.

    None if there is no usable layout, which is not the same as declaring no variables.
    """
    try:
        return {
            Variable(kind, slots, int(entry["slot"]))
            for entry in layout["storage"]
            for kind, slots in _members(layout["types"], entry["type"], int(entry["slot"]))
        }
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def recovered_slots(analysis: Any) -> dict[str, set[int]]:
    found: dict[str, set[int]] = {kind: set() for kind in KINDS}
    symbolic = analysis.get("symbolic") if isinstance(analysis, dict) else None
    entries = symbolic.get("storage_slots") if isinstance(symbolic, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        try:
            found["mappings" if entry["is_mapping"] else "values"].add(int(entry["slot"], 16))
        except (KeyError, TypeError, ValueError):
            continue
    return found


def _occurs(variable: Variable, literals: set[int]) -> bool:
    slot = variable.slots.start
    return slot in literals or {variable.root, slot - variable.root} <= literals


def score_storage(layout: Any, analysis: Any, code: bytes | None) -> dict[str, Any] | None:
    """Count matches per kind and name the errors; None if the layout cannot judge the contract.

    That includes layouts without variables: any slot such a contract uses comes from assembly.

    `attainable` counts variables that were found or whose slot occurs in the code, as one literal
    or as the state variable's slot plus an offset. Layouts also list unused variables, such as
    `uint256[50] __gap`. It needs the runtime bytecode, and it is an upper bound because small
    numbers occur in any code.
    """
    variables = declared_variables(layout)
    if not variables:
        return None
    recovered = recovered_slots(analysis)
    literals = {0} | {  # zero has many encodings, such as PUSH0 and RETURNDATASIZE
        int.from_bytes(immediate, "big")
        for _, immediate in instructions(strip_cbor_metadata(code or b""))
    }
    counts = Counter(contracts=1, with_code=int(code is not None))
    errors: dict[str, list[str]] = {}
    for kind in KINDS:
        slots = recovered[kind]
        declared = [v for v in variables if v.kind == kind]
        unmatched = {slot for slot in slots if not any(slot in v.slots for v in declared)}
        extra = {slot for slot in unmatched if slot < FIRST_HASHED_SLOT}
        missed = [v for v in declared if not any(slot in v.slots for slot in slots)]
        unused = [v for v in missed if not _occurs(v, literals)]
        counts[f"correct_{kind}"] = len(slots) - len(unmatched)
        counts[f"pred_{kind}"] = len(slots) - len(unmatched) + len(extra)
        counts[f"gt_{kind}"] = len(declared)
        counts[f"found_{kind}"] = len(declared) - len(missed)
        counts[f"attainable_{kind}"] = len(declared) - len(unused)
        counts["unlisted"] += len(unmatched) - len(extra)
        errors[f"extra_{kind}"] = [hex(slot) for slot in sorted(extra)]
        errors[f"missed_{kind}"] = [
            hex(v.slots.start)
            for v in sorted(missed, key=lambda v: v.slots.start)
            if v not in unused
        ]
    return {"counts": dict(counts), **errors}


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def summarize_storage(counts: Counter[str]) -> dict[str, Any]:
    """Turn summed counts into P/R/F1.

    `correct` counts slots and `found` counts variables; they differ for fixed-size arrays.
    """
    contracts = counts["contracts"]
    summary: dict[str, Any] = {"contracts": contracts, "unlisted_slots": counts["unlisted"]}
    for kind in KINDS:
        pred, correct, gt, found, attainable = (
            counts[f"{name}_{kind}"] for name in ("pred", "correct", "gt", "found", "attainable")
        )
        precision, recall = _ratio(correct, pred), _ratio(found, gt)
        summary[kind] = {
            "correct": correct,
            "pred": pred,
            "found": found,
            "gt": gt,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(_ratio(2 * precision * recall, precision + recall), 4),
        }
        if counts["with_code"] == contracts:
            summary[kind]["attainable"] = attainable
            summary[kind]["attainable_recall"] = round(_ratio(found, attainable), 4)
    return summary
