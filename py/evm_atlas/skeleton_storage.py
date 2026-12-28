"""Score the types of the storage variables that a skeleton declares against solc's `storageLayout`.

`eval` scores which slots were found, and tells only mappings from other variables. A skeleton that
declares each of them as `uint256` or `mapping(uint256 => uint256)` passes that, although it is wrong
about every string, every nested mapping, and every slot that several variables share.

Only slots that the analysis found are judged here, so a missed or an invented slot does not count
twice. Both layouts come from solc, which allows several grades of agreement, see `GRADES`.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from .skeleton_abi import SAME_ENCODING, is_mostly_wrong
from .storage_truth import FIRST_HASHED_SLOT, KINDS, Slots, recovered_slots, score_ratios

# From strict to lenient. `exact` compares names of types, with a contract as an `address` and an enum
# as an integer. `same_encoding` does not separate types that no bytecode can tell apart, such as
# `bytes32` and `uint256`. `same_bytes` asks only which bytes belong to one variable.
GRADES = ("exact", "same_encoding", "same_bytes")
# For mappings also: the types of the keys, and thus how deeply it is nested, whatever the value.
SAME_KEYS = "same_keys"
_KIND_GRADES = {"values": GRADES, "mappings": (*GRADES, SAME_KEYS)}
_LENGTH = re.compile(r"\[(\d+)\]$")
_SIZE = re.compile(r"(\d+) bytes")


@dataclass(frozen=True)
class Typed:
    """A variable that is not a struct or a fixed-size array, but maybe inside of these."""

    kind: str
    slots: Slots
    offset: int  # of its lowest byte in the slot
    type: str
    type_id: str = field(default="", compare=False)  # in the layout


def _name(type_id: str, kind: dict[str, Any], grade: str) -> str:
    label, size = kind["label"], int(kind["numberOfBytes"])
    if kind["encoding"] == "bytes":
        return label if grade == "exact" else "bytes"
    if grade == "same_bytes":
        return f"{size} bytes"
    if label.startswith(("contract ", "address")):
        label = "address"
    elif label.startswith("function "):
        label = f"bytes{size}"
    elif label.startswith("enum "):
        label = f"uint{8 * size}"
    elif type_id.startswith("t_userDefinedValueType"):
        # The layout does not say what it stands for. This is a guess, but only for `exact`, and for
        # types as rare as `int24`.
        label = "address" if size == 20 else f"uint{8 * size}"
    return label if grade == "exact" else SAME_ENCODING.get(label, label)


def _key(types: dict[str, Any], type_id: str, grade: str) -> str:
    # Any value type fills a word when it is hashed, so its size says nothing about bytes in storage.
    if grade == "same_bytes" and types[type_id]["encoding"] != "bytes":
        return "word"
    return _name(type_id, types[type_id], grade)


def _describe(types: dict[str, Any], type_id: str, grade: str, around: tuple[str, ...]) -> str:
    """Write a type down such that equal texts mean equal types to `grade`.

    `around` holds the structs that contain it: one can contain a mapping to itself.
    """
    kind = types[type_id]
    if kind["encoding"] == "mapping":
        value = _describe(types, kind["value"], grade, around)
        return f"mapping({_key(types, kind['key'], grade)} => {value})"
    if grade == SAME_KEYS and "members" not in kind:
        return "any"
    if kind["encoding"] == "dynamic_array":
        return _describe(types, kind["base"], grade, around) + "[]"
    if "members" not in kind and "base" not in kind:
        return _name(type_id, kind, grade)
    if type_id in around:
        return "recursive"
    parts = list(_variables(types, type_id, grade, around=(*around, type_id)))
    if len(parts) == 1 and parts[0].slots == Slots(0) and parts[0].offset == 0:
        return parts[0].type  # a struct with one member is stored like the member
    if grade == SAME_KEYS:
        return "any"
    texts = []
    for part in parts:
        repeated = "".join(f"*{count}" for count, _ in part.slots.arrays)
        texts.append(f"{part.slots.start}.{part.offset} {part.type}{repeated}")
    return f"{{{', '.join(texts)}}}"


def _variables(
    types: dict[str, Any],
    type_id: str,
    grade: str,
    slot: int = 0,
    offset: int = 0,
    arrays: tuple[tuple[int, int], ...] = (),
    around: tuple[str, ...] = (),
) -> Iterator[Typed]:
    """Yield the variables inside a type at `slot` and `offset`, which the `arrays` repeat."""
    kind = types[type_id]
    if "members" in kind:
        for member in kind["members"]:
            place = slot + int(member["slot"]), int(member["offset"])
            yield from _variables(types, member["type"], grade, *place, arrays, around)
    elif kind["encoding"] == "inplace" and "base" in kind:
        size = int(types[kind["base"]]["numberOfBytes"])
        # The size of the array is that of whole slots, of which the last may not be full.
        count = int(_LENGTH.search(kind["label"])[1])
        shared = max(32 // size, 1)
        for n in range(min(shared, count)):
            repeated = ((count - n + shared - 1) // shared, (size + 31) // 32)
            place = slot, n * size
            yield from _variables(types, kind["base"], grade, *place, (*arrays, repeated), around)
    else:
        name = "mappings" if kind["encoding"] == "mapping" else "values"
        text = _describe(types, type_id, grade, around)
        yield Typed(name, Slots(slot, arrays), offset, text, type_id)


def typed_variables(layout: Any, grade: str) -> list[Typed] | None:
    """Flatten a solc `storageLayout`, or return None if it has no usable types."""
    try:
        return [
            variable
            for entry in layout["storage"]
            for variable in _variables(
                layout["types"], entry["type"], grade, int(entry["slot"]), int(entry["offset"])
            )
        ]
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def value_places(
    types: dict[str, Any], type_id: str, word: int = 0, byte: int = 0
) -> Iterator[tuple[str, str]]:
    """Yield the place and the encoding of each value inside a type, for whoever has no types to compare.

    `+2.16` is byte 16 of the third word. A mapping has a `/key` and a `/value`, and a list an `/element`,
    whose own words are counted from zero again: `/value/element+2.16`. There is no end to some types.
    """
    kind = types[type_id]
    here = f"+{word}" * (word > 0) + f".{byte}" * (byte > 0)
    if "members" in kind:
        for member in kind["members"]:
            place = word + int(member["slot"]), int(member["offset"])
            yield from value_places(types, member["type"], *place)
    elif kind["encoding"] == "inplace" and "base" in kind:
        size = int(types[kind["base"]]["numberOfBytes"])
        shared = max(32 // size, 1)
        for n in range(int(_LENGTH.search(kind["label"])[1])):
            place = word + n // shared * ((size + 31) // 32), n % shared * size
            yield from value_places(types, kind["base"], *place)
    elif kind["encoding"] == "mapping":
        yield f"{here}/key", _key(types, kind["key"], "same_encoding")
        for place, name in value_places(types, kind["value"]):
            yield f"{here}/value{place}", name
    elif kind["encoding"] == "dynamic_array":
        for place, name in value_places(types, kind["base"]):
            yield f"{here}/element{place}", name
    else:
        yield here, _name(type_id, kind, "same_encoding")


def _is_gap(entry: dict[str, Any]) -> bool:
    return entry["label"].startswith("__gap_")


def _without_empty_gaps(skeleton_layout: Any, truth: Any) -> Any:
    """Leave out what a skeleton calls a gap if no variable is there.

    Vyper gives each value a slot of its own. In Solidity, only a gap behind a `bool` keeps the next one out of its
    slot. A gap where a variable is stays, and counts as a wrong one.
    """
    taken: list[tuple[Slots, int, int]] = []
    for variable in typed_variables(truth, "same_bytes") or []:
        size = _SIZE.fullmatch(variable.type)
        taken.append((variable.slots, variable.offset, int(size[1]) if size else 32))

    def is_empty_gap(entry: dict[str, Any]) -> bool:
        if not _is_gap(entry):
            return False
        start, slot = int(entry["offset"]), int(entry["slot"])
        end = start + int(skeleton_layout["types"][entry["type"]]["numberOfBytes"])
        return not any(slot in s and at < end and start < at + size for s, at, size in taken)

    try:
        storage = [entry for entry in skeleton_layout["storage"] if not is_empty_gap(entry)]
    except (AttributeError, KeyError, TypeError, ValueError):
        return skeleton_layout
    return skeleton_layout | {"storage": storage}


def _without_gaps_in_structs(layout: Any) -> Any:
    """Leave out each member that a skeleton calls a gap."""
    try:
        types = {
            name: kind | {"members": [m for m in kind["members"] if not _is_gap(m)]}
            if "members" in kind
            else kind
            for name, kind in layout["types"].items()
        }
    except (AttributeError, KeyError, TypeError):
        return layout
    return layout | {"types": types}


def _judged(
    layout: Any, skeleton_layout: Any, analysis: Any, grade: str, kind: str
) -> tuple[list[Typed], list[Typed]] | None:
    """Return the true and the declared variables in slots that the analysis is right about."""
    truth = typed_variables(layout, grade)
    if not truth:
        return None
    # The skeleton can only name larger slots, because it cannot lay variables out there.
    found = {slot for slot in recovered_slots(analysis)[kind] if slot < FIRST_HASHED_SLOT}
    truth = [v for v in truth if v.kind == kind and any(slot in v.slots for slot in found)]
    declared = [
        d
        for d in typed_variables(skeleton_layout, grade) or []
        if d.kind == kind
        and d.slots.start in found
        and any(d.slots.start in v.slots for v in truth)
    ]
    # The rest of a slot in a struct may be unused as well. If a member is there, the struct is not right without
    # the gap either.
    plain = {
        (d.kind, d.slots, d.offset): d
        for d in typed_variables(_without_gaps_in_structs(skeleton_layout), grade) or []
    }
    for at, d in enumerate(declared):
        other = plain.get((d.kind, d.slots, d.offset))
        if other and any(_agree(v, other) for v in truth):
            declared[at] = other
    return truth, declared


def _agree(truth: Typed, declared: Typed) -> bool:
    """Whether they have the same place and type. The lengths of arrays are not compared."""
    return (truth.offset, truth.type) == (
        declared.offset,
        declared.type,
    ) and declared.slots.start in truth.slots


def score_storage_types(layout: Any, skeleton_layout: Any, analysis: Any) -> Counter[str]:
    """Count the variables of right type. Empty if the layout cannot judge the contract.

    Pass None as `skeleton_layout` if the skeleton does not compile: it then declares nothing.
    """
    counts: Counter[str] = Counter()
    skeleton_layout = _without_empty_gaps(skeleton_layout, layout)
    for kind in KINDS:
        for grade in _KIND_GRADES[kind]:
            judged = _judged(layout, skeleton_layout, analysis, grade, kind)
            if judged is None:
                return Counter(without_layout=int(typed_variables(layout, grade) is None))
            truth, declared = judged
            counts[f"gt_{kind}"], counts[f"pred_{kind}"] = len(truth), len(declared)
            counts[f"correct_{grade}_{kind}"] = sum(
                any(_agree(v, d) for v in truth) for d in declared
            )
            counts[f"found_{grade}_{kind}"] = sum(
                any(_agree(v, d) for d in declared) for v in truth
            )
        counts[f"mostly_wrong_{kind}"] = is_mostly_wrong(
            counts[f"correct_same_encoding_{kind}"], counts[f"pred_{kind}"]
        )
    counts["contracts"] = 1
    return counts


def storage_type_differences(layout: Any, skeleton_layout: Any, analysis: Any) -> Counter[str]:
    """Count slots whose encoding is declared wrongly, as `kind: truth -> skeleton`."""
    found: Counter[str] = Counter()
    skeleton_layout = _without_empty_gaps(skeleton_layout, layout)
    for kind in KINDS:
        truth, declared = _judged(layout, skeleton_layout, analysis, "same_encoding", kind) or (
            [],
            [],
        )
        for slot in {d.slots.start for d in declared}:
            texts = [
                sorted({(v.offset, v.type) for v in variables if slot in v.slots})
                for variables in (truth, declared)
            ]
            if texts[0] != texts[1]:
                there, here = (" + ".join(text for _, text in entries) for entries in texts)
                found[f"{kind}: {there} -> {here}"] += 1
    return found


def summarize_storage_types(counts: Counter[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "contracts": counts["contracts"],
        "without_layout": counts["without_layout"],
    }
    for kind in KINDS:
        pred, gt = counts[f"pred_{kind}"], counts[f"gt_{kind}"]
        # Contracts, not variables: many wrong types in one of them have one cause.
        summary[kind] = {
            "pred": pred,
            "gt": gt,
            "mostly_wrong_contracts": counts[f"mostly_wrong_{kind}"],
        }
        for grade in _KIND_GRADES[kind]:
            correct, found = (counts[f"{name}_{grade}_{kind}"] for name in ("correct", "found"))
            summary[kind][grade] = {
                "correct": correct,
                "found": found,
                **score_ratios(correct, pred, found, gt),
            }
    return summary
