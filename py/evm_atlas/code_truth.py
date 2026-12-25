"""Score claims about what code can do against the instructions that solc generated for it.

Runtime bytecode also holds data: constants, and the creation code of contracts it deploys, which
disassembles just as well. Counting instructions there reports calls and self-destructs that
the contract cannot execute. solc's source map has one entry per instruction and none for data, so
the number of entries tells where a contract's own code ends. Sourcify publishes source maps, which
makes this work for real contracts of nearly every solc version, unlike a storage layout.

Vyper's source maps have another format, so its contracts are not judged.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from .split import instructions

# Counters in `analysis.symbolic`, by the opcodes that they count.
OPERATIONS: dict[str, tuple[str, frozenset[int]]] = {
    "call": ("external_call_count", frozenset({0xF1})),
    "staticcall": ("staticcall_count", frozenset({0xFA})),
    "delegatecall": ("delegatecall_count", frozenset({0xF4})),
    "create": ("create_count", frozenset({0xF0, 0xF5})),
    "selfdestruct": ("selfdestruct_count", frozenset({0xFF})),
}
# solc writes one of these between code and data: INVALID, or STOP before 0.5.
_SEPARATORS = (0xFE, 0x00)


def count_instructions(source_map: Any) -> int | None:
    """Return how many instructions a solc source map describes, or None if there is no map."""
    if not isinstance(source_map, str) or ":" not in source_map:
        return None
    return source_map.count(";") + 1


def own_code(code: bytes, own_instructions: Any) -> tuple[Counter[int], int] | None:
    """Count the opcodes of the contract's own code and return its length.

    None if the number of instructions is unknown or does not lead to the end of the code. It would
    not if one entry stood for several instructions, as for Yul's `verbatim`, or in some maps of solc
    before 0.4.17.
    """
    if type(own_instructions) is not int or own_instructions <= 0:
        return None
    opcodes: Counter[int] = Counter()
    end = 0
    for (opcode, immediate), _ in zip(instructions(code), range(own_instructions), strict=False):
        opcodes[opcode] += 1
        end += 1 + len(immediate)
    complete = opcodes.total() == own_instructions
    if not complete or (end < len(code) and code[end] not in _SEPARATORS):
        return None
    return opcodes, end


def _entries(analysis: Any, section: str, name: str) -> list[dict[str, Any]]:
    part = analysis.get(section) if isinstance(analysis, dict) else None
    entries = part.get(name) if isinstance(part, dict) else None
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def score_code(analysis: Any, code: bytes | None, own_instructions: Any) -> dict[str, Any] | None:
    """Compare which operations the analysis reports with those in the contract's own code.

    Also name the functions and events that it places in data. None if the contract is not judged.
    """
    own = own_code(code or b"", own_instructions)
    if own is None:
        return None
    opcodes, end = own
    symbolic = analysis.get("symbolic") if isinstance(analysis, dict) else None
    counters: Mapping[str, Any] = symbolic if isinstance(symbolic, dict) else {}
    counts = Counter(contracts=1)
    missed, extra = [], []
    for operation, (counter, values) in OPERATIONS.items():
        reported = counters.get(counter)
        found = isinstance(reported, int) and reported > 0
        real = any(opcodes[value] for value in values)
        counts[f"pred_{operation}"], counts[f"gt_{operation}"] = int(found), int(real)
        counts[f"tp_{operation}"] = int(found and real)
        if found != real:
            (extra if found else missed).append(operation)
    misplaced: dict[str, list[str]] = {}
    for kind, name, position in (("functions", "selector", "entry_pc"), ("events", "topic0", "pc")):
        entries = [e for e in _entries(analysis, "dispatch", kind) if type(e.get(position)) is int]
        misplaced[kind] = [str(e.get(name)) for e in entries if e[position] >= end]
        counts[f"misplaced_{kind}"] = len(misplaced[kind])
    return {
        "counts": dict(counts),
        "missed_operations": missed,
        "extra_operations": extra,
        "misplaced": misplaced,
    }
