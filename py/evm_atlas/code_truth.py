"""Score claims about what code can do against the instructions that solc or Solar generated for it.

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
from itertools import accumulate, pairwise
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
# solc writes one of these between code and data: INVALID, or STOP before 0.5. Solar writes nothing.
_SEPARATORS = (0xFE, 0x00)
_JUMPS = (0x56, 0x57)
_JUMPDEST = 0x5B
# STOP, JUMP, RETURN, REVERT, INVALID, SELFDESTRUCT: execution does not go on behind these.
_ENDS = (0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF)


def count_instructions(source_map: Any) -> int | None:
    """Return how many instructions a solc source map describes, or None if there is no map."""
    if not isinstance(source_map, str) or ":" not in source_map:
        return None
    return source_map.count(";") + 1


def own_code(code: bytes, own_instructions: Any) -> tuple[Counter[int], int] | None:
    """Count the opcodes of the contract's own code and return its length, or None if unknown."""
    own = _own_instructions(code, own_instructions)
    return own and (Counter(opcode for opcode, _ in own[0]), own[1])


def _own_instructions(
    code: bytes, own_instructions: Any
) -> tuple[list[tuple[int, bytes]], int] | None:
    """Return the instructions of the contract's own code and its length.

    None if the number of instructions is unknown or does not lead to the end of the code. It would
    not if one entry stood for several instructions, as for Yul's `verbatim`, or in some maps of solc
    before 0.4.17. The end is where a separator follows, or else where the code before it is closed.
    """
    if type(own_instructions) is not int or own_instructions <= 0:
        return None
    own: list[tuple[int, bytes]] = []
    end = 0
    for instruction, _ in zip(instructions(code), range(own_instructions), strict=False):
        own.append(instruction)
        end += 1 + len(instruction[1])
    if len(own) != own_instructions:
        return None
    if end < len(code) and code[end] not in _SEPARATORS and not _is_closed(own):
        return None
    return own, end


def _jumpdests(own: list[tuple[int, bytes]]) -> dict[int, int]:
    """Map the address of each `JUMPDEST` in `own` to its index."""
    addresses = accumulate((1 + len(immediate) for _, immediate in own), initial=0)
    numbered = enumerate(zip(addresses, own, strict=False))
    return {at: index for index, (at, (opcode, _)) in numbered if opcode == _JUMPDEST}


def _named_opcodes(own: list[tuple[int, bytes]]) -> set[int]:
    """Return the opcodes that run if each pushed address of a `JUMPDEST` may be jumped to.

    solc also leaves functions in the code that no other code calls. They cannot run, unless the
    constructor stored a pointer to one, which the runtime code does not show.
    """
    jumpdests = _jumpdests(own)
    seen: set[int] = set()
    work = [0]
    while work:
        for index in range(work.pop(), len(own)):
            if index in seen:
                break
            seen.add(index)
            opcode, immediate = own[index]
            if immediate and (target := jumpdests.get(int.from_bytes(immediate))) is not None:
                work.append(target)
            if opcode in _ENDS:
                break
    return {own[index][0] for index in seen}


def _is_closed(own: list[tuple[int, bytes]]) -> bool:
    """Whether execution cannot leave `own` by running on or by a jump to a pushed address."""
    targets = _jumpdests(own)
    return own[-1][0] in _ENDS and all(
        int.from_bytes(pushed) in targets
        for (_, pushed), (opcode, _) in pairwise(own)
        if pushed and opcode in _JUMPS
    )


def _entries(analysis: Any, section: str, name: str) -> list[dict[str, Any]]:
    part = analysis.get(section) if isinstance(analysis, dict) else None
    entries = part.get(name) if isinstance(part, dict) else None
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def score_code(
    analysis: Any, code: bytes | None, own_instructions: Any, *, pushes_targets: bool = True
) -> dict[str, Any] | None:
    """Compare which operations the analysis reports with those in the contract's own code.

    Also name the functions and events that it places in data. An operation is undecided, neither right
    nor wrong, if it only occurs in functions whose address no code pushes. Solar also takes addresses
    from tables, so its code has to be scored without `pushes_targets`: then everything is decided.
    None if the contract is not judged.
    """
    judged = _own_instructions(code or b"", own_instructions)
    if judged is None:
        return None
    own, end = judged
    opcodes = {opcode for opcode, _ in own}
    named = _named_opcodes(own) if pushes_targets else opcodes
    symbolic = analysis.get("symbolic") if isinstance(analysis, dict) else None
    counters: Mapping[str, Any] = symbolic if isinstance(symbolic, dict) else {}
    counts = Counter(contracts=1)
    missed, extra, undecided = [], [], []
    for operation, (counter, values) in OPERATIONS.items():
        reported = counters.get(counter)
        found = isinstance(reported, int) and reported > 0
        real = bool(values & named)
        if not real and values & opcodes:
            undecided.append(operation)
            continue
        counts[f"pred_{operation}"], counts[f"gt_{operation}"] = int(found), int(real)
        counts[f"tp_{operation}"] = int(found and real)
        if found != real:
            (extra if found else missed).append(operation)
    counts["undecided"] = len(undecided)
    misplaced: dict[str, list[str]] = {}
    for kind, name, position in (("functions", "selector", "entry_pc"), ("events", "topic0", "pc")):
        entries = [e for e in _entries(analysis, "dispatch", kind) if type(e.get(position)) is int]
        misplaced[kind] = [str(e.get(name)) for e in entries if e[position] >= end]
        counts[f"misplaced_{kind}"] = len(misplaced[kind])
    return {
        "counts": dict(counts),
        "missed_operations": missed,
        "extra_operations": extra,
        "undecided_operations": undecided,
        "misplaced": misplaced,
    }
