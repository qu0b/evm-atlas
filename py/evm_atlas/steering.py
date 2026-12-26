"""Choose arguments and storage so that calls take both ways of the conditions in a function.

Values that are made up hardly ever meet a condition like `block.timestamp >= slot_4`: a body with
`<` in place of `<=`, or without the condition, gives the same results. So the comparisons of the
original code are recorded, and the values on one side go where those on the other side came from.
Only the original code is asked. What the skeleton compares would hide the conditions that it lacks.
"""

from __future__ import annotations

from collections.abc import Container, Iterable, Iterator, Sequence
from typing import Any

from .call_truth import Shape, in_range

_ORDER, _EQUALITY = ("LT", "GT", "SLT", "SGT"), ("EQ", "SUB", "XOR")
_MAX_CHANGES = 24  # of one state, so that a loop over a list does not ask for thousands


def comparison_tracer(account: str) -> str:
    """Return a tracer that lists the comparisons of code that runs on the storage of the account.

    Each is `[pc, opcode, left, right, slots that were read since the last branch..]`.
    """
    names = ",".join(f"{name}:1" for name in (*_ORDER, *_EQUALITY))
    return f"""{{
  found: [], seen: {{}}, slots: [], account: '{account.lower()}', names: {{{names}}},
  step: function(log, db) {{
    var name = log.op.toString();
    if (name != 'ISZERO' && name != 'SLOAD' && name != 'JUMPI' && !this.names[name]) return;
    if (this.found.length > 400 || toHex(log.contract.getAddress()) != this.account) return;
    if (name == 'JUMPI') {{ this.slots = []; return; }}
    var left = log.stack.peek(0).toString(16);
    if (name == 'SLOAD') {{ if (this.slots.length < 8) this.slots.push(left); return; }}
    var right = name == 'ISZERO' ? '0' : log.stack.peek(1).toString(16);
    var item = [log.getPC(), name, left, right].concat(this.slots), key = item.join();
    if (!this.seen[key]) {{ this.seen[key] = 1; this.found.push(item); }}
  }},
  fault: function(log, db) {{}},
  result: function(ctx, db) {{ return this.found; }}
}}"""


def _is_less(name: str, left: int, right: int) -> bool:
    if name.startswith("S"):
        left, right = left ^ 1 << 255, right ^ 1 << 255  # as signed numbers
    return left < right if name.endswith("LT") else left > right


def _wanted(name: str, left: int, right: int) -> list[tuple[int, int]]:
    """Return `(value, what it should be instead)`, those that give another answer first.

    At `a < b`, the values next to `b` tell `<` from `<=`. An unequal value is zero or one, which are
    valid for each type: an enum or a `bool` with any other value makes some compilers panic.
    """
    if name == "ISZERO":
        return [(left, 0 if left else 1)]
    if name in _EQUALITY:
        if left == right:
            return [(left, 0 if left else 1)]
        return [(left, right), (right, left)]
    answer = _is_less(name, left, right)
    changes = [((new, right), left, new) for new in (right, right + 1, right - 1)]
    changes += [((left, new), right, new) for new in (left, left + 1, left - 1)]
    valid = [change for change in changes if 0 <= change[2] < 1 << 256 and change[1] != change[2]]
    valid.sort(key=lambda change: _is_less(name, *change[0]) == answer)
    return [(value, new) for _, value, new in valid]


def _replaced(word: int, value: int, new: int) -> Iterator[int]:
    """Yield the word with `new` in place of `value`, wherever whole bytes of it hold the value."""
    if value == 0:
        if word == 0:
            yield new
        return
    size = (value.bit_length() + 7) // 8
    for at in range(33 - size):
        width = size
        while at + width < 32 and (word >> 8 * (at + width)) & 0xFF == 0:
            width += 1  # zeros above belong to the value, or to one next to it that is zero
        mask = (1 << 8 * width) - 1
        if (word >> 8 * at) & mask == value and new <= mask:
            yield word & ~(mask << 8 * at) | new << 8 * at


def other_storage(
    comparisons: Iterable[Sequence[Any]], storage: dict[str, str]
) -> list[tuple[int, str, str]]:
    """Return `(rank, slot, word)` changes, each of which gives a comparison another answer.

    The rank counts the better changes for the same place in the code: those of slots that were read
    just before it come first. That is what tells empty slots apart.
    """
    found: dict[tuple[str, str], int] = {}
    places: dict[int, dict[tuple[str, str], None]] = {}
    for pc, name, left, right, *read in comparisons:
        recent = {f"0x{slot.zfill(64)}" for slot in read}
        places.setdefault(pc, {}).update(
            dict.fromkeys(
                (slot, f"0x{changed:064x}")
                for slot in sorted(storage, key=lambda slot: (slot not in recent, slot))
                for value, new in _wanted(name, int(left, 16), int(right, 16))
                for changed in _replaced(int(storage[slot], 16), value, new)
            )
        )
    for changes in places.values():
        for rank, change in enumerate(changes):
            if change not in found and len(found) == _MAX_CHANGES:
                break
            found[change] = min(rank, found.get(change, rank))
    return [(rank, *change) for change, rank in found.items()]


def other_arguments(
    comparisons: Iterable[Sequence[Any]], members: Sequence[Shape], datas: Iterable[bytes]
) -> list[bytes]:
    """Return calldata with one argument changed, each of which gives a comparison another answer.

    Only arguments of one word are changed, and only to a value that their type can have.
    """
    wanted = [
        pair
        for _, name, left, right, *_ in comparisons
        for pair in _wanted(name, int(left, 16), int(right, 16))
    ]
    heads, at = [], 4
    for kind, size, detail in members:
        if kind == "word":
            heads.append((at, detail))
        at += 32 if size is None else size
    found: dict[bytes, None] = {}
    for data in datas:
        for at, name in heads:
            word = int.from_bytes(data[at : at + 32], "big")
            shift = 256 - 8 * int(name[5:]) if name.startswith("bytes") else 0
            for value, new in wanted:
                # Code compares a `bytes4` as it is in calldata, or moved to the right.
                for by in {0, shift}:
                    changed = new << by
                    if word == value << by and changed < 1 << 256 and in_range(changed, name):
                        found[data[:at] + changed.to_bytes(32, "big") + data[at + 32 :]] = None
                        if len(found) == _MAX_CHANGES:
                            return list(found)
    return list(found)


_COMPARE = {"<", ">", "<=", ">=", "==", "!=", "&&", "||"}


def has_condition(node: Any) -> bool:
    """Whether what a function does or returns depends on a comparison, by its syntax tree."""
    if isinstance(node, list):
        return any(has_condition(item) for item in node)
    if not isinstance(node, dict):
        return False
    if node.get("nodeType") in ("IfStatement", "Conditional") or node.get("operator") in _COMPARE:
        return True
    return any(has_condition(value) for value in node.values())


def _base(node: dict[str, Any]) -> Iterator[Any]:
    """Yield the variables that an expression on the left of an assignment belongs to."""
    kind = node.get("nodeType")
    if kind == "Identifier":
        yield node.get("referencedDeclaration")
    elif kind == "TupleExpression":
        for part in node.get("components") or ():
            yield from _base(part or {})
    elif kind in ("IndexAccess", "MemberAccess"):
        yield from _base(node.get("baseExpression") or node.get("expression") or {})


def can_write(node: Any, variables: Container[Any]) -> bool:
    """Whether a function body can emit an event or change a state, by its syntax tree.

    `variables` are the IDs of the state variables.
    """
    if isinstance(node, list):
        return any(can_write(item, variables) for item in node)
    if not isinstance(node, dict):
        return False
    kind = node.get("nodeType")
    changed: Any = {}
    if kind == "Assignment":
        changed = node.get("leftHandSide")
    elif kind == "UnaryOperation" and node.get("operator") in ("++", "--", "delete"):
        changed = node.get("subExpression")
    elif kind == "FunctionCall":
        # Such as `t_function_internal_nonpayable$_t_uint256_$returns$__$`, also for events.
        called = (node.get("expression") or {}).get("typeDescriptions") or {}
        name = (called.get("typeIdentifier") or "").partition("$")[0]
        if name.startswith("t_function_") and name.endswith(("_nonpayable", "_payable")):
            return True
    if any(variable in variables for variable in _base(changed)):
        return True
    return any(can_write(value, variables) for value in node.values())
