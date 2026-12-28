"""Choose arguments and storage so that calls take both ways of the conditions in a function.

Values that are made up hardly ever meet a condition like `block.timestamp >= slot_4`: a body with
`<` in place of `<=`, or without the condition, gives the same results. So the comparisons of the
original code are recorded, and the values on one side go where those on the other side came from.
Only the original code is asked. What the skeleton compares would hide the conditions that it lacks.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from functools import partial
from itertools import product
from math import inf
from types import MappingProxyType
from typing import Any

from .arguments import FILLING, LONGEST, Arguments, Path
from .call_truth import Shape
from .formulas import FOLLOW

_ORDER, _EQUALITY = ("LT", "GT", "SLT", "SGT"), ("EQ", "SUB", "XOR")
_WORD = 1 << 256
_MAX_TEXT = LONGEST["bytes"]
STORED, ASKED = 1, 2
"""What the code did in front of a comparison: it read storage, and it asked another account."""
_MAX_TIMES = 4  # that a place is told apart in one call, so that a loop does not go on forever
MAX_CHANGES = 24  # of one state, so that a loop over a list does not ask for thousands


def comparison_tracer(account: str) -> str:
    """Return a tracer that lists the comparisons of code that runs on the storage of the account.

    Each is `[pc, opcode, left, right, time, [slot, byte]..]`. `time` counts how often the call was at
    this place: functions that ask `isAdmin(a)` and `isAdmin(b)` do it with the same code. The slots
    are those that were read since the last branch, with the byte that the code moved to the right end
    of the word, where a packed variable begins.

    `require(isOpen)` compiles to a branch on the value itself, without a comparison. That is listed as
    `ISZERO`. A branch on the answer of a comparison is not listed again.

    Next to the comparisons are the accounts that this code `asked`, as `[address, selector]`. The
    selector is empty if it only looked whether there is code or ether, and `0x` if the call had none.

    The slots of `texts` are those whose lowest bit was tested as soon as they were read: there solc
    says whether the text is in the slot itself, or how long it is and where it begins.
    """
    names = ",".join(f"{name}:1" for name in (*_ORDER, *_EQUALITY, "ISZERO", "SLOAD", "JUMPI"))
    return f"""{{
  found: [], asked: [], texts: [], seen: {{}}, slots: [], times: {{}}, behind: 0, isAnswer: false,
  account: '{account.lower()}', read: null, word: '', difference: null, gap: '',
  names: {{{names},DIV:1,SHR:1}}, asks: {{SELFBALANCE:0,BALANCE:0,EXTCODESIZE:0,CALL:3,STATICCALL:2}},
  isHere: function(log) {{ return toHex(log.contract.getAddress()) == this.account; }},{FOLLOW}
  add: function(item) {{
    var key = item.join();
    if (!this.seen[key]) {{ this.seen[key] = 1; this.found.push(item); }}
  }},
  ask: function(log, name) {{
    if (!this.isHere(log)) return;
    this.behind |= {ASKED};
    if (this.asked.length > 40) return;
    var at = this.asks[name], selector = '';
    var word = name == 'SELFBALANCE' ? this.account.slice(2) : log.stack.peek(at ? 1 : 0).toString(16);
    if (at) {{
      var start = parseInt(log.stack.peek(at).toString(10)), size = log.stack.peek(at + 1);
      selector = size < 4 ? '0x' : toHex(log.memory.slice(start, start + 4));
    }}
    while (word.length < 40) word = '0' + word;
    var item = ['0x' + word.slice(-40), selector], key = item.join();
    if (!this.seen[key]) {{ this.seen[key] = 1; this.asked.push(item); }}
  }},
  test: function(log) {{
    var sides = [log.stack.peek(0).toString(16), log.stack.peek(1).toString(16)];
    if (sides[0] != '1') sides.reverse();
    if (sides[0] != '1' || sides[1] != this.word || this.texts.indexOf(this.read) >= 0) return;
    this.texts.push(this.read);
  }},
  step: function(log, db) {{
    var name = log.op.toString(), pc = log.getPC();
    if (pc == 0 && this.isHere(log)) {{ this.times = {{}}; this.behind = 0; }}
    if (this.isHere(log)) this.follow(log, name, pc);
    if (this.word === null) this.word = log.stack.peek(0).toString(16);
    if (this.gap === null) this.gap = log.stack.peek(0).toString(16);
    if (name == 'AND' && this.read !== null) this.test(log);
    if (this.asks[name] !== undefined) this.ask(log, name);
    if (!this.names[name]) {{
      if (!/^(PUSH|DUP|SWAP|JUMP|(POP|AND|OR)$)/.test(name)) this.isAnswer = false;
      return;
    }}
    if (this.found.length > 400 || !this.isHere(log)) return;
    var wasAnswer = this.isAnswer;
    this.isAnswer = !/^(SLOAD|SHR|DIV|JUMPI|SUB)$/.test(name);
    var left = log.stack.peek(name == 'JUMPI' ? 1 : 0).toString(16);
    if (name == 'SLOAD') {{
      if (this.slots.length < 8) this.slots.push([left, 0]);
      this.behind |= {STORED};
      this.read = left;
      this.word = null;  // on the stack at the next step
      return;
    }}
    var last = this.slots[this.slots.length - 1];
    if (name == 'SHR') {{
      var bits = parseInt(left, 16);
      if (last && bits < 256 && bits % 8 == 0) last[1] = bits / 8;
      return;
    }}
    var isPlain = name == 'ISZERO' || name == 'JUMPI';
    var right = isPlain ? '0' : log.stack.peek(1).toString(16);
    if (name == 'DIV') {{
      if (last && /^1(00)*$/.test(right)) last[1] = (right.length - 1) / 2;
      return;
    }}
    var read = this.slots.map(function(slot) {{ return slot.slice(); }});
    if (isPlain && this.difference && this.gap == left) {{
      this.add(this.difference);
      wasAnswer = true;
    }}
    if (isPlain) this.difference = null;
    if (name == 'JUMPI') {{
      this.slots = [];
      if (wasAnswer) return;
      name = 'ISZERO';
    }}
    var time = this.times[pc] = Math.min((this.times[pc] || 0) + 1, {_MAX_TIMES});
    var item = [pc, name, left, right, time, this.behind].concat(read);
    if (name == 'SUB') {{ this.difference = item; this.gap = null; }} else this.add(item);
  }},
  fault: function(log, db) {{}},
  result: function(ctx, db) {{
    return {{
      compared: this.found, asked: this.asked, texts: this.texts, formulas: this.formulas
    }};
  }}
}}"""


def _is_less(name: str, left: int, right: int) -> bool:
    if name.startswith("S"):
        left, right = left ^ 1 << 255, right ^ 1 << 255  # as signed numbers
    return left < right if name.endswith("LT") else left > right


def other_values(name: str, left: int, right: int) -> list[tuple[int, int]]:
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


def with_value(word: int, value: int, new: int, start: int | None) -> Iterator[int]:
    """Yield the word with `new` in place of `value`, wherever whole bytes of it hold the value.

    A zero does not show where it was. It is replaced at the byte `start`, or in an empty word if that
    is unknown.
    """
    if value == 0:
        if start is None and word:
            return
        start = start or 0
        moved = new << 8 * start
        mask = (1 << 8 * ((new.bit_length() + 7) // 8)) - 1 << 8 * start
        if word & mask == 0 and moved < 1 << 256:
            yield word | moved
        return
    size = (value.bit_length() + 7) // 8
    for at in range(33 - size):
        width = size
        while at + width < 32 and (word >> 8 * (at + width)) & 0xFF == 0:
            width += 1  # zeros above belong to the value, or to one next to it that is zero
        mask = (1 << 8 * width) - 1
        if (word >> 8 * at) & mask == value and new <= mask:
            yield word & ~(mask << 8 * at) | new << 8 * at


def stored_length(word: int) -> int | None:
    """Return the length of the text whose slot holds this word, if solc could have written it."""
    if word % 2:
        return word // 2 if 31 < word // 2 <= _MAX_TEXT else None
    return word % 256 // 2 if word % 256 < 64 else None


def stored_text(length: int) -> int:
    """Return the word in the slot of a text of this length. What a long one says is not there."""
    if length > 31:
        return 2 * length + 1
    return int.from_bytes(FILLING[:length].ljust(31, b"\0"), "big") << 8 | 2 * length


def other_storage(
    comparisons: Iterable[Sequence[Any]], storage: dict[str, str], texts: Container[str] = ()
) -> list[tuple[int, str, str]]:
    """Return `(rank, slot, word)` changes, each of which gives a comparison another answer.

    The rank counts the better changes for the same place in the code: those of slots that were read
    just before it come first. That is what tells empty slots apart. Places where nothing was read
    compare the length of the arguments and the like, so they start one rank behind.

    The slots of `texts` get a text of the length that the code compares with. Reading any text
    compares it with 31 or 32, so what the function itself asks for is likely another length.
    """

    def changes(slot: str, value: int, new: int, start: int | None) -> Iterator[tuple[int, int]]:
        word = int(storage[slot], 16)
        if slot not in texts:
            for changed in with_value(word, value, new, start):
                yield changed, 0
        elif stored_length(word) == value and new <= _MAX_TEXT:
            yield stored_text(new), int(new < 34)

    found: dict[tuple[str, str], int] = {}
    tried: dict[tuple[int, int], dict[tuple[str, str], int]] = {}
    behind: dict[tuple[int, int], int] = {}
    for pc, name, left, right, time, after, *read in comparisons:
        if not after & STORED:
            continue
        recent = {f"0x{slot.zfill(64)}": start for slot, start in read}
        behind[pc, time] = min(behind.get((pc, time), 1), int(not read))
        best = tried.setdefault((pc, time), {})
        for slot in sorted(storage, key=lambda slot: (slot not in recent, slot)):
            for value, new in other_values(name, int(left, 16), int(right, 16)):
                for changed, later in changes(slot, value, new, recent.get(slot)):
                    best.setdefault((slot, f"0x{changed:064x}"), later)
    for place, best in tried.items():
        for number, (change, later) in enumerate(best.items(), behind[place]):
            if change not in found and len(found) == MAX_CHANGES:
                break
            found[change] = min(number + later, found.get(change, number + later))
    return [(rank, *change) for change, rank in found.items()]


def _itself(value: int, wanted: int, length: int) -> Iterator[int]:
    """Yield the length that leads to `wanted` if the `value` is the `length`."""
    if value == length:
        yield wanted


def _multiplied(value: int, wanted: int, length: int) -> Iterator[int]:
    """Yield lengths that lead to `wanted` if the `value` is a multiple, such as the size of a list.

    Products can wrap around 2**256, so that `length * (3 << 250) == 60 << 250` asks for the length
    modulo 64.
    """
    if value == length:
        return
    if length and value and value % length == 0:
        yield wanted // (value // length)
        yield wanted // (value // length) + 1
    if length % 2:
        factor = value * pow(length, -1, _WORD) % _WORD
        low = factor & -factor
        if low > 1 and wanted % low == 0:
            yield wanted // low * pow(factor // low, -1, _WORD // low) % (_WORD // low)


def _added(value: int, wanted: int, length: int) -> Iterator[int]:
    """Yield the length that leads to `wanted` if the `value` is a sum, such as that of two lengths."""
    if value > length and wanted > value - length:
        yield wanted - (value - length)


def _within(arguments: Arguments, value: int, new: int) -> Iterator[bytes | None]:
    """Yield the calldata with `new` in a part of a word, if the `value` is what whole bytes of it hold."""
    for path, kind, word in arguments.places:
        if kind not in LONGEST:
            for changed in with_value(word, value, new, None):
                yield arguments.written({path: changed})


def _joined(
    comparisons: Iterable[Sequence[Any]], found: Sequence[tuple[Path, str, int]]
) -> dict[Path, int]:
    """Return the changes that make values equal wherever the code compares them, all at once.

    `and(eq(a.length, b.length), eq(b.length, c.length))` has no branch between the comparisons, so
    changing one length at a time never shows what happens if both are true.
    """
    groups: dict[Path, list[Path]] = {}
    wanted: dict[Path, int] = {}  # by the first of a group
    values = {path: value for path, _, value in reversed(found)}
    where = {value: path for path, value in values.items()}
    for _, name, left, right, *_ in comparisons:
        sides = [int(left, 16), int(right, 16)]
        paths = [where[side] for side in sides if side in where]
        if name not in ("EQ", "XOR") or sides[0] == sides[1] or not paths:
            continue
        one, *other = [groups.setdefault(path, [path]) for path in paths]
        if not other:
            wanted.setdefault(one[0], sides[sides[0] == values[paths[0]]])
        elif one is not other[0]:
            if other[0][0] in wanted:
                wanted.setdefault(one[0], wanted[other[0][0]])
            one += other[0]
            groups.update(dict.fromkeys(other[0], one))
    return {
        path: wanted.get(group[0], max(values[member] for member in group))
        for path, group in groups.items()
    }


def _written(
    arguments: Arguments, value: int, new: int, lengths: Callable[[int, int, int], Iterator[int]]
) -> Iterator[bytes | None]:
    """Yield the calldata with `new` in each place that can be where the `value` came from.

    First in all such places at once, because the code can have compared them with each other before.
    """
    size = len(arguments.data)
    if value in (size, size - 4):
        yield arguments.written({}, size + new - value)
    changes: list[tuple[Path, int]] = []
    for path, kind, word in arguments.places:
        if kind in LONGEST:
            changes += [(path, length) for length in lengths(value, new, word)]
            continue
        # Code compares a `bytes4` as it is in calldata, or moved to the right.
        shift = 256 - 8 * int(kind[5:]) if kind.startswith("bytes") else 0
        changes += [(path, new << by) for by in {0, shift} if word == value << by]
    for wanted in dict.fromkeys(changed for _, changed in changes):
        yield arguments.written({path: changed for path, changed in changes if changed == wanted})
    for change in changes:
        yield arguments.written(dict([change]))


def _offsets_for(arguments: Arguments, value: int, new: int) -> Iterator[tuple[Path, int]]:
    """Yield `(path, offset)` of each text and list that the `value` is a place of, for the `new` one.

    That is its offset, the place of its length, or the place of what it holds. If it cannot be at the
    new one, any other is as good.
    """
    for path, (start, offset) in arguments.stands.items():
        for before in (0, start, start + 32):
            if value == before + offset:
                yield path, new - before if new >= before else offset + 32


def _moved(arguments: Arguments, value: int, new: int) -> Iterator[bytes | None]:
    """Yield the calldata with a text or list elsewhere, if the `value` says where it stands."""
    for path, wanted in _offsets_for(arguments, value, new):
        yield arguments.moved({path: wanted})
        there = (arguments.stands[path][0], wanted)
        others = [at for at, stand in arguments.stands.items() if stand == there]
        if others:  # the code may ask whether both are the same
            yield arguments.moved(dict.fromkeys((path, *others), wanted))


def _all_moved(comparisons: Iterable[Sequence[Any]], arguments: Arguments) -> bytes | None:
    """Return the calldata with each text and list where an equality asks for it, all at once."""
    wanted: dict[Path, int] = {}
    for _, name, left, right, *_ in comparisons:
        for value, new in ((left, right), (right, left)) if name in ("EQ", "XOR") else ():
            for path, offset in _offsets_for(arguments, int(value, 16), int(new, 16)):
                wanted.setdefault(path, offset)
    return arguments.moved(wanted) if len(wanted) > 1 else None


def other_arguments(
    comparisons: Iterable[Sequence[Any]],
    members: Sequence[Shape],
    datas: Sequence[bytes],
    *,
    in_parts: bool = False,
    exact: Mapping[bytes, tuple[int, Any]] = MappingProxyType({}),
) -> list[bytes]:
    """Return calldata with other arguments, which give comparisons another answer.

    What is `exact` comes from `formulas.solved`, with its rank, and goes in front of a guess of the same
    rank. The guesses are for what no formula describes.

    Words change, or the lengths of texts and lists, or what follows the arguments. The first result
    is the first calldata with all that `_joined` finds, and then the best changes for each side of each
    comparison, as nobody knows which one the arguments decide. Any number can be a sum, so what is
    based on that comes last. Data that has bytes of no value stays as it is.

    With `in_parts`, a value can also come from a part of a word. That is worth a try if the words are
    random, as any number has small ones in it.
    """
    comparisons = list(comparisons)
    found: dict[bytes | None, int] = {}
    made: list[Arguments] = []
    for data in datas:
        with suppress(ValueError):
            made.append(Arguments(members, data))
    for arguments in made[:1]:
        if len(together := _joined(comparisons, arguments.places)) > 1:
            found[arguments.written(together)] = -1
        found.setdefault(_all_moved(comparisons, arguments), -1)
    better: Counter[tuple[int, int, int, int]] = Counter()
    itself, *guesses = (partial(_written, lengths=way) for way in (_itself, _multiplied, _added))
    ways = (itself, _within, _moved, *guesses) if in_parts else (itself, _moved, *guesses)
    for way, (at, arguments) in product(ways, enumerate(made)):
        for pc, name, left, right, time, *_ in comparisons:
            for value, new in other_values(name, int(left, 16), int(right, 16)):
                for changed in way(arguments, value, new):
                    if changed not in (None, arguments.data) and changed not in found:
                        found[changed] = better[at, pc, time, value]
                        better[at, pc, time, value] += 1
    ranks: dict[bytes, float] = {data: rank for data, (rank, _) in exact.items()}
    for data, rank in found.items():
        if data is not None and data not in datas:
            ranks[data] = min(rank, ranks.get(data, inf))
    # What is known to turn a comparison comes first.
    turning = {data for data, (_, turned) in exact.items() if turned}
    return sorted(ranks, key=lambda data: (ranks[data], data not in turning))[:MAX_CHANGES]


def other_amounts(comparisons: Iterable[Sequence[Any]], sent: int, most: int) -> list[int]:
    """Return amounts of ether that give a comparison with the amount `sent` another answer."""
    found = (
        new
        for _, name, left, right, *_ in comparisons
        if name != "ISZERO"
        for value, new in other_values(name, int(left, 16), int(right, 16))
        if value == sent and new <= most
    )
    return list(dict.fromkeys(found))[:MAX_CHANGES]


def other_callers(
    comparisons: Iterable[Sequence[Any]], sender: str, storage: dict[str, str]
) -> list[str]:
    """Return the accounts that the code compares its caller with, unless storage says who they are.

    They are constants or immutables. An owner in storage is changed there instead.
    """
    found: dict[str, None] = {}
    for _, name, left, right, *_ in comparisons:
        sides = [int(left, 16), int(right, 16)]
        if name in _EQUALITY and int(sender, 16) in sides:
            other = f"{sides[sides[0] == int(sender, 16)]:040x}"
            if len(other) == 40 and not any(other in word for word in storage.values()):
                found["0x" + other] = None
    return list(found)[:MAX_CHANGES]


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
