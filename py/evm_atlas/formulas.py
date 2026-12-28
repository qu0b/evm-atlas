"""Say how code computes what it compares, and find calldata and storage that give other results.

A condition like `calldatasize() - end == 28` compares a number that is nowhere in the arguments. So the
tracer follows each word on the stack back to where it was read and writes down a formula, such as
`SUB(S(),ADD(24,C(4)))` with `S` for the size of the calldata and `C` for the word at a place in it, or
`ADD(L(7),15180)` for a slot of storage and one day. All numbers are hexadecimal. Then no call has to be
guessed: a formula is solved for the word or the size that somebody chooses, and its value is known before
anybody runs the code.

What another contract answers is like storage: it is written there before the call, and the code reads it.
So these words have numbers behind those of all slots, see `answered_at`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import suppress
from itertools import islice
from typing import Any, NamedTuple

from .arguments import Arguments
from .call_truth import Shape

_WORD = 1 << 256
_MAX_STEPS = 400  # to solve one formula, as each operation can have several solutions
_MAX_FOUND = 3  # for one value that a formula should have
_MAX_TIMES = 3  # that a call is changed to give a formula one value
_MAX_CALLS = 3  # that were at the same place, until one of them can be changed

Formula = Any
"""A number, or the name of an operation followed by its operands."""
Spot = tuple[int, int]
"""Where code compares: the program counter, and how often the call was there."""

FOLLOW = """
  // By depth: `stack` has a formula for each word, or null if it is just a number.
  frames: {}, base: 0, input: '', call: -1, formulas: [],
  kinds: {
    CALLDATALOAD: 4, CALLDATASIZE: 5, MLOAD: 6, MSTORE: 7, CALLDATACOPY: 8, JUMPI: 9, SLOAD: 10,
    ISZERO: 3, NOT: 3, RETURNDATACOPY: 40, STATICCALL: 44, CALL: 45, CALLCODE: 41, DELEGATECALL: 41,
    CREATE: 41, CREATE2: 41
  },
  kindOf: function(name) {
    var many = /^(DUP|SWAP)([0-9]+)$/.exec(name);
    if (many) return (many[1] == 'DUP' ? 10 : 100) + parseInt(many[2], 10);
    if (/^(ADD|SUB|MUL|DIV|MOD|AND|OR|XOR|SHL|SHR|LT|GT|SLT|SGT|EQ)$/.test(name)) return 2;
    // Whatever else puts nothing on the stack. All others leave one word.
    return /^(POP|JUMP|JUMPDEST|MSTORE8|SSTORE|TSTORE|LOG[0-4]|.*COPY)$/.test(name) ? 0 : 1;
  },
  // A word, `true` for a part of the calldata, or the number of the question for a part of its answer.
  write: function(frame, start, size, what, source) {
    frame.writes.push([start, start + size, what, source]);
    if (frame.writes.length > 80) frame.writes.splice(0, 20);
  },
  loaded: function(writes, start) {
    for (var at = writes.length - 1; at >= 0; at--) {
      var what = writes[at][2], source = writes[at][3], more = start - writes[at][0];
      if (source === false) {
        if (more == 0) return what;
      } else if (more >= 0 && start < writes[at][1]) {
        if (source === true) return 'C(' + (more ? 'ADD(' + what + ',' + more.toString(16) + ')' : what) + ')';
        var place = (what + more).toString(16);
        while (place.length < 64) place = '0' + place;
        return 'L(' + source.toString(16) + place + ')';
      }
    }
    return null;
  },
  follow: function(log, name, pc) {
    var depth = log.getDepth(), frame = this.frames[depth];
    if (pc == 0) {
      if (!this.base) this.base = depth;
      var input = toHex(log.contract.getInput());
      if (depth == this.base) { this.call++; this.input = input; }
      // Code that a proxy borrows reads the same calldata, and a library has its own.
      frame = this.frames[depth] = input == this.input ? {stack: [], writes: [], visits: {}} : null;
    }
    if (!frame || this.formulas.length > 1000) return;
    var size = log.stack.length(), stack = frame.stack, made = frame.made;
    var kept = made === undefined ? size : size - 1;
    if (stack.length > kept) stack.length = kept;
    while (stack.length < kept) stack.push(null);
    if (made !== undefined) stack.push(made);
    frame.made = undefined;
    var kind = this.kinds[name];
    if (kind === undefined) kind = this.kinds[name] = this.kindOf(name);
    if (kind == 0) return;
    if (kind > 100) {
      var other = size - 1 - (kind - 100), top = stack[size - 1];
      stack[size - 1] = stack[other];
      stack[other] = top;
      return;
    }
    var word = function(at) { return log.stack.peek(at).toString(16); };
    var place = function(at) { return parseInt(word(at), 16); };
    if (kind == 40) {
      if (frame.asked) this.write(frame, place(0), place(2), place(1), frame.asked);
      return;
    }
    if (kind > 40) {
      // What a stand-in answers is known by the question, but nobody follows what other code returns.
      var at = kind - 40;
      frame.asked = at > 1 ? this.question : 0;
      frame.made = null;
      if (frame.asked) this.write(frame, place(at), place(at + 1), 0, frame.asked);
      return;
    }
    if (kind > 10) { frame.made = stack[size - (kind - 10)]; return; }
    var side = function(at) { return stack[size - 1 - at] || word(at); };
    var first = stack[size - 1], second = stack[size - 2];
    if (kind == 7 || kind == 8) {
      if (kind == 8) this.write(frame, place(0), place(2), side(1), true);
      else if (second || frame.writes.length) this.write(frame, place(0), 32, second, false);
      return;
    }
    if (kind == 9 ? second : /^(LT|GT|SLT|SGT|EQ|ISZERO)$/.test(name) && (first || kind == 2 && second)) {
      var visit = frame.visits[pc] = (frame.visits[pc] || 0) + 1, left = kind == 9 ? 1 : 0;
      if (visit <= 4) {
        var item = [this.call, pc, visit, name, side(left), kind == 2 ? side(1) : '0'];
        this.formulas.push(item.concat(word(left), kind == 2 ? word(1) : '0'));
      }
    }
    if (kind == 9) return;
    frame.made = null;
    if (kind == 2 && (first || second)) frame.made = name + '(' + side(0) + ',' + side(1) + ')';
    if (kind == 3 && first) frame.made = name + '(' + first + ')';
    if (kind == 4) frame.made = 'C(' + side(0) + ')';
    if (kind == 5) frame.made = 'S()';
    if (kind == 6) frame.made = this.loaded(frame.writes, place(0));
    if (kind == 10) frame.made = 'L(' + word(0) + ')';
    if (frame.made && frame.made.length > 500) frame.made = null;
  },"""
"""The part of a tracer that lists the `formulas` of what is compared, if calldata, storage, or an answer
of another contract has a part in it.

Each is `[call, pc, visit, opcode, left, right, value of left, value of right]`. A branch is listed as
`JUMPI` with its condition, which shows what has to be true at once. A value in memory can have been
overwritten in ways that nobody follows, so a formula is only right if it gives the value next to it.
`question` is the number of what the code asks right now, from one.
"""


def answered_at(question: int, place: int) -> int:
    """Return the number that a formula has for a word in the answer to a question, as if it was a slot."""
    return (question << 256) + place


def parse(text: str) -> Formula:
    """Read a formula. It is nested as deep as it is long, so nothing here calls itself."""
    found: list[list[Any]] = [[]]
    for name, number, _ in re.findall(r"([A-Z]+)\(|([0-9a-f]+)|(\))", text):
        if name:
            found.append([name])
        elif number:
            found[-1].append(int(number, 16))
        else:
            done = tuple(found.pop())
            found[-1].append(done)
    return found[0][0]


def _signed(word: int) -> int:
    return word - _WORD if word >> 255 else word


_RESULTS: dict[str, Callable[..., int]] = {
    "ADD": lambda a, b: a + b,
    "SUB": lambda a, b: a - b,
    "MUL": lambda a, b: a * b,
    "DIV": lambda a, b: a // b if b else 0,
    "MOD": lambda a, b: a % b if b else 0,
    "AND": lambda a, b: a & b,
    "OR": lambda a, b: a | b,
    "XOR": lambda a, b: a ^ b,
    "NOT": lambda a: ~a,
    "SHL": lambda by, a: a << by if by < 256 else 0,
    "SHR": lambda by, a: a >> by if by < 256 else 0,
    "LT": lambda a, b: a < b,
    "GT": lambda a, b: a > b,
    "SLT": lambda a, b: _signed(a) < _signed(b),
    "SGT": lambda a, b: _signed(a) > _signed(b),
    "EQ": lambda a, b: a == b,
    "ISZERO": lambda a: not a,
}


class State(NamedTuple):
    """The calldata of a call, and the words of storage that it finds, as `(slot, word)`.

    What stand-ins answer is among them, see `answered_at`.
    """

    data: bytes
    storage: tuple[tuple[int, int], ...] = ()


def value_of(formula: Formula, state: State) -> int:
    """Return what the code computes there."""
    if isinstance(formula, int):
        return formula
    name, *parts = formula
    if name == "S":
        return len(state.data)
    values = [value_of(part, state) for part in parts]
    if name == "C":
        return int.from_bytes(state.data[values[0] : values[0] + 32].ljust(32, b"\0"), "big")
    if name == "L":
        return dict(state.storage).get(values[0], 0)
    return int(_RESULTS[name](*values)) % _WORD


def _factors(wanted: int, factor: int) -> Iterator[int]:
    """Yield the smallest number whose product with the factor is `wanted` modulo 2**256."""
    low = factor & -factor
    if low and wanted % low == 0:
        rest = _WORD // low
        yield wanted // low * pow(factor // low, -1, rest) % rest


def _operands(name: str, values: Sequence[int], at: int, wanted: int) -> Iterator[int]:
    """Yield values for the operand `at` that make the result `wanted`, those close to its own first.

    Whatever is no word has no solution, except where the operation wraps around: compilers write
    `x - 36` as `x + (2**256 - 36)`.
    """
    value = values[at]
    other = values[1 - at] if len(values) > 1 else 0
    if name in ("LT", "GT", "SLT", "SGT"):
        # `a < b` as "the smaller side is below the larger one"
        less = -1 if (at == 0) == name.endswith("LT") else 1
        for new in (other + less, other + 2 * less) if wanted else (other, other - less):
            yield new % _WORD if name.startswith("S") else new
    elif name == "EQ":
        # Zero and one are valid for each type. An enum or a `bool` with any other value makes some compilers panic.
        yield other if wanted else int(not other)
    elif name == "ISZERO":
        yield int(not wanted)
    elif name == "NOT":
        yield ~wanted % _WORD
    elif name == "ADD":
        yield (wanted - other) % _WORD
    elif name == "SUB":
        yield (other - wanted if at else other + wanted) % _WORD
    elif name == "XOR":
        yield wanted ^ other
    elif name == "AND":
        yield value & ~other | wanted
        yield wanted
    elif name == "OR":
        yield wanted & ~other | value & other & wanted
        yield wanted
    elif name == "MUL":
        yield from (wanted // other,) if other and wanted % other == 0 else ()
        yield from _factors(wanted, other)
    elif name == "DIV" and at:
        yield from (other // wanted, other // (wanted + 1) + 1) if wanted else (other + 1, 0)
    elif name == "DIV":
        yield from (wanted * other + value % other, wanted * other) if other else ()
    elif name == "MOD" and at:
        yield from (other - wanted, other + 1) if other >= wanted else ()
    elif name == "MOD":
        yield from (value + (wanted - value) % other, wanted) if other else ()
    elif name == "SHL" and at and other < 256:
        yield wanted >> other | value >> 256 - other << 256 - other
    elif name == "SHR" and at and other < 256:
        yield wanted << other | value & (1 << other) - 1


def _growing(tried: dict[State, int]) -> Iterator[tuple[State, int]]:
    """Yield what has been changed less than `_MAX_TIMES`, also what is added in the meantime."""
    done = 0
    while done < len(tried):
        state, times = next(islice(tried.items(), done, None))
        done += 1
        if times < _MAX_TIMES:
            yield state, times


class _Solver:
    """Looks for calldata with the same kinds of arguments, and for storage if it `stores`."""

    def __init__(self, members: Sequence[Shape], *, stores: bool) -> None:
        self.members, self.stores, self.left = members, stores, _MAX_STEPS

    def find(self, formula: Formula, wanted: int, state: State) -> Iterator[State]:
        """Yield states that may give the formula this value. Words that it needs can have moved."""
        self.left -= 1
        if isinstance(formula, int) or self.left < 0 or not 0 <= wanted < _WORD:
            return
        if value_of(formula, state) == wanted:
            yield state
            return
        name, *parts = formula
        if name in "SC":
            with suppress(ValueError):
                made = Arguments(self.members, state.data)
                at = value_of(parts[0], state) if parts else None
                datas = made.resized(wanted) if at is None else made.with_word(at, wanted)
                yield from (state._replace(data=data) for data in datas)
        elif name == "L":
            storage, slot = dict(state.storage), value_of(parts[0], state)
            # Any slot can be written, but only a stand-in says something else.
            if self.stores and (slot < _WORD or slot in storage):
                yield state._replace(storage=tuple(sorted({**storage, slot: wanted}.items())))
        else:
            values = [value_of(part, state) for part in parts]
            for at, part in enumerate(parts):
                for value in _operands(name, values, at, wanted):
                    yield from self.find(part, value, state)


def _with_room(members: Sequence[Shape], state: State) -> Iterator[State]:
    """Yield the calldata with each text or list behind all others, and with all of them empty."""
    with suppress(ValueError):
        given = Arguments(members, state.data)
        size = len(state.data)
        moved = [given.moved({path: size - start}) for path, (start, _) in given.stands.items()]
        yield from (state._replace(data=data) for data in (*moved, given.emptied()) if data)


def solutions(
    formula: Formula,
    wanted: int,
    members: Sequence[Shape],
    state: State,
    *,
    stores: bool = False,
) -> Iterator[State]:
    """Yield valid states for which the formula has the `wanted` value, made from this one.

    They have other calldata, and also other words in storage if somebody `stores` them.
    A change can move what the formula reads: the call has to be longer once a text stands further
    behind. So what misses the value is changed again. If that does not help, a text goes behind all
    others, where nothing limits what follows it, or all of them become empty.
    """
    solver, tried = _Solver(members, stores=stores), {state: 0}
    left = _MAX_FOUND
    for more in ((), _with_room(members, state)):
        tried.update((made, 0) for made in more if made not in tried)
        for start, times in _growing(tried):
            for made in solver.find(formula, wanted, start):
                if made in tried:
                    continue
                is_good = value_of(formula, made) == wanted
                tried[made] = _MAX_TIMES if is_good else times + 1
                if is_good:
                    yield made
                    left -= 1
                if not left:
                    return
        if left < _MAX_FOUND:
            return


def _targets(item: Sequence[Any], state: State) -> Iterator[tuple[Formula, int]]:
    """Yield `(formula, value)` that turn a comparison or branch, then those at its limits."""
    name, left, right, *values = item[3:]
    sides = [parse(left), parse(right)]
    values = [int(value, 16) for value in values]
    if any(value_of(side, state) != value for side, value in zip(sides, values, strict=True)):
        return  # it was overwritten, or is not from this call
    if name in ("JUMPI", "ISZERO"):
        yield sides[0], int(not values[0])
        return
    whole = (name, *sides)
    yield whole, 1 - value_of(whole, state)
    if name != "EQ":
        for side, other in (sides, values[::-1]), (sides[::-1], values):
            yield from ((side[0], other[0] + by) for by in (0, 1, -1))


def _is_turned(
    items: Iterable[Sequence[Any]],
    states: Sequence[State],
    storages: Sequence[tuple[tuple[int, int], ...]],
) -> bool:
    """Return whether one of the `storages` turns this place."""
    for item in items:
        state = states[item[0]]
        for formula, wanted in islice(_targets(item, state), 1):
            if any(value_of(formula, state._replace(storage=s)) == wanted for s in storages):
                return True
    return False


def _found_at(
    items: Iterable[Sequence[Any]], members: Sequence[Shape], states: Sequence[State], stores: bool
) -> tuple[dict[State, None], dict[State, None]]:
    """Return states that turn one place, and those at the limits of what is compared there."""
    turns: dict[State, None] = {}
    limits: dict[State, None] = {}
    for item in items:
        state = states[item[0]]
        for number, (formula, wanted) in enumerate(_targets(item, state)):
            if number and not turns:
                break
            made = solutions(formula, wanted, members, state, stores=stores)
            (limits if number else turns).update((new, None) for new in made if new not in states)
        if turns:
            break
    return turns, limits


def solved(
    formulas: Iterable[Sequence[Any]],
    members: Sequence[Shape],
    states: Sequence[State],
    most: int,
    storages: Sequence[tuple[tuple[int, int], ...]] | None = None,
) -> tuple[dict[State, set[Spot]], set[Spot]]:
    """Return states that turn comparisons, the best first, with the places that they turn.

    At first comes one for each place. Those that only reach the limits of a comparison turn nothing, and
    are left out if nothing else does, like at most checks of a decoder: then its limits make no difference
    either, and there would be new ones in each round.

    Calls with other arguments run together, but each change of storage needs a run of its own. So a slot
    only changes where no argument helps, and none of the `storages` that are tried anyway. Without
    them, none changes. The places that they turn are returned as well.
    """
    turned_anyway: set[Spot] = set()
    found: dict[State, tuple[int, set[Spot]]] = {}
    at_spot: dict[Spot, list[Sequence[Any]]] = {}
    for item in formulas:
        if item[0] < len(states):
            at_spot.setdefault((item[1], item[2]), []).append(item)
    for spot, items in at_spot.items():
        tried = items[:_MAX_CALLS]
        turns, limits = _found_at(tried, members, states, stores=False)
        if not turns and storages is not None:
            if _is_turned(tried, states, storages):
                turned_anyway.add(spot)
                continue
            turns, limits = _found_at(tried, members, states, stores=True)
        ranked = [*enumerate(turns), *enumerate(limits, _MAX_FOUND)]
        for rank, new in ranked:
            best, places = found.get(new, (rank, set()))
            found[new] = min(rank, best), places | ({spot} if new in turns else set())
    best_first = sorted(found.items(), key=lambda item: item[1][0])
    return {new: places for new, (_, places) in best_first[:most]}, turned_anyway
