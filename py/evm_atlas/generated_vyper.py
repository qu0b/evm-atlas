"""Random Vyper programs with exact ground truth, for `generated.generate_catalog`.

Vyper has no warning for a loose mutability, so the generator itself keeps every declaration tight: a
`pure` function gets no expression that reads state, a `view` function returns something it reads
from storage, and every other function stores, logs, calls, or creates.
"""

from __future__ import annotations

import json
import random
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .split import keccak_hex
from .vyper_layouts import FIRST_PRINTED, Unsupported, vyper_layout

Version = tuple[int, int, int]

OLDEST_VYPER: Version = (0, 2, 4)
_FIRST_IMMUTABLE: Version = (0, 3, 1)
_FIRST_DYNARRAY: Version = (0, 3, 2)
_FIRST_UNSAFE: Version = (0, 3, 3)
# From then on, internal functions can read `msg.data`, too.
_FIRST_DATA_EVERYWHERE: Version = (0, 3, 3)
_FIRST_XOR_SIGN: Version = (0, 3, 8)
_FIRST_OPTIMIZE_MODE: Version = (0, 3, 10)
_FIRST_VENOM: Version = (0, 4, 1)
# Until then, functions had to be declared before use, internal ones could not read `msg.sender`, and
# `pure` ones could not call others.
_FIRST_FREE_CALLS: Version = (0, 3, 4)
_NEWEST: Version = (9, 9, 9)
# A program that takes longer is replaced by another one, so that a seed gives other contracts. A busy
# machine needs minutes for what takes seconds.
_TIMEOUT_SECONDS = 600
# Forks with the first and last Vyper that can target them. For Cancun, 0.3.8 and 0.3.9 emit the
# draft opcodes 0xb3 and 0xb4 for transient storage, which no chain executes.
_EVM_VERSIONS: dict[str, tuple[Version, Version]] = {
    "istanbul": ((0, 2, 0), (0, 3, 10)),
    "berlin": ((0, 2, 12), (0, 3, 10)),
    "paris": ((0, 3, 7), _NEWEST),
    "shanghai": ((0, 3, 8), _NEWEST),
    "cancun": ((0, 3, 10), _NEWEST),
    "prague": ((0, 4, 3), _NEWEST),
}
_TEXT = "String[20]"  # of every parameter and literal; storage strings are at least as long
_RECORD = {"count": "uint256", "owner": "address", "open": "bool"}
_KEY_TYPES = ("address", "address", "uint256", "bytes32", "bool", "int128", _TEXT)
_CALLER = "by_whom"  # old releases refuse names of opcodes, such as `caller`
_END = "END_OF_ARGUMENTS"  # where it is shows once a function has all of them
_DECORATORS = {"write": "", "payable": "@payable\n", "view": "@view\n", "pure": "@pure\n"}


def random_settings(rng: random.Random, version: Version) -> dict[str, Any]:
    """Draw settings that `version` accepts, named as in Vyper's standard JSON input."""
    settings: dict[str, Any] = {}
    if rng.random() < 0.6:
        forks = [f for f, (first, last) in _EVM_VERSIONS.items() if first <= version <= last]
        settings["evmVersion"] = rng.choice(forks)
    if version >= _FIRST_OPTIMIZE_MODE:
        settings["optimize"] = rng.choice(("gas", "codesize", "none"))
    elif version >= _FIRST_IMMUTABLE and rng.random() < 0.25:
        settings["optimize"] = False
    if version >= _FIRST_VENOM and rng.random() < 0.4:
        settings["experimentalCodegen"] = True
    return settings


def _arguments(settings: dict[str, Any]) -> list[str]:
    arguments = []
    if "evmVersion" in settings:
        arguments += ["--evm-version", settings["evmVersion"]]
    if settings.get("optimize") is False:
        arguments.append("--no-optimize")
    elif "optimize" in settings:
        arguments += ["--optimize", settings["optimize"]]
    if settings.get("experimentalCodegen"):
        arguments.append("--experimental-codegen")
    return arguments


def checksummed(address: str) -> str:
    """Apply EIP-55, which Vyper requires of address literals."""
    digest = keccak_hex(address[2:].encode())[2:]
    pairs = zip(address[2:], digest, strict=False)
    return "0x" + "".join(c.upper() if int(d, 16) > 7 else c for c, d in pairs)


@dataclass(frozen=True)
class Variable:
    name: str
    keys: tuple[str, ...]  # of nested mappings, from the outside in
    length: int  # of the array, or 0
    dynamic: bool
    value: str  # a type, or "Record"

    @property
    def type(self) -> str:
        text = self.value
        if self.length:
            text = f"DynArray[{text}, {self.length}]" if self.dynamic else f"{text}[{self.length}]"
        for key in reversed(self.keys):
            text = f"HashMap[{key}, {text}]"
        return text


class Generator:
    """Builds one random contract. Expressions only use names in `scope`, a list of (type, name)."""

    def __init__(self, rng: random.Random, version: Version) -> None:
        self.rng, self.version = rng, version
        self.value_types = ["uint256", "uint256", "address", "address", "bool", "bytes32", "int128"]
        if version >= (0, 3, 10):
            self.value_types += ["uint8", "uint64", "uint128", "int256", "bytes4"]
        self.scope: list[tuple[str, str]] = []
        # Parameters with one use each, so that the check using them can go either way.
        self.free: list[str] = []
        self.takes_parameters = True
        self.level = "write"
        self.is_split = False
        self.functions: list[str] = []
        self.variables = [self._variable(f"var{n}") for n in range(rng.randint(3, 12))]
        self.plain = [v for v in self.variables if not v.keys and not v.length]
        self.events = [
            (f"Event{n}_{rng.getrandbits(32):x}", self._types()) for n in range(rng.randint(1, 5))
        ]
        self.immutables = [
            (rng.choice(("address", "uint256")), f"IMMUTABLE{n}")
            for n in range(rng.randint(0, 3) * (version >= _FIRST_IMMUTABLE))
        ]
        self.constants = [("bytes32", f"CONSTANT{n}") for n in range(rng.randint(0, 2))]
        self.helpers = [f"_helper{n}" for n in range(rng.randint(0, 2))]
        self.results: list[str] = []  # declarations of variables that `keep` adds
        lists = {f"{rng.choice(self.value_types)}[{rng.randint(2, 5)}]" for _ in range(3)}
        self.groups = ["Record", *sorted(lists)]
        self.locals = 0

    def _types(self) -> list[str]:
        return [self.rng.choice((*self.value_types, _TEXT)) for _ in range(self.rng.randint(0, 4))]

    def _variable(self, name: str) -> Variable:
        rng = self.rng
        keys = tuple(rng.choice(_KEY_TYPES) for _ in range(rng.choice((0, 0, 0, 1, 1, 2))))
        text = f"String[{rng.choice((20, 40, 100))}]"
        length = rng.choice((0, 0, 0, rng.randint(2, 5), rng.randint(2, 5), 10**9))
        # An array of strings needs a recent Vyper, so strings stand alone.
        value = rng.choice((*self.value_types, "Record", *([] if length else [text])))
        dynamic = length > 0 and self.version >= _FIRST_DYNARRAY and rng.random() < 0.5
        return Variable(name, keys, min(length, 50) if dynamic else length, dynamic, value)

    # Expressions

    def literal(self, kind: str) -> str:
        rng = self.rng
        if kind == "bool":
            return rng.choice(("True", "False"))
        if kind == _TEXT:
            return f'"text {rng.getrandbits(32)}"'
        if kind == "address":
            return checksummed(f"0x{rng.getrandbits(152):040x}")
        if kind.startswith("bytes"):
            size = int(kind[5:])
            return f"0x{rng.getrandbits(rng.choice((8, 8 * size))):0{2 * size}x}"
        bits = int(kind.split("int")[1]) - 1
        return str(rng.getrandbits(rng.choice((4, bits))))

    def convert(self, expression: str, source: str, target: str) -> str | None:
        """Convert between value types, or return None if not every Vyper can."""
        if source == target:
            return expression
        if source != "uint256":
            if source == "address":
                expression = f"convert({expression}, bytes32)"
            elif source not in ("bool", "bytes32", "uint8", "uint64", "uint128"):
                return None
            expression = f"convert({expression}, uint256)"
        if target in ("address", "bytes4", _TEXT):
            return None
        if target == "bool":
            return f"({expression} > 7)"
        if "int" in target and target != "uint256":
            return f"convert({expression} % 100, {target})"
        return expression if target == "uint256" else f"convert({expression}, {target})"

    def _pick(self, choices: list[tuple[str, str]], wanted: str) -> str | None:
        converted = [self.convert(name, kind, wanted) for kind, name in choices]
        usable = [text for text in converted if text is not None]
        return self.rng.choice(usable) if usable else None

    def place(self, variable: Variable, *, whole_array: bool = False) -> str:
        """Name one random element of `variable`, or one whole array."""
        text = f"self.{variable.name}"
        for key in variable.keys:
            text += f"[{self.unknown(key)}]"
        if variable.length and not whole_array:
            text += f"[{self.unknown('uint256')} % {variable.length}]"
        return text

    def _loaded(self, variable: Variable) -> tuple[str, str]:
        text, kind = self.place(variable), variable.value
        if kind == "Record":
            member = self.rng.choice(tuple(_RECORD))
            return _RECORD[member], f"{text}.{member}"
        return ("uint256", f"len({text})") if kind.startswith("String") else (kind, text)

    def read(self, variable: Variable) -> tuple[str, str]:
        """Return the type and text of an expression that reads `variable`, with all its members."""
        is_composite = variable.length or variable.value == "Record" or "String" in variable.value
        if is_composite and variable.length <= 50 and self.rng.random() < 0.5:
            element = Variable("", (), variable.length, variable.dynamic, variable.value)
            return element.type, self.place(variable, whole_array=True)
        if variable.value == "Record":
            place = self.place(variable)
            members = [
                self.convert(f"{place}.{name}", kind, "uint256") for name, kind in _RECORD.items()
            ]
            return "uint256", f"max(max({members[0]}, {members[1]}), {members[2]})"
        kind, text = self._loaded(variable)
        number = self.convert(text, kind, "uint256")
        return (kind, text) if number is None else ("uint256", number)

    def unknown(self, wanted: str) -> str:
        """Return a mapping key or index that Vyper cannot fold together with the slot."""
        arguments = [(k, n) for k, n in self.scope if n.startswith("argument")]
        if arguments and self.rng.random() < 0.7:
            text = self._pick(arguments, wanted)
            if text is not None:
                return text
        return self.literal(wanted) if wanted == _TEXT else self.environment(wanted)

    def environment(self, wanted: str) -> str:
        """Read something a `pure` function may not."""
        choices = [("uint256", "block.timestamp"), *self.immutables]
        if not self.is_split or self.version >= _FIRST_FREE_CALLS:
            choices.append(("address", "msg.sender"))
        if self.level == "payable" and not self.is_split:
            choices += [("uint256", "msg.value")] * 2
        if self.plain and self.rng.random() < 0.5:
            text = self._pick([self._loaded(self.rng.choice(self.plain))], wanted)
            if text is not None:
                return text
        text = self._pick(choices, wanted)
        return self.literal(wanted) if text is None else text

    def unchecked(self, wanted: str) -> str | None:
        """Return a value of type `wanted` that nothing compares after it was computed.

        Vyper checks `x` before it computes `-x`, a conversion checks a word and hands on the same
        word, and `unsafe_add` wraps. Whoever takes the type of a value from its check must not take
        these for `uint256`.

        They come from numbers that the code cannot know. Another one may never pass the check, and
        then the function does nothing that its declaration says.
        """
        if wanted != "address" and "int" not in wanted:
            return None
        rng, stored = self.rng, []
        if self.level != "pure":
            stored = [self._loaded(variable) for variable in self.plain]
        numbers = [text for kind, text in stored if kind == "uint256"]
        numbers += ["block.timestamp"] * (self.level != "pure")
        is_free = self.takes_parameters and (not numbers or rng.random() < 0.5)
        number = self._free() if is_free else rng.choice(numbers)
        if wanted == "uint256":
            return f"({number} % 2**{rng.choice((8, 64, 128, 160))})"
        if wanted == "address":
            return f"convert(keccak256(convert({number}, bytes32)), address)"
        narrowed = f"convert({number}, {wanted})"
        same = [text for kind, text in stored if kind == wanted] + [narrowed]
        left, right = rng.choice(same), rng.choice(same)
        choices = [narrowed]
        if wanted.startswith("int"):
            choices += [f"-{left}", f"-({left} + {right})"]
        if self.version >= _FIRST_UNSAFE:
            choices.append(f"unsafe_{rng.choice(('add', 'sub', 'mul'))}({left}, {right})")
        return rng.choice(choices)

    def _free(self) -> str:
        """Add a parameter with one use, so that whatever depends on it can go either way."""
        self.free.append(f"free{len(self.free)}")
        return self.free[-1]

    def expression(self, wanted: str, depth: int = 0) -> str:
        rng = self.rng
        if rng.random() < 0.2:
            text = self.unchecked(wanted)
            if text is not None:
                return text
        roll = rng.random()
        if roll < 0.5:
            known = self._pick(self.scope, wanted)
            if known is not None:
                return known
        if wanted == _TEXT:
            return self.literal(wanted)
        if roll < 0.65 and depth < 2 and self.level != "pure":
            return self.environment(wanted)
        if roll < 0.9 and depth < 2 and wanted not in ("address", "bytes4"):
            left, right = (self.expression("uint256", depth + 1) for _ in range(2))
            if self._may_call_helpers() and rng.random() < 0.3:
                text = f"self.{rng.choice(self.helpers)}({left}, {right})"
            else:  # none of these overflows
                text = rng.choice(("({} % 1000 + {} % 77)", "max({}, {})", "min({}, {})"))
                text = text.format(left, right)
            return self.convert(text, "uint256", wanted) or self.literal(wanted)
        if self.constants and roll > 0.95:
            return self._pick(self.constants, wanted) or self.literal(wanted)
        return self.literal(wanted)

    def _may_call_helpers(self) -> bool:
        allowed = self.level != "pure" or self.version >= _FIRST_FREE_CALLS
        return bool(self.helpers) and allowed

    def condition(self) -> str:
        """Return a condition that can be true and can be false, whatever happened before."""
        name = self._free()
        if self.rng.random() < 0.5:
            return f"{name} {self.rng.choice(('==', '!='))} {self.expression('uint256', 1)}"
        return f"{name} {self.rng.choice(('<', '>'))} {self.rng.getrandbits(64) + 1}"

    def answer(self) -> str:
        """An address that another contract returns."""
        call = "staticcall " if self.version >= (0, 4, 0) else ""
        return f"{call}Callee({self.expression('address', 1)}).owner()"

    def pair(self) -> tuple[str, str]:
        """Return the type and text of a number for two addresses, whatever their order."""
        left, right = (self.convert(self.answer(), "address", "uint256") for _ in range(2))
        if self.version >= _FIRST_XOR_SIGN:
            return "uint256", f"({left} ^ {right})"
        return "uint256", f"bitwise_xor({left}, {right})"

    # Statements, as lists of lines

    def check(self) -> list[str]:
        reason = self.literal(_TEXT)
        if self.rng.random() < 0.5:
            return [f"assert {self.condition()}, {reason}"]
        return [f"if {self.condition()}:", f"    raise {reason}"]

    def record(self) -> str:
        members = [(name, self.expression(kind, 1)) for name, kind in _RECORD.items()]
        if self.version >= (0, 4, 0):
            return f"Record({', '.join(f'{name}={value}' for name, value in members)})"
        return f"Record({{{', '.join(f'{name}: {value}' for name, value in members)}}})"

    def write(self, variable: Variable) -> list[str]:
        kind = _TEXT if variable.value.startswith("String") else variable.value
        value = self.record() if kind == "Record" else self.expression(kind, 1)
        if variable.dynamic and self.rng.random() < 0.5:
            return [f"{self.place(variable, whole_array=True)}.append({value})"]
        place = self.place(variable)
        return [f"{place} = {value if value != place else self.literal(kind)}"]

    def keep(self, kind: str, key: str = "") -> str:
        """Declare a variable for one function only, so that nothing else shows its type. Return its name.

        Its getter tells a wrong `uint256` from a type that is not known, which a declaration does not.
        """
        name = f"result{len(self.results)}"
        kind = f"HashMap[{key}, {kind}]" if key else kind
        self.results.append(f"{name}: public({kind})")
        return f"self.{name}"

    def count(self, kind: str) -> list[str]:
        """Store the counter of a loop. Vyper knows how far it goes, so nothing checks it."""
        declared = f": {kind}" if self.version >= (0, 4, 0) else ""
        head = f"for n{declared} in range({self.rng.randint(2, 9)}):"
        return [head, f"    {self.keep(kind)} = n"]

    def store_twice(self, kind: str) -> list[str]:
        """Store one word as it is and converted to `kind`. Its check is about the converted one."""
        source = "bytes32" if kind == "address" else "uint256"
        word = self.convert(self._free(), "uint256", source)
        if source == "uint256" and self.rng.random() < 0.3:
            word = "block.timestamp"
        lines = [f"word: {source} = {word}"] * (self.rng.random() < 0.5)
        word = "word" if lines else word
        # The sum is what is stored then, and the converted word is only on the way.
        more = " + 1" * ("int" in kind and self.rng.random() < 0.5)
        stores = [
            f"{self.keep(source)} = {word}",
            f"{self.keep(kind)} = convert({word}, {kind}){more}",
        ]
        self.rng.shuffle(stores)
        return lines + stores

    def store_pair(self) -> list[str]:
        """Use a number for two addresses as a value or as a key."""
        kind, text = self.pair()
        if self.rng.random() < 0.5:
            return [f"{self.keep(kind)} = {text}"]
        return [f"{self.keep('address', kind)}[{text}] = {self.environment('address')}"]

    def store_by_caller(self) -> list[str]:
        """Use an argument that has a default as a key."""
        value = self.expression("uint256", 1)
        return [f"{self.keep('uint256', 'address')}[{_CALLER}] = {value}"]

    def store_from_calldata(self, place: str) -> list[str]:
        """Store a word that callers append to the arguments, which no declaration mentions."""
        return [f"{self.keep('bytes32')} = convert(slice(msg.data, {place}, 32), bytes32)"]

    def log(self, event: tuple[str, list[str]]) -> list[str]:
        values = [self.expression(kind, 1) for kind in event[1]]
        if self.version >= (0, 4, 1):
            values = [f"field{n}={value}" for n, value in enumerate(values)]
        return [f"log {event[0]}({', '.join(values)})"]

    def interact(self) -> list[str]:
        """Affect another account, which also puts a selector in memory without reverting."""
        roll, target = self.rng.random(), self.expression("address", 1)
        if roll < 0.2:
            return [f"send({target}, {self.expression('uint256', 1)})"]
        if roll < 0.4:
            create = "minimal_proxy" if self.version >= (0, 3, 4) else "forwarder"
            self.scope.append(("address", f"local{len(self.scope)}"))
            return [f"{self.scope[-1][1]}: address = create_{create}_to({target})"]
        call = "extcall " if self.version >= (0, 4, 0) else ""
        return [f"{call}Callee({target}).notify({self.expression('uint256', 1)})"]

    def local(self) -> list[str]:
        kind = self.rng.choice(self.value_types)
        value = self.expression(kind)
        self.scope.append((kind, f"local{len(self.scope)}"))
        return [f"{self.scope[-1][1]}: {kind} = {value}"]

    def extra(self) -> tuple[str, str]:
        """Return the type and text of one more value that a function returns."""
        roll = self.rng.random()
        if roll < 0.1:
            return "Record", self.record()
        kind = self.rng.choice((*self.value_types, _TEXT))
        if roll > 0.7:
            return self.computed(kind)
        if roll < 0.3 and kind != _TEXT:
            values = [self.expression(kind, 1) for _ in range(self.rng.randint(2, 4))]
            return f"{kind}[{len(values)}]", f"[{', '.join(values)}]"
        return kind, self.expression(kind, 1)

    def computed(self, kind: str) -> tuple[str, str]:
        """Return the type and text of a value whose type a check may not show."""
        return kind, self.unchecked(kind) or self.expression(kind, 1)

    def _group(self, kind: str, *, may_call: bool = True) -> str:
        """Return a struct or an array of type `kind`, which is one of `self.groups`."""
        roll = self.rng.random()
        if roll < 0.35 and may_call:
            arguments = f"{self.expression('address', 1)}, {self.expression('uint256', 1)}"
            return f"self._fill{self.groups.index(kind)}({arguments})"
        if roll < 0.5:
            return f"empty({kind})"
        if kind == "Record":
            return self.record()
        value, length = kind[:-1].split("[")
        return f"[{', '.join(self.expression(value, 1) for _ in range(int(length)))}]"

    def _overwrite(self, kind: str, name: str) -> list[str]:
        """Write one member of a struct, or one element or all of an array."""
        if kind == "Record":
            member = self.rng.choice(tuple(_RECORD))
            return [f"{name}.{member} = {self.expression(_RECORD[member], 1)}"]
        value, length = kind[:-1].split("[")
        text = self.expression(value, 1)
        if self.rng.random() < 0.5:
            return [f"{name}[{self._free()} % {length}] = {text}"]
        declared = ": uint256" if self.version >= (0, 4, 0) else ""
        return [f"for place{declared} in range({length}):", f"    {name}[place] = {text}"]

    def carry(self, known: list[tuple[str, str]], *, is_nested: bool = False) -> list[str]:
        """Fill and overwrite structs and arrays in memory, and add their types and names to `known`.

        The last write to a word says what it is, and some writes do not show where they go: a loop,
        an unknown index, and `empty(..)`, which copies from behind the calldata. A block reuses the
        memory of the one before it. Up to 0.2.16, a function uses the memory of its caller, who saves
        its variables on the stack and writes them back in a loop. Who misses one of these writes
        takes an old word for the new one.
        """
        rng, lines = self.rng, []
        for _ in range(rng.randint(2, 5)):
            roll = rng.random()
            if roll < 0.5 or not known:
                kind = rng.choice(self.groups)
                same = [name for other, name in known if other == kind]
                value = rng.choice(same) if same and roll < 0.2 else self._group(kind)
                known.append((kind, f"group{self.locals}"))
                self.locals += 1
                lines.append(f"{known[-1][1]}: {kind} = {value}")
            elif roll < 0.65:
                kind, name = rng.choice(known)
                lines.append(f"{name} = {self._group(kind)}")
            elif roll < 0.8 and not is_nested:
                lines.append(f"if {self.condition()}:")
                lines += ["    " + line for line in self.carry(list(known), is_nested=True)]
            else:
                lines += self._overwrite(*rng.choice(known))
        return lines

    def _fillers(self) -> list[str]:
        """Internal functions, each of which returns one kind of struct or array."""
        self.level, self.is_split, self.takes_parameters = "view", True, False
        self.scope = [("address", "a"), ("uint256", "b")]
        texts = []
        for n, kind in enumerate(self.groups):
            value = self._group(kind, may_call=False)
            other = self._group(kind, may_call=False)
            texts.append(
                f"@internal\n@view\ndef _fill{n}(a: address, b: uint256) -> {kind}:\n"
                f"    made: {kind} = {value}\n    if b > 9:\n        made = {other}\n    return made"
            )
        self.takes_parameters = True
        return texts

    def _loop(self, body: list[str]) -> list[str]:
        kind = ": uint256" if self.version >= (0, 4, 0) else ""
        return [f"for i{kind} in range({self.rng.randint(2, 9)}):", *("    " + b for b in body)]

    def function(
        self,
        level: str,
        statement: Callable[[], list[str]] | None,
        result: Callable[[], tuple[str, str]] | None = None,
        *,
        by_caller: bool = False,
        carries: bool = False,
    ) -> None:
        """Add an external function that runs `statement`, or returns the typed `result`.

        With `by_caller`, its last argument is an address, and whoever leaves it out is meant. With
        `carries`, it also returns a struct or an array from a variable, see `carry`.
        """
        rng = self.rng
        may_split = level != "pure" or self.version >= _FIRST_FREE_CALLS
        self.level, self.is_split = level, may_split and rng.random() < 0.25
        self.scope = [(kind, f"argument{n}") for n, kind in enumerate(self._types())]
        self.scope += [("address", _CALLER)] * by_caller
        self.free = []
        parameters = list(self.scope)
        lines = [line for _ in range(rng.choice((0, 0, 1, 2, 8))) for line in self.local()]
        for _ in range(rng.choice((0, 0, 1, 2))):
            lines += self.check()
        returns = ""
        if result:
            values = [result()] + [self.extra() for _ in range(rng.choice((0, 0, 0, 1, 2)))]
            if carries:
                known: list[tuple[str, str]] = []
                lines += self.carry(known)
                values.append(rng.choice(known))
            rng.shuffle(values)
            kinds = ", ".join(kind for kind, _ in values)
            returns = f" -> ({kinds})" if len(values) > 1 else f" -> {kinds}"
            lines.append(f"return {', '.join(text for _, text in values)}")
        elif statement:
            body = statement()
            lines += self._loop(body) if rng.random() < 0.2 else body
        # A default would decide the check that uses a free parameter, so those come first.
        optional = rng.randint(0, len(parameters)) if rng.random() < 0.4 else 0
        optional = max(optional, int(by_caller))
        parameters = [("uint256", name) for name in self.free] + parameters
        lines = [line.replace(_END, str(4 + 32 * len(parameters))) for line in lines]
        name = f"function{len(self.functions)}_{rng.getrandbits(32):x}"
        declared = [f"{name}: {kind}" for kind, name in parameters]
        # Vyper gives a function one selector for each number of optional arguments.
        external = [
            text
            + (
                f" = {'msg.sender' if name == _CALLER else self.literal(kind)}"
                if len(declared) - n <= optional
                else ""
            )
            for n, (text, (kind, name)) in enumerate(zip(declared, parameters, strict=True))
        ]
        decorators = "@external\n" + _DECORATORS[level]
        if level in ("write", "payable") and rng.random() < 0.2:
            key = "" if self.version >= (0, 4, 0) else f'("{rng.choice(("lock", "other"))}")'
            decorators += f"@nonreentrant{key}\n"
        if self.is_split:
            inner = _DECORATORS[level].replace("@payable\n", "")
            self.functions.append(
                f"@internal\n{inner}def _{name}({', '.join(declared)}){returns}:\n"
                + "\n".join("    " + line for line in lines)
            )
            call = f"self._{name}({', '.join(name for _, name in parameters)})"
            lines = [f"return {call}" if result else call]
        self.functions.append(
            f"{decorators}def {name}({', '.join(external)}){returns}:\n"
            + "\n".join("    " + line for line in lines)
        )

    # Contract

    def source(self) -> str:
        """Return Vyper source in which every declared item is used by some function."""
        rng, modern = self.rng, self.version >= (0, 4, 0)
        declarations = [
            "interface Callee:\n    def notify(x: uint256): nonpayable\n    def owner() -> address: view"
        ]
        for name, types in self.events:
            candidates = [n for n, kind in enumerate(types) if kind != _TEXT]
            indexed = set(rng.sample(candidates, min(len(candidates), rng.randint(0, 3))))
            fields = [
                f"    field{n}: " + (f"indexed({kind})" if n in indexed else kind)
                for n, kind in enumerate(types)
            ]
            declarations.append("\n".join([f"event {name}:", *(fields or ["    pass"])]))
            self.function("write", lambda e=(name, types): self.log(e))
        fields = [f"    {name}: {kind}" for name, kind in _RECORD.items()]
        declarations.append("\n".join(["struct Record:", *fields]))
        for kind, name in self.constants:
            declarations.append(f"{name}: constant({kind}) = {self.literal(kind)}")
        for kind, name in self.immutables:
            declarations.append(f"{name}: immutable({kind})")
        for variable in self.variables:
            public = rng.random() < 0.3
            kind = f"public({variable.type})" if public else variable.type
            declarations.append(f"{variable.name}: {kind}")
            if rng.random() < 0.7:
                level = "payable" if rng.random() < 0.2 else "write"
                self.function(level, lambda v=variable: self.write(v))
            elif not public:
                self.function("view", None, lambda v=variable: self.read(v))
        for _ in range(rng.randint(0, 2)):
            self.function("write", self.interact)
        for _ in range(rng.randint(0, 2)):
            self.function("pure", None, self.extra)
        for kind in [k for k in dict.fromkeys(self.value_types) if "int" in k or k == "address"]:
            for _ in range(2):  # few contracts have to show each way to compute a number
                self.function("pure", None, lambda k=kind: self.computed(k))
        # Each contract has all of these, with every type that can be narrow.
        numbers = [k for k in dict.fromkeys(self.value_types) if "int" in k and "256" not in k]
        for kind in numbers:
            self.function("write", lambda k=kind: self.count(k))
        for kind in ("address", *numbers):
            self.function("write", lambda k=kind: self.store_twice(k))
        self.function("write", self.store_pair)
        self.function("write", self.store_by_caller, by_caller=True)
        for place in (_END, "len(msg.data) - 32") * (self.version >= _FIRST_DATA_EVERYWHERE):
            self.function("write", lambda p=place: self.store_from_calldata(p))
        for _ in range(3):
            read = rng.choice(self.variables)
            self.function("view", None, lambda v=read: self.read(v), carries=True)
        declarations += self.results
        helpers = [
            f"@internal\n@pure\ndef {name}(a: uint256, b: uint256) -> uint256:\n"
            f"    c: uint256 = max(a, b)\n    return c % {rng.randint(2, 999)} + b % 1000"
            for name in self.helpers
        ]
        rng.shuffle(self.functions)
        if self.version < _FIRST_FREE_CALLS:
            self.functions.sort(key=lambda text: not text.startswith("@internal"))
        self.functions = helpers + self._fillers() + self.functions
        if self.immutables:
            values = [f"    {name} = {self.literal(kind)}" for kind, name in self.immutables]
            decorator = "@deploy" if modern else "@external"
            self.functions.append("\n".join([decorator, "def __init__():", *values]))
        if rng.random() < 0.4:
            self.level, self.is_split, self.scope = rng.choice(("write", "payable")), False, []
            self.takes_parameters = False
            body = self.log(rng.choice(self.events)) if rng.random() < 0.5 else ["pass"]
            self.functions.append(
                f"@external\n{_DECORATORS[self.level]}def __default__():\n    {body[0]}"
            )
        return "\n\n".join([*declarations, *self.functions]) + "\n"


def _deploy(runtime: str, immutables: list[tuple[str, str]]) -> bytes:
    """Return runtime code as a constructor would leave it: immutables follow the code.

    Their values are arbitrary, since the runtime code does not contain the ones from the source.
    """
    code = bytes.fromhex(runtime.removeprefix("0x"))
    for _, name in immutables:
        code += bytes.fromhex(keccak_hex(name.encode())[2:42]).rjust(32, b"\0")
    return code


def generate_vyper(
    path: str, version: Version, rng: random.Random
) -> tuple[dict[str, Any], str, bytes, list[dict[str, Any]], Any] | str:
    """Generate and compile one contract; return why Vyper rejected it otherwise.

    The result is the settings, source, deployed code, ABI, and storage layout.
    """
    settings = random_settings(rng, version)
    generator = Generator(rng, version)
    source = generator.source()
    outputs = "abi,bytecode_runtime" + ",layout" * (version >= FIRST_PRINTED)
    with tempfile.TemporaryDirectory(prefix="evm-atlas-vyper-") as directory:
        file = Path(directory) / "generated.vy"
        file.write_text(source)
        try:
            result = subprocess.run(
                [path, "-f", outputs, *_arguments(settings), str(file)],
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return "vyper timed out"
    if result.returncode:
        reasons = [line for line in result.stderr.splitlines() if "vyper.exceptions." in line]
        return reasons[-1].split("vyper.exceptions.")[1] if reasons else "vyper crashed"
    lines = [line for line in result.stdout.splitlines() if line.startswith(("[", "{", "0x"))]
    abi, runtime = json.loads(lines[0]), lines[1]
    printed = json.loads(lines[2]) if version >= FIRST_PRINTED else None
    try:
        layout = vyper_layout({"": source}, "", version, printed, settings.get("evmVersion", ""))
    except Unsupported:  # nobody knows the rules of some releases
        layout = None
    return settings, source, _deploy(runtime, generator.immutables), abi, layout
