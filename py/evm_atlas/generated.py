"""Catalogs of randomly generated Solidity and Vyper, compiled with randomly chosen settings.

Real contracts cluster on a few compiler settings, so a sample of them says little about the rest.
Generated ones cover the settings evenly, never run out, and carry no license. Ground truth is
the compiler's own ABI and storage layout. It is tighter than for real contracts: every declared
variable, event, and error is used, and no function could declare a stricter mutability, which solc
confirms. `generated_vyper` has the Vyper programs, this module the Solidity ones and the catalog.
For Solidity the layout also covers structs that assembly places (ERC-7201 and diamond storage),
and says which variables some function writes.
Some contracts use inline assembly the way gas-saving libraries do: errors, events, and mapping slots
are built in scratch memory, and calls leave their selector there. With rare settings, some keep two error
selectors in one constant, some have functions with so many variables that solc keeps a part of them in
memory, some use `abi.encode(a, b)` as a mapping key, which is hashed like any other whole words, and some
read slots that no variable has, at the hash of an encoded string. Some of these have no mapping.
Functions take and return values of many types, including enums, structs, and arrays, and variables
have many types too. Unlike the rest, types are not always recoverable: the optimizer drops a cleanup
that a narrower value makes redundant, and `delete` does not show what an array contains.

The ground truth is only exact while every statement can be reached and has an effect, because the
optimizer deletes the others and the truth still lists what they use. Mind this when adding some.
"""

from __future__ import annotations

import json
import random
import re
import subprocess
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from .code_truth import count_instructions
from .generated_flags import OLDEST_FLAGS, FlagGenerator
from .generated_sizes import OLDEST_SIZED, SizeGenerator
from .generated_vyper import OLDEST_VYPER, generate_vyper
from .sourcify import find_rust_cli, ingest_verified_contracts
from .split import keccak_hex, mark_split

Version = tuple[int, int, int]

OLDEST_SOLC: Version = (0, 4, 22)
# Only against a compiler that hangs. A busy machine needs minutes for what takes seconds, and whoever takes
# that for a crash gets other contracts from the same seed, or loses the truth about a real one.
_SOLC_TIMEOUT_SECONDS = 600
MAX_CODE_SIZE = 24_576
CRASHED = "solc crashed or timed out"
_MEMORY_SAFE = '("memory-safe") '
_MAX_REJECTED = 200  # in a row. With rare settings, about half of the programs are rejected.
_LOOSE_MUTABILITY = "can be restricted to"
_SOURCE, _CONTRACT = "generated.sol", "Generated"
# Declares the namespaced structs as plain variables, so that solc prints their layout.
_PROBE = "NamespaceLayout"
# Forks that changed code generation, with the first solc that can target them.
_EVM_VERSIONS: dict[str, Version] = {
    "byzantium": (0, 4, 22),
    "constantinople": (0, 4, 22),
    "istanbul": (0, 5, 13),
    "london": (0, 8, 7),
    "paris": (0, 8, 18),
    "shanghai": (0, 8, 20),
    "cancun": (0, 8, 25),
}
# Until then, only external functions could have parameters in calldata.
_FIRST_CALLDATA_EVERYWHERE: Version = (0, 6, 9)
# Steps of the Yul optimizer, by the first solc that has them.
_YUL_STEPS: dict[Version, str] = {
    (0, 6, 7): "acdefghijlmnorstuvxCDILMOTUV",
    (0, 7, 2): "p",
    (0, 8, 4): "F",
    (0, 8, 12): "E",
    (0, 8, 13): "S",
}
_VALUE_TYPES = (
    *("uint256", "uint256", "address", "address", "bool", "bytes32"),
    *("uint128", "uint64", "uint8", "int256", "int24", "bytes4"),
)
_WORDS = ("uint256", "bytes32", "int256")
# Only parameters and results have these as well. solc cleans each width in its own way.
_NARROW_TYPES = (
    *("uint16", "uint24", "uint32", "uint96", "uint112", "uint160", "int8", "int128"),
    *("bytes1", "bytes16", "bytes20", "Phase"),
)
_INTERFACE_TYPES = (*_VALUE_TYPES, *_VALUE_TYPES, *_NARROW_TYPES)
_KEY_TYPES = ("address", "address", "uint256", "bytes32", "bool", "uint8", "string")
_RECORD = "struct Record { uint256 count; address owner; bool open; }"
_NOTE = "struct Note { int24 level; string text; bytes32[] tags; }"
_PHASE = "enum Phase { Idle, Open, Closed }"
# Structs that are the only result of a function, and how to fill them. The text or the list of each is in another
# place: behind the values, in front of them, between them, or in a struct of its own.
_RESULT_STRUCTS = {
    "Label": ("uint64 level; string text;", "r.level = uint64(n); r.text = text;"),
    "Basket": ("bytes32[] items; uint256 total;", "r.items = new bytes32[](n % 8); r.total = n;"),
    "Sheet": (
        "uint128 level; Record[] records; bool full;",
        "r.level = uint128(n); r.records = new Record[](n % 8); r.full = n > 5;",
    ),
    "Cover": ("Note note; uint256 pages;", "r.note.text = text; r.pages = n;"),
}
_SET, _LEDGER = "Sets.Set", "Ledgers.Ledger"
# Storage is passed to these by reference, so one piece of code serves several variables.
_LIBRARIES = """library Sets {
struct Set { bytes32[] items; mapping(bytes32 => uint256) places; }
function add(Set storage set, bytes32 item) internal {
if (set.places[item] != 0) return;
set.items.push(item); set.places[item] = set.items.length;
}
function remove(Set storage set, bytes32 item) internal {
uint256 place = set.places[item]; if (place == 0) return;
bytes32 last = set.items[set.items.length - 1];
set.items[place - 1] = last; set.places[last] = place; delete set.places[item];
}
function rank(Set storage set, bytes32 item) internal view returns (uint256) {
return set.items.length - set.places[item];
}
}
library Ledgers {
struct Ledger { mapping(address => uint256) balances; }
function move(Ledger storage ledger, address to, uint256 amount) internal {
ledger.balances[msg.sender] -= amount; ledger.balances[to] += amount;
}
}"""
# How many contracts one deploys, by how deeply it is nested in deployed ones itself.
_CHILDREN = ((0, 0, 1, 1, 2), (0, 0, 1), (0,))
_BOTH_FALLBACKS = [("receive", " payable"), ("fallback", "")]
_MODIFIERS = {"write": "", "payable": " payable", "view": " view", "pure": " pure"}


@dataclass(frozen=True)
class Compiler:
    path: str
    # As the compiler reports it, such as `0.8.28+commit.7893614a`.
    full_version: str
    name: str = "solc"  # or "solar", or "vyper"

    @property
    def version(self) -> Version:
        major, minor, patch = re.findall(r"\d+", self.full_version)[:3]
        return int(major), int(minor), int(patch)


def load_compiler(path: str, oldest_solc: Version = OLDEST_SOLC) -> Compiler:
    result = subprocess.run([path, "--version"], capture_output=True, text=True, check=True)
    # Vyper prints nothing but the version. Solar prints its own first, then the one that it stands for.
    is_solar = result.stdout.startswith("solar ")
    label = "Solc-Compatible Version: " if is_solar else "Version: "
    match = re.search(rf"({label}|\A)(\d+\.\d+\.\d+\S*)", result.stdout)
    if match is None:
        raise ValueError(f"{path} does not report a solc or Vyper version")
    name = "solar" if is_solar else "solc" if match.group(1) else "vyper"
    compiler = Compiler(path, match.group(2), name)
    oldest = OLDEST_VYPER if name == "vyper" else oldest_solc
    if compiler.version < oldest:
        raise ValueError(f"{path} is older than {'.'.join(map(str, oldest))}")
    return compiler


def random_settings(rng: random.Random, version: Version) -> dict[str, Any]:
    """Draw settings that `version` accepts, with uncommon ones as likely as common ones."""
    settings: dict[str, Any] = {
        "optimizer": {"enabled": rng.random() < 0.75, "runs": rng.choice([1, 200, 1_000_000])}
    }
    if rng.random() < 0.6:
        forks = [f for f, first in _EVM_VERSIONS.items() if version >= first]
        settings["evmVersion"] = rng.choice(forks[version >= (0, 9, 0) :])  # 0.9 lacks byzantium
    if version >= (0, 8, 13) and rng.random() < 0.5:
        settings["viaIR"] = True
    return settings


def random_yul_steps(rng: random.Random, version: Version) -> str:
    """Draw a pipeline for the Yul optimizer: the one that is common, none, or steps in any order."""
    if rng.random() < 0.3:
        return "u"  # Projects shorten the pipeline to this to compile faster with via-IR.
    known = "".join(steps for first, steps in _YUL_STEPS.items() if version >= first)

    def steps(count: int, depth: int) -> str:
        text = "".join(rng.choices(known, k=rng.randint(0, count)))
        if depth and rng.random() < 0.7:
            # solc repeats what is in brackets until the code gets no smaller.
            text += f"[{steps(count, depth - 1)}]{steps(count, depth - 1)}"
        return text

    pipeline = steps(rng.choice([0, 3, 20]), 2 if version >= (0, 8, 10) else 1)
    if version >= (0, 8, 18) and rng.random() < 0.5:
        # Without a colon, solc appends steps of its own that clean up.
        pipeline += ":" + steps(3, 0)
    return pipeline


def rare_settings(rng: random.Random, version: Version) -> dict[str, Any]:
    """Like `random_settings`, with options that change the generated code and are hardly ever used."""
    settings = random_settings(rng, version)
    if version >= (0, 6, 3) and rng.random() < 0.5:
        settings["debug"] = {"revertStrings": rng.choice(["debug", "strip"])}
    if version >= (0, 8, 35) and rng.random() < 0.5:
        settings |= {"viaIR": True, "viaSSACFG": True, "experimental": True}
    if version >= (0, 5, 5) and rng.random() < 0.5:
        # Each step of the optimizer on its own.
        steps = ["peephole", "jumpdestRemover", "orderLiterals", "deduplicate", "cse"]
        if version >= (0, 8, 5):
            steps.append("inliner")
        details: dict[str, Any] = {step: rng.random() < 0.5 for step in steps}
        details["constantOptimizer"] = rng.random() < 0.5
        if version >= (0, 6, 0):
            details["yul"] = "viaIR" in settings or rng.random() < 0.5
            if details["yul"]:
                details["yulDetails"] = {"stackAllocation": rng.random() < 0.7}
                if version >= (0, 6, 7) and rng.random() < 0.5:
                    details["yulDetails"]["optimizerSteps"] = random_yul_steps(rng, version)
        settings["optimizer"]["details"] = details
    if version >= (0, 6, 0) and rng.random() < 0.5:
        # solc writes it behind the code. Without it, the code or its constants come last.
        settings["metadata"] = {"bytecodeHash": rng.choice(["none", "bzzr1"])}
        if version >= (0, 8, 18) and rng.random() < 0.5:
            settings["metadata"] = {"bytecodeHash": "none", "appendCBOR": False}
    return settings


def _moves_variables(settings: dict[str, Any]) -> bool:
    """Whether solc can keep variables in memory, instead of failing when the stack is too deep."""
    optimizer = settings["optimizer"]
    yul = optimizer.get("details", {}).get("yulDetails", {})
    return "viaIR" in settings and optimizer["enabled"] and yul.get("stackAllocation", True)


def _picks_newer_coder(rng: random.Random, version: Version, settings: dict[str, Any]) -> bool:
    """Choose between the two ABI coders. via-IR and solc 0.9 have only the newer one."""
    is_chosen = rng.random() < (0.8 if version >= (0, 8, 0) else 0.4)
    return is_chosen or "viaIR" in settings or version >= (0, 9, 0)


@dataclass(frozen=True)
class _Variable:
    name: str
    keys: tuple[str, ...]  # of nested mappings, from the outside in
    array: str  # "", "[]", or "[n]"
    value: str
    accessor: str = ""  # of the namespaced struct that contains it

    @property
    def path(self) -> str:
        return f"{self.accessor}().{self.name}" if self.accessor else self.name

    def declaration(self, visibility: str) -> str:
        text = self.value + self.array
        for key in reversed(self.keys):
            text = f"mapping({key} => {text})"
        return " ".join(part for part in (text, visibility, self.name) if part) + ";"


@dataclass(frozen=True)
class _Namespace:
    """A struct at a hashed slot, as upgradeable contracts and diamonds use it."""

    name: str
    text: str  # what the slot is the hash of
    is_erc7201: bool
    variables: list[_Variable]

    @property
    def slot(self) -> int:
        return erc7201_slot(self.text) if self.is_erc7201 else _keccak_int(self.text.encode())

    def declaration(self) -> str:
        members = " ".join(variable.declaration("") for variable in self.variables)
        slot = f"{self.slot:#066x}" if self.is_erc7201 else f'keccak256("{self.text}")'
        return (
            f"struct {self.name} {{ {members} }}\n"
            f"bytes32 private constant {self.name}_SLOT = {slot};\n"
            f"function {self.variables[0].accessor}() private pure returns ({self.name} storage s) "
            f"{{ bytes32 slot = {self.name}_SLOT; assembly {{ s.slot := slot }} }}"
        )


def _keccak_int(data: bytes) -> int:
    return int(keccak_hex(data), 16)


def erc7201_slot(namespace: str) -> int:
    """`keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff`, as the ERC defines it."""
    return _keccak_int((_keccak_int(namespace.encode()) - 1).to_bytes(32, "big")) & ~0xFF


@dataclass(frozen=True)
class _Signature:
    name: str
    types: list[str]
    indexed: frozenset[int] = frozenset()  # parameters of an event that are topics

    @property
    def hash(self) -> str:
        return keccak_hex(f"{self.name}({','.join(self.types)})".encode())


class _Generator:
    """Builds one random contract. Expressions only use names in `scope`, a list of (type, name).

    They all succeed if every parameter is zero and every storage array is long enough.
    """

    def __init__(
        self,
        rng: random.Random,
        version: Version,
        *,
        transient: bool = False,
        create2: bool = False,
        name: str = _CONTRACT,
        depth: int = 0,
        structured: bool = True,
        rare: bool = False,
        crowded: bool = False,
    ) -> None:
        self.rng = rng
        self.version = version
        # Whether the ABI coder supports structs and arrays of dynamic types.
        self.structured = structured
        # Whether some functions have more variables than the stack has room for.
        self.crowded = crowded
        self.create2 = create2
        self.name = name
        # Contracts that this one deploys, whose creation code it therefore contains.
        self.children = [
            _Generator(
                rng,
                version,
                transient=transient,
                create2=create2,
                name=f"{name}Child{n}",
                depth=depth + 1,
                structured=structured,
                rare=rare,
                crowded=crowded,
            )
            for n in range(rng.choice(_CHILDREN[depth]))
        ]
        self.rare = rare
        self.constructor = [rng.choice((*_VALUE_TYPES, "string")) for _ in range(rng.randint(0, 3))]
        size = 1 if depth else 3
        self.locals = (0, 0, 1, 2) if depth else (0, 0, 1, 2, 8)
        # `x.slot` needs solc 0.7.
        self.uses_assembly = version >= (0, 7, 0) and rng.random() < 0.4
        # A mapping shows in which order the compiler hashes key and slot. Some contracts have none.
        self.has_mappings = not (rare and self.uses_assembly and rng.random() < 0.3)
        self.loaders: dict[str, str] = {}
        self.lock_type = rng.choice(("uint256", "uint256 transient" if transient else "bool"))
        self.uses_lock = False
        self.scope: list[tuple[str, str]] = []
        # Parameters with one use each, so that the check or loop using them can go either way.
        self.free: list[str] = []
        self.level = "write"
        self.functions: list[str] = []
        self.variables = [self._variable(f"var{n}") for n in range(rng.randint(size, 4 * size))]
        self.namespaces = [
            self._namespace(n)
            for n in range(rng.choice((0, 0, 1, 2)) if version >= (0, 7, 0) else 0)
        ]
        # Where the layout of ordinary variables starts, if not at slot 0.
        self.layout_base: int | None = None
        self.layout_namespace = f"generated.layout.{rng.getrandbits(32):x}"
        if version >= (0, 8, 29) and rng.random() < 0.2:
            bases = (rng.getrandbits(12), rng.getrandbits(200), erc7201_slot(self.layout_namespace))
            self.layout_base = rng.choice(bases)
        # Variables that some function writes.
        self.written: set[str] = set()
        self.events = [
            self._signature(f"Event{n}", topics=3) for n in range(rng.randint(1, size + 2))
        ]
        has_errors = version >= (0, 8, 4)
        self.errors = [
            self._signature(f"Error{n}") for n in range(rng.randint(1, size + 2) * has_errors)
        ]
        # Two errors without arguments that are only raised together, from one constant with both selectors.
        self.packed: list[_Signature] = []
        if rare and self.uses_assembly and len(self.errors) > 1 and rng.random() < 0.7:
            self.errors[:2] = self.packed = [_Signature(e.name, []) for e in self.errors[:2]]
        has_immutables = version >= (0, 6, 5)
        self.immutables = [
            (rng.choice(("address", "uint256")), f"IMMUTABLE{n}")
            for n in range(rng.randint(0, 3) * has_immutables)
        ]
        self.constants = [("bytes32", f"CONSTANT{n}") for n in range(rng.randint(0, 2))]
        self.plain = [v for v in self.variables if not v.keys and not v.array]

    def _namespace(self, number: int) -> _Namespace:
        first = len(self.variables)
        accessor = f"namespace{number}"
        self.variables += [
            self._variable(f"var{first + n}", accessor) for n in range(self.rng.randint(1, 4))
        ]
        text = f"generated.{accessor}.{self.rng.getrandbits(32):x}"
        is_erc7201 = self.rng.random() < 0.6
        return _Namespace(f"Namespace{number}", text, is_erc7201, self.variables[first:])

    def _variable(self, name: str, accessor: str = "") -> _Variable:
        rng = self.rng
        keys = tuple(rng.choice(_KEY_TYPES) for _ in range(rng.choice((0, 0, 0, 1, 1, 2))))
        array = rng.choice(("", "", "", "", "[]", f"[{rng.randint(2, 5)}]"))
        value = rng.choice((*_VALUE_TYPES, "string", "Record", _SET, _LEDGER))
        if not self.has_mappings:
            keys, value = (), "string" if value in (_SET, _LEDGER) else value
        return _Variable(name, keys, array, value, accessor)

    def _signature(self, name: str, topics: int = 0) -> _Signature:
        types = [self.rng.choice((*_VALUE_TYPES, "string")) for _ in range(self.rng.randint(0, 4))]
        candidates = self.rng.sample(range(len(types)), min(len(types), topics))
        indexed = frozenset(n for n in candidates if self.rng.random() < 0.5)
        return _Signature(f"{name}_{self.rng.getrandbits(32):x}", types, indexed)

    # Expressions

    def literal(self, kind: str) -> str:
        rng = self.rng
        if kind == "bool":
            return rng.choice(("true", "false"))
        if kind == "string":
            return f'"text {rng.getrandbits(rng.choice((8, 400)))}"'
        if kind == "Phase":
            return f"Phase.{rng.choice(('Idle', 'Open', 'Closed'))}"
        if kind == "address":
            return f"address(uint160({rng.getrandbits(152)}))"
        bits = 8 * int(kind[5:]) if kind.startswith("bytes") else int(kind.split("int")[1]) - 1
        number = rng.getrandbits(rng.choice((4, bits)))
        return f"{kind}(uint{bits}({number}))" if kind.startswith("bytes") else f"{kind}({number})"

    def convert(self, expression: str, source: str, target: str) -> str:
        """Convert between value types through uint256, which every solc version accepts."""
        if source == target:
            return expression
        to_number = {"bool": "uint256({} ? 1 : 0)", "address": "uint256(uint160({}))"}
        from_number = {
            "bool": "({} > 7)",
            "address": "address(uint160({}))",
            "Phase": "Phase(({}) % 3)",
        }
        for kind in (source, target):
            if kind.startswith("bytes") and kind != "bytes32":
                same_size = f"uint{8 * int(kind[5:])}"
                to_number[kind] = f"uint256({same_size}({{}}))"
                from_number[kind] = f"{kind}({same_size}({{}}))"
            elif kind.startswith("int") and kind != "int256":
                to_number[kind] = "uint256(int256({}))"
                from_number[kind] = f"{kind}(int256({{}}))"
        number = expression
        if source != "uint256":
            number = to_number.get(source, "uint256({})").format(expression)
        return (
            number
            if target == "uint256"
            else from_number.get(target, target + "({})").format(number)
        )

    def place(self, variable: _Variable, *, whole_array: bool = False) -> str:
        """Name one random element of `variable`, or one whole array."""
        text = variable.path
        for key in variable.keys:
            text += f"[{self.unknown(key)}]"
        if variable.array and not whole_array:
            index = self.unknown("uint256")
            bound = variable.array[1:-1]
            text += f"[{index} % {bound}]" if bound else f"[{index}]"
        return text

    def read(self, variable: _Variable, wanted: str) -> str:
        if self.picks_assembly(variable):
            return self.convert(self.load(variable), "uint256", wanted)
        text, kind = self.place(variable), variable.value
        if kind == "Record":
            members = f"{text}.count ^ uint256(uint160({text}.owner))"
            text, kind = f"({text}.open ? 7 : {members})", "uint256"
        elif kind == "string":
            by_text = self.rare and self.uses_assembly and self.rng.random() < 0.4
            text = self.load_by_text(text) if by_text else f"bytes({text}).length"
            kind = "uint256"
        elif kind == _SET:
            text, kind = f"{text}.rank({self.unknown('bytes32')})", "uint256"
        elif kind == _LEDGER:
            text, kind = f"{text}.balances[{self.unknown('address')}]", "uint256"
        return self.convert(text, kind, wanted)

    def unknown(self, wanted: str) -> str:
        """Return a mapping key or index that solc cannot fold together with the slot."""
        known = [(k, n) for k, n in self.scope if (k == "string") == (wanted == "string")]
        known = [(k, n) for k, n in known if n.startswith("argument")]
        if wanted == "string":
            if self.rare and self.rng.random() < 0.5:
                words = [self.unknown("uint256") for _ in range(self.rng.choice((1, 2, 2, 3)))]
                return f"string(abi.encode({', '.join(words)}))"
            return self.rng.choice(known)[1] if known else self.literal("string")
        if known and self.rng.random() < 0.7:
            kind, name = self.rng.choice(known)
            return self.convert(name, kind, wanted)
        return self.environment(wanted)

    def environment(self, wanted: str) -> str:
        """Read something a `pure` function may not."""
        choices = [("address", "msg.sender"), ("uint256", "block.timestamp"), *self.immutables]
        if self.level == "payable":
            choices += [("uint256", "msg.value")] * 2
        if self.plain and self.rng.random() < 0.5:
            return self.read(self.rng.choice(self.plain), wanted)
        kind, text = self.rng.choice(choices)
        return self.convert(text, kind, wanted)

    def expression(self, wanted: str, depth: int = 0) -> str:
        rng, roll = self.rng, self.rng.random()
        if wanted == "string":
            names = [name for kind, name in self.scope if kind == "string"]
            return rng.choice(names) if names and roll < 0.8 else self.literal("string")
        values = [(kind, name) for kind, name in self.scope if kind != "string"]
        if values and roll < 0.5:
            kind, name = rng.choice(values)
            return self.convert(name, kind, wanted)
        if roll < 0.65 and depth < 2 and self.level != "pure":
            return self.environment(wanted)
        if roll < 0.9 and depth < 2:
            left, right = (self.expression("uint256", depth + 1) for _ in range(2))
            if rng.random() < 0.2:
                # The last two call a precompile, which a `pure` function may.
                function = rng.choice(("keccak256", "keccak256", "sha256", "ripemd160"))
                if function == "ripemd160":
                    text = f"address(ripemd160(abi.encode({left}, {right})))"
                    return self.convert(text, "address", wanted)
                return self.convert(f"{function}(abi.encode({left}, {right}))", "bytes32", wanted)
            operator = rng.choice(("+", "-", "*", "&", "|", "^", ">>"))
            if operator in "+-*":  # these revert on overflow, but not if the right side is zero
                zeroes = [n for k, n in self.scope if k == "uint256" and n.startswith("argument")]
                right = rng.choice(zeroes or ["uint256(0)"])
            return self.convert(f"({left} {operator} {right})", "uint256", wanted)
        if self.constants and roll > 0.95:
            return self.convert(rng.choice(self.constants)[1], "bytes32", wanted)
        return self.literal(wanted)

    def parameter(self, kind: str) -> str:
        """Add a parameter that nothing else in the function depends on."""
        name = f"free{len(self.free)}"
        self.free.append(f"{kind} {name}")
        return name

    def condition(self) -> str:
        """Return a condition that can be true and can be false, whatever happened before."""
        free = self.parameter("uint256")
        if self.rng.random() < 0.5:
            return f"{free} {self.rng.choice(('==', '!='))} {self.expression('uint256', 1)}"
        return f"{free} {self.rng.choice(('<', '>'))} {self.rng.getrandbits(64) + 1}"

    # Structs, arrays, and byte strings in the interface

    def composite(self) -> str:
        """Return a type that is not a value type, if the ABI coder supports it."""
        rng = self.rng
        value = rng.choice(_INTERFACE_TYPES)
        kinds = ["string", "bytes", f"{value}[]", f"{value}[{rng.randint(2, 4)}]"]
        if self.structured:
            kinds += ["Record", "Note", "string[]", "Record[]", "bytes[2]", f"{value}[2][]"]
        return rng.choice(kinds)

    def build(self, kind: str, name: str) -> list[str]:
        """Return statements that declare `name` as a composite in memory, and fill it."""
        value, _, dimension = kind.rpartition("[")
        if value:
            place = f"{name}[at_{name}]"
            if dimension != "]":
                size = int(dimension[:-1])
                index = self.expression("uint256", 1)
                return [
                    f"{kind} memory {name};",
                    f"{name}[{index} % {size}] = {self.element(value)};",
                    f"{name}[{self.rng.randrange(size)}] = {self.element(value)};",
                ]
            size = self.parameter("uint8")
            if value.endswith("]"):
                fill = f"{place}[1] = {self.element(value[: value.index('[')])};"
            else:
                fill = f"{place} = {self.element(value)};"
            return [
                f"{kind} memory {name} = new {kind}({size});",
                f"for (uint256 at_{name} = 0; at_{name} < {name}.length; at_{name}++) {{ {fill} }}",
            ]
        if kind == "Note":
            return [
                f"Note memory {name};",
                f"{name}.level = {self.expression('int24', 1)};",
                f"{name}.text = {self.expression('string')};",
            ]
        return [f"{kind} memory {name} = {self.element(kind)};"]

    def element(self, kind: str) -> str:
        if kind == "Record":
            members = ("uint256", "address", "bool")
            return f"Record({', '.join(self.expression(member, 1) for member in members)})"
        if kind == "bytes":
            values = ", ".join(self.expression(k, 1) for k in ("uint256", "address"))
            return f"abi.encode{self.rng.choice(('', 'Packed'))}({values})"
        return self.expression(kind, 1)

    def accept(self) -> str:
        """Add a composite parameter, and a local variable that is taken from it."""
        kind = self.composite()
        name = self.parameter(f"{kind} memory")
        value, _, dimension = kind.rpartition("[")
        if kind == "string":
            text = f"bytes({name}).length"
        elif kind == "Record":
            text = f"{name}.count"
        elif kind == "Note":
            text = f"{name}.tags.length"
        elif kind == "bytes" or dimension == "]":
            text = f"{name}.length"
        elif value == "bytes":
            text = f"{name}[1].length"
        else:
            text = self.convert(f"{name}[1]", value, "uint256")
        self.scope.append(("uint256", f"local{len(self.scope)}"))
        return f"uint256 {self.scope[-1][1]} = {text};"

    def behind_two_offsets(self, location: str, wanted: str) -> str:
        """Read a text or a list that is a member of an element of a list."""
        name = self.parameter(f"Note[] {location}")
        element = f"{name}[{self.expression('uint256', 1)} % {self.rng.randint(1, 9)}]"
        member = self.rng.choice((f"bytes({element}.text)", f"{element}.tags"))
        return self.convert(f"{member}.length", "uint256", wanted)

    def filled(self, kind: str) -> str:
        """Return a struct of `_RESULT_STRUCTS`."""
        return f"filled{kind}({self.expression('uint256', 1)}, {self.expression('string')})"

    def whole(self, variable: _Variable) -> str | None:
        """Return the type of `variable` or of an element, if a function can return all of it."""
        kind = variable.value + variable.array
        if variable.value in (_SET, _LEDGER):
            return None
        needs_structs = "Record" in kind or (variable.value == "string" and variable.array)
        is_composite = variable.array or variable.value in ("string", "Record")
        return kind if is_composite and (self.structured or not needs_structs) else None

    def _all_of(self, variable: _Variable, _: str) -> str:
        return self.place(variable, whole_array=True)

    def conclude(self, kinds: list[str], main: int, purpose: Callable[[str], str]) -> str:
        """Return values of all `kinds`, with the one at `main` from `purpose`."""
        lines, values = [], []
        for n, kind in enumerate(kinds):
            if n == main:
                values.append(purpose(kind))
            elif kind in _INTERFACE_TYPES:
                values.append(self.expression(kind, 1))
            else:
                values.append(f"made{n}")
                lines += self.build(kind, f"made{n}")
        return " ".join([*lines, f"return ({', '.join(values)});"])

    # Inline assembly

    def picks_assembly(self, variable: _Variable | None = None) -> bool:
        """Decide whether to write the next access by hand, if that is possible for `variable`."""
        if not self.uses_assembly or self.rng.random() < 0.4:
            return False
        return variable is None or not (
            variable.array
            # A whole word shows nothing of a narrower type, and would overwrite its neighbors.
            or variable.value not in _WORDS
            or "string" in variable.keys
            # Assembly cannot name a member of a struct in storage, only a mapping by reference.
            or (variable.accessor and not variable.keys)
        )

    def assembly(self, words: list[str], code: str) -> str:
        """Run `code` with the Solidity expressions `words` in `word0`, `word1`, and so on."""
        lines = [f"uint256 word{n} = {word};" for n, word in enumerate(words)]
        is_annotated = self.version >= (0, 8, 13) and self.rng.random() < 0.7
        dialect = _MEMORY_SAFE if is_annotated or self.crowded else ""
        return f"{{ {' '.join(lines)} assembly {dialect}{{ {code} }} }}"

    def words(self, signature: _Signature) -> list[str]:
        return [self.convert(self.expression(t, 1), t, "uint256") for t in signature.types]

    def hash_keys(self, variable: _Variable) -> tuple[str, str]:
        """Return code that hashes `word0` and so on into a slot, and an expression for the slot."""
        if not variable.keys:
            return "", f"{variable.name}.slot"
        place = "place" if variable.accessor else variable.name
        lines = ["mstore(0x00, word0)", f"mstore(0x20, {place}.slot)"]
        self.rng.shuffle(lines)
        code = " ".join(lines)
        for n in range(1, len(variable.keys)):
            code += f" mstore(0x20, keccak256(0x00, 0x40)) mstore(0x00, word{n})"
        return code, "keccak256(0x00, 0x40)"

    def reference(self, variable: _Variable) -> str:
        """Declare the pointer that `hash_keys` needs for a mapping outside the ordinary layout."""
        if not variable.accessor:
            return ""
        kind = variable.declaration("storage").removesuffix(f"{variable.name};")
        return f"{kind}place = {variable.path};"

    def load(self, variable: _Variable) -> str:
        """Call a function that reads the whole slot of a random element."""
        if variable.name not in self.loaders:
            code, slot = self.hash_keys(variable)
            names = [f"word{n}" for n in range(len(variable.keys))]
            parameters = ", ".join(f"uint256 {name}" for name in names)
            self.loaders[variable.name] = (
                f"function load_{variable.name}({parameters}) internal view returns (uint256 r) "
                f"{{ {self.reference(variable)} assembly {_MEMORY_SAFE * self.crowded}"
                f"{{ {code} r := sload({slot}) }} }}"
            )
        keys = [self.convert(self.unknown(key), key, "uint256") for key in variable.keys]
        return f"load_{variable.name}({', '.join(keys)})"

    def load_by_text(self, text: str) -> str:
        """Read the slot at the hash of a string in storage, which belongs to no variable."""
        self.loaders[""] = (
            f"function load_at(bytes32 slot) internal view returns (uint256 r) "
            f"{{ assembly {_MEMORY_SAFE * self.crowded}{{ r := sload(slot) }} }}"
        )
        return f"load_at(keccak256(abi.encode({text})))"

    def store(self, variable: _Variable) -> str:
        keys = [self.convert(self.unknown(key), key, "uint256") for key in variable.keys]
        code, slot = self.hash_keys(variable)
        value = f"word{len(keys)}"
        if self.rng.random() < 0.5:
            code += f" let slot := {slot} sstore(slot, add(sload(slot), or({value}, 1)))"
        else:
            code += f" sstore({slot}, {value})"
        statement = self.assembly([*keys, self.expression("uint256", 1)], code)
        return f"{{ {self.reference(variable)} {statement} }}"

    def raise_by_hand(self, error: _Signature) -> str:
        """Revert with an error that starts in the middle of a word, at its start, or on the heap."""
        selector, size = error.hash[:10], f"{4 + 32 * len(error.types):#04x}"
        form = self.rng.choice(("low", "low", "high", "heap"))
        if self.crowded and len(error.types) > 1:
            form = "heap"  # behind 0x40, the others would overwrite variables that solc keeps there
        start = {"low": 0x1C, "high": 0, "heap": 0}[form]
        base = "add(pointer, {})" if form == "heap" else "{}"
        code = [f"mstore({base.format('0x00')}, {selector}{'' if form == 'low' else '0' * 56})"]
        code += [
            f"mstore({base.format(f'{start + 4 + 32 * n:#04x}')}, word{n})"
            for n in range(len(error.types))
        ]
        if form == "low":  # no write overlaps another one
            self.rng.shuffle(code)
        if form == "heap":
            code.insert(0, "let pointer := mload(0x40)")
        return self.assembly(
            self.words(error), f"{' '.join(code)} revert({base.format(f'{start:#04x}')}, {size})"
        )

    def raise_packed(self) -> str:
        """Revert with one of the two `packed` errors, without a branch.

        A parameter decides whether the word is stored at 0 or at 4, and thus which selector is at 0x1c.
        """
        there, front = self.packed if self.rng.random() < 0.5 else self.packed[::-1]
        # `shl` came with the same fork as `create2`.
        address = "shl(2, iszero(word0))" if self.create2 else "mul(4, iszero(word0))"
        word = f"0x{front.hash[2:10]}{there.hash[2:10]}"
        code = f"mstore({address}, {word}) revert(0x1c, 0x04)"
        return self.assembly([self.parameter("uint256")], code)

    def log_by_hand(self, event: _Signature) -> str:
        data = [n for n in range(len(event.types)) if n not in event.indexed]
        topics = [event.hash, *(f"word{n}" for n in sorted(event.indexed))]
        # Two words fit in scratch memory.
        fits = len(data) <= 2 and self.rng.random() < 0.7
        base = "{}" if fits else "add(pointer, {})"
        code = [] if fits else ["let pointer := mload(0x40)"]
        code += [f"mstore({base.format(f'{32 * n:#04x}')}, word{w})" for n, w in enumerate(data)]
        arguments = ", ".join([base.format("0x00"), f"{32 * len(data):#04x}", *topics])
        return self.assembly(self.words(event), f"{' '.join(code)} log{len(topics)}({arguments})")

    def call_by_hand(self) -> str:
        """Call with a selector in scratch memory, and pass on what the other contract reverts with.

        The selector is still there at the `revert`, and is not an error of this contract.
        """
        selector = f"{self.rng.getrandbits(31) | 1 << 24:#010x}"
        returned = "returndatacopy(0x00, 0x00, returndatasize()) revert(0x00, returndatasize())"
        failed = self.rng.choice((returned, returned, "revert(0x00, 0x00)"))
        return self.assembly(
            [
                self.convert(self.unknown("address"), "address", "uint256"),
                self.expression("uint256", 1),
            ],
            f"mstore(0x00, {selector}) mstore(0x20, word1) "
            f"if iszero(call(gas(), word0, 0, 0x1c, 0x24, 0x00, 0x20)) {{ {failed} }}",
        )

    # Statements

    def raise_error(self, error: _Signature) -> str:
        if error in self.packed:
            return self.raise_packed()
        if "string" not in error.types and self.picks_assembly():
            return self.raise_by_hand(error)
        return f"revert {self.call(error)};"

    def log(self, event: _Signature) -> str:
        if "string" not in event.types and self.picks_assembly():
            return self.log_by_hand(event)
        return f"emit {self.call(event)};"

    def call(self, signature: _Signature) -> str:
        return f"{signature.name}({', '.join(self.expression(t, 1) for t in signature.types)})"

    def check(self) -> str:
        if self.errors and self.rng.random() < 0.6:
            return f"if ({self.condition()}) {self.raise_error(self.rng.choice(self.errors))}"
        return f"require({self.condition()}, {self.literal('string')});"

    def write(self, variable: _Variable) -> str:
        """Change `variable`, without a value read from it: the optimizer deletes `x = x`."""
        plain, self.plain = self.plain, [other for other in self.plain if other is not variable]
        statement = self._write(variable)
        self.plain = plain
        return statement

    def _write(self, variable: _Variable) -> str:
        if self.picks_assembly(variable):
            return self.store(variable)
        kind, roll = variable.value, self.rng.random()
        if kind == _SET:
            method = self.rng.choice(("add", "remove"))
            return f"{self.place(variable)}.{method}({self.unknown('bytes32')});"
        if kind == _LEDGER:
            to, amount = self.unknown("address"), self.parameter("uint256")
            return f"{self.place(variable)}.move({to}, {amount});"
        if roll < 0.1:
            return f"delete {self.place(variable, whole_array=self.rng.random() < 0.5)};"
        if kind == "Record" and roll < 0.4:
            count, is_open = self.expression("uint256", 1), self.expression("bool", 1)
            return (
                f"{{ Record storage record = {self.place(variable)}; "
                f"record.count = {count}; record.open = {is_open}; }}"
            )
        if kind == "Record":
            members = ("uint256", "address", "bool")
            value = f"Record({', '.join(self.expression(member, 1) for member in members)})"
        else:
            value = self.expression(kind, 1)
        if variable.array == "[]" and self.rng.random() < 0.5:
            return f"{self.place(variable, whole_array=True)}.push({value});"
        return f"{self.place(variable)} = {value};"

    def interact(self) -> str:
        """Call another contract, which also puts a selector in memory without reverting."""
        if self.children and self.rng.random() < 0.3:
            return self.deploy(self.rng.choice(self.children))
        if self.picks_assembly():
            return self.call_by_hand()
        target = self.unknown("address")  # as a constant it could be a precompile, which is `pure`
        return f"ICallee({target}).notify{self.rng.randrange(2)}({self.expression('uint256', 1)});"

    def deploy(self, child: _Generator) -> str:
        salt = f"{{salt: {self.expression('bytes32', 1)}}}" * (
            self.create2 and self.rng.random() < 0.5
        )
        arguments = ", ".join(self.expression(kind, 1) for kind in child.constructor)
        return f"new {child.name}{salt}({arguments});"

    def local(self) -> str:
        kind = self.rng.choice(_VALUE_TYPES)
        statement = f"{kind} local{len(self.scope)} = {self.expression(kind)};"
        self.scope.append((kind, f"local{len(self.scope)}"))
        return statement

    def nest(self, statement: str) -> str:
        """Put a statement behind control flow that may or may not reach it."""
        form = self.rng.choice(("", "", "", "for", "each", "while", "if", "try"))
        if form == "for":
            return f"for (uint256 i = 0; i < {self.parameter('uint8')}; i++) {{ {statement} }}"
        if form == "each":
            items = self.parameter("uint256[] memory")
            return f"for (uint256 i = 0; i < {items}.length; i++) {{ {statement} }}"
        if form == "while":
            return (
                f"uint256 step = 0; while (step < {self.parameter('uint256')}) {{ step++; "
                f"if ({self.condition()}) continue; {statement} if ({self.condition()}) break; }}"
            )
        if form == "if":
            first, second, third = (self.condition() for _ in range(3))
            return (
                f"if ({first} && ({second} || {third})) {{ {statement} }} else {{ {self.check()} }}"
            )
        if form == "try" and self.version >= (0, 6, 0):
            call = f"ICallee({self.unknown('address')}).peek()"
            return f"try {call} returns (uint256) {{ {statement} }} catch {{ {self.check()} }}"
        return statement

    def crowd(self, body: str) -> str:
        """Run `body` between the first and the last use of many variables."""
        names = [f"crowd{n}" for n in range(self.rng.randint(12, 24))]
        given = self.parameter("uint256")
        values = [
            f"uint256 {name} = uint256(keccak256(abi.encode({given}, {n})));"
            for n, name in enumerate(names)
        ]
        return f'{" ".join(values)} {body} require({" ^ ".join(names)} != {given}, "crowded");'

    def function(
        self,
        level: str,
        purpose: Callable[[], str] | None,
        result: Callable[[str], str] | None = None,
        whole: str | None = None,
    ) -> None:
        """Add a function that runs the `purpose` statement and random ones.

        If there is a `result` instead, it returns an expression of the type it is called with, which
        is `whole` or any value type. The function returns it, and maybe others.
        """
        rng = self.rng
        self.level = level
        types = [rng.choice((*_INTERFACE_TYPES, "string")) for _ in range(rng.randint(0, 4))]
        self.scope = [(kind, f"argument{n}") for n, kind in enumerate(types)]
        self.free = []
        declared = [f"{k}{' memory' * (k == 'string')} {name}" for k, name in self.scope]
        lines = [self.local() for _ in range(rng.choice(self.locals))]
        lines += [self.accept() for _ in range(rng.choice((0, 0, 0, 1)))]
        lines += [self.check() for _ in range(rng.choice((0, 0, 1, 2)))]
        kinds: list[str] = []
        if result:
            others = [
                self.composite() if rng.random() < 0.4 else rng.choice(_INTERFACE_TYPES)
                for _ in range(0 if whole in _RESULT_STRUCTS else rng.choice((0, 0, 0, 1, 1, 2)))
            ]
            main = rng.randint(0, len(others))
            kinds = [*others[:main], whole or rng.choice(_INTERFACE_TYPES), *others[main:]]
            lines.append(self.conclude(kinds, main, result))
        else:
            lines.append(self.nest(purpose()))
        body = " ".join(lines)
        if self.version >= (0, 8, 0) and rng.random() < 0.2 and not result:
            body = f"unchecked {{ {body} }}"
        form = rng.choice(("", "", "", "", "inner", "inner", "recursive", "pointer"))
        # solc does not move the variables of a function that calls itself.
        if self.crowded and not result and form != "recursive" and rng.random() < 0.2:
            body = self.crowd(body)
        name = f"function{len(self.functions)}_{rng.getrandbits(32):x}"
        located = [k if k in _INTERFACE_TYPES else f"{k} memory" for k in kinds]
        returns = f" returns ({', '.join(located)})" if result else ""
        leave_with = "return" if result else ""
        modifier = _MODIFIERS[level]
        inner = modifier.replace(" payable", "")
        if level in ("write", "payable") and rng.random() < 0.15:
            self.uses_lock = True
            modifier += " locked"
        helpers = []
        if form == "pointer":  # to one of two functions, as only the caller knows
            self.scope = self.scope[: len(types)]  # the locals belong to the other function
            choice = self.condition()
            other = self.conclude(kinds, main, result) if result else purpose()
        if form == "recursive":
            depth = self.parameter("uint256")
        declared += self.free
        if self.version >= _FIRST_CALLDATA_EVERYWHERE and rng.random() < 0.3:
            declared = [parameter.replace(" memory ", " calldata ") for parameter in declared]
        parameters = ", ".join(declared)
        arguments = ", ".join(parameter.split()[-1] for parameter in declared)
        if form == "recursive":
            again = f"{leave_with} inner_{name}({arguments});"
            leave = " return;" if not result and rng.random() < 0.5 else ""
            body = f"if ({depth} != 0) {{ {depth}--; {again}{leave} }} {body}"
        if form:
            helpers.append(
                f"function inner_{name}({parameters}) internal{inner}{returns} {{ {body} }}"
            )
            body = f"{leave_with} inner_{name}({arguments});"
        if form == "pointer":
            helpers.append(
                f"function other_{name}({parameters}) internal{inner}{returns} {{ {other} }}"
            )
            kinds = ", ".join(parameter.rsplit(" ", 1)[0] for parameter in declared)
            body = (
                f"function({kinds}) internal{inner}{returns} target = inner_{name}; "
                f"if ({choice}) target = other_{name}; {leave_with} target({arguments});"
            )
        text = f"function {name}({parameters}) public{modifier}{returns} {{ {body} }}"
        self.functions.append("\n".join([text, *helpers]))

    # Contract

    def source(self) -> str:
        """Return Solidity source in which every declared item is used by some function."""
        return "\n".join(
            [
                "pragma solidity >=0.4.22;",
                *self._coder(),
                "interface ICallee {",
                "function notify0(uint256) external; function notify1(uint256) external;",
                "function peek() external view returns (uint256);",
                "}",
                _LIBRARIES,
                *self._probe(),
                self.contract(),
            ]
        )

    def _coder(self) -> list[str]:
        """Select the ABI coder, if it is not the default."""
        if self.version >= (0, 8, 0):
            return [] if self.structured else ["pragma abicoder v1;"]
        return ["pragma experimental ABIEncoderV2;"] if self.structured else []

    def _probe(self) -> list[str]:
        names = [namespace.name for namespace in self.namespaces]
        members = " ".join(f"{self.name}.{name} internal {name.lower()};" for name in names)
        return [f"contract {_PROBE} {{ {members} }}"] if names else []

    def storage_truth(self, layout: Any, probe: Any) -> Any:
        """Combine solc's layouts of this contract and of the probe, which has the namespaces.

        `exact` says that the contract uses no other slot.
        """
        if not isinstance(layout, dict):
            return layout
        entries = list(layout["storage"])
        types = dict(layout["types"] or {})
        if self.namespaces:
            types |= probe["types"]
        for namespace, struct in zip(
            self.namespaces, (probe or {}).get("storage", ()), strict=True
        ):
            entries += [
                {**member, "slot": str(namespace.slot + int(member["slot"]))}
                for member in types[struct["type"]]["members"]
            ]
        # The low byte of an ERC-7201 slot is 0. So is that of 1 in 256 other hashes, which look the same.
        erc7201 = [n.slot for n in self.namespaces if n.slot & 0xFF == 0]
        if entries and self.layout_base == erc7201_slot(self.layout_namespace):
            erc7201.append(self.layout_base)
        return {
            "storage": [{**entry, "written": entry["label"] in self.written} for entry in entries],
            "types": types,
            "namespaces": [hex(slot) for slot in erc7201],
            "exact": True,
        }

    def creation(self) -> str:
        """Return a constructor that logs. Its events belong to this contract, not to its deployer."""
        self.level = "write"
        self.scope = [(kind, f"argument{n}") for n, kind in enumerate(self.constructor)]
        parameters = ", ".join(f"{k}{' memory' * (k == 'string')} {name}" for k, name in self.scope)
        immutables, self.immutables = self.immutables, []  # not readable before they are set
        body = f"emit {self.call(self.rng.choice(self.events))};"
        self.immutables = immutables
        return f"constructor({parameters}) public {{ {body} }}"

    def fallbacks(self) -> list[str]:
        """Return functions that accept calls which match no other one, or none."""
        rng = self.rng
        kinds = [("function", "")]
        if self.version >= (0, 6, 0):
            kinds = rng.choice(([("receive", " payable")], [("fallback", "")], _BOTH_FALLBACKS))
        declared = []
        for kind, modifier in kinds if rng.random() < 0.5 else []:
            if kind != "receive" and rng.random() < 0.5:
                modifier = " payable"
            self.level, self.scope = "payable" if modifier else "write", []
            event = self.rng.choice(self.events)
            body = f"emit {self.call(event)};" if rng.random() < 0.5 else ""
            declared.append(f"{kind}() external{modifier} {{ {body} }}")
        return declared

    def contract(self) -> str:
        """Return this contract, after the ones it deploys."""
        rng = self.rng
        declarations = [
            _RECORD,
            _NOTE,
            _PHASE,
            f"using Sets for {_SET}; using Ledgers for {_LEDGER};",
        ]
        declarations += [namespace.declaration() for namespace in self.namespaces]
        for variable in self.variables:
            # Arrays and mappings inside a struct are left out of its getter, so these have none.
            public = rng.random() < 0.3 and variable.value not in (_SET, _LEDGER)
            public = public and not variable.accessor
            if not variable.accessor:
                declarations.append(variable.declaration("public" if public else "internal"))
            if rng.random() < 0.7:
                self.written.add(variable.name)
                level = "payable" if rng.random() < 0.2 else "write"
                self.function(level, lambda v=variable: self.write(v))
            elif not public:
                whole = self.whole(variable) if rng.random() < 0.6 else None
                result = partial(self.read, variable)
                if whole:
                    result = partial(self._all_of, variable)
                self.function("view", None, result, whole)
        for event in self.events:
            declarations.append(f"event {event.name}({self._event_parameters(event)});")
            self.function("write", lambda e=event: self.log(e))
        for error in self.errors:
            declarations.append(f"error {error.name}({', '.join(error.types)});")
            self.function(
                "view",
                lambda e=error: f"if ({self.environment('bool')}) {self.raise_error(e)}",
            )
        for child in self.children:
            self.function("write", lambda c=child: self.deploy(c))
        for _ in range(rng.randint(0, 2)):
            self.function("write", self.interact)
        for _ in range(rng.randint(0, 2)):
            self.function("pure", None, self.expression)
        # Hardly any random function has such a parameter, and each batch of calls does.
        for location in ("memory", "calldata") if self.structured else ():
            if location == "memory" or self.version >= _FIRST_CALLDATA_EVERYWHERE:
                self.function("pure", None, partial(self.behind_two_offsets, location))
        # A list or a text among the results looks much like one that is the only result.
        for kind in rng.sample(sorted(_RESULT_STRUCTS), 2) if self.structured else ():
            members, fill = _RESULT_STRUCTS[kind]
            declarations.append(f"struct {kind} {{ {members} }}")
            self.function("pure", None, self.filled, kind)
            self.functions.append(
                f"function filled{kind}(uint256 n, string memory text) internal pure "
                f"returns ({kind} memory r) {{ {fill} }}"
            )
        for kind, name in self.constants:
            declarations.append(f"{kind} constant {name} = {self.literal(kind)};")
        for kind, name in self.immutables:
            declarations.append(f"{kind} immutable {name} = {self.literal(kind)};")
        if self.uses_lock:
            self.written.add("lock")
            free, taken = ("false", "true") if self.lock_type == "bool" else ("0", "1")
            declarations.append(f"{self.lock_type} internal lock;")
            declarations.append(
                f'modifier locked() {{ require(lock == {free}, "locked"); '
                f"lock = {taken}; _; lock = {free}; }}"
            )
        declarations += [self.creation(), *self.fallbacks()]
        rng.shuffle(self.functions)
        layout = "" if self.layout_base is None else f"layout at {self.layout_base:#x} "
        return "\n".join(
            [
                *(child.contract() for child in self.children),
                f"contract {self.name} {layout}{{",
                *declarations,
                *self.functions,
                *self.loaders.values(),
                "}",
            ]
        )

    def _event_parameters(self, event: _Signature) -> str:
        return ", ".join(
            kind + " indexed" * (n in event.indexed) for n, kind in enumerate(event.types)
        )


@dataclass(frozen=True)
class Generated:
    compiler: Compiler
    settings: dict[str, Any]
    source: str
    code: bytes
    abi: list[dict[str, Any]]
    storage_layout: Any
    own_instructions: int | None = None


def run_standard_json(
    compiler: Compiler, request: dict[str, Any], timeout: float = _SOLC_TIMEOUT_SECONDS
) -> dict[str, Any] | None:
    """What the compiler answers, or None if it crashes or takes too long."""
    try:
        result = subprocess.run(
            [compiler.path, "--standard-json"],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, ValueError):
        return None


def deploy(contract: dict[str, Any]) -> bytes:
    """Return runtime code as a constructor would leave it, with nonzero immutables."""
    runtime = contract["evm"]["deployedBytecode"]
    code = bytearray.fromhex(runtime["object"])
    for name, places in runtime.get("immutableReferences", {}).items():
        value = bytes.fromhex(keccak_hex(name.encode())[2:42]).rjust(32, b"\0")
        for place in places:
            # Solar leaves 20 bytes for an address, solc always 32.
            code[place["start"] : place["start"] + place["length"]] = value[-place["length"] :]
    return bytes(code)


SPECIAL: dict[str, tuple[Version, type[SizeGenerator | FlagGenerator]]] = {
    "sizes": (OLDEST_SIZED, SizeGenerator),
    "flags": (OLDEST_FLAGS, FlagGenerator),
}
"""Contracts of one kind only, and the first solc release that accepts them."""


def generate_contract(
    compiler: Compiler, rng: random.Random, *, rare: bool = False, only: str | None = None
) -> Generated | str:
    """Generate and compile one contract; return why the compiler rejected it otherwise."""
    if compiler.name == "vyper":
        outcome = generate_vyper(compiler.path, compiler.version, rng)
        return outcome if isinstance(outcome, str) else Generated(compiler, *outcome)
    settings = (rare_settings if rare else random_settings)(rng, compiler.version)
    # Without an EVM version, solc targets the newest fork it knows.
    can_tstore = compiler.version >= (0, 8, 28) and settings.get("evmVersion") in (None, "cancun")
    create2 = compiler.version >= (0, 6, 2) and settings.get("evmVersion") != "byzantium"
    generator: SizeGenerator | FlagGenerator | _Generator = (
        SPECIAL[only][1](rng)
        if only
        else _Generator(
            rng,
            compiler.version,
            transient=can_tstore,
            create2=create2,
            structured=_picks_newer_coder(rng, compiler.version, settings),
            rare=rare,
            crowded=rare and _moves_variables(settings) and rng.random() < 0.5,
        )
    )
    source = generator.source()
    outputs = ["abi", "evm.deployedBytecode"]
    if compiler.version >= (0, 5, 13):
        outputs.append("storageLayout")
    request = {
        "language": "Solidity",
        "sources": {_SOURCE: {"content": source}},
        "settings": {
            **settings,
            "outputSelection": {_SOURCE: {_CONTRACT: outputs, _PROBE: ["storageLayout"]}},
        },
    }
    output = run_standard_json(compiler, request)
    if output is None:
        return CRASHED
    for problem in output.get("errors", []):
        message = problem["message"]
        if "too deep" in message:
            return "stack too deep"
        if problem["severity"] == "error" or _LOOSE_MUTABILITY in message:
            return message.splitlines()[0]
    contract = output["contracts"][_SOURCE][_CONTRACT]
    probe = output["contracts"][_SOURCE].get(_PROBE, {})
    code = deploy(contract)
    if len(code) > MAX_CODE_SIZE:
        return "larger than EIP-170 allows"
    return Generated(
        compiler,
        settings,
        source,
        code,
        contract["abi"],
        generator.storage_truth(contract.get("storageLayout"), probe.get("storageLayout")),
        count_instructions(contract["evm"]["deployedBytecode"].get("sourceMap")),
    )


def generate_contracts(
    compilers: list[Compiler],
    count: int,
    *,
    seed: int,
    jobs: int = 4,
    rare: bool = False,
    only: str | None = None,
) -> tuple[list[Generated], dict[str, int]]:
    """Generate `count` contracts, spread evenly over `compilers`, and count the rejected programs.

    The same arguments give the same contracts. A program its compiler rejects is replaced, but a
    compiler that rejects `_MAX_REJECTED` in a row is an error, not a reason to try forever.
    """
    if only and any(c.name == "vyper" or c.version < SPECIAL[only][0] for c in compilers):
        oldest = ".".join(map(str, SPECIAL[only][0]))
        raise ValueError(f"contracts with {only} need solc {oldest} or newer")
    rejected: Counter[str] = Counter()
    gave_up: list[ValueError] = []

    def generate(index: int) -> Generated:
        rng = random.Random(f"{seed}:{index}")
        compiler = compilers[index % len(compilers)]
        for _ in range(_MAX_REJECTED):
            if gave_up:
                raise gave_up[0]
            outcome = generate_contract(compiler, rng, rare=rare, only=only)
            if not isinstance(outcome, str):
                return outcome
            rejected[outcome] += 1
        gave_up.append(
            ValueError(
                f"{compiler.path} rejected {_MAX_REJECTED} programs in a row, the last one: {outcome}"
            )
        )
        raise gave_up[0]

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        contracts = list(pool.map(generate, range(count)))
    return contracts, dict(rejected.most_common())


def generate_catalog(
    db_path: Path,
    compilers: list[Compiler],
    count: int,
    *,
    seed: int,
    jobs: int = 4,
    rare: bool = False,
    only: str | None = None,
) -> dict[str, Any]:
    """Add `count` contracts of `generate_contracts` to a dev catalog."""
    cli_bin = find_rust_cli()
    mark_split(db_path, "dev")
    contracts, rejected = generate_contracts(
        compilers, count, seed=seed, jobs=jobs, rare=rare, only=only
    )
    rows, ground_truth = [], {}
    for index, contract in enumerate(contracts):
        # Not a real address: the catalog links code to its ground truth by address.
        address = keccak_hex(contract.code)[:42]
        rows.append({"address": address, "bytecode": "0x" + contract.code.hex()})
        ground_truth[address] = {
            "source_provider": "generated",
            "contract_name": f"Generated{index}",
            "compiler": contract.compiler.name,
            "compiler_version": contract.compiler.full_version,
            "abi_json": json.dumps(contract.abi),
            "sources_json": json.dumps(
                {
                    "files": {_SOURCE: contract.source},
                    "storageLayout": contract.storage_layout,
                    "compilerSettings": contract.settings,
                    "ownInstructions": contract.own_instructions,
                }
            ),
            "match_type": "exact_match",
        }
    ingest_verified_contracts(rows, ground_truth, db_path, cli_bin, source="generated")
    return {"generated": len(rows), "rejected": rejected}
