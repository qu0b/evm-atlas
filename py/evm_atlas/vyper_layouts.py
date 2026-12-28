"""Storage layouts of Vyper contracts in the format of solc's `storageLayout`, which the scorers read.

Vyper prints slots and names of types from 0.2.16 on, but not what a struct contains. Older releases print
nothing. The sources tell both, because every release follows one of two schemes:

- Up to 0.2.12 each variable has one slot. An array, a struct, or a text lies behind the hash of that slot, like
  the elements of a dynamic array of solc, and the same holds for what is inside of it.
- From 0.2.13 on variables lie one after another, with as many slots as they need, behind the locks.

A value never shares its slot. In solc's format only structs begin in a new slot, so an array of values that are
smaller than a slot becomes one of structs with a single member.
"""

from __future__ import annotations

import ast
import io
import json
import math
import re
import subprocess
import tempfile
import tokenize
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .sourcify import compiler_input
from .storage_truth import UNUSED

if TYPE_CHECKING:
    from .generated import Compiler  # which needs the layouts for its own contracts

Version = tuple[int, int, int]

# What the compiler printed stays in the layout under this name, for a later run.
PRINTED = "printed"
LOCK = "nonreentrant lock"
FIRST_PRINTED: Version = (0, 2, 16)
# Releases without a printed layout whose rules were compared with the code that they make. Nobody has looked
# at the two in between.
_ONE_SLOT_EACH = ((0, 1, 0), (0, 2, 12))
_IN_A_ROW = ((0, 2, 15), (0, 2, 15))
# Until then a text had one slot more than it needs.
_FIRST_TIGHT_TEXT: Version = (0, 3, 0)
# Before, each function with a lock had a slot of its own, and the printed layout has only the last one of a key.
_FIRST_SHARED_LOCK: Version = (0, 3, 1)
# Where the locks of the older scheme are: from this slot on, and later behind the variables.
_FAR_LOCKS = ((0, 1, 0), (0, 2, 8), 0xFFFFFF)
_FIRST_LOCK_BEHIND: Version = (0, 2, 11)
# Before, locks in transient storage were printed as if they were in storage, and there were no modules.
_FIRST_WITH_SECTION: Version = (0, 4, 0)
_EVM_PRAGMA = re.compile(r"^#\s*pragma\s+evm-version\s+(\w+)", re.MULTILINE)
# Sourcify keeps slots as floating point numbers, so several variables behind a huge array seem to share one.
_FIRST_ROUNDED = 1 << 53
_TIMEOUT_SECONDS = 120
_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_LARGEST = re.compile(r"MAX_UINT256|max_value\((u?)int(\d+)\)")
_NUMBER = re.compile(r"(u?)int(\d+)")
_BYTES = re.compile(r"bytes(\d+)")
# Types of 0.1 that stand for a number with a unit.
_WITH_UNIT = ("timestamp", "timedelta", "wei_value")
# What the printed names of types have around them, by release.
_SPELLINGS = (
    (re.compile(r"\s*declaration object"), ""),
    (re.compile(r"\b(?:enum|flag) \w+\([^()]*\)"), "uint256"),
    (re.compile(r"(?:\binterface )?[^\s\[\],]+\.vyi\b"), "address"),
    (re.compile(r"\binterface (?=\w)"), ""),
)
_SECTIONS = {"storage_layout", "transient_storage_layout", "code_layout"}
_NOT_STORED = ("constant", "immutable", "transient", "event")
_BLOCKS = ("struct", "event", "interface", "contract", "enum", "flag", "def")


class Unsupported(Exception):
    """Something that these rules do not cover."""


@dataclass
class Declarations:
    """What one file declares, in this order."""

    variables: dict[str, str] = field(default_factory=dict)  # name to type
    structs: dict[str, dict[str, str]] = field(default_factory=dict)
    transient: set[str] = field(default_factory=set)
    constants: dict[str, str] = field(default_factory=dict)
    enums: set[str] = field(default_factory=set)
    addresses: set[str] = field(default_factory=set)  # interfaces, and whatever is imported
    locks: list[str] = field(default_factory=list)  # the key of each function that has one
    used: set[str] = field(default_factory=set)  # variables that code can reach after deployment


def _lines(source: str) -> Iterator[tuple[int, list[str]]]:
    """The logical lines with their depth, as tokens without comments."""
    depth, line = 0, []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.INDENT:
            depth += 1
        elif token.type == tokenize.DEDENT:
            depth -= 1
        elif token.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
            if line:
                yield depth, line
            line = []
        elif token.type not in (tokenize.COMMENT, tokenize.NL):
            line.append(token.string)


def _unwrap(tokens: list[str]) -> tuple[list[str], set[str]]:
    """Take `public(..)`, `constant(..)`, and the like off a type, and return them with it."""
    around: set[str] = set()
    while len(tokens) > 2 and tokens[0] in ("public", "reentrant", *_NOT_STORED):
        if tokens[1] != "(" or tokens[-1] != ")":
            break
        around.add(tokens[0])
        tokens = tokens[2:-1]
    return tokens, around


def declarations(source: str) -> Declarations:
    """Read a file. Vyper splits its sources with Python's own `tokenize`, so any that it accepts will do."""
    found = Declarations()
    block, name = "", ""
    try:
        lines = list(_lines(source))
    except (tokenize.TokenError, SyntaxError) as error:
        raise Unsupported("source") from error
    for depth, line in lines:
        if depth == 0:
            is_block = line[0] in _BLOCKS and len(line) > 2 and line[1].isidentifier()
            block, name = line[:2] if is_block else ("", "")
            if block == "struct":
                found.structs[name] = {}
            elif block in ("enum", "flag"):
                found.enums.add(name)
            elif block in ("interface", "contract"):
                found.addresses.add(name)
            elif line[0] == "@" and line[1] == "nonreentrant":
                found.locks.append(line[3].strip("\"'") if len(line) > 3 else "")
            elif line[0] in ("import", "from"):
                found.addresses.update(text for text in line if text.isidentifier())
            elif len(line) > 2 and line[1] == ":" and line[0] != "implements" and line[2] != "{":
                end = line.index("=") if "=" in line else len(line)
                kind, around = _unwrap(line[2:end])
                if "constant" in around:
                    found.constants[line[0]] = " ".join(line[end + 1 :])
                elif "transient" in around:
                    found.transient.add(line[0])
                elif around.isdisjoint(_NOT_STORED):
                    found.variables[line[0]] = " ".join(kind)
                    if "public" in around:
                        found.used.add(line[0])
        elif block == "struct" and len(line) > 2 and line[1] == ":":
            found.structs[name][line[0]] = " ".join(line[2:])
        if block == "def" and name != "__init__":
            texts = zip(line, line[1:], line[2:], strict=False)
            found.used.update(last for one, dot, last in texts if (one, dot) == ("self", "."))
    return found


def _together(files: Mapping[str, Declarations], main: str) -> Declarations:
    """The declarations of `main`, and the types of all other files that do not contradict each other."""
    result = Declarations(**vars(files[main]))
    result.structs, result.constants = dict(result.structs), dict(result.constants)
    for table in ("structs", "constants"):
        mine = getattr(result, table)
        others: dict[str, list[Any]] = {}
        for path, file in files.items():
            if path != main:
                for name, value in getattr(file, table).items():
                    others.setdefault(name, []).append(value)
        for name, values in others.items():
            if name not in mine and all(value == values[0] for value in values):
                mine[name] = values[0]
    result.enums = set().union(*(file.enums for file in files.values()))
    result.addresses = set().union(*(file.addresses for file in files.values()))
    return result


class _Types:
    """Writes types as solc does. `one_slot_each` selects the older scheme."""

    def __init__(self, known: Declarations, release: Version) -> None:
        self.known = known
        self.one_slot_each = release <= _ONE_SLOT_EACH[1]
        self.spare = int(release < _FIRST_TIGHT_TEXT)
        self.types: dict[str, dict[str, Any]] = {}

    def number(self, node: ast.expr, depth: int = 0) -> int:
        """The length of an array: a number, a constant, or something calculated from them."""
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name) and node.id in self.known.constants and depth < 20:
            return self.number(_parsed(self.known.constants[node.id]), depth + 1)
        largest = _LARGEST.fullmatch(ast.unparse(node))
        if largest:
            return 2 ** (int(largest[2] or 256) - (largest[1] == "")) - 1
        if isinstance(node, ast.BinOp):
            left, right = self.number(node.left, depth + 1), self.number(node.right, depth + 1)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.FloorDiv | ast.Div) and right:
                return left // right
            if isinstance(node.op, ast.Pow) and 0 <= right <= 256 and abs(left) <= 256:
                return left**right
        raise Unsupported("length")

    def slots(self, kind: str) -> int:
        return (int(self.types[kind]["numberOfBytes"]) + 31) // 32

    def taken(self, kind: str) -> int:
        """How far the next variable is. Vyper up to 0.3.7 divides floating point numbers, which are not exact for
        arrays as large as `Point[10**29]`."""
        return math.ceil(int(self.types[kind]["numberOfBytes"]) / 32)

    def _add(self, name: str, encoding: str, label: str, size: int, **more: Any) -> str:
        entry = {"encoding": encoding, "label": label, "numberOfBytes": str(size), **more}
        self.types[name] = entry
        return name

    def value(self, label: str, size: int) -> str:
        return self._add(label, "inplace", label, size)

    def struct(self, label: str, members: list[tuple[str, str]], spare: int = 0) -> str:
        entries, slot = [], 0
        for name, kind in members:
            entry = {"label": name, "offset": self.offset(kind), "slot": str(slot), "type": kind}
            entries.append(entry)
            slot += self.slots(kind)
        return self._add(label, "inplace", label, 32 * (slot + spare), members=entries)

    def offset(self, kind: str) -> int:
        """`bytes4` and the like are the upper bytes of their slot."""
        match = _BYTES.fullmatch(kind)
        return 32 - int(match[1]) if match else 0

    def in_a_row(self, element: str, count: int) -> str:
        """`count` elements, each in slots of its own."""
        if int(self.types[element]["numberOfBytes"]) % 32:
            element = self.struct(f"struct {element} alone", [("value", element)])
        size = 32 * self.slots(element) * count
        label = f"{self.types[element]['label']}[{count}]"
        return self._add(label, "inplace", label, size, base=element)

    def behind_hash(self, element: str) -> str:
        if int(self.types[element]["numberOfBytes"]) % 32:
            element = self.struct(f"struct {element} alone", [("value", element)])
        label = f"{self.types[element]['label']}[]"
        return self._add(label, "dynamic_array", label, 32, base=element)

    def named(self, name: str) -> str:
        """A type that is only a name."""
        match = _NUMBER.fullmatch(name)
        if match:
            return self.value(name, int(match[2]) // 8)
        match = _BYTES.fullmatch(name)
        if match:
            return self.value(name, int(match[1]))
        if name in ("address", "bool"):
            return self.value(name, 20 if name == "address" else 1)
        if name == "decimal":
            return self.value("int168", 21)
        if name in self.known.structs:
            struct = f"struct {name}"
            if struct not in self.types:
                members = self.known.structs[name].items()
                self.struct(struct, [(member, self.read(text)) for member, text in members])
            return self.behind_hash(struct) if self.one_slot_each else struct
        if name in self.known.enums or name in _WITH_UNIT:
            return self.value("uint256", 32)
        if name in self.known.addresses:
            return self.value("address", 20)
        raise Unsupported(name)

    def text(self, capacity: int) -> str:
        """The length and then the bytes."""
        number = self.value("uint256", 32)
        if self.one_slot_each:
            return self.behind_hash(number)
        data = self.in_a_row(self.value("bytes32", 32), (capacity + 31) // 32)
        members = [("length", number), ("data", data)]
        return self.struct(f"struct text of {capacity}", members, self.spare)

    def key(self, node: ast.expr) -> str:
        if isinstance(node, ast.Subscript):  # only texts can be keys like that
            return self._add("string", "bytes", "string", 32)
        return self.read(node)

    def mapping(self, arguments: list[ast.expr]) -> str:
        if len(arguments) != 2:
            raise Unsupported("mapping")
        key, value = self.key(arguments[0]), self.read(arguments[1])
        label = f"mapping({self.types[key]['label']} => {self.types[value]['label']})"
        return self._add(label, "mapping", label, 32, key=key, value=value)

    def read(self, given: str | ast.expr) -> str:
        node = _parsed(given) if isinstance(given, str) else given
        if isinstance(node, ast.Name):
            return self.named(node.id)
        if isinstance(node, ast.Attribute):  # of another module
            return self.named(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "map":
                return self.mapping(node.args)
            if node.func.id in ("address", "uint256", "int128", "decimal", "bytes32"):
                return self.named(node.func.id)  # `uint256(wei)`
        if not isinstance(node, ast.Subscript):
            raise Unsupported("type")
        outer, inner = node.value, node.slice
        name = outer.id if isinstance(outer, ast.Name) else ""
        if name == "HashMap" and isinstance(inner, ast.Tuple):
            return self.mapping(inner.elts)
        if isinstance(inner, ast.Tuple):
            if name == "DynArray" and len(inner.elts) == 2 and not self.one_slot_each:
                element, count = self.read(inner.elts[0]), self.number(inner.elts[1])
                items = self.in_a_row(element, count)
                label = f"struct DynArray of {items}"
                return self.struct(label, [("length", self.value("uint256", 32)), ("items", items)])
            if isinstance(outer, ast.Subscript):  # 0.2.16 to 0.3.1 print these arguments twice
                return self.read(outer)
            raise Unsupported("type")
        count = self.number(inner)
        if name in ("String", "Bytes", "string", "bytes"):
            return self.text(count)
        element = self.read(outer)
        return self.behind_hash(element) if self.one_slot_each else self.in_a_row(element, count)


def _parsed(text: str) -> ast.expr:
    try:
        return ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError) as error:
        raise Unsupported("syntax") from error


def _stored(printed: Mapping[str, Any]) -> Mapping[str, Any]:
    """The part of a printed layout about storage. From 0.3.4 on it has sections, but not empty ones."""
    return printed.get("storage_layout", {}) if printed.keys() & _SECTIONS else printed


def _printed(layout: Mapping[str, Any], prefix: str = "") -> Iterator[tuple[str, str, int]]:
    """Name, type, and slot of all that Vyper lists. Modules are nested from 0.4.0 on."""
    for name, entry in layout.items():
        if not isinstance(entry, dict):
            raise Unsupported("printed layout")
        if "slot" in entry and isinstance(entry.get("type"), str):
            yield prefix + name, entry["type"], int(entry["slot"])
        else:
            yield from _printed(entry, f"{prefix}{name}.")


def _derived(
    known: Declarations, release: Version, types: _Types
) -> Iterator[tuple[str, str, int]]:
    """Where a release puts its variables that does not print it."""
    first = slot = 0
    count = len(known.locks)  # one for each function
    if types.one_slot_each:
        count = len(set(known.locks))
        far = _FAR_LOCKS[0] <= release <= _FAR_LOCKS[1]
        first = _FAR_LOCKS[2] if far else len(known.variables)
        if count and not far and release < _FIRST_LOCK_BEHIND:
            raise Unsupported("locks")
    else:
        slot = count
    for lock in range(first, first + count):
        yield LOCK, "", lock
    for name, text in known.variables.items():
        yield name, text, slot
        slot += 1 if types.one_slot_each else types.taken(types.read(text))


def _spelled(printed: str) -> str:
    """A printed type as the sources write it."""
    for pattern, text in _SPELLINGS:
        printed = pattern.sub(text, printed)
    return printed


def has_rules(release: Version) -> bool:
    return any(first <= release <= last for first, last in (_ONE_SLOT_EACH, _IN_A_ROW))


def vyper_layout(
    sources: Mapping[str, str],
    main: str,
    release: Version,
    printed: Mapping[str, Any] | None = None,
    evm_version: str = "",
) -> dict[str, Any]:
    """The layout of the contract in the file `main`: what its compiler `printed`, or else what its rules say."""
    known = _together({path: declarations(text) for path, text in sources.items()}, main)
    types = _Types(known, release)
    if printed is None:
        if not has_rules(release):
            raise Unsupported("release")
        entries = list(_derived(known, release, types))
    else:
        entries = [
            (LOCK, "", slot) if "nonreentrant" in text else (name, text, slot)
            for name, text, slot in _printed(_stored(printed))
            if name not in known.transient  # 0.3.10 lists them as storage all the same
        ]
        if release < _FIRST_SHARED_LOCK:
            last = max((slot for name, _, slot in entries if name == LOCK), default=-1)
            entries = [entry for entry in entries if entry[0] != LOCK]
            entries += [(LOCK, "", slot) for slot in range(last + 1)]  # in front of all variables
        pragma = _EVM_PRAGMA.search(sources[main])
        if release < _FIRST_WITH_SECTION and (pragma[1] if pragma else evm_version) == "cancun":
            entries = [entry for entry in entries if entry[0] != LOCK]
    storage, end = [], 0
    for name, text, slot in sorted(entries, key=lambda entry: entry[2]):
        kind = types.read(_spelled(text) if text else "uint256")
        if slot < end:  # a struct or a constant with the same name in another file
            raise Unsupported("overlap")
        end = slot + min(types.slots(kind), types.taken(kind))
        entry = {"label": name, "slot": str(slot), "offset": types.offset(kind), "type": kind}
        if name != LOCK and "." not in name and name not in known.used:
            entry[UNUSED] = True
        storage.append(entry)
    return {"storage": storage, "types": types.types}


def _print(
    compiler: Compiler, sources: Mapping[str, str], main: str, settings: Mapping[str, Any]
) -> dict[str, Any] | None:
    """What `compiler` prints for the contract, or None if it refuses it."""
    arguments = []
    if settings.get("evmVersion"):
        arguments += ["--evm-version", str(settings["evmVersion"])]
    with tempfile.TemporaryDirectory(prefix="evm-atlas-vyper-") as directory:
        root = Path(directory).resolve()
        folders = settings.get("search_paths")
        try:
            for path, text in sources.items():
                file = (root / path.lstrip("/")).resolve()
                if not file.is_relative_to(root):
                    return None
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
            for folder in folders if isinstance(folders, list) else ():
                inside = (root / str(folder)).resolve()
                if compiler.version >= _FIRST_WITH_SECTION and inside.is_relative_to(root):
                    inside.mkdir(parents=True, exist_ok=True)  # Vyper refuses a missing one
                    arguments += ["-p", str(inside)]
            result = subprocess.run(
                [compiler.path, "-f", "layout", *arguments, main.lstrip("/")],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
            )
            line = next((x for x in result.stdout.splitlines() if x.startswith("{")), None)
            return json.loads(line) if line and result.returncode == 0 else None
        except (subprocess.TimeoutExpired, OSError, ValueError):  # also a path that cannot exist
            return None


def refine_vyper_layout(
    given: Any, layout: dict[str, Any] | None, compilers: Sequence[Compiler]
) -> tuple[dict[str, Any], Counter[str]] | str:
    """The layout of a Vyper contract in solc's format, or why there is none.

    `given` is what Sourcify has: `stdJsonInput` and `compilation`. `layout` is what the catalog has: nothing,
    what the compiler printed, or what an earlier run made of it.
    """
    request, compilation = compiler_input(given)
    version = _VERSION.match(str(compilation.get("compilerVersion")))
    texts = {path: source["content"] for path, source in request.get("sources", {}).items()}
    main = str(compilation.get("fullyQualifiedName") or "").rpartition(":")[0]
    main = main if main in texts else next(iter(texts), "") if len(texts) == 1 else ""
    if not main or version is None:
        return "no_sources"
    release = (int(version[1]), int(version[2]), int(version[3]))
    settings = request.get("settings") or {}
    printed = layout.get(PRINTED) if layout and "storage" in layout else layout
    try:
        if printed and printed is layout:
            if any(slot >= _FIRST_ROUNDED for _, _, slot in _printed(_stored(printed))):
                printed = None
        if printed is None and release >= FIRST_PRINTED:
            compiler = next((c for c in compilers if c.version == release), None)
            if compiler is None:
                return "no_compiler"
            printed = _print(compiler, texts, main, settings)
            if printed is None:
                return "refused"
        made = vyper_layout(texts, main, release, printed, str(settings.get("evmVersion")))
    except (Unsupported, RecursionError):
        return "layout_refused"
    variables = [entry for entry in made["storage"] if entry["label"] != LOCK]
    counts = Counter(
        variables=len(variables),
        unused_variables=sum(UNUSED in entry for entry in variables),
        derived=int(printed is None),
        vyper=1,
    )
    return made | ({} if printed is None else {PRINTED: printed}), counts
