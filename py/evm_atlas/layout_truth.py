"""Complete the storage layouts of a catalog with what solc leaves out, from the syntax trees of the sources.

`StateStorage storage $; assembly { $.slot := POSITION }` is how diamonds and ERC-7201 keep variables, and
solc's `storageLayout` omits them. Without them a recovered member cannot be judged, and a missed one is not
noticed. The syntax tree tells which struct goes where, and a small contract that declares these structs as
ordinary variables makes solc print their layouts. Assembly can also hash the slot of a struct with a key, as
Solady's sets do, and a layout shows only the members that the struct declares. Such structs get a mark.

A layout also lists variables that nothing uses, and no analysis can find those. So variables and members of
structs get a mark if no function mentions them that the contract can run. A mention is no proof that the
optimizer keeps the access, so what is left can still be impossible to find.

Only functions that the contract itself can run count: not its constructor, nor those of contracts that it
deploys. A slot that is not a constant is left out: an element of some array, or an argument from outside.

solc before 0.5.13 prints no layout at all. `older_layouts` makes one from the syntax tree. Vyper prints another
format, or nothing, and `vyper_layouts` makes one of that.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property, partial
from pathlib import Path
from typing import Any, NamedTuple

import httpx

from .generated import Compiler, Version, run_standard_json
from .limits import LIMITS
from .older_layouts import (
    DERIVED,
    FIRST_WITH_LAYOUT,
    FIRST_WITH_OVERRIDES,
    FIRST_WITH_TREE,
    accepted_by_later,
    layout_from_tree,
    modernize,
)
from .sourcify import fetch_sourcify_contract
from .split import is_blind, keccak_hex
from .storage_truth import KEYED, PLACED, UNUSED
from .vyper_layouts import FIRST_PRINTED, refine_vyper_layout

_WORD = 1 << 256
_MAX_DEPTH = 32
_MAX_ADDRESSES = 3
_PROBE = "__structs.sol"
_SUFFIX = ":placed"  # behind the name, because its beginning tells the kind of type
_KEPT_SETTINGS = ("remappings", "evmVersion")
_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
_OPERATIONS: dict[str, Callable[[int, int], int]] = {
    "+": lambda a, b: a + b,
    "-": lambda a, b: a - b,
    "*": lambda a, b: a * b,
    "&": lambda a, b: a & b,
    "|": lambda a, b: a | b,
    "^": lambda a, b: a ^ b,
    "<<": lambda a, b: a << min(b, 256),
    ">>": lambda a, b: a >> min(b, 256),
}


class NotConstant(Exception):
    """The value of an expression depends on more than the sources."""


class Placed(NamedTuple):
    file: str
    struct: str  # as other files write it: `Library.Name`
    slot: int


def _nodes(tree: Any) -> Iterator[dict[str, Any]]:
    todo = [tree]
    while todo:
        item = todo.pop()
        if isinstance(item, dict):
            if "nodeType" in item:
                yield item
            todo.extend(item.values())
        elif isinstance(item, list):
            todo.extend(item)


def _is(node: Any, *kinds: str) -> bool:
    return isinstance(node, dict) and node.get("nodeType") in kinds


def _yul_number(node: Any) -> int | None:
    if not _is(node, "YulLiteral") or node.get("kind") != "number":
        return None
    return int(node["value"], 0)


def _type(expression: Any) -> str:
    known = expression.get("typeDescriptions") if isinstance(expression, dict) else None
    return str((known or {}).get("typeString"))


def _assigned(function: Any) -> set[int]:
    """The variables that get another value than their first one, in assembly too."""
    found = set()
    for node in _nodes(function):
        if _is(node, "Assignment"):
            targets = [node["leftHandSide"], *(node["leftHandSide"].get("components") or ())]
            found |= {t.get("referencedDeclaration") for t in targets if t}
        elif _is(node, "UnaryOperation") and node["operator"] in ("++", "--", "delete"):
            found.add(node["subExpression"].get("referencedDeclaration"))
        elif _is(node, "InlineAssembly"):
            names = {r["src"]: r["declaration"] for r in node.get("externalReferences") or ()}
            for part in _nodes(node.get("AST")):
                if _is(part, "YulAssignment"):
                    found |= {names.get(v["src"]) for v in part["variableNames"]}
    return found - {None}


class _Program:
    """The syntax trees of all files, and which functions the contract `name` in `file` can run."""

    def __init__(
        self, trees: Mapping[str, Any], file: str, name: str, *, old: bool = False
    ) -> None:
        self.nodes: dict[int, dict[str, Any]] = {}
        self.files: dict[int, str] = {}
        self.contracts: dict[int, dict[str, Any]] = {}  # that a function belongs to
        for path, tree in trees.items():
            for node in _nodes(tree):
                if isinstance(node.get("id"), int):
                    self.nodes[node["id"]], self.files[node["id"]] = node, path
                if _is(node, "ContractDefinition"):
                    self.contracts |= {part["id"]: node for part in node["nodes"] if "id" in part}
        targets = [
            n for n in _nodes(trees[file]) if _is(n, "ContractDefinition") and n["name"] == name
        ]
        self.order: list[int] = targets[0]["linearizedBaseContracts"] if targets else []
        self.bases = set(self.order)
        if old:
            modernize(self.nodes, self.order)
        self.variables: dict[str, set[int]] = {}  # inherited ones too, by name
        for number, node in self.nodes.items():
            if node.get("stateVariable") and self.contracts.get(number, {}).get("id") in self.bases:
                self.variables.setdefault(node["name"], set()).add(number)
        self.functions = self._reachable()
        self.calls: dict[int, list[dict[str, Any]]] = {}
        for function in self.functions:
            for node in _nodes(function):
                if _is(node, "FunctionCall"):
                    called = node["expression"].get("referencedDeclaration")
                    self.calls.setdefault(called, []).append(node)

    def _runs_here(self, node: dict[str, Any]) -> bool:
        """Whether a function that is mentioned is part of the contract's code, if it is called."""
        contract = self.contracts.get(node["id"])
        if contract is None or contract["id"] in self.bases:
            return True
        is_library = contract["contractKind"] == "library"
        return is_library and node.get("visibility") in ("internal", "private")

    def _reachable(self) -> list[dict[str, Any]]:
        callables = ("FunctionDefinition", "ModifierDefinition")
        own = [
            node
            for number, node in self.nodes.items()
            if _is(node, *callables)
            and self.contracts.get(number, {}).get("id") in self.bases
            and node.get("kind") != "constructor"
        ]
        overrides: dict[int, list[int]] = {}
        for node in own:
            for base in node.get("baseFunctions") or node.get("baseModifiers") or ():
                overrides.setdefault(base, []).append(node["id"])
        todo = [
            node["id"]
            for node in own
            if node.get("visibility") in ("public", "external") and node["id"] not in overrides
        ]
        seen: set[int] = set()
        while todo:
            number = todo.pop()
            node = self.nodes.get(number)
            if number in seen or not _is(node, *callables) or not self._runs_here(node):
                continue
            seen.add(number)
            for part in _nodes(node):
                # `token.balanceOf(..)` calls another contract, even if this one inherits the function.
                if _is(part, "InlineAssembly") or _type(part.get("expression")).startswith(
                    "contract "
                ):
                    continue
                for key in ("referencedDeclaration", "function"):  # the second is of an operator
                    if not isinstance(called := part.get(key), int):
                        continue
                    # `hook()` runs the last override. `super.hook()` can be any but the last.
                    todo.extend(overrides.get(called, ()))
                    if called not in overrides or not _is(part, "Identifier"):
                        todo.append(called)
        return [self.nodes[number] for number in sorted(seen)]

    def _value(self, node: Any, local: Mapping[int, Any], depth: int = 0) -> int | bytes:
        """What a constant expression is, with the first values of `local` variables."""
        if depth > _MAX_DEPTH or not isinstance(node, dict):
            raise NotConstant
        value = partial(self._value, local=local, depth=depth + 1)
        number = partial(self._number, local=local, depth=depth + 1)
        kind = node.get("nodeType")
        if kind == "Literal":
            if node.get("kind") != "number":
                return bytes.fromhex(node.get("hexValue") or "")
            return int(str(node["value"]).replace("_", ""), 0)
        if kind == "Identifier" or kind == "MemberAccess":
            declared = self.nodes.get(node.get("referencedDeclaration"), {})
            if declared.get("constant"):
                return self._value(declared.get("value"), {}, depth + 1)
            return value(local.get(declared.get("id")))
        if kind == "TupleExpression" and len(node["components"]) == 1:
            return value(node["components"][0])
        if kind == "UnaryOperation" and node["operator"] == "~":
            return _WORD - 1 - number(node["subExpression"])
        if kind == "BinaryOperation" and node["operator"] in _OPERATIONS:
            left, right = number(node["leftExpression"]), number(node["rightExpression"])
            return _OPERATIONS[node["operator"]](left, right) % _WORD
        if kind == "FunctionCall":
            return self._result(node, local, depth)
        raise NotConstant

    def _number(self, node: Any, local: Mapping[int, Any], depth: int = 0) -> int:
        value = self._value(node, local, depth)
        if not isinstance(value, int):
            raise NotConstant
        return value

    def _result(self, node: dict[str, Any], local: Mapping[int, Any], depth: int) -> int | bytes:
        called, given = node["expression"], node["arguments"]
        function = self.nodes.get(called.get("referencedDeclaration"))
        if _is(
            function, "FunctionDefinition"
        ):  # `function _slot() returns (bytes32) { return X; }`
            body = (function.get("body") or {}).get("statements") or ()
            if given or len(body) != 1 or not _is(body[0], "Return"):
                raise NotConstant
            return self._value(body[0].get("expression"), {}, depth + 1)
        values = [self._value(item, local, depth + 1) for item in given]
        name = called.get("name") or called.get("memberName")
        if node.get("kind") == "typeConversion" and len(values) == 1:
            if isinstance(values[0], bytes) and _type(node).startswith("bytes32"):
                return int.from_bytes(values[0][:32].ljust(32, b"\0"), "big")
            return values[0]
        if name == "keccak256" and len(values) == 1 and isinstance(values[0], bytes):
            return int(keccak_hex(values[0]), 16)
        if name == "encode" and all(isinstance(v, int) for v in values):
            return b"".join(v.to_bytes(32, "big") for v in values)
        if name == "encodePacked" and all(isinstance(v, bytes) for v in values):
            return b"".join(values)
        raise NotConstant

    def _struct(self, variable: Any) -> dict[str, Any] | None:
        kind = (variable or {}).get("typeName") or {}
        path = kind.get("pathNode") or {}
        number = kind.get("referencedDeclaration") or path.get("referencedDeclaration")
        struct = self.nodes.get(number)
        return struct if _is(struct, "StructDefinition") else None

    def placed(self) -> tuple[set[Placed], int]:
        """The structs at constant slots, and how many other places there are."""
        found: set[Placed] = set()
        unknown = 0
        for function in self.functions:
            local: dict[int, Any] = {}
            for node in _nodes(function):
                if _is(node, "VariableDeclarationStatement") and len(node["declarations"]) == 1:
                    if node["declarations"][0] and node.get("initialValue"):
                        local[node["declarations"][0]["id"]] = node["initialValue"]
            # `slot = keccak256(abi.encodePacked(key, slot))` makes a store for each key.
            changed = _assigned(function)
            local = {number: value for number, value in local.items() if number not in changed}
            for struct, slot in self._assignments(function):
                sites = [(slot, local)]
                if isinstance(slot, int):
                    sites = [(local.get(slot), local)] if slot in local else []
                    if slot not in changed:
                        sites = sites or self._arguments(function, slot)
                    sites = sites or [(None, local)]
                for expression, around in sites:
                    try:
                        at = self._number(expression, around)
                    except (NotConstant, KeyError, TypeError, ValueError):
                        unknown += 1
                        continue
                    name = struct.get("canonicalName") or struct["name"]
                    found.add(Placed(self.files[struct["id"]], name, at))
        return found, unknown

    @cached_property
    def used(self) -> set[int]:
        """The numbers of the variables and members of structs that those functions name.

        A getter reads a public variable. It returns all members of a struct that have a value type.
        """
        found = set()
        for function in self.functions:
            for node in _nodes(function):
                found.add(node.get("referencedDeclaration"))
                if _is(node, "InlineAssembly"):
                    found |= {r["declaration"] for r in node.get("externalReferences") or ()}
        for number, node in self.nodes.items():
            if node.get("stateVariable") and node.get("visibility") == "public":
                found.add(number)
                found |= {m["id"] for m in (self._struct(node) or {"members": ()})["members"]}
        return found

    def used_members(self) -> set[tuple[str, str]]:
        """The same members as `Library.Name` and the member."""
        return {
            (struct.get("canonicalName") or struct["name"], member["name"])
            for struct in self.nodes.values()
            if _is(struct, "StructDefinition")
            for member in struct["members"]
            if member["id"] in self.used
        }

    def is_used(self, entry: Mapping[str, Any]) -> bool:
        """Whether those functions name the variable of a layout.

        Its number tells which one it is, if the same release made the layout. Names of private ones can repeat.
        """
        named = self.variables.get(str(entry.get("label")), set())
        return bool(self.used & ({entry.get("astId")} & named or named))

    def keyed_structs(self) -> set[str]:
        """The structs whose slot assembly hashes together with more bytes, as `Library.Name`.

        Only ranges at literal addresses are followed, and only within one block of assembly.
        """
        found: set[int] = set()
        same: list[tuple[int, int]] = []  # `a.slot := b.slot` gives a struct another type
        for function in self.functions:
            for assembly in _nodes(function):
                if not _is(assembly, "InlineAssembly"):
                    continue
                names = {r["src"]: r for r in assembly.get("externalReferences") or ()}

                def struct_at(node: Any, names: Mapping[str, Any] = names) -> int | None:
                    name = names.get(node.get("src")) if _is(node, "YulIdentifier") else None
                    if not name or not (name.get("isSlot") or name.get("suffix") == "slot"):
                        return None
                    return (self._struct(self.nodes.get(name["declaration"])) or {}).get("id")

                words: dict[int, int | None] = {}  # where the slot of which struct is in memory
                parts = _nodes(assembly.get("AST"))
                for node in sorted(parts, key=lambda n: int(n["src"].split(":")[0])):
                    if _is(node, "YulAssignment") and len(node["variableNames"]) == 1:
                        pair = struct_at(node["variableNames"][0]), struct_at(node["value"])
                        if pair[0] is not None and pair[1] is not None:
                            same.append((pair[0], pair[1]))
                    if not _is(node, "YulFunctionCall") or len(node["arguments"]) != 2:
                        continue
                    name, (first, second) = node["functionName"]["name"], node["arguments"]
                    if (start := _yul_number(first)) is None:
                        continue
                    if name == "mstore":
                        words = {at: s for at, s in words.items() if abs(at - start) >= 32}
                        words[start] = struct_at(second)
                    elif name == "keccak256" and (size := _yul_number(second) or 0) > 32:
                        inside = range(start, start + size - 31)
                        found |= {s for at, s in words.items() if s is not None and at in inside}
        while more := {b for a, b in same if a in found} - found:
            found |= more
        structs = [self.nodes[number] for number in found]
        return {struct.get("canonicalName") or struct["name"] for struct in structs}

    def _assignments(self, function: dict[str, Any]) -> Iterator[tuple[dict[str, Any], Any]]:
        """Each struct whose slot assembly sets, with an expression or the number of a variable."""
        for assembly in _nodes(function):
            if not _is(assembly, "InlineAssembly"):
                continue
            names = {r["src"]: r for r in assembly.get("externalReferences") or ()}
            for node in _nodes(assembly.get("AST")):
                if not _is(node, "YulAssignment") or len(node["variableNames"]) != 1:
                    continue
                target = names.get(node["variableNames"][0]["src"]) or {}
                if not (target.get("isSlot") or target.get("suffix") == "slot"):
                    continue
                struct = self._struct(self.nodes.get(target["declaration"]))
                if struct is None:
                    continue
                given = node["value"]
                if _is(given, "YulLiteral") and given.get("kind") == "number":
                    yield struct, {"nodeType": "Literal", "kind": "number", "value": given["value"]}
                    continue
                source = names.get(given["src"]) or {}
                variable = self.nodes.get(source.get("declaration"), {})
                if variable.get("constant"):
                    yield struct, variable.get("value")
                elif source.get("isSlot") or source.get("suffix"):
                    yield struct, None  # the place of another variable
                else:
                    yield struct, variable.get("id")

    def _arguments(self, function: dict[str, Any], variable: int) -> list[tuple[Any, dict]]:
        """What calls pass for a parameter, as in `StorageSlot.getAddressSlot(SLOT)`."""
        parameters = [p["id"] for p in (function.get("parameters") or {}).get("parameters", ())]
        if variable not in parameters:
            return []
        at = parameters.index(variable)
        given = []
        for call in self.calls.get(function["id"], ()):
            values = call["arguments"]
            if len(values) == len(parameters) - 1:  # `SLOT.getAddressSlot()`
                values = [call["expression"].get("expression"), *values]
            given.append((values[at] if at < len(values) else None, {}))
        return given


def _release(text: Any) -> Version | None:
    match = _VERSION.match(str(text))
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _compile(compiler: Compiler, request: Any, more: dict[str, str], outputs: Any) -> Any:
    settings = request.get("settings") or {}
    output = run_standard_json(
        compiler,
        {
            "language": "Solidity",
            "sources": request["sources"] | {k: {"content": v} for k, v in more.items()},
            "settings": {k: settings[k] for k in _KEPT_SETTINGS if settings.get(k)}
            | {"outputSelection": outputs},
        },
    )
    errors = [e for e in (output or {}).get("errors") or () if e.get("severity") == "error"]
    return None if output is None or errors else output


def _line(release: Version, compilers: Sequence[Compiler]) -> list[Compiler]:
    """Its own release, or else the later ones of its line: sources often accept them."""
    oldest = max(release, FIRST_WITH_TREE)
    fitting = (c for c in compilers if c.version[:2] == oldest[:2] and c.version >= oldest)
    return sorted(fitting, key=lambda c: c.version)


def _trees(
    release: Version, request: dict[str, Any], compilers: Sequence[Compiler]
) -> tuple[Compiler, dict[str, Any], dict[str, Any]] | str:
    """The syntax trees with the compiler and the request that made them, or why there are none."""
    line = _line(release, compilers)
    if not line:
        return "no_compiler"
    tried = line[:1]
    if release < FIRST_WITH_OVERRIDES:
        texts = {path: source["content"] for path, source in request["sources"].items()}
        later = {path: {"content": accepted_by_later(text)} for path, text in texts.items()}
        request = request | {"sources": later}
        # Each release forbids something more, but the last one accepts the newest syntax.
        tried += line[1:][-1:]
    for compiler in tried:
        output = _compile(compiler, request, {}, {"*": {"": ["ast"]}})
        if output is not None:
            trees = {path: source["ast"] for path, source in output["sources"].items()}
            return compiler, request, trees
    return "refused"


def _probe(placed: Sequence[Placed]) -> str:
    """A contract that declares each struct as an ordinary variable."""
    files = sorted({item.file for item in placed})
    imports = [f"import {json.dumps(file)} as F{n};" for n, file in enumerate(files)]
    variables = [f"F{files.index(p.file)}.{p.struct} internal s{n};" for n, p in enumerate(placed)]
    return "\n".join([*imports, "contract Structs__ {", *variables, "}"])


def _marked(types: dict[str, Any], used: set[tuple[str, str]], keyed: set[str]) -> dict[str, Any]:
    """The same types, with a mark on the members of structs that are not `used`, and on `keyed` structs."""
    result = {}
    for name, kind in types.items():
        if "members" in kind:
            struct = kind["label"].removeprefix("struct ")
            members = [{k: v for k, v in m.items() if k != UNUSED} for m in kind["members"]]
            members = [m if (struct, m["label"]) in used else m | {UNUSED: True} for m in members]
            kind = {k: v for k, v in kind.items() if k != KEYED} | {"members": members}
            if struct in keyed:
                kind[KEYED] = True
        result[name] = kind
    return result


def _renamed(types: dict[str, Any]) -> dict[str, Any]:
    """The types of the probe under names that the contract's own layout does not use."""
    result = {}
    for name, kind in types.items():
        kind = kind | {k: kind[k] + _SUFFIX for k in ("base", "key", "value") if k in kind}
        if "members" in kind:
            kind["members"] = [m | {"type": m["type"] + _SUFFIX} for m in kind["members"]]
        result[name + _SUFFIX] = kind
    return result


def refine_layout(
    given: Any, layout: dict[str, Any] | None, compilers: Sequence[Compiler]
) -> tuple[dict[str, Any], Counter[str]] | str:
    """`layout` with marks and with the structs that the contract places itself, or why not.

    `given` is what Sourcify has: `stdJsonInput` and `compilation`. What an earlier run added is replaced.
    Without a `layout`, one is made if the release was too old to print it.
    """
    given = given if isinstance(given, dict) else {}
    compilation, request = given.get("compilation") or {}, given.get("stdJsonInput") or {}
    file, _, name = str(compilation.get("fullyQualifiedName") or "").rpartition(":")
    release = _release(compilation.get("compilerVersion"))
    if not name or release is None or not request.get("sources"):
        return "no_sources"
    if request.get("language", "Solidity") != "Solidity":
        return "not_solidity"
    newest = max(compilers, key=lambda c: c.version)
    without = layout is None or bool(layout.get(DERIVED))
    if without and (release >= FIRST_WITH_LAYOUT or newest.version < FIRST_WITH_OVERRIDES):
        return "no_layout"
    made = _trees(release, request, compilers)
    if isinstance(made, str):
        return made
    compiler, request, trees = made
    if not file:  # Sourcify does not name the only file of old contracts
        file = next(iter(trees)) if len(trees) == 1 else file
    if file not in trees:
        return "no_sources"
    program = _Program(trees, file, name, old=release < FIRST_WITH_OVERRIDES)
    if without:
        layout = layout_from_tree(program.nodes, program.order, newest) if program.order else None
    if layout is None:
        return "layout_refused"
    places, unknown = program.placed()
    placed, structs = sorted(places), {"storage": [], "types": {}}
    if placed:
        output = _compile(
            compiler, request, {_PROBE: _probe(placed)}, {_PROBE: {"Structs__": ["storageLayout"]}}
        )
        if output is None:
            return "structs_refused"
        structs = output["contracts"][_PROBE]["Structs__"]["storageLayout"]
    own = [e for e in layout.get("storage") or () if not e.get(PLACED)]
    kinds = {k: v for k, v in (layout.get("types") or {}).items() if not k.endswith(_SUFFIX)}
    own = [{k: v for k, v in entry.items() if k != UNUSED} for entry in own]
    storage = [e if program.is_used(e) else e | {UNUSED: True} for e in own]
    counts = Counter(
        variables=len(own),
        unused_variables=sum(UNUSED in entry for entry in storage),
        derived=int(without),
        structs=len(placed),
        with_structs=int(bool(placed)),
        slots_not_constant=unknown,
    )
    for entry, item in zip(structs["storage"], placed, strict=True):
        place = {"slot": str(item.slot), "type": entry["type"] + _SUFFIX, PLACED: True}
        storage.append(entry | {"label": item.struct} | place)
    keyed = program.keyed_structs()
    types = _marked(kinds | _renamed(structs["types"]), program.used_members(), keyed)
    counts["keyed_structs"] = sum(bool(kind.get(KEYED)) for kind in types.values())
    return layout | {"storage": storage, "types": types}, counts


def refine_layouts(
    db_path: Path,
    compilers: Sequence[Compiler],
    *,
    fetch: Callable[[str], Any] | None = None,
    jobs: int = 4,
) -> dict[str, Any]:
    """Refine all layouts in a catalog, and make those that the compiler was too old to print.

    Returns totals only, so a holdout is fine.
    """
    vypers = [c for c in compilers if c.name == "vyper"]
    compilers = [c for c in compilers if c.name == "solc"]
    if not compilers:
        raise ValueError("needs solc")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT codehash, sources_json, compiler, compiler_version FROM verified_ground_truth "
            "WHERE json_valid(sources_json) ORDER BY codehash"
        ).fetchall()
        addresses: dict[str, list[str]] = {}
        for codehash, address in conn.execute(
            "SELECT codehash, address FROM addresses ORDER BY address"
        ):
            addresses.setdefault(codehash, []).append(address)
    finally:
        conn.close()
    items: list[tuple[str, dict[str, Any], str]] = []
    totals = Counter[str]()
    for codehash, text, name, version in rows:
        sources = json.loads(text)
        if not isinstance(sources, dict):
            sources = {"files": sources}
        layout = sources.get("storageLayout")
        release = _release(version) or FIRST_WITH_LAYOUT
        is_older = name == "solc" and release < FIRST_WITH_LAYOUT
        is_vyper = name == "vyper" and layout is None
        if (is_older and not _line(release, compilers)) or (
            is_vyper and release >= FIRST_PRINTED and all(c.version != release for c in vypers)
        ):
            totals["no_compiler"] += 1  # and nobody has to fetch the sources
            continue
        # Generated contracts list these structs already.
        if is_older or is_vyper if layout is None else not layout.get("exact"):
            items.append((codehash, sources, name))

    with (
        httpx.Client(timeout=60.0, follow_redirects=True, **LIMITS) as http,
        ThreadPoolExecutor(jobs) as pool,
    ):
        get = fetch or partial(
            fetch_sourcify_contract,
            client=http,
            fields="stdJsonInput,compilation",
            max_retries=7,  # Sourcify limits the rate
            backoff_base=2.0,
        )

        def run(
            item: tuple[str, dict[str, Any], str],
        ) -> tuple[dict[str, Any], Counter[str]] | str:
            codehash, sources, name = item
            refine, known = refine_layout, compilers
            if name == "vyper":
                refine, known = refine_vyper_layout, vypers
            outcome: tuple[dict[str, Any], Counter[str]] | str = "no_sources"
            origin = sources.get("sourcesOf")
            for address in [origin] if origin else addresses.get(codehash, [])[:_MAX_ADDRESSES]:
                try:
                    outcome = refine(get(address), sources.get("storageLayout"), known)
                except httpx.HTTPError:
                    outcome = "not_fetched"
                if outcome not in ("no_sources", "not_fetched"):
                    break
            return outcome

        changed = []
        for (codehash, sources, _), outcome in zip(items, pool.map(run, items), strict=True):
            if isinstance(outcome, str):
                totals[outcome] += 1
                continue
            sources["storageLayout"], counts = outcome
            totals.update(counts)
            totals["refined"] += 1
            changed.append((json.dumps(sources), codehash))
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        with conn:
            conn.executemany(
                "UPDATE verified_ground_truth SET sources_json = ? WHERE codehash = ?", changed
            )
    finally:
        conn.close()
    report = {"layouts": len(items), **dict(sorted(totals.items()))}
    return report | ({"blind": True} if blind else {})
