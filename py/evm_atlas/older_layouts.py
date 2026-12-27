"""Storage layouts for contracts from releases of solc that print none, which are those before 0.5.13.

The rules for slots have not changed since 0.1, and neither has the order of inherited variables. So a small
contract that declares the same variables in the same order makes a current release print their layout. Which
variables these are is in the syntax tree. Releases from 0.4.12 on print one, and they accept most sources for
older ones if the version pragma is gone. What 0.4 refuses, such as a fallback that returns something, stays
without a layout.

Trees of these releases lack some of what those of 0.6 tell, and `modernize` adds it, so that `layout_truth` can
read both.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from .generated import Compiler, Version, run_standard_json

FIRST_WITH_LAYOUT: Version = (0, 5, 13)
FIRST_WITH_TREE: Version = (0, 4, 12)
FIRST_WITH_OVERRIDES: Version = (
    0,
    6,
    0,
)  # it also is the first that accepts structs outside of contracts
# Marks a layout that comes from here.
DERIVED = "fromSyntaxTree"
_PROBE = "Layout__"
# Comments and strings come first, because nothing in them is code.
_OLD_SYNTAX = re.compile(
    r"""/\*.*?\*/|//[^\n\r]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
    r"|(pragma\s+solidity[^;]*;)|((?<![\w$.])_(?![\w$])(?!\s*[;,)=]))",
    re.DOTALL,
)
_LENGTH = re.compile(r".*\[(\d+)\]", re.DOTALL)
_NUMBERED = re.compile(r"\b[CES](\d+)\b")


class Unsupported(Exception):
    """A type that no contract of these releases can have in storage, as far as known."""


def accepted_by_later(source: str) -> str:
    """The source without its version pragma, and with `_;` where releases before 0.4 accepted `_`."""

    def change(match: re.Match[str]) -> str:
        if match[1]:
            return re.sub(r"[^\n]", " ", match[1])
        return "_;" if match[2] else match[0]

    return _OLD_SYNTAX.sub(change, source)


def _arguments(kind: dict[str, Any]) -> list[str]:
    """The types of the arguments that the getter of a variable takes."""
    found = []
    while kind["nodeType"] in ("Mapping", "ArrayTypeName"):
        is_mapping = kind["nodeType"] == "Mapping"
        found.append(kind["keyType"]["typeDescriptions"]["typeString"] if is_mapping else "uint256")
        kind = kind["valueType" if is_mapping else "baseType"]
    return found


def modernize(nodes: Mapping[int, dict[str, Any]], order: Sequence[int]) -> None:
    """Add to the trees of old releases what those of 0.6 tell about the contract with the bases `order`.

    `order` begins with the contract itself. A function replaces those of its bases with the same name and
    parameters. So does the getter of a variable, which could have the name of one in a base. What a getter
    replaces is not called from outside any more, so it counts as internal.
    """
    same: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for contract in reversed(order):
        for part in nodes[contract]["nodes"]:
            kind = part["nodeType"]
            if part.get("isConstructor"):
                part["kind"] = "constructor"
            elif kind in ("FunctionDefinition", "ModifierDefinition"):
                parameters = part["parameters"]["parameters"]
                types = [p["typeDescriptions"]["typeString"] for p in parameters]
                # The arguments of a modifier are no part of its name.
                key = (kind, part["name"], *(types if kind == "FunctionDefinition" else ()))
                same.setdefault(key, []).append(part)
            elif part.get("stateVariable") and part.get("visibility") == "public":
                key = ("FunctionDefinition", part["name"], *_arguments(part["typeName"]))
                for replaced in same.get(key, ()):
                    replaced["visibility"] = "internal"
                same[key] = [part]
    for (kind, *_), (*bases, last) in same.items():
        if last["nodeType"] != "VariableDeclaration":
            name = "baseFunctions" if kind == "FunctionDefinition" else "baseModifiers"
            last[name] = [part["id"] for part in bases]
    for node in nodes.values():
        if node["nodeType"] == "InlineAssembly":  # `{"x_slot": {..}}` became `{..}`
            references = node.get("externalReferences") or ()
            node["externalReferences"] = [
                r if "declaration" in r else next(iter(r.values())) for r in references
            ]


class _Types:
    """Writes types as current releases accept them. What they refer to is named by its number."""

    def __init__(self, nodes: Mapping[int, dict[str, Any]]) -> None:
        self.nodes = nodes
        self.definitions: dict[int, str] = {}

    def spell(self, node: dict[str, Any]) -> str:
        kind = node["nodeType"]
        if kind == "ElementaryTypeName":
            payable = " payable" if node.get("stateMutability") == "payable" else ""
            return "bytes1" if node["name"] == "byte" else node["name"] + payable
        if kind == "Mapping":
            return f"mapping({self.spell(node['keyType'])} => {self.spell(node['valueType'])})"
        if kind == "ArrayTypeName":
            length = ""
            if (
                node.get("length") is not None
            ):  # any constant expression, but the type has the number
                match = _LENGTH.match(str(node["typeDescriptions"]["typeString"]))
                if match is None:
                    raise Unsupported(kind)
                length = match[1]
            return f"{self.spell(node['baseType'])}[{length}]"
        if kind == "FunctionTypeName":
            return f"function() {'external' if node['visibility'] == 'external' else 'internal'}"
        if kind == "UserDefinedTypeName":
            return self._defined(self.nodes[node["referencedDeclaration"]])
        raise Unsupported(kind)

    def _defined(self, node: dict[str, Any]) -> str:
        kind, number = node["nodeType"], node["id"]
        if kind == "ContractDefinition":
            self.definitions[number] = f"interface C{number} {{}}"
            return f"C{number}"
        if kind == "EnumDefinition":
            values = ", ".join(f"value{n}" for n in range(len(node["members"])))
            self.definitions[number] = f"enum E{number} {{ {values} }}"
            return f"E{number}"
        if kind != "StructDefinition":
            raise Unsupported(kind)
        if number not in self.definitions:
            self.definitions[number] = ""  # a struct can hold a mapping to itself
            members = " ".join(map(self.declare, node["members"]))
            self.definitions[number] = f"struct S{number} {{ {members} }}"
        return f"S{number}"

    def declare(self, variable: dict[str, Any]) -> str:
        return f"{self.spell(variable['typeName'])} v{variable['id']};"


def probe(nodes: Mapping[int, dict[str, Any]], order: Sequence[int]) -> str:
    """A contract that declares the variables of the contract with the bases `order`, by their numbers."""
    types = _Types(nodes)
    variables = [
        types.declare(part)
        for contract in reversed(order)
        for part in nodes[contract]["nodes"]
        if part["nodeType"] == "VariableDeclaration" and not part.get("constant")
    ]
    return "\n".join([*types.definitions.values(), f"contract {_PROBE} {{", *variables, "}"])


def layout_from_tree(
    nodes: Mapping[int, dict[str, Any]], order: Sequence[int], compiler: Compiler
) -> dict[str, Any] | None:
    """What solc would print as `storageLayout`, or None if `compiler` refuses the variables."""
    try:
        source = probe(nodes, order)
    except (Unsupported, KeyError):
        return None
    output = run_standard_json(
        compiler,
        {
            "language": "Solidity",
            "sources": {_PROBE: {"content": source}},
            "settings": {"outputSelection": {_PROBE: {_PROBE: ["storageLayout"]}}},
        },
    )
    try:
        printed = (output or {})["contracts"][_PROBE][_PROBE]["storageLayout"]
    except KeyError:
        return None

    def original(entry: dict[str, Any]) -> dict[str, Any]:
        number = int(entry["label"][1:])
        return entry | {"label": nodes[number]["name"], "astId": number}

    def name(match: re.Match[str]) -> str:
        node = nodes[int(match[1])]
        return str(node.get("canonicalName") or node["name"])

    types = {}
    for number, kind in (printed.get("types") or {}).items():
        types[number] = kind | {"label": _NUMBERED.sub(name, kind["label"])}
        if "members" in kind:
            types[number]["members"] = [original(member) for member in kind["members"]]
    return {"storage": [original(e) for e in printed["storage"]], "types": types, DERIVED: True}
