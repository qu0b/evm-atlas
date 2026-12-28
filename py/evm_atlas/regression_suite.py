"""Write the generated contracts of `corpus/generated`, which `evm-eval known-errors` checks in CI.

The large catalogs are not in git, so CI cannot see an engine change that breaks them. These few
contracts are in git: random programs of `generated`, one per compiler given, with their ground truth
in a form that needs no arithmetic to check. The seed picks them, never the result of an engine.
"""

from __future__ import annotations

import json
import shutil
from itertools import islice, product
from math import prod
from pathlib import Path
from typing import Any

from .code_truth import OPERATIONS, own_code
from .generated import Compiler, Generated, generate_contracts
from .skeleton_storage import typed_variables, value_places
from .split import keccak_hex
from .storage_truth import FIRST_HASHED_SLOT, KINDS, Slots, declared_variables

_ITEM_KEYS = ("type", "name", "stateMutability", "payable", "constant", "anonymous")
# Each slot is a line of its own, and Vyper has room for an array of a billion elements.
_MAX_SLOTS = 4096
# The same for the values behind one key, which may be such an array.
_MAX_PLACES = 256


def _compact_parameters(parameters: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop names and source types, which no bytecode shows."""
    compact = []
    for parameter in parameters:
        kept = {key: parameter[key] for key in ("type", "indexed") if key in parameter}
        if "components" in parameter:
            kept["components"] = _compact_parameters(parameter["components"])
        compact.append(kept)
    return compact


def _compact_item(item: dict[str, Any]) -> dict[str, Any]:
    kept = {key: item[key] for key in _ITEM_KEYS if key in item}
    lists = {k: _compact_parameters(item[k]) for k in ("inputs", "outputs") if k in item}
    return kept | lists


def _places(slots: Slots) -> list[str]:
    """List every slot of a variable: one, or one per element of the arrays around it."""
    offsets = product(*(range(0, count * size, size) for count, size in slots.arrays))
    return [hex(slots.start + sum(offset)) for offset in offsets]


def _types(layout: Any) -> dict[tuple[str, int], dict[str, str]]:
    """The encoding of each value inside a variable, by its kind and first slot, see `value_places`.

    A variable with too many values to list them is left out, and so is one that no skeleton can declare. A list
    of structs that have such a list themselves may never come to a value.
    """
    found: dict[tuple[str, int], dict[str, str]] = {}
    for variable in typed_variables(layout, "same_encoding") or ():
        if variable.slots.start >= FIRST_HASHED_SLOT:
            continue
        places = value_places(layout["types"], variable.type_id, 0, variable.offset)
        try:
            listed = dict(islice(places, _MAX_PLACES + 1))
        except RecursionError:
            continue
        if len(listed) <= _MAX_PLACES:
            found.setdefault((variable.kind, variable.slots.start), {}).update(listed)
    return found


def storage_facts(layout: Any) -> dict[str, Any] | None:
    """Flatten a layout into the slots of each variable, its types, and whether some function writes it.

    None if there is no layout, as for solc before 0.5.13, or if it has too many slots to list them.
    """
    if declared_variables(layout) is None:
        return None
    facts: dict[str, Any] = {kind: [] for kind in KINDS}
    merged: dict[tuple[str, Slots], bool | None] = {}
    for entry in layout["storage"]:
        for variable in declared_variables({**layout, "storage": [entry]}) or ():
            key = variable.kind, variable.slots
            # Variables packed into one slot are written together.
            merged[key] = entry.get("written") or merged.get(key, entry.get("written"))
    if sum(prod(count for count, _ in slots.arrays) for _, slots in merged) > _MAX_SLOTS:
        return None
    types = _types(layout)
    for (kind, slots), written in sorted(merged.items(), key=lambda i: (i[0][0], i[0][1].start)):
        known: dict[str, Any] = {} if written is None else {"written": written}
        if (kind, slots.start) in types:
            known["types"] = types[kind, slots.start]
        facts[kind].append({"slots": _places(slots)} | known)
    if "namespaces" in layout:
        facts["namespaces"] = [hex(int(slot, 16)) for slot in layout["namespaces"]]
    return facts | {"exact": bool(layout.get("exact"))}


def fixture(contract: Generated) -> dict[str, Any]:
    truth: dict[str, Any] = {}
    storage = storage_facts(contract.storage_layout)
    if storage is not None:
        truth["storage"] = storage
    own = own_code(contract.code, contract.own_instructions)
    if own is not None:
        opcodes, end = own
        truth["code_length"] = end
        truth["operations"] = [
            name for name, (_, values) in OPERATIONS.items() if any(opcodes[v] for v in values)
        ]
    return {
        "license": "MIT",
        "compiler": f"{contract.compiler.name} {contract.compiler.full_version}",
        "settings": contract.settings,
        "truth": truth,
        "abi": [_compact_item(item) for item in contract.abi],
        "bytecode": "0x" + contract.code.hex(),
    }


def write_suite(
    directory: Path, compilers: list[Compiler], *, seed: int, jobs: int = 4, add: bool = False
) -> dict[str, Any]:
    """Replace the contracts in `directory` with one new contract per compiler, or `add` them.

    List a compiler twice for two contracts. Names contain the code hash, so that no contract
    inherits the known errors of the one it replaces. `evm-eval known-errors --record` adds its own.
    """
    contracts, rejected = generate_contracts(compilers, len(compilers), seed=seed, jobs=jobs)
    for name in ("contracts", "sources"):
        if not add:
            shutil.rmtree(directory / name, ignore_errors=True)
        (directory / name).mkdir(parents=True, exist_ok=True)
    numbers = [int(path.name.split("-")[0]) for path in (directory / "contracts").glob("*.json")]
    for index, contract in enumerate(contracts, start=max(numbers, default=-1) + 1):
        version = ".".join(map(str, contract.compiler.version))
        codehash = keccak_hex(contract.code).removeprefix("0x")
        name = f"{index:02}-{contract.compiler.name}-{version}-{codehash[:8]}"
        suffix = "vy" if contract.compiler.name == "vyper" else "sol"
        (directory / "sources" / f"{name}.{suffix}").write_text(contract.source)
        text = json.dumps(fixture(contract), indent=1)
        (directory / "contracts" / f"{name}.json").write_text(text + "\n")
    size = sum(len(contract.code) for contract in contracts)
    return {"contracts": len(contracts), "bytecode_bytes": size, "rejected": rejected}
