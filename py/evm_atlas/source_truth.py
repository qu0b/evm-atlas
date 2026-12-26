"""Look for events and errors that an ABI does not list in the contract's own sources.

ABIs omit things: solc lists the events of a library only since 0.8.20, and never an error that is
encoded by hand, or that a called contract raised and this one passes on. So `eval` counts items as
wrong that the authors wrote down. The sources decide: an item is right if they declare it, spell
its signature in a text, or contain it as a constant. An error that is the selector of a function
which can be called counts as wrong, because then the analysis most likely took a call for a revert.

Sources also declare what other contracts use, such as those that this one deploys. The contract's own
code ends where solc's source map does. An event is wrong (`embedded`) if the analysis found it behind
that. Errors have no reported place, so there it counts whether their selector occurs only behind it.
Without a source map this is not known, and such an item passes.

`listed` is the control. It looks for what the ABI does list in the same sources. As far as that is
not found, the parser here misses declarations, and an `absent` item may be right all the same.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from itertools import islice, product
from pathlib import Path
from typing import Any

import httpx

from .code_truth import own_code
from .eval_loop import (
    OWN_INSTRUCTIONS_SQL,
    abi_signature,
    attainable_hashes,
    compiler_stratum,
    evaluate_contract,
)
from .sourcify import fetch_sourcify_contract
from .split import decompress_code, is_blind, keccak_hex, strip_trailing_zero_bits

KINDS = ("events", "errors")
PLACES = ("declared", "text", "constant", "function", "embedded", "absent")
_WRONG = ("function", "embedded", "absent")
_HASH_LEN = {"events": 66, "errors": 10}  # characters, with 0x
_MAX_READINGS = 4096
_MAX_ADDRESSES = 3

# Texts come first in a comment and comments in a text, so both are matched in one pass.
_COMMENT_OR_TEXT = re.compile(
    r"//[^\r\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'", re.DOTALL
)
_DECLARATION = re.compile(r"\b(event|error|function)\s+([\w$]+)\s*\(([^()]*)\)([^;{}]*)[;{]")
# Early libraries name the internal function that encodes an error like the error itself.
_WITHOUT_HASH = re.compile(r"\b(?:anonymous|internal|private)\b")
_SIGNATURE = re.compile(r"[A-Za-z_$][\w$]*\([\w,\[\]()]*\)")
_CONSTANT = re.compile(r"\b0x([0-9a-fA-F_]+)")
_BYTES_TEXT = re.compile(r"\bhex\s*[\"']([0-9a-fA-F_]*)[\"']")
_NAMED_NUMBER = re.compile(
    r"\bu?int\d*\s[^;={}()]*?\bconstant\b[^;={}()]*?([\w$]+)\s*=\s*(\d+)\s*;"
)
_PARAMETER = re.compile(r"([\w$.]+)\s*((?:\[[^\]]*\]\s*)*)")
_ELEMENTARY = re.compile(r"address|bool|string|function|bytes\d*|u?int\d*|u?fixed(?:\d+x\d+)?")
_ALIASES = {"uint": "uint256", "int": "int256", "fixed": "fixed128x18", "ufixed": "ufixed128x18"}


class Sources:
    """The declarations, texts, and constants in the Solidity files of one contract.

    Names are not resolved by scope. If two files declare a type of the same name differently, an
    event with it hashes to several topics, and all of them count as declared.
    """

    def __init__(self, files: list[str]) -> None:
        self.texts: list[str] = []
        code = "\n".join(_COMMENT_OR_TEXT.sub(self._without_text, file) for file in files)
        bytes_texts = [m[1] for file in files for m in _BYTES_TEXT.finditer(file)]
        numbers = [m[1] for m in _CONSTANT.finditer(code)] + bytes_texts
        self.constants = {n.replace("_", "").lower() for n in numbers}
        self.numbers = {m[1]: m[2] for m in _NAMED_NUMBER.finditer(code)}
        self.types: dict[str, set[str]] = {}
        self.structs: dict[str, set[str]] = {}
        for kind, name in re.findall(r"\b(enum|contract|interface|library)\s+([\w$]+)", code):
            self.types.setdefault(name, set()).add("uint8" if kind == "enum" else "address")
        for name, base in re.findall(r"\btype\s+([\w$]+)\s+is\s+([\w$]+)", code):
            self.types.setdefault(name, set()).add(_ALIASES.get(base, base))
        for name, members in re.findall(r"\bstruct\s+([\w$]+)\s*\{([^{}]*)\}", code):
            self.structs.setdefault(name, set()).add(members)
        self.hashes = {"events": self._hash_texts(66), "errors": self._hash_texts(10)}
        self.declared: dict[str, set[str]] = {"events": set(), "errors": set(), "functions": set()}
        for kind, name, parameters, modifiers in _DECLARATION.findall(code):
            if _WITHOUT_HASH.search(modifiers):
                continue
            hashes = (_hash(f"{name}({p})") for p in self._lists(parameters.split(","), ()))
            length = 66 if kind == "event" else 10
            self.declared[f"{kind}s"].update(h[:length] for h in hashes)

    def _without_text(self, match: re.Match[str]) -> str:
        if match[0][0] == "/":
            return " "
        self.texts.append(match[0][1:-1])
        return '""'

    def _hash_texts(self, length: int) -> set[str]:
        return {_hash(text)[:length] for text in self.texts if _SIGNATURE.fullmatch(text)}

    def _lists(self, parameters: list[str], inside: tuple[str, ...]) -> Iterator[str]:
        """Every reading of a list of parameters or members, as canonical types."""
        readings = [self._readings(p, inside) for p in parameters if p.strip()]
        return (",".join(types) for types in islice(product(*readings), _MAX_READINGS))

    def _readings(self, parameter: str, inside: tuple[str, ...]) -> list[str]:
        match = _PARAMETER.match(parameter.strip())
        if match is None:
            return []
        lengths = [self._length(raw) for raw in re.findall(r"\[([^\]]*)\]", match[2])]
        if None in lengths:
            return []
        suffix = "".join(f"[{length}]" for length in lengths)
        name = match[1]
        if _ELEMENTARY.fullmatch(name):
            return [_ALIASES.get(name, name) + suffix]
        name = name.rsplit(".", 1)[-1]
        types = set(self.types.get(name, ()))
        if name not in inside:  # a struct can contain an array of itself
            for members in self.structs.get(name, ()):
                fields = members.split(";")
                types.update(f"({m})" for m in self._lists(fields, (*inside, name)))
        return sorted(kind + suffix for kind in types)

    def _length(self, raw: str) -> str | None:
        raw = raw.strip()
        return raw if not raw or raw.isdigit() else self.numbers.get(raw.rsplit(".", 1)[-1])

    def place(self, kind: str, item: str) -> str:
        """Where the sources have the hash `item`: one of `PLACES`."""
        if item in self.declared[kind]:
            return "declared"
        if item in self.declared["functions"]:
            return "function"
        if item in self.hashes[kind]:
            return "text"
        return "constant" if self._has_constant(item[2:]) else "absent"

    def _has_constant(self, digits: str) -> bool:
        """Also finds a 4-byte selector at the start of a word, as assembly stores it."""
        value = strip_trailing_zero_bits(int(digits, 16))
        return any(
            constant.startswith(digits)
            or (constant and strip_trailing_zero_bits(int(constant, 16)) == value)
            for constant in self.constants
            if len(constant) >= min(len(digits), 6)
        )


def _hash(signature: str) -> str:
    return keccak_hex(signature.encode())


def _listed(abi: Any) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {kind: set() for kind in KINDS}
    for item in abi if isinstance(abi, list) else []:
        kind = f"{item.get('type')}s" if isinstance(item, dict) else ""
        if kind in found and not item.get("anonymous"):
            found[kind].add(_hash(abi_signature(item))[: _HASH_LEN[kind]])
    return found


def _embedded(items: set[str], code: bytes, own_instructions: Any) -> set[str]:
    """Those of `items` that occur in `code`, but not in the contract's own part of it."""
    own = own_code(code, own_instructions)
    if own is None:
        return set()
    return attainable_hashes(items, code) - attainable_hashes(items, code[: own[1]])


def _solidity_files(payload: Any) -> list[str]:
    sources = payload.get("sources") if isinstance(payload, dict) else None
    files = sources.values() if isinstance(sources, dict) else []
    return [
        f["content"] for f in files if isinstance(f, dict) and isinstance(f.get("content"), str)
    ]


def evaluate_sources(
    db_path: Path, fetch: Callable[[str], Any] | None = None, *, jobs: int = 4
) -> dict[str, Any]:
    """Judge the unlisted events and errors of stored analyses by the contracts' sources.

    Only Solidity is judged: the ABI of a Vyper contract lists all that its sources declare. Sources
    are fetched for contracts with unlisted items only, by `fetch`, which takes an address.

    A blind holdout yields totals only.
    """
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT gt.codehash, gt.contract_name, gt.compiler, gt.compiler_version, gt.abi_json, "
            f"b.analysis_json, b.bytecode_zstd, {OWN_INSTRUCTIONS_SQL} FROM verified_ground_truth gt "
            "JOIN bytecodes b USING (codehash) ORDER BY gt.codehash"
        ).fetchall()
        addresses: dict[str, list[str]] = {}
        for codehash, address in conn.execute(
            "SELECT codehash, address FROM addresses ORDER BY address"
        ):
            addresses.setdefault(codehash, []).append(address)
    finally:
        conn.close()

    totals: Counter[str] = Counter()
    open_items = []
    for codehash, name, compiler, version, abi_json, analysis_json, blob, own_instructions in rows:
        if not compiler_stratum(version, compiler).startswith("solidity"):
            continue
        abi, code = json.loads(abi_json), decompress_code(blob)
        result, _ = evaluate_contract(
            abi,
            json.loads(analysis_json),
            compiler_version=version or "",
            compiler=compiler or "",
            code=code,
            own_instructions=own_instructions,
        )
        extra = {"events": result.extra_events, "errors": result.extra_errors}
        totals["contracts"] += 1
        for kind in KINDS:
            totals[f"listed_{kind}"] += getattr(result, f"tp_{kind}")
        if any(extra.values()):
            listed = _listed(abi)
            embedded = _embedded({*extra["errors"], *listed["errors"]}, code, own_instructions)
            if result.code:
                embedded.update(result.code["misplaced"]["events"])
            open_items.append((codehash, name, listed, extra, embedded))

    def judge(codehash: str, fetch: Callable[[str], Any]) -> Sources | str:
        outcome = "no_sources"
        for address in addresses.get(codehash, [])[:_MAX_ADDRESSES]:
            try:
                files = _solidity_files(fetch(address))
            except httpx.HTTPError:
                outcome = "not_fetched"
                continue
            if files:
                return Sources(files)
        return outcome

    with (
        httpx.Client(timeout=60.0, follow_redirects=True) as http,
        ThreadPoolExecutor(jobs) as pool,
    ):
        get = fetch or (lambda address: fetch_sourcify_contract(address, http, fields="sources"))
        judged = list(pool.map(lambda item: judge(item[0], get), open_items))

    wrong = []
    for (codehash, name, listed, extra, embedded), sources in zip(open_items, judged, strict=True):
        totals["with_unlisted"] += 1
        if isinstance(sources, str):
            totals[sources] += 1
        for kind in KINDS:
            if isinstance(sources, str):
                totals[f"unjudged_{kind}"] += len(extra[kind])
                continue
            places = {
                item: "embedded" if item in embedded else sources.place(kind, item)
                for item in extra[kind]
            }
            totals.update(f"{place}_{kind}" for place in places.values())
            totals[f"controls_{kind}"] += len(listed[kind])
            totals[f"control_found_{kind}"] += len(listed[kind] & sources.declared[kind])
            totals[f"control_embedded_{kind}"] += len(listed[kind] & embedded)
            if missing := {i: place for i, place in places.items() if place in _WRONG}:
                wrong.append({"codehash": codehash, "contract": name, kind: missing})

    names = ("contracts", "with_unlisted", "no_sources", "not_fetched")
    report: dict[str, Any] = {name: totals[name] for name in names}
    for kind in KINDS:
        counts = {place: totals[f"{place}_{kind}"] for place in PLACES}
        judged_items = totals[f"listed_{kind}"] + sum(counts.values())
        right = judged_items - sum(counts[place] for place in _WRONG)
        controls = totals[f"controls_{kind}"]
        report[kind] = {
            "listed": totals[f"listed_{kind}"],
            **counts,
            "unjudged": totals[f"unjudged_{kind}"],
            "precision": round(right / judged_items, 4) if judged_items else None,
            "control": {
                "listed": controls,
                "declared": totals[f"control_found_{kind}"],
                "embedded": totals[f"control_embedded_{kind}"],
            },
        }
    if blind:
        report["blind"] = True
    else:
        report["wrong"] = wrong
    return report
