"""Look for events, errors, and storage slots that the compiler does not list in the sources.

ABIs omit things: solc lists the events of a library only since 0.8.20, and never an error that is
encoded by hand, or that a called contract raised and this one passes on. So `eval` counts items as
wrong that the authors wrote down. The sources decide: an item is right if they declare it, spell
its signature in a text, or contain it as a constant. An error that is the selector of a function
which can be called counts as wrong, because then the analysis most likely took a call for a revert.

A storage layout omits every slot that assembly picks, for diamond storage as well as for
`sstore(0x52, x)`. The sources have such a slot if they contain its hash as a constant, if a text
hashes to it, or if they use a small number as a slot. A member of a struct is a few slots behind.
The compiler also hashes `config["owner"]` in advance, so such an `element` looks like any other hash.
Only a place where slots are written down counts for small numbers, as others are in every source.

Sources also declare what other contracts use, such as those that this one deploys. The contract's own
code ends where solc's source map does. An event is wrong (`embedded`) if the analysis found it behind
that. Errors have no reported place, so there it counts whether their selector occurs only behind it.
Slots have none either, and are not checked for this. Without a source map this is not known, and such an item passes.

The ABI of a Vyper contract lists its events and the errors it declares, but not those that it encodes itself
and hands to `raw_revert`. Such an error is right (`raised`) only if a statement with `raw_revert` has it. A selector
elsewhere proves nothing, because calls name functions in the same way.

`listed` is the control. It looks for what the ABI does list in the same sources. As far as that is
not found, the parser here misses declarations, and an `absent` item may be right all the same.
"""

from __future__ import annotations

import json
import re
import sqlite3
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from itertools import islice, product
from pathlib import Path
from typing import Any

import httpx

from .code_truth import own_length
from .compiler_inputs import source_addresses
from .eval_loop import (
    OWN_INSTRUCTIONS_SQL,
    STORAGE_LAYOUT_SQL,
    abi_signature,
    attainable_hashes,
    compiler_stratum,
    evaluate_contract,
)
from .limits import LIMITS
from .sourcify import lookups
from .split import decompress_code, is_blind, keccak_hex, strip_trailing_zero_bits
from .storage_truth import FIRST_HASHED_SLOT, declared_variables, recovered_slots

KINDS = ("events", "errors")
PLACES = ("declared", "text", "constant", "function", "embedded", "absent")
_WRONG = ("function", "embedded", "absent")
_HASH_LEN = {"events": 66, "errors": 10}  # characters, with 0x
_MAX_READINGS = 4096
_MIN_CONSTANT = 6  # hex digits: with fewer, some other number would match by chance
_MAX_MEMBER = 256  # slots behind the start of a struct
_MIN_STRUCT = 1 << 16  # a struct at a smaller number is not told from the variables there
_MAX_MAPPING = 8  # slots between the start of a struct and a mapping in it that is not known
_MIN_HASH = 1 << 192  # variables behind a huge array can be at any lower number
_SMALL_KEYS = 64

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
# A number, or the name of one, that assembly reads, writes, or makes the slot of a pointer.
_USED_AS_SLOT = re.compile(r"(?:\b[st](?:load|store)\s*\(|[._]slot\s*:=)\s*([\w$]+)\s*[,)}\s]")
_ASSIGNED_NUMBER = re.compile(
    r"([\w$]+)\s*:?=\s*(?:(?:bytes32|uint(?:256)?)\s*\(\s*)*(0x[\da-fA-F]+|\d+)\b"
)
_INVERTED = re.compile(r"(?:\bnot\s*\(|~)\s*([\w$]+)")
# Texts are empty by then. The first group is the name of a text's hash.
_TEXT = re.compile(r'(?:([\w$]+)\s*=\s*keccak256\s*\(\s*(?:bytes\s*\(\s*)?)?""')
_ASSIGNED_NAME = re.compile(r"([\w$]+)\s*:?=\s*([A-Za-z_$][\w$]*)\s*[;}\n]")
_NUMBER = re.compile(r"\b(?:0x[\da-fA-F]+|\d+)\b")
_PARAMETER = re.compile(r"([\w$.]+)\s*((?:\[[^\]]*\]\s*)*)")
_ELEMENTARY = re.compile(r"address|bool|string|function|bytes\d*|u?int\d*|u?fixed(?:\d+x\d+)?")
# Texts stay. `//` is no comment, it divides.
_VYPER_REMARK = re.compile(
    r"\"\"\".*?(?:\"\"\"|\Z)|\'\'\'.*?(?:\'\'\'|\Z)|(\"(?:\\.|[^\"\\\r\n])*\"|\'(?:\\.|[^\'\\\r\n])*\')|#[^\r\n]*",
    re.DOTALL,
)
_VYPER_TEXT = re.compile(r"[\"']([^\"'\r\n]*)[\"']")
_VYPER_SELECTOR = re.compile(r"\b0x([0-9a-fA-F]{8})\b|\bx[\"']([0-9a-fA-F]{8})[\"']")
_VYPER_ASSIGNMENT = re.compile(r"^[ \t]*(\w+)[ \t]*(?::[^\r\n]*?)?=(?!=)", re.MULTILINE)
_MAX_STATEMENT = 1000  # characters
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
        # Zeros at the end do not count, because assembly stores a selector at the start of a word.
        self.constants = {
            strip_trailing_zero_bits(int(digits, 16))
            for digits in (number.replace("_", "") for number in numbers)
            if len(digits) >= _MIN_CONSTANT
        }
        self.words = {number.replace("_", "") for number in numbers}
        self.slots = sorted(self._places(code))
        # `bytes32 position = POSITION; assembly { s.slot := position }`
        used = set(_USED_AS_SLOT.findall(code))
        used |= {name for local, name in _ASSIGNED_NAME.findall(code) if local in used}
        named = zip(self.texts, _TEXT.findall(code), strict=True)
        self.slot_texts = {text for text, name in named if name in used}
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

    def _places(self, code: str) -> Iterator[tuple[int, str]]:
        """Slots that are written down as such, and hashes, with what they are written as."""
        used = set(_USED_AS_SLOT.findall(code))
        for number in filter(_NUMBER.fullmatch, used):
            yield int(number, 0) if number.startswith("0x") else int(number), "constant"
        inverted = set(_INVERTED.findall(code))
        for name, number in _ASSIGNED_NUMBER.findall(code):
            if name in used or "slot" in name.lower():
                value = int(number, 0) if number.startswith("0x") else int(number)
                yield value, "constant"
                if name in inverted:  # `not(0x8b78c6d8)` takes less code than a hash
                    yield (1 << 256) - 1 - value, "constant"
        for digits in _CONSTANT.findall(code):
            if (value := int(digits.replace("_", "") or "0", 16)) >= FIRST_HASHED_SLOT:
                yield value, "constant"
        for text in self.texts:
            yield from ((slot, "text") for slot in _slots_of_text(text))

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
        value = strip_trailing_zero_bits(int(item, 16))
        return "constant" if value in self.constants else "absent"

    def _keys(self) -> set[bytes]:
        """Words that are likely keys of mappings: texts, their hashes, selectors, and numbers."""
        keys = {number.to_bytes(32, "big") for number in range(_SMALL_KEYS)}
        for text in self.texts:
            digest = bytes.fromhex(_hash(text)[2:])
            keys |= {digest, digest[:4].ljust(32, b"\0")}
            if len(raw := text.encode()) <= 32:
                keys.add(raw.ljust(32, b"\0"))
        numbers = self.words | {selector[2:] for selector in self.declared["functions"]}
        for raw in (bytes.fromhex(n.zfill(len(n) + len(n) % 2)) for n in numbers if len(n) <= 64):
            keys |= {raw.rjust(32, b"\0"), raw.ljust(32, b"\0")}
        return keys

    def places_of_slots(self, slots: set[int], mappings: set[int]) -> dict[int, str]:
        """Where the sources place each slot: `constant`, `text`, `element`, or `absent`.

        An element has a key from the sources and belongs to one of `mappings`, or to one that only
        ever has such keys. The analysis cannot know those, so they are looked for in the structs.
        """
        places = {slot: _place(slot, self.slots) for slot in slots}
        constants = {s for s, place in self.slots if place == "constant" and s >= _MIN_HASH}
        texts = {slot for text in self.slot_texts for slot in _slots_of_text(text)}
        for structs in ((), constants, texts):
            members = {(s + n) % (1 << 256) for s in structs for n in range(_MAX_MAPPING)}
            bases = members - mappings if structs else mappings
            absent = [s for s, place in places.items() if place == "absent" and s >= _MIN_HASH]
            if absent:
                pairs = product(self._keys(), (base.to_bytes(32, "big") for base in bases))
                elements = sorted((int(keccak_hex(k + b), 16), "element") for k, b in pairs)
                places |= {slot: _place(slot, elements) for slot in absent}
        return places


def _statement(code: str, start: int) -> str:
    """The Vyper statement at `start`. It ends with its line, unless a bracket is open."""
    depth = 0
    for at in range(start, min(len(code), start + _MAX_STATEMENT)):
        depth += (code[at] in "([{") - (code[at] in ")]}")
        if code[at] == "\n" and depth <= 0:
            return code[start:at]
    return code[start : start + _MAX_STATEMENT]


def raised_by_hand(files: list[str]) -> set[str]:
    """The selectors that a Vyper contract hands to `raw_revert`.

    They are in the statement itself, or in what any of the files assigns to a name in it.
    """
    code = "\n".join(_VYPER_REMARK.sub(lambda match: match[1] or " ", file) for file in files)
    raised = [_statement(code, m.start()) for m in re.finditer(r"\braw_revert\b", code)]
    # Not those of functions and of their parameters: `method_id=method_id(..)` is in calls as well.
    names = set(re.findall(r"\b\w+\b(?!\s*[(=])", _VYPER_TEXT.sub("", " ".join(raised))))
    raised += [
        _statement(code, m.start()) for m in _VYPER_ASSIGNMENT.finditer(code) if m[1] in names
    ]
    text = "\n".join(raised)
    selectors = {f"0x{(a or b).lower()}" for a, b in _VYPER_SELECTOR.findall(text)}
    return selectors | {_hash(t)[:10] for t in _VYPER_TEXT.findall(text) if _SIGNATURE.fullmatch(t)}


def _slots_of_text(text: str) -> tuple[int, int, int]:
    """The hash, the one of EIP-1967, which subtracts one, and that of ERC-7201, which hashes the result again."""
    value = int(_hash(text), 16)
    before = (value - 1) % (1 << 256)
    return value, before, int(keccak_hex(before.to_bytes(32, "big")), 16) & ~0xFF


def _place(slot: int, starts: list[tuple[int, str]]) -> str:
    """The place of the last of the sorted `starts` from which `slot` is within reach."""
    at = bisect_right(starts, (slot, "~"))
    start, place = starts[at - 1] if at else (slot + 1, "absent")
    reach = _MAX_MEMBER if start >= _MIN_STRUCT else 1
    return place if start <= slot < start + reach else "absent"


def _hash(signature: str) -> str:
    return keccak_hex(signature.encode())


def _listed(abi: Any) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {kind: set() for kind in KINDS}
    for item in abi if isinstance(abi, list) else []:
        kind = f"{item.get('type')}s" if isinstance(item, dict) else ""
        if kind in found and not item.get("anonymous"):
            found[kind].add(_hash(abi_signature(item))[: _HASH_LEN[kind]])
    return found


def _slots(layout: Any, analysis: Any) -> tuple[int, set[int], set[int]]:
    """How many recovered slots `layout` declares, those that it does not, and where mappings are.

    Without declared variables, only slots that must be hashes count. Smaller ones can belong to
    variables that nobody lists: solc prints no layout before 0.5.13.
    """
    variables = declared_variables(layout) or set()
    found = recovered_slots(analysis)
    pairs = [(kind, slot) for kind, slots in found.items() for slot in slots]
    listed = [p for p in pairs if any(v.kind == p[0] and p[1] in v.slots for v in variables)]
    others = {p[1] for p in set(pairs).difference(listed)}
    others = {slot for slot in others if variables or slot >= _MIN_HASH}
    mappings = {v.slots.start for v in variables if v.kind == "mappings"} | found["mappings"]
    return len(listed), others, mappings


def _embedded(items: set[str], code: bytes, own_instructions: Any) -> set[str]:
    """Those of `items` that occur in `code`, but not in the contract's own part of it."""
    end = own_length(code, own_instructions)
    if end is None:
        return set()
    return attainable_hashes(items, code) - attainable_hashes(items, code[:end])


def _solidity_files(payload: Any) -> list[str]:
    sources = payload.get("sources") if isinstance(payload, dict) else None
    files = sources.values() if isinstance(sources, dict) else []
    return [
        f["content"] for f in files if isinstance(f, dict) and isinstance(f.get("content"), str)
    ]


def evaluate_sources(
    db_path: Path, fetch: Callable[[str], Any] | None = None, *, jobs: int = 4
) -> dict[str, Any]:
    """Judge the unlisted events, errors, and slots of stored analyses by the contracts' sources.

    Of Vyper contracts only the errors are judged. Sources are fetched for contracts with unlisted
    items only, by `fetch`, which takes an address.

    A blind holdout yields totals only.
    """
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT gt.codehash, gt.contract_name, gt.compiler, gt.compiler_version, gt.abi_json, "
            f"b.analysis_json, b.bytecode_zstd, {OWN_INSTRUCTIONS_SQL}, {STORAGE_LAYOUT_SQL} "
            "FROM verified_ground_truth gt JOIN bytecodes b USING (codehash) ORDER BY gt.codehash"
        ).fetchall()
        addresses = source_addresses(conn)
    finally:
        conn.close()

    totals: Counter[str] = Counter()
    open_items, vyper_items = [], []
    for codehash, name, compiler, version, abi_json, analysis_json, blob, own, layout in rows:
        family = compiler_stratum(version, compiler).split()[0]
        if family not in ("solidity", "solar", "vyper"):
            continue
        abi, analysis, code = json.loads(abi_json), json.loads(analysis_json), decompress_code(blob)
        result, _ = evaluate_contract(
            abi,
            analysis,
            compiler_version=version or "",
            compiler=compiler or "",
            code=code,
            own_instructions=own,
        )
        if family == "vyper":
            totals["vyper_contracts"] += 1
            if result.extra_errors:
                vyper_items.append((codehash, name, set(result.extra_errors)))
            continue
        extra = {"events": result.extra_events, "errors": result.extra_errors}
        listed_slots, slots, mappings = _slots(json.loads(layout) if layout else None, analysis)
        totals["contracts"] += 1
        totals["listed_slots"] += listed_slots
        for kind in KINDS:
            totals[f"listed_{kind}"] += getattr(result, f"tp_{kind}")
        if slots or any(extra.values()):
            listed = _listed(abi)
            embedded = _embedded({*extra["errors"], *listed["errors"]}, code, own)
            if result.code:
                embedded.update(result.code["misplaced"]["events"])
            open_items.append((codehash, name, listed, extra, embedded, slots, mappings))

    def judge(codehash: str, fetch: Callable[[str], Any], read: Callable[[list[str]], Any]) -> Any:
        outcome = "no_sources"
        for address in addresses.get(codehash, ()):
            try:
                files = _solidity_files(fetch(address))
            except httpx.HTTPError:
                outcome = "not_fetched"
                continue
            if files:
                return read(files)
        return outcome

    with (
        httpx.Client(timeout=60.0, follow_redirects=True, **LIMITS) as http,
        ThreadPoolExecutor(jobs) as pool,
    ):
        get = fetch or lookups(http, len(open_items) + len(vyper_items), "sources")
        judged = list(pool.map(lambda item: judge(item[0], get, Sources), open_items))
        raised = list(pool.map(lambda item: judge(item[0], get, raised_by_hand), vyper_items))

    wrong = []
    for (codehash, name, listed, extra, embedded, slots, mappings), sources in zip(
        open_items, judged, strict=True
    ):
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
        if isinstance(sources, str):
            totals["unjudged_slots"] += len(slots)
            continue
        found = sources.places_of_slots(slots, mappings)
        totals.update(f"{place}_slots" for place in found.values())
        if missing := {hex(s): place for s, place in sorted(found.items()) if place == "absent"}:
            wrong.append({"codehash": codehash, "contract": name, "slots": missing})

    for (codehash, name, errors), found in zip(vyper_items, raised, strict=True):
        if isinstance(found, str):
            totals["unjudged_vyper"] += len(errors)
            continue
        totals["raised_vyper"] += len(errors & found)
        totals["absent_vyper"] += len(errors - found)
        if missing := dict.fromkeys(sorted(errors - found), "absent"):
            wrong.append({"codehash": codehash, "contract": name, "errors": missing})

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
    names = ("listed", "constant", "text", "element", "absent")
    counts = {name: totals[f"{name}_slots"] for name in names}
    recovered = sum(counts.values())
    report["slots"] = {
        **counts,
        "unjudged": totals["unjudged_slots"],
        "precision": round(1 - counts["absent"] / recovered, 4) if recovered else None,
    }
    names = ("contracts", "raised", "absent", "unjudged")
    report["vyper_errors"] = {
        name: totals["vyper_contracts" if name == "contracts" else f"{name}_vyper"]
        for name in names
    }
    if blind:
        report["blind"] = True
    else:
        report["wrong"] = wrong
    return report
