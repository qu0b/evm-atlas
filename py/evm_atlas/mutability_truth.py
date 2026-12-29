"""Find the strictest state mutability that solc accepts for each function, and compare labels to it.

An ABI only says what authors declared. A function that reads nothing may be declared `view`, or
nothing at all, and the getter of a constant always is. So a label that is stricter than the ABI can
be right, and nothing in the ABI tells whether it is.

The compiler can tell. Here every function of the contract's sources starts as `pure`. Where solc's
own check refuses that, the function becomes `view`, and then not even that, until nothing is
refused. What is left is the strictest label for each function:

`refine_labels` stores them in a catalog, next to the storage layout, so that they are worked out once and every
engine is compared to them, here and in `eval`:

- A label that is looser than this is `too_loose`: solc has accepted a stricter one.
- A label that is stricter is `unproven`, with a reason. `immutable`: the getter of an immutable
  variable, whose value is part of the code like a constant. `check`: solc refuses the body. That can
  still be due to another contract, because a call to a virtual function counts as the loosest of its
  overrides.

A function has to fit those that it overrides and those that override it, so it can need a looser label
although its body does not. Then solc judges the body once more, in a copy that overrides nothing. Only if
it refuses the copy, the reason stays `override`, and that says nothing about the body.

`declared` compares the ABI to the same truth.
"""

from __future__ import annotations

import copy
import json
import re
import sqlite3
import subprocess
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Container, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

import httpx

from .compiler_inputs import source_addresses
from .eval_loop import (
    LABELS,
    STRICTEST_LABELS_SQL,
    abi_signature,
    compiler_stratum,
    normalize_abi_mutability,
)
from .limits import LIMITS
from .sourcify import compiler_input, lookups
from .split import blind_strata, is_blind, keccak_hex

OLDEST_CHECKED = (0, 4, 17)  # the first release that compares bodies with labels
REASONS = ("immutable", "override", "check")
_WIDTH = len(" nonpayable ")
_MAX_ROUNDS = 60
_STORED_AT_ONCE = 200
_TIMEOUT_SECONDS = 60
_KEYWORD = re.compile(rb"\b(?:pure|view|constant)\b")
_OVERRIDE = re.compile(r'changes state mutability from "(\w+)" to "(\w+)"')
_INHERITS = re.compile(rb"\boverride\b(?:\s*\([^)]*\))?|\bvirtual\b")
_PLACE = re.compile(r"^(\S.*?):(\d+):(\d+): ", re.MULTILINE)
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


class NotJudged(Exception):
    """Why nothing can be said about a contract."""


class _Function(NamedTuple):
    file: str
    start: int
    end: int
    label_from: int  # where labels are, between the parameters and the body or `returns`
    label_to: int
    name: str
    parameters: int


def _span(node: Mapping[str, Any]) -> tuple[int, int, int]:
    start, length, file = map(int, node["src"].split(":"))
    return start, start + length, file


def _walk(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        if "nodeType" in node:
            yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def _count_parameters(function: Mapping[str, Any]) -> int:
    return len(function["parameters"]["parameters"])


def _is_free_to_choose(node: Mapping[str, Any]) -> bool:
    """Whether the label only depends on the body: not for interfaces, `payable`, or fallbacks."""
    return bool(
        node["nodeType"] == "FunctionDefinition"
        and node.get("body")
        and node.get("name")
        and not node.get("isConstructor")
        and node.get("kind", "function") in ("function", "freeFunction")
        and node.get("stateMutability") in LABELS
    )


class Solc:
    """Runs one release on the input of one contract."""

    def __init__(self, path: str, given: Mapping[str, Any]) -> None:
        self.path = path
        self.sources: dict[str, bytes] = {
            name: source["content"].encode() for name, source in given["sources"].items()
        }
        settings = given.get("settings") or {}
        kept = ("remappings", "evmVersion", "viaIR", "libraries")
        self.settings = {key: settings[key] for key in kept if settings.get(key)}

    def run(self, sources: Mapping[str, bytes], outputs: Mapping[str, Any]) -> dict[str, Any]:
        request = {
            "language": "Solidity",
            "sources": {name: {"content": text.decode()} for name, text in sources.items()},
            "settings": {**self.settings, "outputSelection": outputs},
        }
        try:
            result = subprocess.run(
                [self.path, "--standard-json"],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
            )
            return json.loads(result.stdout)
        except (subprocess.TimeoutExpired, ValueError) as error:
            raise NotJudged("compiler_failed") from error

    def parse(self) -> dict[str, Any]:
        """The syntax tree of each file."""
        result = self.run(self.sources, {"*": {"": ["ast"]}})
        if any(message.get("severity") == "error" for message in result.get("errors") or ()):
            raise NotJudged("sources_refused")
        asts = {file: entry.get("ast") for file, entry in (result.get("sources") or {}).items()}
        if not asts or not all(
            isinstance(ast, dict) and "nodeType" in ast for ast in asts.values()
        ):
            raise NotJudged("no_ast")
        return asts


class _Labels:
    """The sources with a label of fixed width in each function, so that no place ever moves."""

    def __init__(self, solc: Solc, asts: Mapping[str, Any]) -> None:
        self.solc = solc
        self.functions: list[_Function] = []
        self.index: dict[tuple[str, int], int] = {}  # by file and start in the original source
        for file, ast in asts.items():
            for node in _walk(ast):
                if _is_free_to_choose(node):
                    start, end, _ = _span(node)
                    returns = node["returnParameters"]
                    before = returns if returns["parameters"] else node["body"]
                    place = _span(node["parameters"])[1], _span(before)[0]
                    self.functions.append(
                        _Function(file, start, end, *place, node["name"], _count_parameters(node))
                    )
        self.functions.sort()
        self.levels = [0] * len(self.functions)
        self.reasons = [""] * len(self.functions)  # of the last change
        self.starts: dict[str, list[int]] = {}
        self.members: dict[str, list[int]] = {}
        for number, function in enumerate(self.functions):
            self.index[function.file, function.start] = number
            members = self.members.setdefault(function.file, [])
            # Each function before this one has made the file longer.
            self.starts.setdefault(function.file, []).append(function.start + _WIDTH * len(members))
            members.append(number)

    def text(self) -> dict[str, bytes]:
        texts = dict(self.solc.sources)
        for file, members in self.members.items():
            source, parts, done = self.solc.sources[file], [], 0
            for number in members:
                function = self.functions[number]
                header = source[function.label_from : function.label_to]
                label = LABELS[self.levels[number]] if self.levels[number] < 2 else ""
                parts += [
                    source[done : function.label_from],
                    label.center(_WIDTH).encode(),
                    _KEYWORD.sub(lambda match: b" " * len(match[0]), header),
                ]
                done = function.label_to
            texts[file] = b"".join([*parts, source[done:]])
        return texts

    def _at(self, location: Mapping[str, Any] | None) -> int | None:
        """The function that contains a place in the text with labels."""
        starts = self.starts.get((location or {}).get("file", ""))
        if not starts or location is None:
            return None
        place = bisect_right(starts, location["start"]) - 1
        if place < 0:
            return None
        number = self.members[location["file"]][place]
        function = self.functions[number]
        inside = location["start"] < starts[place] + function.end - function.start + _WIDTH
        return number if inside else None

    def _places(self, error: Mapping[str, Any], text: Mapping[str, bytes]) -> list[int | None]:
        """The functions that a complaint is about, first the one that breaks a rule."""
        if location := error.get("sourceLocation"):
            return [
                self._at(place)
                for place in (location, *(error.get("secondarySourceLocations") or ()))
            ]
        # Some releases before 0.5 tell the place only as `file:line:column` in the full message.
        found = []
        for file, line, column in _PLACE.findall(error.get("formattedMessage", "")):
            lines = text.get(file, b"").splitlines(keepends=True)[: int(line) - 1]
            start = sum(map(len, lines)) + int(column) - 1
            found.append(self._at({"file": file, "start": start}))
        return found or [None]

    def _raise(self, number: int | None, level: int, reason: str = "check") -> bool:
        if number is None or self.levels[number] >= level:
            return False
        self.levels[number], self.reasons[number] = level, reason
        return True

    def _loosen(self, error: Mapping[str, Any], text: Mapping[str, bytes]) -> bool:
        """Do what one complaint asks for. False if it is about something else."""
        message = error.get("message", "")
        number, *others = self._places(error, text)
        if match := _OVERRIDE.search(message):
            if not {*match.groups()} <= {*LABELS}:
                return False
            level = max(LABELS.index(label) for label in match.groups())
            if number is not None and not any(other is not None for other in others):
                name = self.functions[number][-2:]
                others = [n for n, function in enumerate(self.functions) if function[-2:] == name]
            return any([self._raise(n, level, "override") for n in (number, *others)])
        if 'requires "view"' in message:
            return self._raise(number, 1)
        if "modifies the state" in message:
            return self._raise(number, 2)
        return False

    def solve(self) -> None:
        for _ in range(_MAX_ROUNDS):
            # Old releases only warn, so what they accept does not end with an error.
            text = self.text()
            messages = self.solc.run(text, {}).get("errors") or []
            changed = [self._loosen(message, text) for message in messages]
            if not any(changed):
                if any(message.get("severity") == "error" for message in messages):
                    raise NotJudged("labels_refused")
                return
        raise NotJudged("too_many_rounds")

    def judge_alone(self, places: Container[tuple[str, int]]) -> None:
        """Find what the body needs where only another function asked for the label.

        solc gets a copy of each such function. Its name is new, so it overrides nothing, and nothing
        overrides or calls it.
        """
        sources, copies, new = dict(self.solc.sources), dict[str, int](), "_alone"
        while any(new.encode() in source for source in sources.values()):
            new += "_"
        for number in reversed(range(len(self.functions))):  # from the end, so that no place moves
            function = self.functions[number]
            if self.reasons[number] != "override" or function[:2] not in places:
                continue
            source, name = self.solc.sources[function.file], f"{function.name}{new}{number}"
            copies[name] = number
            head, label = function.start + len(b"function"), slice(*function[3:5])
            text = [
                source[: function.end],
                b"\nfunction ",
                name.encode(),
                source[source.index(b"(", head) : label.start],
                _INHERITS.sub(b"", source[label]),
                source[label.stop : function.end],
                sources[function.file][function.end :],
            ]
            sources[function.file] = b"".join(text)
        if not copies:
            return
        solc = copy.copy(self.solc)
        solc.sources = sources
        try:
            alone = _Labels(solc, solc.parse())
            known = iter(self.levels)  # in the same order, with each copy behind its function
            alone.levels = [0 if f.name in copies else next(known) for f in alone.functions]
            alone.solve()
        except NotJudged:
            return  # What is known about the others stays known.
        for function, *truth in zip(alone.functions, alone.levels, alone.reasons, strict=True):
            if (number := copies.get(function.name)) is not None:
                self.levels[number], self.reasons[number] = truth


Truth = dict[tuple[str, int] | str, tuple[str, str]]


def strictest_labels(solc: Solc, target: str, *, pure_constants: bool = True) -> Truth:
    """The strictest label of each public function of `target`, which is `file:contract`, and why.

    Keys are selectors, or name and number of parameters where the release does not tell selectors.
    Of functions that only differ in the types of their parameters, those have none.

    Before 0.5, constants can be computed from state, at each use. `pure_constants` is false there.
    """
    asts = solc.parse()
    file, _, name = target.rpartition(":")
    contracts = {
        node["id"]: (path, node)
        for path, ast in asts.items()
        for node in ast["nodes"]
        if node["nodeType"] == "ContractDefinition"
    }
    chosen = next(
        (node for path, node in contracts.values() if (path, node["name"]) == (file, name)), None
    )
    if chosen is None:
        raise NotJudged("no_target")
    labels = _Labels(solc, asts)
    labels.solve()
    line = [contracts[base] for base in chosen["linearizedBaseContracts"]]
    labels.judge_alone({(path, _span(node)[0]) for path, base in line for node in base["nodes"]})

    found: Truth = {}
    unknown = "", ""
    for path, contract in line:  # from the most derived one on
        here: Truth = {}
        for node in contract["nodes"]:
            if node.get("visibility") not in ("public", "external") or not node.get("name"):
                continue
            selector = node.get("functionSelector")
            if node["nodeType"] == "VariableDeclaration":
                # A getter has no label to change. Immutable variables count as state for solc.
                immutable = node.get("mutability") == "immutable"
                # Not told of a mere name, which can be that of a constant or of a variable.
                is_pure = pure_constants or (node.get("value") or {}).get("isPure")
                fixed = node.get("constant") and is_pure
                label = "pure" if fixed else "view"
                truth = label, "immutable" if immutable else "check"
                if node.get("constant") and is_pure is None:
                    truth = unknown
                key = "0x" + selector if selector else (node["name"], _getter_parameters(node))
            elif _is_free_to_choose(node):
                number = labels.index[path, _span(node)[0]]
                truth = LABELS[labels.levels[number]], labels.reasons[number]
                key = "0x" + selector if selector else (node["name"], _count_parameters(node))
            else:
                continue
            here[key] = unknown if key in here else truth
        found = here | found
    return {key: truth for key, truth in found.items() if truth != unknown}


def load_releases(paths: Iterable[str]) -> dict[tuple[int, ...], str]:
    """Map the release of each solc binary to its path."""
    releases = {}
    for path in paths:
        result = subprocess.run([path, "--version"], capture_output=True, text=True, check=True)
        version = re.search(r"Version: (\d+)\.(\d+)\.(\d+)", result.stdout)
        if version is None:
            raise ValueError(f"{path} does not report a solc version")
        releases[tuple(map(int, version.groups()))] = path
    return releases


def _getter_parameters(variable: Mapping[str, Any]) -> int:
    count, kind = 0, variable.get("typeName") or {}
    while kind.get("nodeType") in ("Mapping", "ArrayTypeName"):
        count += 1
        kind = kind.get("valueType") or kind.get("baseType") or {}
    return count


def _judge(given: Any, compilers: Mapping[tuple[int, ...], str]) -> Truth:
    request, compilation = compiler_input(given)
    version = _VERSION.match(str(compilation.get("compilerVersion", "")).lstrip("v"))
    if version is None or not compilation.get("fullyQualifiedName"):
        raise NotJudged("no_sources")
    release = tuple(map(int, version.groups()))
    if release < OLDEST_CHECKED:
        raise NotJudged("release_does_not_check")
    if release not in compilers:
        raise NotJudged("no_compiler")
    solc, target = Solc(compilers[release], request), compilation["fullyQualifiedName"]
    return strictest_labels(solc, target, pure_constants=release >= (0, 5, 0))


def _summarize(counts: Counter[tuple[str, str, str]]) -> dict[str, Any]:
    """`counts` maps strictest, reported, and declared label to a number of functions."""
    total = sum(counts.values())
    summary: dict[str, Any] = {"functions": total}
    for name, which in (("reported", 1), ("declared", 2)):
        ranks = Counter[int]()
        for labels, number in counts.items():
            distance = LABELS.index(labels[which]) - LABELS.index(labels[0])
            ranks[(distance > 0) - (distance < 0)] += number
        summary[name] = {
            "strictest": ranks[0],
            "too_loose": ranks[1],
            "unproven": ranks[-1],
            "accuracy": round(ranks[0] / total, 4) if total else None,
        }
    return summary


def _by_selector(truth: Truth, abi: Any) -> dict[str, tuple[str, str]]:
    """`truth` with selectors only. The ABI tells those that an old release does not tell."""
    found = {key: answer for key, answer in truth.items() if isinstance(key, str)}
    for item in abi if isinstance(abi, list) else ():
        if not isinstance(item, dict) or item.get("type") != "function":
            continue
        if answer := truth.get((item["name"], len(item["inputs"]))):
            found[keccak_hex(abi_signature(item).encode())[:10]] = answer
    return found


def refine_labels(
    db_path: Path,
    compilers: Mapping[tuple[int, ...], str],
    fetch: Callable[[str], Any] | None = None,
    *,
    jobs: int = 4,
) -> dict[str, Any]:
    """Store the strictest labels of the contracts that have none yet. Returns totals only, so a holdout is fine.

    `compilers` maps releases to solc binaries. `fetch` takes an address and has the compiler input.
    """
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        blind = is_blind(conn)
        rows = [
            (codehash, abi_json)
            for codehash, version, compiler, abi_json, stored in conn.execute(
                "SELECT gt.codehash, gt.compiler_version, gt.compiler, gt.abi_json, "
                f"{STRICTEST_LABELS_SQL} FROM verified_ground_truth gt "
                "WHERE gt.sources_json IS NULL OR json_valid(gt.sources_json) ORDER BY gt.codehash"
            )
            if stored is None and compiler_stratum(version, compiler).startswith("solidity")
        ]
        addresses = source_addresses(conn)

        def judge(row: tuple[str, str]) -> Truth | str:
            outcome: Truth | str = "no_sources"
            for address in addresses.get(row[0], ()):
                try:
                    return _judge(get(address), compilers)
                except httpx.HTTPError:
                    outcome = "not_fetched"
                except NotJudged as reason:
                    outcome = str(reason)
                if outcome not in ("no_sources", "not_fetched"):
                    break
            return outcome

        totals = Counter[str]()
        with (
            httpx.Client(timeout=60.0, follow_redirects=True, **LIMITS) as http,
            ThreadPoolExecutor(jobs) as pool,
        ):
            get = fetch or lookups(http, len(rows), "stdJsonInput,compilation")
            # A whole catalog takes a while, and a run that is stopped keeps what it has.
            for at in range(0, len(rows), _STORED_AT_ONCE):
                part = rows[at : at + _STORED_AT_ONCE]
                changed = []
                for (codehash, abi_json), truth in zip(part, pool.map(judge, part), strict=True):
                    if isinstance(truth, str):
                        totals[truth] += 1
                        continue
                    labels = _by_selector(truth, json.loads(abi_json))
                    totals.update(judged=1, functions=len(labels))
                    changed.append((json.dumps(labels), codehash))
                with conn:  # Only this key, because others may refine the same row meanwhile.
                    conn.executemany(_STORE_SQL, changed)
    finally:
        conn.close()
    report = {"contracts": len(rows), "judged": 0, **dict(sorted(totals.items()))}
    return report | ({"blind": True} if blind else {})


_STORE_SQL = """
UPDATE verified_ground_truth SET sources_json = json_set(
    CASE WHEN sources_json IS NULL THEN '{}'
         WHEN json_type(sources_json) = 'object' THEN sources_json
         ELSE json_object('files', json(sources_json)) END,
    '$.strictestLabels', json(?))
WHERE codehash = ?
"""


def evaluate_mutability(db_path: Path) -> dict[str, Any]:
    """Judge the labels of stored analyses by those that `refine_labels` stored.

    Functions with `payable` in the ABI or the analysis are left out: no label can take that away.
    A blind holdout yields totals only.
    """
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = [
            row
            for row in conn.execute(
                "SELECT gt.codehash, gt.contract_name, gt.compiler, gt.compiler_version, gt.abi_json, "
                f"b.analysis_json, {STRICTEST_LABELS_SQL} FROM verified_ground_truth gt "
                "JOIN bytecodes b USING (codehash) ORDER BY gt.codehash"
            )
            if compiler_stratum(row[3], row[2]).startswith("solidity")
        ]
    finally:
        conn.close()

    without_labels = unknown = 0
    unproven = Counter[str]()
    totals: dict[str, Counter[tuple[str, str, str]]] = {}
    published: list[str] = []
    differences = []
    for codehash, name, compiler, version, abi_json, analysis_json, stored in rows:
        if stored is None:
            without_labels += 1
            continue
        truth = json.loads(stored)
        analysis = json.loads(analysis_json) if analysis_json else {}
        reported = {
            f["selector"]: f["mutability"]
            for f in (analysis.get("dispatch") or {}).get("functions", ())
        }
        published.append(compiler_stratum(version, compiler))
        counts = totals.setdefault(published[-1], Counter())
        for item in json.loads(abi_json):
            if not isinstance(item, dict) or item.get("type") != "function":
                continue
            signature = abi_signature(item)
            selector = keccak_hex(signature.encode())[:10]
            labels = reported.get(selector), normalize_abi_mutability(item)
            if not {*labels} <= {*LABELS}:
                continue
            answer = truth.get(selector)
            if answer is None:
                unknown += 1
                continue
            strictest, reason = answer
            counts[strictest, labels[0], labels[1]] += 1
            if LABELS.index(labels[0]) < LABELS.index(strictest):
                unproven[reason] += 1
            if labels[0] != strictest:
                differences.append(
                    {
                        "codehash": codehash,
                        "contract": name,
                        "function": signature,
                        "strictest": strictest,
                        "reported": labels[0],
                        "declared": labels[1],
                        "reason": reason,
                    }
                )

    strata = blind_strata(published) if blind else {stratum: stratum for stratum in totals}
    merged: dict[str, Counter[tuple[str, str, str]]] = {}
    for stratum, counts in totals.items():
        merged.setdefault(strata[stratum], Counter()).update(counts)
    everything = sum(totals.values(), Counter())
    confusion: dict[str, dict[str, int]] = {label: {} for label in LABELS}
    for (strictest, label, _), number in sorted(everything.items()):
        confusion[strictest][label] = confusion[strictest].get(label, 0) + number
    report = {
        "contracts": len(rows),
        "judged": len(rows) - without_labels,
        "without_labels": without_labels,
        "functions_unknown": unknown,
        **_summarize(everything),
        "unproven_because": {reason: unproven[reason] for reason in REASONS},
        "confusion": confusion,
        "by_stratum": {stratum: _summarize(merged[stratum]) for stratum in sorted(merged)},
    }
    if blind:
        report["blind"] = True
    else:
        report["differences"] = differences
    return report
