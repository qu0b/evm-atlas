"""Score inferred parameter and return types against the data of calls that succeeded.

An ABI is needed to say that a type is right, and only verified contracts have one. The data of a
call can still show that a type is wrong: `(address,bytes)` does not fit a call whose first word is
2**200, whose second word points behind the end, or which has a word that nothing reads. So this
judges types on all code that ran, verified or not.

Data cannot tell `uint256` from a narrower type if all values are small, or from a type of the same
width. Types that fit are not proven, types that do not fit are wrong, except for the rare caller
that appends something to its calldata or leaves out what a function does not check.
"""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .activity_truth import CALLS, embedded_compiler, frames
from .compile_rate import EmitError, compile_skeleton, emit
from .rpc import ArchiveRpcClient
from .skeleton_abi import declared_types, elementary_type
from .split import blind_strata, decompress_code, is_blind, keccak_hex, with_rate_limit_backoff

_WORKERS = 12
# Per function. More calls rarely add a shape that the first ones do not have.
_MAX_CALLS = 16
_MAX_DATA = 1 << 15
# Offsets of nested arrays can overlap, so a short message can describe an endless value.
_MAX_READS = 1 << 16
_ARRAY = re.compile(r"(.*)\[(\d*)\]", re.DOTALL)
_WORD = re.compile(r"(uint|int|bytes)(\d+)")
KINDS = ("parameters", "returns")
# What one call says about a list of types, from best to worst.
OUTCOMES = ("fit", "unread", "unfit")
_MAX_SHOWN = 512

# `(kind, size in the head, detail)`; the size is None for what the head only points to.
Shape = tuple[str, int | None, Any]


class _Unfit(Exception):
    pass


def _sequence(members: list[Shape]) -> int | None:
    sizes = [size for _, size, _ in members]
    return None if None in sizes else sum(size or 0 for size in sizes)


def shape(param: dict[str, Any]) -> Shape:
    """Return how the value of an ABI parameter is laid out."""
    name = param["type"]
    if not name.endswith(" storage"):  # a slot, and any other than the caller's means nothing
        name = elementary_type(param)
    if array := _ARRAY.fullmatch(name):
        element = shape({**param, "type": array[1]})
        if not array[2]:
            return "list", None, element
        size = element[1]
        return "array", None if size is None else size * int(array[2]), (element, int(array[2]))
    if name == "tuple":
        members = [shape(member) for member in param["components"]]
        return "tuple", _sequence(members), members
    if name in ("bytes", "string"):
        return "bytes", None, None
    return (
        "word",
        32,
        {"address": "uint160", "bool": "uint1", "function": "bytes24"}.get(name, name),
    )


def in_range(value: int, name: str) -> bool:
    word = _WORD.fullmatch(name)
    if word is None:
        raise ValueError(f"unknown type: {name}")
    if word[1] == "bytes":
        return value % (1 << (256 - 8 * int(word[2]))) == 0
    bits = int(word[2])
    if word[1] == "int":
        value = (value + (1 << (bits - 1))) % (1 << 256)
    return value >> bits == 0


class _Reader:
    """Reads values and remembers which bytes belong to one."""

    def __init__(self, data: bytes) -> None:
        self.data, self.used, self.reads = data, bytearray(len(data)), 0

    def take(self, at: int, size: int) -> bytes:
        self.reads += 1
        if at + size > len(self.data) or self.reads > _MAX_READS:
            raise _Unfit
        self.used[at : at + size] = b"\x01" * size
        return self.data[at : at + size]

    def number(self, at: int) -> int:
        return int.from_bytes(self.take(at, 32), "big")

    def sequence(self, members: Iterable[Shape], base: int) -> None:
        at = base
        for member in members:
            size = member[1]
            self.value(member, at if size is not None else base + self.number(at))
            at += 32 if size is None else size

    def value(self, item: Shape, at: int) -> None:
        kind, _, detail = item
        if kind == "word":
            if not in_range(self.number(at), detail):
                raise _Unfit
        elif kind == "bytes":
            length = self.number(at)
            self.take(at + 32, length)
            padding = min(-length % 32, len(self.data) - (at + 32 + length))
            self.take(at + 32 + length, padding)  # often left out behind the last value
        elif kind == "tuple":
            self.sequence(detail, at)
        elif kind == "array":
            self.sequence([detail[0]] * min(detail[1], _MAX_READS + 1), at)
        else:
            count = self.number(at)
            if count * 32 > len(self.data):
                raise _Unfit
            self.sequence([detail] * count, at + 32)


def compare(shapes: list[Shape], data: bytes) -> str:
    """Return whether `data` is one value of each type: "fit", "unfit", or "unread" if more follows.

    A missing parameter leaves data unread, but so does a caller that appends a tag to its calldata.
    """
    reader = _Reader(data)
    try:
        reader.sequence(shapes, 0)
    except _Unfit:
        return "unfit"
    return "fit" if all(reader.used) else "unread"


def _bytes(raw: Any) -> bytes:
    return bytes.fromhex((raw or "0x")[2:])


def calls_in(
    roots: Iterable[Any], codehashes: dict[str, str]
) -> Iterable[tuple[str, str, bytes, bytes]]:
    """Yield `(codehash, selector, arguments, result)` of the calls to the addresses that succeeded."""
    for root in roots:
        for frame in frames(root) if root else ():
            codehash = codehashes.get((frame.get("to") or "").lower())
            if codehash is None or "error" in frame or frame["type"] not in CALLS:
                continue
            data, result = _bytes(frame.get("input")), _bytes(frame.get("output"))
            if len(data) >= 4 and max(len(data), len(result)) <= _MAX_DATA:
                yield codehash, "0x" + data[:4].hex(), data[4:], result


def trace_calls(
    db_path: Path, rpc: ArchiveRpcClient, progress: Callable[[str], None] = lambda _: None
) -> dict[str, int]:
    """Trace the blocks that a `sample-active` catalog was drawn from and store data of the calls."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")

    def trace(block: int) -> list[Any]:
        params = [hex(block), {"tracer": "callTracer", "timeout": "120s"}]
        traces = with_rate_limit_backoff(lambda: rpc.call("debug_traceBlockByNumber", params))
        return [t.get("result") for t in traces]  # None if the node failed to trace it

    conn = sqlite3.connect(db_path)
    try:
        by_block: dict[int, dict[str, str]] = {}
        for address, codehash, block in conn.execute(
            "SELECT address, codehash, block_number FROM addresses WHERE source = 'trace'"
        ):
            by_block.setdefault(block, {})[address.lower()] = codehash
        calls: dict[tuple[str, str], set[tuple[bytes, bytes]]] = {}
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            for roots, codehashes in zip(pool.map(trace, by_block), by_block.values(), strict=True):
                for codehash, selector, data, result in calls_in(roots, codehashes):
                    calls.setdefault((codehash, selector), set()).add((data, result))
        rows = [
            (*function, *call)
            for function, seen in sorted(calls.items())
            # By hash: a choice that depends on neither the order nor the size of the calls.
            for call in sorted(seen, key=lambda c: keccak_hex(c[0] + c[1]))[:_MAX_CALLS]
        ]
        progress(f"{len(rows)} distinct calls in {len(by_block)} blocks")
        with conn:
            conn.execute("DROP TABLE IF EXISTS observed_calls")
            conn.execute(
                "CREATE TABLE observed_calls (codehash TEXT NOT NULL, selector TEXT NOT NULL,"
                " arguments BLOB NOT NULL, result BLOB NOT NULL)"
            )
            conn.executemany("INSERT INTO observed_calls VALUES (?, ?, ?, ?)", rows)
    finally:
        conn.close()
    return {"blocks": len(by_block), "functions": len(calls), "calls": len(rows)}


def score_calls(
    abi: Any, calls: dict[str, list[tuple[bytes, bytes]]]
) -> tuple[Counter[str], list[dict[str, str]]]:
    """Compare the types that a skeleton declares with the calls to each of its functions."""
    counts: Counter[str] = Counter()
    wrong = []
    types = declared_types(abi)
    for selector, seen in calls.items():
        if selector not in types:  # calls that a proxy forwards, or that a fallback accepts
            continue
        for at, kind in enumerate(KINDS):
            data = [call[at] for call in seen]
            names, params = types[selector][at]
            counts[f"{kind}_seen"] += any(data)
            if not params:  # says that nothing is known, not that there is nothing
                continue
            shapes = [shape(param) for param in params]
            outcomes = [compare(shapes, one) for one in data]
            outcome = max(outcomes, key=OUTCOMES.index)
            counts[f"{kind}_{outcome}"] += 1
            if outcome != "fit":
                shown = min(
                    (one for one, o in zip(data, outcomes, strict=True) if o == outcome), key=len
                )
                wrong.append(
                    {
                        "selector": selector,
                        "kind": kind,
                        "types": names,
                        "outcome": outcome,
                        "calls": f"{outcomes.count(outcome)} of {len(outcomes)}",
                        "data": "0x" + shown[:_MAX_SHOWN].hex(),
                    }
                )
    return counts, wrong


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {"contracts": counts["contracts"], "failed": counts["failed"]}
    for kind in KINDS:
        outcomes = {name: counts[f"{kind}_{name}"] for name in OUTCOMES}
        seen, declared = counts[f"{kind}_seen"], sum(outcomes.values())
        summary[kind] = {
            "seen": seen,
            "declared": declared,
            **outcomes,
            "fit_rate": _ratio(outcomes["fit"], declared),
            "coverage": _ratio(outcomes["fit"], seen),
        }
    return summary


def evaluate_calls(
    db_path: Path, cli_bin: Path, solc: str = "solc", *, no_sigs: bool = False, jobs: int = 4
) -> dict[str, Any]:
    """Score the types in emitted skeletons; blind catalogs yield aggregates only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        calls: dict[str, dict[str, list[tuple[bytes, bytes]]]] = {}
        for codehash, selector, *call in conn.execute("SELECT * FROM observed_calls"):
            calls.setdefault(codehash, {}).setdefault(selector, []).append(tuple(call))
        strata = {
            codehash: embedded_compiler(decompress_code(blob))
            for codehash, blob in conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes")
            if codehash in calls
        }
    finally:
        conn.close()

    def compiled(codehash: str) -> Any:
        try:
            source = emit(cli_bin, db_path, codehash, no_sigs)
        except EmitError:
            return None
        return compile_skeleton(solc, source, outputs=("abi",)).abi

    # Before #338, processes that look names up at the same time lose them.
    with ThreadPoolExecutor(max_workers=jobs if no_sigs else 1) as pool:
        abis = dict(zip(calls, pool.map(compiled, calls), strict=True))
    published = blind_strata(list(strata.values())) if blind else {s: s for s in strata.values()}
    totals: dict[str | None, Counter[str]] = {None: Counter()}
    failures = []
    for codehash, abi in abis.items():
        counts, wrong = score_calls(abi, calls[codehash])
        counts.update(contracts=1, failed=int(abi is None))
        for key in (None, published[strata[codehash]]):
            totals.setdefault(key, Counter()).update(counts)
        failures += [{"codehash": codehash, **one} for one in wrong]
    summary = _summarize(totals.pop(None))
    summary["by_stratum"] = {s: _summarize(totals[s]) for s in sorted(totals, key=str)}
    if blind:
        summary["blind"] = True
    else:
        summary["failures"] = failures
    return summary
