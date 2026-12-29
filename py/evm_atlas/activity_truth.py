"""Score analyses against what contracts were observed doing in mainnet blocks.

The other catalogs hold verified contracts, because scoring those needs an ABI, and an ABI only says
what was declared. Tracing a block needs no ABI and yields facts about all code that ran in it:

- a call that succeeded with a selector whose bytes occur in the code: that function exists;
- a call that succeeded although no function matches it: the contract has a fallback;
- a log: the code that ran the LOG emits that topic;
- a revert whose data no callee returned: the code itself raises that error;
- a call that stored, logged, created, self-destructed, or moved value: that function is not `view`;
- a call that accessed storage: that function is not `pure`;
- a storage access whose slot is a constant of the code, or a hash derived from one: that variable
  exists, and it is a mapping or not (`slot_trace`). If it was stored to, it is not read-only;
- a CALL that succeeded with value: that function is payable. A DELEGATECALL only inherits its
  caller's value, which the functions of a library accept although they cannot be payable;
- calldata passed on by DELEGATECALL although its selector is not in the code: this is a proxy.

These are lower bounds. A block exercises few functions, so an unobserved prediction is not an error
and there is no precision here: take it from the verified catalogs. ABIs bound mutability from
above, activity bounds it from below.
"""

from __future__ import annotations

import json
import random
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .eval_loop import attainable_hashes
from .rpc import ArchiveRpcClient
from .slot_trace import (
    TRACER,
    Place,
    can_declare,
    fold_places,
    fold_precomputed,
    stored_places,
    used_variables,
)
from .sourcify import find_rust_cli, ingest_verified_contracts
from .split import (
    SPLITS,
    Fingerprints,
    blind_strata,
    catalog_fingerprints,
    decompress_code,
    golden_fingerprints,
    is_blind,
    keccak_hex,
    mark_split,
    opcode_skeleton,
    parse_code,
    strip_trailing_zero_bits,
    with_rate_limit_backoff,
)
from .storage_truth import KINDS as STORAGE_KINDS
from .storage_truth import recovered_slots

DEFAULT_BLOCKS = 60
_WORKERS = 6
CALLS = {"CALL", "CALLCODE", "STATICCALL", "DELEGATECALL"}
_CREATES = {"CREATE", "CREATE2", "SELFDESTRUCT"}
_BUILTIN_ERRORS = {"0x08c379a0", "0x4e487b71"}
_EIP7702_PREFIX = b"\xef\x01\x00"
CLAIMS = ("logs", "stores", "calls")
_VERDICTS = ("listed", "admitted", "unclear", "denied")
# Where an analysis counts the opcodes that a call frame can come from.
_COUNTED_AS = {
    "CALL": "external_call_count",
    "CALLCODE": "callcode_count",
    "STATICCALL": "staticcall_count",
    "DELEGATECALL": "delegatecall_count",
    "CREATE": "create_count",
    "CREATE2": "create_count",
    "SELFDESTRUCT": "selfdestruct_count",
}
_KINDS = ("selectors", "events", "errors", *STORAGE_KINDS)
# What functions were seen doing, and the labels that rule it out.
_CALLED_AS = {
    "writers": "called_view_or_pure",
    "readers": "called_pure",
    "paid": "called_not_payable",
}
_CONTRADICTED = {**_CALLED_AS, "stored": "called_read_only"}


def join_places(places: Iterable[Place]) -> str:
    return "|".join(f"{kind}:{slot:#x}" for kind, slot in sorted(places))


def split_places(raw: str) -> frozenset[Place]:
    pairs = (place.split(":") for place in raw.split("|"))
    return frozenset((kind, int(slot, 16)) for kind, slot in pairs)


@dataclass
class Activity:
    """What one piece of code was seen doing. Hashes are lowercase and 0x-prefixed."""

    selectors: set[str] = field(default_factory=set)
    writers: set[str] = field(default_factory=set)
    readers: set[str] = field(default_factory=set)
    paid: set[str] = field(default_factory=set)
    events: set[str] = field(default_factory=set)
    errors: set[str] = field(default_factory=set)
    # Slots of variables, as hex numbers.
    mappings: set[str] = field(default_factory=set)
    values: set[str] = field(default_factory=set)
    # Those of them that were stored to. Catalogs traced before this was recorded have none.
    stored_mappings: set[str] = field(default_factory=set)
    stored_values: set[str] = field(default_factory=set)
    # Selectors of calls whose calldata was delegated onward unchanged.
    forwarded: set[str] = field(default_factory=set)
    # Accepted calldata that is too short to name a function, usually empty.
    short: set[str] = field(default_factory=set)
    # What an analysis has to list, or to admit that something is missing. Older catalogs have none of it.
    # The first topic and the number of topics of each log, such as `0xddf2..:3`, or `:0`.
    logs: set[str] = field(default_factory=set)
    # For each slot that was stored to, the variables it can belong to, such as `mappings:0x3|mappings:0x5`.
    stored_at: set[str] = field(default_factory=set)
    # Opcodes that called, created, or ended a contract.
    made: set[str] = field(default_factory=set)

    def update(self, other: Activity) -> None:
        for name, values in vars(self).items():
            values.update(getattr(other, name))

    def fold_slots(self, code: bytes) -> None:
        """Attribute slots that the compiler hashed to the variables of `code` they belong to."""
        for prefix in ("", "stored_"):
            names = {kind: prefix + kind for kind in STORAGE_KINDS}
            used = {kind: {int(s, 16) for s in getattr(self, name)} for kind, name in names.items()}
            for kind, slots in fold_precomputed(used, code).items():
                setattr(self, names[kind], set(map(hex, slots)))
        stored = map(split_places, self.stored_at)
        values = {int(slot, 16) for slot in self.values}
        self.stored_at = set(map(join_places, fold_places(stored, values, code)))

    def __bool__(self) -> bool:
        return any(vars(self).values())

    def to_json(self) -> str:
        return json.dumps({name: sorted(values) for name, values in vars(self).items()})

    @classmethod
    def from_json(cls, raw: str) -> Activity:
        return cls(**{name: set(values) for name, values in json.loads(raw).items()})


def _is_signature_hash(topic: str) -> bool:
    """False for topics that code computed, such as the padded `msg.sig` that ds-note logs."""
    value = int(topic, 16)
    return value >> 192 != 0 and value & ((1 << 64) - 1) != 0


def _value(frame: dict[str, Any]) -> int:
    return int(frame.get("value") or "0x0", 16)


def _writes(frame: dict[str, Any]) -> bool:
    """Whether a frame certainly did what STATICCALL forbids."""
    slots = frame.get("slots")
    if frame.get("logs") or (slots and (slots["written"] or slots["tstore"])):
        return True
    for call in frame.get("calls") or []:
        if "error" in call or call["type"] == "STATICCALL":
            continue
        if call["type"] in _CREATES or (call["type"] == "CALL" and _value(call)) or _writes(call):
            return True
    return False


def frames(frame: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield frame
    for call in frame.get("calls") or []:
        yield from frames(call)


def observe_transaction(
    root: dict[str, Any], codes: dict[str, bytes] | None = None
) -> dict[str, Activity]:
    """Attribute each frame of a `callTracer` trace (with logs) to the address of the code it ran.

    Storage accesses need the code and, under `slots` in each frame, the frame's `TRACER` result.
    """
    codes = codes or {}
    seen: dict[str, Activity] = {}
    for frame in frames(root):
        if frame["type"] not in CALLS or not frame.get("to"):
            continue
        activity = seen.setdefault(frame["to"].lower(), Activity())
        data = frame.get("input") or "0x"
        calls = frame.get("calls") or []
        output = frame.get("output") or "0x"
        slots, code = frame.get("slots"), codes.get(frame["to"].lower())
        activity.made.update(call["type"] for call in calls)
        if slots and code:
            for kind, used in used_variables(slots, code, data).items():
                getattr(activity, kind).update(map(hex, used))
            for kind, used in used_variables({**slots, "read": []}, code, data).items():
                getattr(activity, f"stored_{kind}").update(map(hex, used))
            activity.stored_at.update(map(join_places, stored_places(slots, code)))
        if "error" in frame:
            own = not any(call.get("output") == output for call in calls)
            is_error = len(output) >= 10 and (len(output) - 10) % 64 == 0
            if frame["error"] == "execution reverted" and own and is_error:
                activity.errors.update({output[:10].lower()} - _BUILTIN_ERRORS)
            continue
        activity.logs.update(
            f"{topics[0].lower() if topics else ''}:{len(topics)}"
            for topics in (log.get("topics") or [] for log in frame.get("logs") or [])
        )
        activity.events.update(
            log["topics"][0].lower()
            for log in frame.get("logs") or []
            if log.get("topics") and _is_signature_hash(log["topics"][0])
        )
        if len(data) < 10:
            activity.short.add(data.lower())
            continue
        selector = data[:10].lower()
        if any(c["type"] == "DELEGATECALL" and c.get("input", "").startswith(data) for c in calls):
            activity.forwarded.add(selector)  # it may exist only in the implementation
            continue
        activity.selectors.add(selector)
        if _writes(frame):
            activity.writers.add(selector)
        if slots and (slots["read"] or slots["written"] or slots["tload"] or slots["tstore"]):
            activity.readers.add(selector)
        if frame["type"] == "CALL" and _value(frame):
            activity.paid.add(selector)
    return seen


def observe_block(rpc: ArchiveRpcClient, block: int) -> dict[bytes, tuple[str, Activity]]:
    """Return `code -> (address, activity)` for all code that ran in a block."""

    def trace(tracer: str, **config: Any) -> list[Any]:
        params = [hex(block), {"tracer": tracer, "timeout": "120s", **config}]
        traces = with_rate_limit_backoff(lambda: rpc.call("debug_traceBlockByNumber", params))
        return [t.get("result") for t in traces]  # None if the node failed to trace it

    # The state before each transaction includes the code of every account it touches.
    codes: dict[str, bytes] = {}
    for accounts in trace("prestateTracer", tracerConfig={"disableStorage": True}):
        for address, account in (accounts or {}).items():
            code = parse_code(account.get("code"))
            if code and not code.startswith(_EIP7702_PREFIX):
                codes.setdefault(address.lower(), code)
    seen: dict[bytes, tuple[str, Activity]] = {}
    calls = trace("callTracer", tracerConfig={"withLog": True})
    for root, slots in zip(calls, trace(TRACER), strict=True):
        if root is None or slots is None:
            continue
        for frame, used in zip(frames(root), slots, strict=True):
            frame["slots"] = used
        for address, activity in observe_transaction(root, codes).items():
            if address in codes:
                seen.setdefault(codes[address], (address, Activity()))[1].update(activity)
    return seen


def split_of(code: bytes) -> str:
    return SPLITS[int(opcode_skeleton(code), 16) % len(SPLITS)]


def known_code(
    db_path: Path, split: str, exclude_dbs: list[Path], golden_dir: Path
) -> Fingerprints:
    """Mark a catalog as `split`, and return what it must not get: its own code and other catalogs'."""
    prints = golden_fingerprints(golden_dir)
    for path in exclude_dbs:
        prints.update(catalog_fingerprints(path))
    mark_split(db_path, split)
    prints.update(catalog_fingerprints(db_path))
    return prints


def store_activity(conn: sqlite3.Connection, activities: dict[str, Activity]) -> None:
    """Add what contracts were seen doing, by codehash, to what is stored about them."""
    with conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS observed_activity"
            " (codehash TEXT PRIMARY KEY, activity_json TEXT NOT NULL)"
        )
        for codehash, activity in activities.items():
            for (known,) in conn.execute(
                "SELECT activity_json FROM observed_activity WHERE codehash = ?", (codehash,)
            ).fetchall():
                activity.update(Activity.from_json(known))
            conn.execute(
                "INSERT OR REPLACE INTO observed_activity VALUES (?, ?)",
                (codehash, activity.to_json()),
            )


def sample_active(
    db_path: Path,
    split: str,
    exclude_dbs: list[Path],
    golden_dir: Path,
    *,
    rpc: ArchiveRpcClient,
    blocks: int = DEFAULT_BLOCKS,
    seed: int | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Add the code that ran in randomly chosen blocks, with its activity, to a catalog.

    The opcode skeleton decides which split a code belongs to. Filling one split first would leave
    only rarely used code for the other. Clones of excluded, golden, or already sampled code are
    rejected as in `sample_catalog`, and progress and stats contain counts only. `seed` is for
    tests: a holdout's seed reveals it.
    """
    cli_bin = find_rust_cli()
    prints = known_code(db_path, split, exclude_dbs, golden_dir)
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    chosen = rng.sample(range(1, rpc.block_number()), blocks)
    seen: dict[bytes, tuple[str, int, Activity]] = {}
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        observed = pool.map(lambda block: observe_block(rpc, block), chosen)
        for block, codes in zip(chosen, observed, strict=True):
            for code, (address, activity) in codes.items():
                seen.setdefault(code, (address, block, Activity()))[2].update(activity)
    progress(f"{len(seen)} distinct codes ran in {blocks} blocks")

    stats: Counter[str] = Counter(blocks=blocks, codes=len(seen))
    rows: list[dict[str, Any]] = []
    activities: dict[str, Activity] = {}
    for code, (address, block, activity) in seen.items():
        if not activity:
            stats["no_activity"] += 1
        elif split_of(code) != split:
            stats["other_split"] += 1
        elif prints.has_code(code):
            stats["duplicate"] += 1
        else:
            prints.add(code)
            activity.fold_slots(code)
            rows.append({"address": address, "bytecode": "0x" + code.hex(), "block_number": block})
            activities[keccak_hex(code)] = activity
    if rows:
        ingest_verified_contracts(rows, {}, db_path, cli_bin, source="trace")
        conn = sqlite3.connect(db_path)
        try:
            store_activity(conn, activities)
        finally:
            conn.close()
    stats["ingested"] = len(rows)
    return {"split": split, "stats": dict(sorted(stats.items()))}


def embedded_compiler(code: bytes) -> str:
    """Compiler named by the metadata trailer; bytecode without one can be anything."""
    at = code.rfind(b"dsolcC\x00")  # a contract can also contain the bytes `dsolcC` as data
    if at >= 0 and len(code) >= at + 9:
        return f"solidity 0.{code[at + 7]}"
    at = code.rfind(b"evyper\x83\x00")
    if at >= 0 and len(code) >= at + 9:
        return f"vyper 0.{code[at + 8]}"
    return "solidity <0.5.9" if b"bzzr0\x58\x20" in code else "no version"


def _is_mostly_zero(selector: str) -> bool:
    return selector[2:6] == "0000" or selector[6:] == "0000"


def _selector_in_code(selector: str, code: bytes) -> bool:
    """Whether the code can compare calldata with `selector`.

    Calldata of contracts without Solidity-style dispatch also starts with four bytes; those bytes
    are not in the code. Values that are mostly zero occur in any code, so they prove nothing. A
    contract that calls another through the same selector is still credited with it wrongly.
    """
    raw = bytes.fromhex(selector[2:])
    if _is_mostly_zero(selector):
        return False
    value = int.from_bytes(raw, "big")
    # `msg.sig == s` pushes `s` without trailing zero bits and shifts it into place.
    pushed = [value, strip_trailing_zero_bits(value)]
    return raw in code or any(_push(v) in code for v in pushed if v >> 16)


def _push(value: int) -> bytes:
    width = (value.bit_length() + 7) // 8
    return bytes([0x5F + width]) + value.to_bytes(width, "big")


def score_activity(activity: Activity, analysis: dict[str, Any], code: bytes) -> dict[str, Any]:
    """Compare one analysis with observed activity, listing what it misses or contradicts."""
    dispatch = analysis.get("dispatch") or {}
    mutability = {f["selector"].lower(): f["mutability"] for f in dispatch.get("functions") or []}
    found = {
        "selectors": set(mutability),
        "events": {e["topic0"].lower() for e in dispatch.get("events") or []},
        "errors": {
            e.lower() for e in (analysis.get("symbolic") or {}).get("revert_selectors") or []
        },
    }
    attainable = {
        "selectors": {s for s in activity.selectors if _selector_in_code(s, code)},
        "events": attainable_hashes(activity.events, code),
        "errors": attainable_hashes(activity.errors, code),
        # Whoever recorded them checked that the code contains them.
        **{
            kind: {slot for slot in getattr(activity, kind) if can_declare(int(slot, 16), code)}
            for kind in STORAGE_KINDS
        },
    }
    found |= {
        kind: {hex(slot) for slot in slots} for kind, slots in recovered_slots(analysis).items()
    }
    written = recovered_slots(analysis, written=True)
    stored = {kind: getattr(activity, f"stored_{kind}") & found[kind] for kind in STORAGE_KINDS}
    read_only = {kind: stored[kind] - {hex(slot) for slot in written[kind]} for kind in stored}
    called = {name: getattr(activity, name) & set(mutability) for name in _CALLED_AS}
    contradicted = {
        "writers": {s for s in called["writers"] if mutability[s] in ("view", "pure")},
        "readers": {s for s in called["readers"] if mutability[s] == "pure"},
        "paid": {s for s in called["paid"] if mutability[s] != "payable"},
    }
    # A declared function can also delegate its own call, typically to a library.
    forwards = any(not _selector_in_code(s, code) for s in activity.forwarded)
    proxy = (analysis.get("proxy") or {}).get("kind", "none") != "none"
    counts: Counter[str] = Counter(contracts=1)
    for kind in _KINDS:
        counts[f"{kind}_observed"] = len(getattr(activity, kind))
        counts[f"{kind}_attainable"] = len(attainable[kind])
        counts[f"{kind}_found"] = len(attainable[kind] & found[kind])
    for name, wrong in contradicted.items():
        counts[name], counts[f"{name}_wrong"] = len(called[name]), len(wrong)
    counts["stored"] = sum(map(len, stored.values()))
    counts["stored_wrong"] = sum(map(len, read_only.values()))
    counts["proxies"], counts["proxies_found"] = int(forwards), int(forwards and proxy)
    unmatched = activity.short | {
        s
        for s in (activity.selectors | activity.forwarded) - set(mutability)
        if not _is_mostly_zero(s) and not _selector_in_code(s, code)
    }
    accepts = dispatch.get("has_fallback_or_receive") is True
    counts["fallbacks"] = int(bool(unmatched))
    counts["fallbacks_found"] = int(bool(unmatched) and accepts)
    claims = judge_claims(activity, analysis)
    counts.update({f"{kind}_{v}": len(what) for kind in claims for v, what in claims[kind].items()})
    missed = {kind: sorted(attainable[kind] - found[kind]) for kind in _KINDS}
    missed |= {f"{name}_wrong": sorted(wrong) for name, wrong in contradicted.items()}
    missed |= {f"stored_{kind}_wrong": sorted(wrong) for kind, wrong in read_only.items()}
    missed |= {f"{kind}_denied": sorted(verdicts["denied"]) for kind, verdicts in claims.items()}
    if forwards and not proxy:
        missed["proxy"] = sorted(activity.forwarded)
    if not accepts:
        missed["fallback"] = sorted(unmatched)
    return {"counts": counts, "errors": {k: v for k, v in missed.items() if v}}


def judge_claims(activity: Activity, analysis: dict[str, Any]) -> dict[str, dict[str, set[str]]]:
    """Sort what the code was seen doing by what the analysis says about it.

    Something can be missing for a good reason, and then the analysis counts what it could not follow, or has a note
    that a limit cut its search short. If it neither lists nor admits it, it claims that nothing of the kind happens,
    and what happened has `denied` that.
    """
    dispatch, symbolic = analysis.get("dispatch") or {}, analysis.get("symbolic") or {}
    events = {f"{e['topic0'].lower()}:{e.get('log_arity')}" for e in dispatch.get("events") or []}
    written = recovered_slots(analysis, written=True)
    # Calls are counted in the code itself, which no such limit cuts short.
    notes = {(note["pass"], note["kind"]) for note in analysis.get("diagnostics") or []}
    is_cut_off = ("symbolic", "exploration_cap") in notes
    claims: dict[str, dict[str, set[str]]] = {kind: defaultdict(set) for kind in CLAIMS}
    for log in activity.logs:
        admits = is_cut_off or symbolic.get("unlisted_logs")
        claims["logs"]["listed" if log in events else "admitted" if admits else "denied"].add(log)
    for raw in activity.stored_at:
        places = split_places(raw)
        if any(slot in written[kind] for kind, slot in places):
            verdict = "listed"
        elif is_cut_off or symbolic.get("unresolved_storage_writes"):
            verdict = "admitted"
        else:
            # No analysis says how long a fixed-size array is, so this can be an element of one. If the code has
            # the slot as a constant, `values` or `mappings` counts it as missed, too.
            is_behind = any(s < slot < 1 << 64 for kind, slot in places for s in written[kind])
            verdict = "unclear" if is_behind else "denied"
        claims["stores"][verdict].add(raw)
    for op in activity.made:
        claims["calls"]["listed" if symbolic.get(_COUNTED_AS.get(op, "")) else "denied"].add(op)
    return claims


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    summary: dict[str, Any] = {"contracts": counts["contracts"]}
    for kind in _KINDS:
        found, attainable = counts[f"{kind}_found"], counts[f"{kind}_attainable"]
        summary[kind] = {
            "found": found,
            "attainable": attainable,
            "observed": counts[f"{kind}_observed"],
            "attainable_recall": _ratio(found, attainable),
        }
    for name, key in _CONTRADICTED.items():
        wrong, total = counts[f"{name}_wrong"], counts[name]
        summary[name] = {key: wrong, "total": total, "accuracy": _ratio(total - wrong, total)}
    for kind in CLAIMS:
        summary[kind] = {verdict: counts[f"{kind}_{verdict}"] for verdict in _VERDICTS}
    for name in ("proxies", "fallbacks"):
        found, total = counts[f"{name}_found"], counts[name]
        summary[name] = {"found": found, "total": total, "recall": _ratio(found, total)}
    return summary


def evaluate_activity(db_path: Path) -> dict[str, Any]:
    """Score stored analyses against stored activity; blind catalogs yield aggregates only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT b.codehash, o.activity_json, b.analysis_json, b.bytecode_zstd"
            " FROM observed_activity o JOIN bytecodes b ON b.codehash = o.codehash"
            " ORDER BY b.codehash"
        ).fetchall()
    finally:
        conn.close()
    codes = [decompress_code(row[3]) for row in rows]
    strata = [embedded_compiler(code) for code in codes]
    published = blind_strata(strata) if blind else {s: s for s in strata}
    total: Counter[str] = Counter()
    by_stratum: dict[str, Counter[str]] = {}
    failures: list[dict[str, Any]] = []
    for (codehash, activity, analysis, _), code, stratum in zip(rows, codes, strata, strict=True):
        score = score_activity(Activity.from_json(activity), json.loads(analysis), code)
        total.update(score["counts"])
        by_stratum.setdefault(published[stratum], Counter()).update(score["counts"])
        if score["errors"]:
            failures.append({"codehash": codehash, "compiler": stratum, **score["errors"]})
    report = _summarize(total)
    report["by_stratum"] = {s: _summarize(by_stratum[s]) for s in sorted(by_stratum)}
    if blind:
        report["blind"] = True
    else:
        report["failures"] = failures
    return report
