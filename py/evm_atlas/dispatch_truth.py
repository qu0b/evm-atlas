"""Check that recovered functions exist by calling them, where the ABI does not list them.

An ABI leaves functions out: those of a library that change state or take storage pointers, and those
that a proxy compares with by hand. So "not in the ABI" does not mean that the engine is wrong, and a
false function looks the same. The code itself decides: a contract knows a selector if a call with it
takes a jump, or falls through one, that calls with unknown selectors never do. The same shows which
declared functions no analysis can find, because the optimizer dropped the comparison.

Functions that neither the ABI nor the engine names are looked for among the constants of the code,
where a dispatcher has them, unless it is a table.

The reverse is no proof: some code compares a selector only in the middle of its own transaction. So an
unconfirmed function can exist, and the precision is a lower bound.

This needs a node that replaces code in `debug_traceCall`. Contracts without an ABI work as well.
"""

from __future__ import annotations

import json
import random
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import zip_longest
from pathlib import Path
from typing import Any, NamedTuple

from .abi_calls import is_address
from .activity_truth import embedded_compiler
from .behavior_truth import choose_evenly
from .eval_loop import VIA_IR_SQL, abi_signature, as_hashed, compiler_stratum
from .rpc import ArchiveRpcClient, RpcError
from .split import (
    blind_strata,
    decompress_code,
    instructions,
    is_blind,
    keccak_hex,
    strip_cbor_metadata,
    with_rate_limit_backoff,
)

_WORKERS = 12
# Providers serve the last 128 blocks from other nodes, which may not have all tracers.
_DEPTH = 256
_ORIGIN, _STRANGER = "0x" + "a7" * 20, "0x" + "5e" * 20
_BALANCE = hex(1 << 120)
# Clean for a `bool`, a number, or an address anywhere in the slot, and never zero.
_FILLING = "0x" + "01" * 32
# Enough to get through any dispatcher, also one that asks another contract first.
_GAS_PER_CALL = 50_000
_MAX_TOGETHER = 120
_MAX_PEOPLE = 8
# Requests sent at once. Each contains the whole code, and nodes limit the size.
_BATCH = 8
_RANDOM_CONTROLS = 64
# Least common multiple of 1 to 22. Vyper looks in the list at `selector % size`, so this far away is
# a selector that is compared with the same ones, if there are up to 22 lists.
_SAME_REMAINDER = 232_792_560

# The distinct `pc:next pc` of each JUMP and JUMPI in the calls that the outermost code makes, but not
# in what those call. The first ones are enough, a dispatcher comes before any long loop. Those behind a
# call that passes the selector on, in front or as the first argument, do not count: they can depend on
# what a proxy's implementation or a registry knows.
_TRACER = """{
  calls: [], depth: 0, seen: {}, count: 0, selector: '',
  enter: function(call) {
    var data = toHex(call.getInput());
    if (++this.depth == 1) {
      this.seen = {}; this.count = 0; this.calls.push(this.seen); this.selector = data.slice(2, 10);
    } else if (this.depth == 2 && (data.slice(2, 10) == this.selector || data.slice(10, 18) == this.selector)) {
      this.count = 1e9;
    }
  },
  exit: function(res) { this.depth--; },
  step: function(log, db) {
    if (this.depth != 1 || this.count > 600) return;
    var op = log.op.toNumber();
    if (op != 0x56 && op != 0x57) return;
    var pc = log.getPC();
    var falls = op == 0x57 && log.stack.peek(1).toString(16) == '0';
    var jump = pc + ':' + (falls ? pc + 1 : log.stack.peek(0).toString(10));
    if (!this.seen[jump]) { this.seen[jump] = 1; this.count++; }
  },
  fault: function(log, db) {},
  result: function(ctx, db) { return this.calls.map(function(c) { return Object.keys(c).join(' '); }); }
}"""


def jump_targets(code: bytes) -> set[int]:
    """Return the positions that a jump can reach. Any other one ends the call as a failure."""
    pc, targets = 0, set()
    for opcode, immediate in instructions(code):
        if opcode == 0x5B:
            targets.add(pc)
        pc += 1 + len(immediate)
    return targets


def caller(account: str) -> bytes:
    """Return code that calls the account with each 4 bytes of its own calldata, and zeros behind.

    Only the sender of the transaction can start it. If the called code calls back, it stops at once.
    """
    return bytes.fromhex(
        "333214600757005b"  # if (msg.sender != tx.origin) return;
        "60005b80361160125700"  # for (i = 0; i < msg.data.length;
        "5b803560e01c60e01b600052"  # mstore(0, bytes4(msg.data[i:]))
        "6000600061020460006000"
        f"73{account[2:]}62{_GAS_PER_CALL:06x}f150"  # account.call(memory[0:0x204])
        "600401600a56"  # i += 4)
    )


def neighbours(selector: str) -> list[str]:
    """Selectors that a dispatcher treats like this one up to the comparison with it.

    Those on both sides are needed: a binary search can send the ones above another way. Jump tables have an
    entry for each remainder, or for each value of a few adjacent bits. Those cannot be both the lowest
    and the highest bit, so the number next to it or the one that differs in the highest bit takes the same entry.
    """
    value = int(selector, 16)
    near = [(value + step) % (1 << 32) for step in (1, 2, -1, -2, _SAME_REMAINDER)]
    return [f"0x{other:08x}" for other in (*near, value ^ 1 << 31)]


def same_list(selector: str) -> set[str]:
    """Selectors that Vyper looks for in the same list as this one, for each number of lists up to 255."""
    value = int(selector, 16)
    return {f"0x{(value + lists * 65_537) % (1 << 32):08x}" for lists in range(23, 256)}


class Attempt(NamedTuple):
    """The circumstances in which selectors are called. `filled` slots, which were empty, are not, or
    the whole storage is empty.

    Calls are made in one transaction, `together` so many. Transient storage stays for the next one.
    """

    sender: str = _STRANGER
    origin: str = _ORIGIN
    filled: tuple[str, ...] = ()
    together: int = _MAX_TOGETHER
    without_storage: bool = False


def _request(
    account: str, code: bytes, attempt: Attempt, selectors: Sequence[str], block: int, tracer: str
) -> tuple[str, list[Any]]:
    storage: dict[str, Any] = {"stateDiff": dict.fromkeys(attempt.filled, _FILLING)}
    if attempt.without_storage:
        storage = {"state": {}}
    overrides = {
        attempt.origin: {"balance": _BALANCE},
        attempt.sender: {"code": "0x" + caller(account).hex()},
        account: {"code": "0x" + code.hex(), **storage},
    }
    message = {
        "from": attempt.origin,
        "to": attempt.sender,
        "gas": hex((len(selectors) + 2) * (_GAS_PER_CALL + 10_000)),
        "data": "0x" + "".join(selector[2:] for selector in selectors),
    }
    return "debug_traceCall", [message, hex(block), {"tracer": tracer, "stateOverrides": overrides}]


def _jumps(
    rpc: ArchiveRpcClient,
    account: str,
    code: bytes,
    attempt: Attempt,
    selectors: Sequence[str],
    block: int,
) -> dict[str, set[str]] | None:
    """Return the jumps that a call with each selector takes, or None if the node cannot tell.

    A comparison that jumps to no `JUMPDEST`, as in code damaged before its creation, is no function.
    """
    size = attempt.together
    chunks = [selectors[at : at + size] for at in range(0, len(selectors), size)]
    requests = [_request(account, code, attempt, chunk, block, _TRACER) for chunk in chunks]
    try:
        traces = [
            trace
            for at in range(0, len(requests), _BATCH)
            for trace in with_rate_limit_backoff(
                partial(rpc.call_batch, requests[at : at + _BATCH])
            )
        ]
    except RpcError:
        return None
    if any(len(trace) != len(chunk) for trace, chunk in zip(traces, chunks, strict=True)):
        return None
    targets = jump_targets(code)

    def works(jump: str) -> bool:
        pc, to = map(int, jump.split(":"))
        return to == pc + 1 or to in targets

    return {
        selector: set(filter(works, jumps.split()))
        for trace, chunk in zip(traces, chunks, strict=True)
        for selector, jumps in zip(chunk, trace, strict=True)
    }


def addresses_known(account: str, code: bytes, stored: Iterable[int]) -> list[str]:
    """Return some addresses among the words in storage and the constants of the code."""
    constants = {
        int.from_bytes(immediate, "big") for _, immediate in instructions(strip_cbor_metadata(code))
    }
    words = [*stored, *sorted(constants)]
    people = dict.fromkeys(f"0x{word:040x}" for word in words if is_address(word))
    return [address for address in people if address != account][:_MAX_PEOPLE]


def surroundings(
    rpc: ArchiveRpcClient, account: str, code: bytes, block: int
) -> tuple[list[str], tuple[str, ...]]:
    """Return who the code may know, such as the admin of a proxy, and the empty slots it reads.

    Those are the addresses in the code and in the storage that a call with any selector reads.
    """
    request = _request(account, code, Attempt(), ["0x00000000"], block, "prestateTracer")
    try:
        state = with_rate_limit_backoff(partial(rpc.call_batch, [request]))[0]
    except RpcError:
        state = {}
    storage = {
        slot: int(word, 16)
        for slot, word in ((state.get(account) or {}).get("storage") or {}).items()
    }
    empty = tuple(slot for slot, word in storage.items() if not word)
    return addresses_known(account, code, storage.values()), empty


def possible_selectors(code: bytes) -> set[str]:
    """Return the constants in the code that a dispatcher could compare a selector with.

    They are pushed as a number, or left-aligned like the calldata. Small numbers and those that only
    have high bits, as masks do, are everywhere, and hardly any function has such a selector.
    """
    found = set()
    for _, immediate in instructions(strip_cbor_metadata(code)):
        aligned = len(immediate) > 4 and not any(immediate[4:])
        if len(immediate) in (3, 4) or aligned:
            value = int.from_bytes(immediate[:4], "big")
            if value >> 16 and value & 0xFFFF and value & (value + 1):
                found.add(f"0x{value:08x}")
    return found


def overlooked(
    rpc: ArchiveRpcClient, account: str, code: bytes, known: set[str], block: int
) -> set[str] | None:
    """Return the selectors among the constants of the code that it tells from unknown ones.

    Only a stranger calls them, once. Most constants are no selector of the contract, and trying each
    in all circumstances would take longer than everything else. The storage is empty, because a
    diamond knows the selectors that are stored there, which no analysis of the code can find.

    What seems to be one is asked again together with those that a table of Vyper sends the same way.
    Hardly anything is, so this can be more thorough than for the functions that the engine reports.
    """
    unnamed = possible_selectors(code) - known
    alone = Attempt(without_storage=True)
    found = answered(rpc, account, code, unnamed, known, block, only=alone)
    for selector in sorted(found or ()):
        others = same_list(selector)
        again = answered(rpc, account, code, {selector}, known, block, only=alone, controls=others)
        if again is None:
            return None
        found = found - {selector} | again
    return found


def answered(
    rpc: ArchiveRpcClient,
    account: str,
    code: bytes,
    asked: set[str],
    known: set[str],
    block: int,
    *,
    only: Attempt | None = None,
    controls: Iterable[str] = (),
) -> set[str] | None:
    """Return those of the `asked` selectors that the code tells from unknown ones.

    `known` are all that may exist, which no comparison may use as unknown. Some code compares a
    selector only for certain callers. So those that a stranger cannot call are tried again:

    - with something in the slots that were empty, like a list of permitted callers;
    - in a transaction of their own, as an earlier call can leave a lock in transient storage;
    - by each address that the code knows, or in a transaction that it started.

    With `only`, they are called in no other circumstances than those. `controls` are more selectors to
    compare with.
    """
    rng = random.Random(account)
    some = [f"0x{rng.getrandbits(32):08x}" for _ in range(_RANDOM_CONTROLS)]
    left, usual = set(asked), set()
    attempts = [only or Attempt()]
    is_first = True
    while left and attempts:
        attempt = attempts.pop(0)
        # A transaction for each is slow, and the jumps that all of them took before still count.
        unknown = set(some[:4] if attempt.together == 1 else some)
        unknown |= {other for selector in left for other in neighbours(selector)}.union(controls)
        unknown -= known | asked
        # By turns, so that each transaction starts with an unknown one. Some contracts do something for
        # the first call only, such as paying a new caller.
        turns = zip_longest(sorted(unknown), sorted(left))
        selectors = [selector for turn in turns for selector in turn if selector]
        taken = _jumps(rpc, account, code, attempt, selectors, block)
        if taken:
            usual = usual.union(*(taken[selector] for selector in unknown))
            left -= {selector for selector in left if taken[selector] - usual}
        elif is_first:
            return None
        if is_first and left and not only:
            people, empty = surroundings(rpc, account, code, block)
            attempts = [Attempt(filled=empty)] * bool(empty) + [Attempt(together=1)]
            attempts += [Attempt(sender=address) for address in people]
            attempts += [Attempt(origin=address) for address in people]
        is_first = False
    return asked - left


def declared_selectors(abi: Any) -> dict[str, str]:
    """Map the selectors of the functions in an ABI to their signatures."""
    signatures = [
        abi_signature(item)
        for item in (abi if isinstance(abi, list) else [])
        if isinstance(item, dict) and item.get("type") == "function" and item.get("name")
    ]
    return {keccak_hex(signature.encode())[:10]: signature for signature in signatures}


def _summarize(counts: Counter[str]) -> dict[str, Any]:
    right = counts["in_abi"] + counts["confirmed"]
    judged = right + counts["unconfirmed"]
    to_find = right + counts["missed"] + counts["overlooked"]
    return {
        **{name: counts[name] for name in _COUNTS},
        "precision": round(right / judged, 4) if judged else None,
        "recall": round(right / to_find, 4) if to_find else None,
    }


_COUNTS = (
    "contracts",
    "found",
    "in_abi",
    "confirmed",  # not in the ABI, but the code knows them
    "unconfirmed",  # neither
    "not_judged",
    "missed",  # in the ABI, and the code knows them
    "not_in_code",  # in the ABI, but the code does not tell them from unknown ones
    "overlooked",  # neither in the ABI nor found, but the code has the constant and knows it
    "constants_not_judged",  # contracts whose constants the node did not try
)


def evaluate_dispatch(
    db_path: Path,
    rpc: ArchiveRpcClient,
    *,
    contracts: int = 240,
    block: int | None = None,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Judge the functions in stored analyses by calling them; blind catalogs yield totals only.

    All functions of a contract without an ABI have to be called, so only some `contracts` are.
    """
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT b.codehash, MIN(a.address), b.bytecode_zstd, b.analysis_json, gt.abi_json,"
            f" gt.compiler_version, gt.compiler, {VIA_IR_SQL}"
            " FROM bytecodes b JOIN addresses a USING (codehash)"
            " LEFT JOIN verified_ground_truth gt USING (codehash) GROUP BY b.codehash"
        ).fetchall()
    finally:
        conn.close()
    at = block or rpc.block_number() - _DEPTH
    unlisted = {row[0]: embedded_compiler(decompress_code(row[2])) for row in rows if not row[4]}
    chosen = set(choose_evenly(unlisted, contracts))
    rows = [row for row in rows if row[4] or row[0] in chosen]

    def judge(row: tuple[Any, ...]) -> tuple[str, Counter[str], dict[str, list[str]]]:
        codehash, address, packed, analysis, abi, *compiler = row
        code = decompress_code(packed)
        functions = (json.loads(analysis).get("dispatch") or {}).get("functions") or []
        found = {function["selector"].lower() for function in functions}
        declared = declared_selectors(as_hashed(json.loads(abi), code)) if abi else {}
        asked = found ^ set(declared)
        exist = answered(rpc, address.lower(), code, asked, found | set(declared), at)
        counts = Counter(contracts=1, found=len(found), in_abi=len(found & set(declared)))
        wrong: dict[str, list[str]] = {}
        if exist is None:
            counts["not_judged"], counts["constants_not_judged"] = len(asked), 1
        else:
            false, missed = found - set(declared) - exist, (set(declared) - found) & exist
            counts["confirmed"] = len(exist & found)
            counts["unconfirmed"] = len(false)
            counts["missed"] = len(missed)
            counts["not_in_code"] = len(set(declared) - found - exist)
            more = overlooked(rpc, address.lower(), code, found | set(declared), at)
            counts["constants_not_judged"] = int(more is None)
            counts["overlooked"] = len(more or ())
            wrong = {
                "overlooked": sorted(more or ()),
                "unconfirmed": sorted(false),
                "missed": [f"{selector} ({declared[selector]})" for selector in sorted(missed)],
            }
        stratum = compiler_stratum(*compiler) if abi else unlisted[codehash]
        return stratum, counts, {name: selectors for name, selectors in wrong.items() if selectors}

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        results = list(pool.map(judge, rows))
    progress(f"{len(rows)} contracts judged on the state of block {at}")

    strata = [stratum for stratum, _, _ in results]
    published = blind_strata(strata) if blind else {stratum: stratum for stratum in strata}
    total: Counter[str] = Counter()
    by_stratum: dict[str, Counter[str]] = {}
    for stratum, counts, _ in results:
        total.update(counts)
        by_stratum.setdefault(published[stratum], Counter()).update(counts)
    report = {**_summarize(total), "block": at}
    report["by_stratum"] = {name: _summarize(by_stratum[name]) for name in sorted(by_stratum)}
    if blind:
        report["blind"] = True
    else:
        report["failures"] = [
            {"codehash": row[0], "compiler": stratum, **wrong}
            for row, (stratum, _, wrong) in zip(rows, results, strict=True)
            if wrong
        ]
    return report
