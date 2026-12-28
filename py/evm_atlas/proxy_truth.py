"""Score proxy detection against what each deployed contract does with unknown calldata.

An ABI does not say whether a contract is a proxy, and standard storage slots only reveal standard
proxies. So the label is behavioral: trace a call with a selector no contract declares, and see
whether the contract delegates that same calldata to other code.

- `forwards`: unknown calldata is delegated.
- `routes`: unknown calldata is not, but the EIP-2535 `facets()` call is. Selectors are routed
  individually.
- `none`: neither, for a stranger or for an address that the contract knows, such as its owner. Who may
  call can also be up to another contract, and then a proxy is missed. Delegating other calldata, as multicalls and libraries do, is not a proxy.

Labels describe the deployed state: a contract that can be switched between CALL and DELEGATECALL
forwarding counts as whatever it does now. A diamond without the standard `facets()` is missed.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .dispatch_truth import addresses_known
from .eval_loop import precision_recall_f1
from .rpc import ArchiveRpcClient, RpcError
from .split import (
    decompress_code,
    instructions,
    is_blind,
    keccak_hex,
    parse_code,
    with_rate_limit_backoff,
)

_UNKNOWN_CALL = "0xdeadbeef" + "11" * 32
_FACETS_CALL = "0x7a0ed627"
_IMPLEMENTATION_CALL = "0x5c60da1b"
# Nonzero, because a transparent proxy whose admin is unset treats the zero address as its admin.
_CALLER = "0x" + "ca11e4".rjust(40, "0")
_UNSET_TARGET = "0x" + "c0de".rjust(40, "0")
_DELEGATECALL = 0xF4
_WORKERS = 8


class _Chain:
    """Reads pinned to one block, so that labels and storage agree."""

    def __init__(self, rpc: ArchiveRpcClient) -> None:
        self._rpc = rpc
        self._block = hex(rpc.block_number())

    def _call(self, method: str, *params: Any) -> Any:
        return with_rate_limit_backoff(lambda: self._rpc.call(method, list(params)))

    def code(self, address: str) -> bytes:
        return parse_code(self._call("eth_getCode", address, self._block))

    def word(self, address: str, slot: str) -> str:
        return _address(self._call("eth_getStorageAt", address, slot, self._block))

    def implementation_of(self, beacon: str) -> str | None:
        call = {"to": beacon, "data": _IMPLEMENTATION_CALL}
        try:
            return _address(self._call("eth_call", call, self._block))
        except RpcError:  # not a beacon
            return None

    def _trace(
        self, address: str, data: str, tracer: dict[str, Any], caller: str = _CALLER
    ) -> dict[str, Any]:
        call = {"from": caller, "to": address, "data": data}
        return self._call("debug_traceCall", call, self._block, tracer)

    def delegate_of(
        self,
        address: str,
        data: str,
        storage: dict[str, str] | None = None,
        caller: str = _CALLER,
    ) -> str | None:
        """Target of a DELEGATECALL that passes on `data`, possibly with arguments appended."""
        tracer: dict[str, Any] = {"tracer": "callTracer"}
        if storage:
            tracer["stateOverrides"] = {address: {"stateDiff": storage}}
        for call in self._trace(address, data, tracer, caller).get("calls") or []:
            if call["type"] == "DELEGATECALL" and call.get("input", "").startswith(data):
                return call["to"].lower()
        return None

    def slots_read(self, address: str, data: str, caller: str = _CALLER) -> dict[str, int]:
        accounts = self._trace(address, data, {"tracer": "prestateTracer"}, caller)
        storage = accounts.get(address, {}).get("storage") or {}
        return {slot: int(value, 16) for slot, value in storage.items()}


def _address(word: Any) -> str:
    return "0x" + (word[2:] if isinstance(word, str) else "").rjust(40, "0")[-40:].lower()


def can_delegate(code: bytes) -> bool:
    """False if no reachable DELEGATECALL can exist, which spares tracing most contracts."""
    return any(op == _DELEGATECALL for op, _ in instructions(code))


def observe(chain: _Chain, address: str, code: bytes) -> tuple[str, str | None]:
    """Return `(behavior, target)`; the target is None if the contract has not configured one."""

    def forwards(caller: str) -> tuple[str, str | None] | dict[str, int]:
        """Return the slots that the call read if the contract does not forward for this caller."""
        target = chain.delegate_of(address, _UNKNOWN_CALL, caller=caller)
        if target:
            return "forwards", target if int(target, 16) else None
        # A proxy without an implementation reverts. Fill in the slots it found empty and retry.
        read = chain.slots_read(address, _UNKNOWN_CALL, caller)
        unset = "0x" + _UNSET_TARGET[2:].rjust(64, "0")
        filled = {slot: unset for slot, word in read.items() if not word}
        if filled and chain.delegate_of(address, _UNKNOWN_CALL, filled, caller):
            return "forwards", None
        return read

    read = forwards(_CALLER)
    if isinstance(read, tuple):
        return read
    target = chain.delegate_of(address, _FACETS_CALL)
    if target:
        return "routes", target
    for caller in addresses_known(address, code, read.values()):
        found = forwards(caller)
        if isinstance(found, tuple):
            return found
    return "none", None


def find_proxies(rpc: ArchiveRpcClient, codes: Mapping[str, bytes]) -> set[str]:
    """Return the addresses in `codes` that behave as proxies."""
    chain = _Chain(rpc)
    delegating = {address: code for address, code in codes.items() if can_delegate(code)}
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        observed = pool.map(lambda item: observe(chain, *item)[0], delegating.items())
        return {a for a, behavior in zip(delegating, observed, strict=True) if behavior != "none"}


def _resolves(chain: _Chain, address: str, proxy: dict[str, Any], target: str) -> bool:
    """Whether the analysis says where to find `target`: embedded, in a slot, or via a beacon."""
    candidates = [str(proxy.get("static_target") or "").lower()]
    candidates += [chain.word(address, slot) for slot in proxy.get("slots_to_probe") or []]
    return target in candidates or any(
        chain.implementation_of(c) == target for c in candidates if c and int(c, 16)
    )


def evaluate_proxies(db_path: Path, rpc: ArchiveRpcClient) -> dict[str, Any]:
    """Compare stored proxy analyses with observed behavior; blind catalogs yield totals only."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
        rows = conn.execute(
            "SELECT b.codehash, MIN(a.address), gt.contract_name, b.analysis_json,"
            " b.bytecode_zstd"
            " FROM bytecodes b JOIN addresses a ON a.codehash = b.codehash"
            " LEFT JOIN verified_ground_truth gt ON gt.codehash = b.codehash"
            " GROUP BY b.codehash ORDER BY b.codehash"
        ).fetchall()
    finally:
        conn.close()
    chain = _Chain(rpc)

    def label(row: tuple[str, str, str, str, bytes]) -> dict[str, Any] | None:
        codehash, address, name, analysis_json, blob = row
        address = address.lower()
        proxy = json.loads(analysis_json).get("proxy") or {}
        behavior, target, resolved = "none", None, None
        code = decompress_code(blob)
        if can_delegate(code):
            if keccak_hex(chain.code(address)) != codehash.lower():
                return None  # self-destructed or redeployed since it was sampled
            behavior, target = observe(chain, address, code)
            if behavior == "forwards" and target:
                resolved = _resolves(chain, address, proxy, target)
        return {
            "codehash": codehash,
            "contract_name": name,
            "behavior": behavior,
            "target": target,
            "predicted": proxy.get("kind", "none"),
            "resolved": resolved,
        }

    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        labels = [label for label in pool.map(label, rows) if label is not None]

    actual = [c["behavior"] != "none" for c in labels]
    predicted = [c["predicted"] != "none" for c in labels]
    tp = sum(a and p for a, p in zip(actual, predicted, strict=True))
    resolved = [c["resolved"] for c in labels if c["resolved"] is not None]
    report: dict[str, Any] = {
        "contracts": len(labels),
        "code_changed": len(rows) - len(labels),
        "proxies": {
            "tp": tp,
            "pred": sum(predicted),
            "gt": sum(actual),
            **precision_recall_f1(tp, sum(predicted), sum(actual)),
        },
        "targets": {
            "resolved": sum(resolved),
            "total": len(resolved),
            "recall": round(sum(resolved) / len(resolved), 4) if resolved else 0.0,
        },
    }
    if blind:
        report["blind"] = True
    else:
        report["errors"] = [
            c
            for c, a, p in zip(labels, actual, predicted, strict=True)
            if a != p or c["resolved"] is False
        ]
    return report
