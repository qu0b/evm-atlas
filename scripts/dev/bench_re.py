#!/usr/bin/env python3
"""Deterministic offline throughput benchmark for the evm-re analyzer.

Synthesizes a small suite of realistic EVM runtime bytecodes across contract
archetypes, invokes the ``evm-atlas analyze`` CLI repeatedly, and reports
per-archetype latency and throughput statistics. Stdlib only (Python 3.11+).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ARCHETYPES = (
    "erc20-small",
    "dispatcher-40",
    "eip1167-clone",
    "eip1967-proxy",
    "vyper-mload-cbor",
    "vault-amm",
    "synthetic-16kb",
)


class BenchError(RuntimeError):
    """Raised for invalid benchmark configuration or CLI failures."""


class Assembler:
    """Small EVM bytecode assembler with named PUSH2 label fixups."""

    def __init__(self) -> None:
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []

    def code_len(self) -> int:
        return len(self.code)

    def op(self, byte: int) -> None:
        self.code.append(byte)

    def ops(self, raw: bytes) -> None:
        self.code.extend(raw)

    def push1(self, value: int) -> None:
        if not 0 <= value <= 0xFF:
            raise BenchError(f"push1 value out of range: {value}")
        self.code.extend((0x60, value))

    def push4(self, selector: bytes) -> None:
        if len(selector) != 4:
            raise BenchError("push4 selector must be 4 bytes")
        self.code.append(0x63)
        self.code.extend(selector)

    def push32(self, word: bytes) -> None:
        if len(word) != 32:
            raise BenchError("push32 word must be 32 bytes")
        self.code.append(0x7F)
        self.code.extend(word)

    def push2_label(self, name: str) -> None:
        self.code.append(0x61)
        self.fixups.append((len(self.code), name))
        self.code.extend((0x00, 0x00))

    def label(self, name: str) -> None:
        if name in self.labels:
            raise BenchError(f"duplicate label: {name}")
        self.labels[name] = len(self.code)

    def finish(self) -> bytes:
        for offset, name in self.fixups:
            address = self.labels.get(name)
            if address is None:
                raise BenchError(f"undefined label: {name}")
            if address > 0xFFFF:
                raise BenchError(f"label address does not fit PUSH2: {name}")
            self.code[offset] = (address >> 8) & 0xFF
            self.code[offset + 1] = address & 0xFF
        return bytes(self.code)


def _selector(label: str) -> bytes:
    return hashlib.sha256(label.encode("ascii")).digest()[:4]


def _topic(label: str) -> bytes:
    return hashlib.sha256(f"topic:{label}".encode("ascii")).digest()


def _emit_log3(a: Assembler, topic: bytes) -> None:
    """Emit a stack-balanced LOG3 with topic0 and two zero indexed topics."""
    a.ops(bytes((0x5F, 0x5F)))  # topic3, topic2 = 0
    a.push32(topic)
    a.ops(bytes((0x5F, 0x5F, 0xA3)))  # size, offset, LOG3


ERC20_FUNCTIONS = (
    ("transfer", bytes.fromhex("a9059cbb"), "Transfer"),
    ("approve", bytes.fromhex("095ea7b3"), "Approval"),
    ("transferFrom", bytes.fromhex("23b872dd"), "Transfer"),
    ("balanceOf", bytes.fromhex("70a08231"), None),
    ("allowance", bytes.fromhex("dd62ed3e"), None),
    ("totalSupply", bytes.fromhex("18160ddd"), None),
)

EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
EIP1967_IMPL_SLOT = bytes.fromhex(
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)
VYPER_CBOR = bytes.fromhex("a16576797065728300030a")  # {"vyper": [0, 3, 10]}


def _emit_guard(a: Assembler, tag: str) -> None:
    ok = f"{tag}_ok"
    a.op(0x5B)  # JUMPDEST
    a.op(0x34)  # CALLVALUE
    a.op(0x15)  # ISZERO
    a.push2_label(ok)
    a.op(0x57)  # JUMPI
    a.ops(bytes((0x5F, 0x5F, 0xFD)))  # PUSH0 PUSH0 REVERT
    a.label(ok)
    a.op(0x5B)  # JUMPDEST


def _emit_body(a: Assembler, index: int, *, storage_ops: int, event: str | None) -> None:
    for step in range(storage_ops):
        slot = (index * 17 + step * 13 + 1) & 0xFF
        a.push1(slot)
        a.op(0x54)  # SLOAD
        a.push1((step * 3 + 1) & 0xFF)
        a.op(0x01)  # ADD
        a.push1((slot + 1) & 0xFF)
        a.op(0x55)  # SSTORE
    if storage_ops >= 6:
        # Mapping-style keyed storage access plus an internal arithmetic loop body.
        a.ops(bytes((0x5F, 0x35)))  # PUSH0 CALLDATALOAD
        a.push1((index + 7) & 0xFF)
        a.ops(bytes((0x52, 0x60, 0x20, 0x60, 0x00, 0x20)))  # MSTORE; PUSH1 32/0; KECCAK256
        a.op(0x54)  # SLOAD
        a.op(0x50)  # POP
    if event is not None:
        _emit_log3(a, _topic(event))
    a.ops(bytes((0x5F, 0x5F, 0xF3)))  # PUSH0 PUSH0 RETURN


def _build_solidity_dispatcher(
    specs: list[tuple[bytes, int, str | None]],
) -> bytes:
    a = Assembler()
    # PUSH1 4 CALLDATASIZE LT -> calldatasize < 4 -> fallback
    a.ops(bytes((0x60, 0x04, 0x36, 0x10)))
    a.push2_label("fallback")
    a.op(0x57)  # JUMPI
    # selector = CALLDATALOAD(0) >> 224
    a.ops(bytes((0x5F, 0x35, 0x60, 0xE0, 0x1C)))
    for index, (selector, _, _) in enumerate(specs):
        a.op(0x80)  # DUP1
        a.push4(selector)
        a.op(0x14)  # EQ
        a.push2_label(f"fn{index}")
        a.op(0x57)  # JUMPI
    a.push2_label("fallback")
    a.op(0x56)  # JUMP
    a.label("fallback")
    a.ops(bytes((0x5B, 0x5F, 0x5F, 0xFD)))
    for index, (_, storage_ops, event) in enumerate(specs):
        a.label(f"fn{index}")
        _emit_guard(a, f"fn{index}")
        _emit_body(a, index, storage_ops=storage_ops, event=event)
    return a.finish()


def generate_erc20_small() -> bytes:
    specs = [(selector, 2, event) for _, selector, event in ERC20_FUNCTIONS]
    return _build_solidity_dispatcher(specs)


def generate_dispatcher_40() -> bytes:
    specs = [
        (_selector(f"dispatcher-40/fn-{i}"), 1, f"Ev{i}" if i % 5 == 0 else None) for i in range(40)
    ]
    return _build_solidity_dispatcher(specs)


def generate_eip1167_clone() -> bytes:
    target = hashlib.sha256(b"eip1167-target").digest()[:20]
    return EIP1167_PREFIX + target + EIP1167_SUFFIX


def generate_eip1967_proxy() -> bytes:
    a = Assembler()
    a.ops(bytes((0x60, 0x80, 0x60, 0x40, 0x52)))  # PUSH1 0x80 PUSH1 0x40 MSTORE
    a.op(0x34)  # CALLVALUE
    a.op(0x80)  # DUP1
    a.op(0x15)  # ISZERO
    a.push2_label("setup")
    a.op(0x57)
    a.ops(bytes((0x5F, 0x80, 0xFD)))
    a.label("setup")
    a.op(0x5B)
    a.op(0x50)  # POP
    a.push32(EIP1967_IMPL_SLOT)
    a.op(0x54)  # SLOAD -> [impl]
    a.push2_label("forward")
    a.op(0x56)  # JUMP carrying [impl] to forward
    a.label("forward")
    a.op(0x5B)
    # Copy calldata, delegatecall to the SLOADed implementation, copy returndata, return.
    a.ops(bytes((0x36, 0x5F, 0x5F, 0x37)))  # CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
    # Push retSize, retOffset, argsSize, argsOffset, DUP5(impl), GAS, DELEGATECALL.
    a.ops(bytes((0x5F, 0x5F, 0x36, 0x5F, 0x84, 0x5A, 0xF4)))
    a.ops(bytes((0x90, 0x50)))  # SWAP1 POP: drop original impl, keep success
    a.ops(bytes((0x3D, 0x5F, 0x5F, 0x3E)))  # RETURNDATACOPY(0, 0, returndatasize)
    a.push2_label("success")
    a.op(0x57)  # JUMPI on success
    a.ops(bytes((0x3D, 0x5F, 0xFD)))  # bubble revert data
    a.label("success")
    a.op(0x5B)
    a.ops(bytes((0x3D, 0x5F, 0xF3)))  # RETURNDATASIZE PUSH0 RETURN
    return a.finish()


def _vyper_metadata(immutable_words: int = 2) -> bytes:
    out = bytearray(VYPER_CBOR)
    out.extend(len(VYPER_CBOR).to_bytes(2, "big"))
    for index in range(immutable_words):
        out.extend(bytes(((index + 1) * 0x11 % 256,)) * 32)
    return bytes(out)


def generate_vyper_mload_cbor() -> bytes:
    a = Assembler()
    selectors = [
        (_selector("vyper:transfer"), "Transfer"),
        (_selector("vyper:balanceOf"), None),
        (_selector("vyper:deposit"), "Deposit"),
        (_selector("vyper:withdraw"), "Withdraw"),
    ]
    a.ops(bytes((0x60, 0x04, 0x36, 0x10)))
    a.push2_label("fallback")
    a.op(0x57)
    # selector = calldataload(0) >> 224; store into scratch memory at 0x00
    a.ops(bytes((0x60, 0x00, 0x35, 0x60, 0xE0, 0x1C, 0x60, 0x00, 0x52)))
    for index, (selector, _) in enumerate(selectors):
        # MLOAD-based selector compare (Vyper-style scratch-memory dispatcher)
        a.ops(bytes((0x60, 0x00, 0x51)))
        a.push4(selector)
        a.op(0x14)  # EQ
        a.push2_label(f"vy{index}")
        a.op(0x57)  # JUMPI
    a.push2_label("fallback")
    a.op(0x56)
    a.label("fallback")
    a.ops(bytes((0x5B, 0x5F, 0x5F, 0xFD)))
    for index, (_, event) in enumerate(selectors):
        a.label(f"vy{index}")
        _emit_guard(a, f"vy{index}")
        _emit_body(a, index, storage_ops=3, event=event)
    return a.finish() + _vyper_metadata()


def generate_vault_amm() -> bytes:
    specs = [
        (_selector(f"vault:fn-{i}"), 6 + (i % 4), f"VaultEvent{i}" if i % 2 == 0 else None)
        for i in range(10)
    ]
    return _build_solidity_dispatcher(specs)


def generate_synthetic_16kb() -> bytes:
    a = Assembler()
    specs = [
        (_selector(f"synthetic/fn-{i}"), 2, f"Syn{i}" if i % 4 == 0 else None) for i in range(12)
    ]
    a.ops(bytes((0x60, 0x04, 0x36, 0x10)))
    a.push2_label("fallback")
    a.op(0x57)
    a.ops(bytes((0x5F, 0x35, 0x60, 0xE0, 0x1C)))
    for index, (selector, _, _) in enumerate(specs):
        a.op(0x80)
        a.push4(selector)
        a.op(0x14)
        a.push2_label(f"fn{index}")
        a.op(0x57)
    a.push2_label("fallback")
    a.op(0x56)
    a.label("fallback")
    a.ops(bytes((0x5B, 0x5F, 0x5F, 0xFD)))
    for index, (_, storage_ops, event) in enumerate(specs):
        a.label(f"fn{index}")
        _emit_guard(a, f"fn{index}")
        _emit_body(a, index, storage_ops=storage_ops, event=event)

    target = 16 * 1024 + 512
    block_index = 0
    while a.code_len() < target:
        a.op(0x5B)  # JUMPDEST
        a.push1(block_index & 0xFF)
        a.op(0x54)  # SLOAD
        a.push1((block_index * 7 + 3) & 0xFF)
        a.op(0x01)  # ADD
        a.push1((block_index + 9) & 0x7F)
        a.op(0x55)  # SSTORE
        a.push1((block_index * 5) & 0xFF)
        a.op(0x51)  # MLOAD
        a.op(0x50)  # POP
        if block_index % 32 == 0:
            _emit_log3(a, _topic(f"synthetic-block-{block_index}"))
        block_index += 1
    a.ops(bytes((0x00, 0x00)))  # STOP STOP: guarantee non-metadata tail
    return a.finish()


GENERATORS = {
    "erc20-small": generate_erc20_small,
    "dispatcher-40": generate_dispatcher_40,
    "eip1167-clone": generate_eip1167_clone,
    "eip1967-proxy": generate_eip1967_proxy,
    "vyper-mload-cbor": generate_vyper_mload_cbor,
    "vault-amm": generate_vault_amm,
    "synthetic-16kb": generate_synthetic_16kb,
}

# Live analyzer recovery expectations used to catch generator/analyzer regressions.
ARCHETYPE_EXPECTATIONS: dict[str, dict[str, Any]] = {
    "erc20-small": {"functions": 6, "events": 2, "proxy": "none"},
    "dispatcher-40": {"functions": 40, "events": 8, "proxy": "none"},
    "eip1167-clone": {"functions": 0, "events": 0, "proxy": "eip1167_minimal_proxy"},
    "eip1967-proxy": {
        "functions": 0,
        "events": 0,
        "proxy": "eip1967_transparent_or_uups",
    },
    "vyper-mload-cbor": {
        "functions": 4,
        "events": 3,
        "proxy": "none",
        "compiler": "vyper",
    },
    "vault-amm": {"functions": 10, "events": 5, "proxy": "none"},
    "synthetic-16kb": {"functions": 12, "min_events": 3, "proxy": "none"},
}


def generate_archetype(name: str) -> bytes:
    try:
        return GENERATORS[name]()
    except KeyError as exc:
        raise BenchError(f"unknown archetype: {name}") from exc


def _exe_name() -> str:
    return "evm-atlas.exe" if os.name == "nt" else "evm-atlas"


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def discover_binary(
    *,
    explicit: str | None = None,
    env_bin: str | None = None,
    cargo_target_dir: str | None = None,
    repo_root: Path | None = None,
    which: Any = shutil.which,
) -> Path:
    """Resolve the evm-atlas CLI binary by documented precedence."""
    exe = _exe_name()
    for value, source in ((explicit, "--bin"), (env_bin, "EVM_ATLAS_BIN")):
        if value is None:
            continue
        if not value.strip():
            raise BenchError(f"{source} path is empty")
        path = Path(value).expanduser()
        if not _is_executable(path):
            raise BenchError(f"{source} points to a missing executable: {path}")
        return path

    candidates: list[Path] = []
    if cargo_target_dir:
        target = Path(cargo_target_dir).expanduser()
        candidates.extend((target / "release" / exe, target / "debug" / exe))
    if repo_root is None:
        repo_root = Path(__file__).resolve().parents[2]
    candidates.extend(
        (
            repo_root / "target" / "release" / exe,
            repo_root / "target" / "debug" / exe,
        )
    )
    for path in candidates:
        if _is_executable(path):
            return path

    found = which(exe)
    if found:
        return Path(found)
    raise BenchError(
        "could not find evm-atlas binary; pass --bin, set EVM_ATLAS_BIN, "
        "build with cargo, or add it to PATH"
    )


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile for a non-empty sample list."""
    if not values:
        raise BenchError("percentile requires at least one sample")
    if not 0.0 < p <= 100.0:
        raise BenchError(f"percentile out of range: {p}")
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(p / 100.0 * len(ordered)) - 1))
    return ordered[index]


def compute_stats(
    *,
    name: str,
    timings_ms: list[float],
    bytes_analyzed: int,
    functions: int,
    events: int,
    blocks: int,
    instructions: int,
) -> dict[str, Any]:
    if not timings_ms:
        raise BenchError("timings_ms must not be empty")
    median_ms = float(statistics.median(timings_ms))
    p95_ms = percentile(timings_ms, 95.0)
    if median_ms > 0.0 and bytes_analyzed >= 0:
        kb_per_sec = (bytes_analyzed / 1024.0) / (median_ms / 1000.0)
    else:
        kb_per_sec = 0.0
    return {
        "name": name,
        "iterations": len(timings_ms),
        "bytes": int(bytes_analyzed),
        "median_ms": round(median_ms, 4),
        "p95_ms": round(p95_ms, 4),
        "min_ms": round(min(timings_ms), 4),
        "max_ms": round(max(timings_ms), 4),
        "kb_per_sec": round(kb_per_sec, 2),
        "functions": int(functions),
        "events": int(events),
        "blocks": int(blocks),
        "instructions": int(instructions),
        "timings_ms": [round(sample, 4) for sample in timings_ms],
    }


@contextlib.contextmanager
def bytecode_arg_file(bytecode: bytes) -> Iterator[str]:
    """Write bytecode hex to a temp file passed via ``@path`` and always clean it up."""
    fd, path = tempfile.mkstemp(prefix="evm-atlas-bench-", suffix=".hex")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write("0x")
            handle.write(bytecode.hex())
        yield f"@{path}"
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def _run_cli_once(binary: Path, bytecode_arg: str) -> tuple[float, dict[str, Any]]:
    cmd = [str(binary), "analyze", bytecode_arg]
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise BenchError(f"failed to execute {binary}: {exc}") from exc
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        first = detail[-1] if detail else f"exit code {proc.returncode}"
        raise BenchError(f"evm-atlas analyze failed: {first}")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BenchError(f"evm-atlas analyze returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BenchError("evm-atlas analyze returned non-object JSON")
    return elapsed_ms, parsed


def _validate_recovery(
    name: str,
    parsed: dict[str, Any],
    functions: int,
    events: int,
) -> None:
    expected = ARCHETYPE_EXPECTATIONS.get(name)
    if expected is None:
        return
    if "functions" in expected and functions != expected["functions"]:
        raise BenchError(
            f"{name}: recovered {functions} functions, expected {expected['functions']}"
        )
    if "events" in expected and events != expected["events"]:
        raise BenchError(f"{name}: recovered {events} events, expected {expected['events']}")
    if "min_events" in expected and events < expected["min_events"]:
        raise BenchError(
            f"{name}: recovered {events} events, expected at least {expected['min_events']}"
        )
    proxy = parsed.get("proxy") if isinstance(parsed.get("proxy"), dict) else {}
    proxy_kind = proxy.get("kind") if isinstance(proxy, dict) else None
    if "proxy" in expected and proxy_kind != expected["proxy"]:
        raise BenchError(f"{name}: detected proxy {proxy_kind!r}, expected {expected['proxy']!r}")
    metadata = parsed.get("metadata") if isinstance(parsed.get("metadata"), dict) else {}
    compiler = metadata.get("compiler") if isinstance(metadata, dict) else None
    if "compiler" in expected and compiler != expected["compiler"]:
        raise BenchError(
            f"{name}: detected compiler {compiler!r}, expected {expected['compiler']!r}"
        )


def benchmark_archetype(
    binary: Path, name: str, bytecode: bytes, iterations: int
) -> dict[str, Any]:
    timings: list[float] = []
    last: dict[str, Any] = {}
    with bytecode_arg_file(bytecode) as bytecode_arg:
        for _ in range(iterations):
            elapsed_ms, parsed = _run_cli_once(binary, bytecode_arg)
            raw_len = int(parsed.get("raw_len", len(bytecode)))
            if raw_len != len(bytecode):
                raise BenchError(
                    f"{name}: analyzer reported raw_len={raw_len}, expected {len(bytecode)}"
                )
            timings.append(elapsed_ms)
            last = parsed
    dispatch = last.get("dispatch") if isinstance(last.get("dispatch"), dict) else {}
    functions = dispatch.get("functions") if isinstance(dispatch, dict) else []
    events = dispatch.get("events") if isinstance(dispatch, dict) else []
    function_count = len(functions) if isinstance(functions, list) else 0
    event_count = len(events) if isinstance(events, list) else 0
    _validate_recovery(name, last, function_count, event_count)
    return compute_stats(
        name=name,
        timings_ms=timings,
        bytes_analyzed=len(bytecode),
        functions=function_count,
        events=event_count,
        blocks=int(last.get("block_count", 0)),
        instructions=int(last.get("instruction_count", 0)),
    )


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"evm-re offline benchmark (iterations={report['iterations']}, binary={report['binary']})",
        "",
        "| Archetype | Bytes | Median ms | P95 ms | KB/s | Fns | Events | Blocks |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["results"]:
        lines.append(
            f"| {row['name']} | {row['bytes']} | {row['median_ms']:.3f} | "
            f"{row['p95_ms']:.3f} | {row['kb_per_sec']:.1f} | {row['functions']} | "
            f"{row['events']} | {row['blocks']} |"
        )
    return "\n".join(lines)


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be >= 1")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_re.py",
        description="Offline deterministic throughput benchmark for evm-re.",
    )
    parser.add_argument(
        "--bin",
        dest="binary",
        default=None,
        help="path to evm-atlas CLI binary",
    )
    parser.add_argument(
        "--iterations",
        type=positive_int,
        default=5,
        help="timed analyze runs per archetype (default: 5)",
    )
    parser.add_argument(
        "--archetype",
        choices=ARCHETYPES + ("all",),
        default="all",
        help="archetype to benchmark (default: all)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print machine-readable JSON instead of a table",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="validate generators, CLI parsing, and stats offline",
    )
    return parser


def _expect_parse_error(parser: argparse.ArgumentParser, argv: list[str]) -> None:
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            parser.parse_args(argv)
        except SystemExit as exc:
            if exc.code == 0:
                raise BenchError(f"expected parse error for {argv}") from exc
            return
    raise BenchError(f"expected parse error for {argv}")


def run_self_test() -> int:
    parser = build_parser()
    defaults = parser.parse_args([])
    if (defaults.iterations, defaults.archetype, defaults.json, defaults.self_test) != (
        5,
        "all",
        False,
        False,
    ):
        raise BenchError(f"unexpected default args: {defaults}")
    parsed = parser.parse_args(
        ["--iterations", "3", "--archetype", "eip1167-clone", "--json", "--bin", "x"]
    )
    if (parsed.iterations, parsed.archetype, parsed.json, parsed.binary) != (
        3,
        "eip1167-clone",
        True,
        "x",
    ):
        raise BenchError(f"unexpected parsed args: {parsed}")
    _expect_parse_error(parser, ["--iterations", "0"])
    _expect_parse_error(parser, ["--iterations", "-1"])
    _expect_parse_error(parser, ["--iterations", "nope"])
    _expect_parse_error(parser, ["--archetype", "does-not-exist"])
    try:
        generate_archetype("does-not-exist")
    except BenchError:
        pass
    else:
        raise BenchError("generate_archetype accepted an unknown archetype")
    if set(ARCHETYPE_EXPECTATIONS) != set(ARCHETYPES):
        raise BenchError("recovery expectations do not cover all archetypes")

    generated: dict[str, bytes] = {}
    for name in ARCHETYPES:
        first = generate_archetype(name)
        second = generate_archetype(name)
        if not first or first != second:
            raise BenchError(f"{name}: generation is empty or non-deterministic")
        generated[name] = first

    if len(generated["eip1167-clone"]) != 45:
        raise BenchError("eip1167 clone must be exactly 45 bytes")
    if not generated["eip1167-clone"].startswith(EIP1167_PREFIX):
        raise BenchError("eip1167 clone prefix mismatch")
    if not generated["eip1167-clone"].endswith(EIP1167_SUFFIX):
        raise BenchError("eip1167 clone suffix mismatch")
    if 0xF4 not in generated["eip1967-proxy"]:
        raise BenchError("eip1967 proxy must contain DELEGATECALL")
    if 0x54 not in generated["eip1967-proxy"]:
        raise BenchError("eip1967 proxy must SLOAD its implementation slot")
    if len(generated["vyper-mload-cbor"]) < 128 or VYPER_CBOR not in generated["vyper-mload-cbor"]:
        raise BenchError("vyper archetype missing MLOAD dispatcher/CBOR metadata")
    if len(generated["synthetic-16kb"]) < 16 * 1024:
        raise BenchError("synthetic-16kb archetype is smaller than 16 KiB")

    sample = compute_stats(
        name="sample",
        timings_ms=[10.0, 20.0, 30.0, 40.0, 50.0],
        bytes_analyzed=102_400,
        functions=7,
        events=2,
        blocks=42,
        instructions=100,
    )
    if sample["median_ms"] != 30.0 or sample["p95_ms"] != 50.0:
        raise BenchError(f"unexpected median/p95: {sample}")
    if sample["kb_per_sec"] != 3333.33:
        raise BenchError(f"unexpected KB/s calculation: {sample['kb_per_sec']}")
    if sample["functions"] != 7 or sample["events"] != 2 or sample["blocks"] != 42:
        raise BenchError(f"unexpected recovered counts: {sample}")
    single = compute_stats(
        name="single",
        timings_ms=[0.0],
        bytes_analyzed=1024,
        functions=0,
        events=0,
        blocks=0,
        instructions=0,
    )
    if single["median_ms"] != 0.0 or single["p95_ms"] != 0.0 or single["kb_per_sec"] != 0.0:
        raise BenchError(f"unexpected zero-duration stats: {single}")
    if percentile([7.0], 95.0) != 7.0:
        raise BenchError("p95 on one sample must return that sample")
    if percentile([1.0, 2.0], 95.0) != 2.0:
        raise BenchError("p95 on two samples must return the maximum")
    if percentile([1.0, 2.0, 3.0], 95.0) != 3.0:
        raise BenchError("p95 on three samples must return the maximum")
    if percentile([float(i) for i in range(1, 21)], 95.0) != 19.0:
        raise BenchError("p95 nearest-rank on 20 samples must return the 19th")
    for bad_percentile in (0.0, -1.0, 100.1):
        try:
            percentile([1.0], bad_percentile)
        except BenchError:
            pass
        else:
            raise BenchError(f"percentile accepted invalid p={bad_percentile}")
    try:
        percentile([], 95.0)
    except BenchError:
        pass
    else:
        raise BenchError("percentile accepted an empty sample list")
    json.dumps({"results": [sample, single]}, sort_keys=True)

    with bytecode_arg_file(b"\x60\x00") as temp_arg:
        if not temp_arg.startswith("@"):
            raise BenchError("temp bytecode argument must use @path syntax")
        temp_path = Path(temp_arg[1:])
        if not temp_path.is_file() or temp_path.read_text(encoding="ascii") != "0x6000":
            raise BenchError("temp bytecode file contents mismatch")
    if temp_path.exists():
        raise BenchError("temp bytecode file was not cleaned up")
    try:
        with bytecode_arg_file(b"\x00") as error_arg:
            error_temp_path = Path(error_arg[1:])
            raise BenchError("simulated failure")
    except BenchError:
        pass
    if error_temp_path.exists():
        raise BenchError("temp bytecode file was not cleaned up after failure")

    for empty_kwargs in (
        {"explicit": ""},
        {"explicit": "   "},
        {"env_bin": ""},
        {"explicit": str(Path("/definitely/missing/evm-atlas"))},
    ):
        try:
            discover_binary(**empty_kwargs)
        except BenchError:
            pass
        else:
            raise BenchError(f"discover_binary accepted invalid input: {empty_kwargs}")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        explicit = root / _exe_name()
        explicit.write_bytes(b"")
        explicit.chmod(0o755)
        if discover_binary(explicit=str(explicit), repo_root=root) != explicit:
            raise BenchError("explicit --bin discovery failed")
        cargo = root / "cargo-target"
        debug_bin = cargo / "debug" / _exe_name()
        debug_bin.parent.mkdir(parents=True)
        debug_bin.write_bytes(b"")
        debug_bin.chmod(0o755)
        if discover_binary(cargo_target_dir=str(cargo), repo_root=root) != debug_bin:
            raise BenchError("CARGO_TARGET_DIR discovery failed")
        repo_bin = root / "target" / "release" / _exe_name()
        repo_bin.parent.mkdir(parents=True)
        repo_bin.write_bytes(b"")
        repo_bin.chmod(0o755)
        if discover_binary(repo_root=root) != repo_bin:
            raise BenchError("repo target discovery failed")
        if (
            discover_binary(explicit=str(explicit), env_bin=str(repo_bin), repo_root=root)
            != explicit
        ):
            raise BenchError("explicit --bin must take precedence over EVM_ATLAS_BIN")
        if discover_binary(env_bin=str(repo_bin), repo_root=root) != repo_bin:
            raise BenchError("EVM_ATLAS_BIN must take precedence over repo targets")
        path_bin = root / "path-bin"
        empty_root = root / "empty"
        empty_root.mkdir()
        if discover_binary(repo_root=empty_root, which=lambda _: str(path_bin)) != path_bin:
            raise BenchError("PATH discovery fallback failed")

    print(
        f"self-test OK: {len(ARCHETYPES)} archetypes, "
        f"sizes={[len(generated[name]) for name in ARCHETYPES]}"
    )
    return 0


def run_benchmark(args: argparse.Namespace) -> int:
    binary = discover_binary(
        explicit=args.binary,
        env_bin=os.environ.get("EVM_ATLAS_BIN"),
        cargo_target_dir=os.environ.get("CARGO_TARGET_DIR"),
    )
    selected = ARCHETYPES if args.archetype == "all" else (args.archetype,)
    results = []
    for name in selected:
        bytecode = generate_archetype(name)
        results.append(benchmark_archetype(binary, name, bytecode, args.iterations))
    report = {
        "binary": str(binary),
        "iterations": args.iterations,
        "archetype": args.archetype,
        "results": results,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown(report))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return run_self_test()
        return run_benchmark(args)
    except BenchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
