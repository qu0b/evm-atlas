#!/usr/bin/env python3
"""Relative ingest benchmark: `evm-atlas ingest-jsonl` at a base commit vs. the working tree.

Builds both binaries in release mode, generates two synthetic JSONL datasets, and ingests each
into a fresh SQLite store with both binaries:

  unique  every row has a distinct runtime bytecode (batched write path)
  clones  few distinct bytecodes deployed at many addresses (codehash dedup path)

It reports wall time and CPU time (user + sys of the child process) per run, and head-vs-base
ratios. Absolute numbers depend on the machine; compare only the ratios. Stdlib only.

    python3 scripts/dev/bench_ingest.py                # base 1f09954 vs. working tree
    python3 scripts/dev/bench_ingest.py --rows 20000 --repeat 3
"""

from __future__ import annotations

import argparse
import json
import os
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_BASE = "1f09954"


def push(n: int, value: int) -> bytes:
    return bytes([0x5F + n]) + value.to_bytes(n, "big")


def contract(rng: random.Random) -> bytes:
    """A Solidity-like dispatcher with 4-24 functions whose bodies read, write, and log."""
    selectors = rng.sample(range(1, 2**32), rng.randint(4, 24))
    head_len = 14 + 11 * len(selectors) + 5
    code = bytearray()
    code += push(1, 4) + bytes([0x36, 0x10]) + push(2, 0) + bytes([0x57])  # CALLDATASIZE < 4
    code += push(1, 0) + bytes([0x35]) + push(1, 0xE0) + bytes([0x1C])  # selector
    fixups = []
    for sel in selectors:
        code += bytes([0x80]) + push(4, sel) + bytes([0x14])  # DUP1 PUSH4 sel EQ
        fixups.append(len(code) + 1)
        code += push(2, 0) + bytes([0x57])  # PUSH2 dest JUMPI
    fallback = len(code)
    code += bytes([0x5B]) + push(1, 0) + bytes([0x80, 0xFD])  # JUMPDEST 0 DUP1 REVERT
    assert len(code) == head_len
    code[5:7] = fallback.to_bytes(2, "big")
    for fix in fixups:
        dest = len(code)
        code[fix : fix + 2] = dest.to_bytes(2, "big")
        code += bytes([0x5B])  # JUMPDEST
        if rng.random() < 0.5:  # non-payable guard
            code += bytes([0x34, 0x15]) + push(2, len(code) + 8) + bytes([0x57])
            code += push(1, 0) + bytes([0x80, 0xFD, 0x5B])
        slot = rng.randrange(2**16)
        for _ in range(rng.randint(1, 6)):
            code += push(2, slot) + bytes([0x54, 0x60, 0x01, 0x01])  # SLOAD +1
            code += push(2, slot) + bytes([0x55])  # SSTORE
        if rng.random() < 0.5:
            code += push(32, rng.getrandbits(256)) + push(1, 0) + bytes([0x80, 0xA1])  # LOG1
        code += bytes([0x00])  # STOP
    return bytes(code)


def write_dataset(path: Path, rows: int, distinct: int, seed: int) -> None:
    rng = random.Random(seed)
    codes = [contract(rng).hex() for _ in range(distinct)]
    with path.open("w") as f:
        for i in range(rows):
            row = {
                "address": f"0x{i + 1:040x}",
                "bytecode": "0x" + codes[i % distinct],
                "block_number": 18_000_000 + i,
            }
            f.write(json.dumps(row) + "\n")


def build(src: Path, target_dir: Path) -> Path:
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "-q", "-p", "evm-atlas-cli"],
        cwd=src,
        env={**os.environ, "CARGO_TARGET_DIR": str(target_dir)},
        check=True,
    )
    return target_dir / "release" / "evm-atlas"


def ingest(binary: Path, dataset: Path, db: Path) -> tuple[float, float]:
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db}{suffix}").unlink(missing_ok=True)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter()
    subprocess.run(
        [str(binary), "ingest-jsonl", str(dataset), "--db", str(db)],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    wall = time.perf_counter() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return wall, cpu


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare ingest-jsonl wall/CPU time between a base commit and the working tree."
    )
    parser.add_argument("--base", default=DEFAULT_BASE, help="base commit (default: %(default)s)")
    parser.add_argument(
        "--rows", type=int, default=10_000, help="rows per dataset (default: %(default)s)"
    )
    parser.add_argument(
        "--clone-distinct",
        type=int,
        default=50,
        help="distinct bytecodes in the clone-heavy dataset (default: %(default)s)",
    )
    parser.add_argument(
        "--repeat", type=int, default=1, help="runs per binary, best is kept (default: %(default)s)"
    )
    parser.add_argument(
        "--seed", type=int, default=1, help="dataset RNG seed (default: %(default)s)"
    )
    parser.add_argument(
        "--workdir", type=Path, help="keep builds and data here instead of a temp dir"
    )
    args = parser.parse_args()

    work = args.workdir or Path(tempfile.mkdtemp(prefix="evm-atlas-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    base_src = work / "base-src"
    try:
        if not base_src.exists():
            subprocess.run(
                ["git", "worktree", "add", "--detach", "-q", str(base_src), args.base],
                cwd=REPO,
                check=True,
            )
        print(f"building base {args.base} and head (working tree)...", file=sys.stderr)
        binaries = {
            "base": build(base_src, work / "target-base"),
            "head": build(REPO, work / "target-head"),
        }
        datasets = {
            "unique": (args.rows, args.rows),
            "clones": (args.rows, args.clone_distinct),
        }
        results: dict[tuple[str, str], tuple[float, float]] = {}
        for name, (rows, distinct) in datasets.items():
            path = work / f"{name}.jsonl"
            write_dataset(path, rows, distinct, args.seed)
            for label, binary in binaries.items():
                runs = [
                    ingest(binary, path, work / f"{label}-{name}.db") for _ in range(args.repeat)
                ]
                results[(label, name)] = (min(r[0] for r in runs), min(r[1] for r in runs))

        print(
            f"{'dataset':8} {'rows':>7} {'distinct':>8} {'base wall':>10} {'head wall':>10} {'speedup':>8} "
            f"{'base cpu':>9} {'head cpu':>9} {'cpu ratio':>9}"
        )
        for name, (rows, distinct) in datasets.items():
            bw, bc = results[("base", name)]
            hw, hc = results[("head", name)]
            print(
                f"{name:8} {rows:>7} {distinct:>8} {bw:>9.2f}s {hw:>9.2f}s {bw / hw:>7.1f}x "
                f"{bc:>8.2f}s {hc:>8.2f}s {bc / hc:>8.1f}x"
            )
    finally:
        subprocess.run(
            ["git", "worktree", "remove", "--force", str(base_src)], cwd=REPO, check=False
        )
        if args.workdir is None:
            shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
