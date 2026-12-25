"""Stratified random sampling of verified mainnet contracts into a dev or blind holdout catalog."""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from .eval_loop import VIA_IR_SQL, compiler_stratum
from .rpc import ArchiveRpcClient
from .sourcify import (
    RETRYABLE_STATUS_CODES,
    extract_sourcify_record,
    fetch_sourcify_contract,
    find_rust_cli,
    ingest_verified_contracts,
    list_verified_contracts,
    normalize_address,
)
from .split import (
    Fingerprints,
    catalog_fingerprints,
    fetch_codes,
    golden_fingerprints,
    interface_fingerprint,
    mark_split,
)

DEFAULT_QUOTAS: dict[str, int] = {
    "solidity 0.4": 35,
    "solidity 0.5": 25,
    "solidity 0.6": 25,
    "solidity 0.7": 20,
    "solidity 0.8": 60,
    "solidity 0.8 via-ir": 35,
    "vyper 0.2": 12,
    "vyper 0.3": 20,
    "vyper 0.4": 8,
}
_LIST_LIMIT = 200
_INGEST_BATCH = 25
_PROGRESS_PAGES = 10
_SOURCIFY_WORKERS = 3
_SOURCIFY_INTERVAL_SECONDS = 0.25
_SOURCIFY_ATTEMPTS = 6
_SOURCIFY_COOLDOWN_SECONDS = 5.0
_SOLC_VERSION_KEY = b"\x64solc\x43"
_BZZR0_KEY = b"\x65bzzr0\x58\x20"
_SOLC_PREAMBLES = (bytes.fromhex("6080604052"), bytes.fromhex("6060604052"))


def possible_strata(code: bytes, strata: set[str]) -> set[str]:
    """Narrow the strata a runtime could belong to, from compiler-written metadata only.

    This only avoids fetching contracts whose stratum is already full. It must never guess from
    dispatcher shape, which would bias the sample towards bytecode the engine already handles.
    """
    marker = code.rfind(_SOLC_VERSION_KEY)
    version = code[marker + len(_SOLC_VERSION_KEY) :][:3] if marker >= 0 else b""
    if len(version) == 3:
        group = f"solidity {version[0]}.{version[1]}"
        return {s for s in strata if s == group or s.startswith(f"{group} ")}
    if _BZZR0_KEY in code:
        return {s for s in strata if s in ("solidity 0.4", "solidity 0.5")}
    if code.startswith(_SOLC_PREAMBLES):
        return {s for s in strata if s.startswith("solidity")}
    return set(strata)


def stratum_counts(db_path: Path) -> Counter[str]:
    conn = sqlite3.connect(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'verified_ground_truth'"
        ).fetchone()
        if exists is None:
            return Counter()
        rows = conn.execute(
            f"SELECT gt.compiler_version, gt.compiler, {VIA_IR_SQL} FROM verified_ground_truth gt"
        ).fetchall()
    finally:
        conn.close()
    return Counter(compiler_stratum(*row) for row in rows)


def _deployment_block(data: Mapping[str, Any]) -> int | None:
    deployment = data.get("deployment")
    raw = deployment.get("blockNumber") if isinstance(deployment, dict) else None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def sample_catalog(
    db_path: Path,
    split: str,
    quotas: Mapping[str, int],
    exclude_dbs: list[Path],
    golden_dir: Path,
    *,
    rpc: ArchiveRpcClient,
    http: httpx.Client,
    seed: int | None = None,
    max_pages: int = 500,
    per_page: int = 60,
    chain_id: int = 1,
    sleep_fn: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    """Fill per-stratum quotas from uniformly random Sourcify cursors.

    Contracts sharing a codehash, opcode skeleton, or name+ABI with the excluded catalogs, the
    golden corpus, or anything already sampled are rejected. The returned stats contain counts
    only. `seed` is for tests: publishing the seed of a holdout would publish the holdout.
    """
    cli_bin = find_rust_cli()
    seen = golden_fingerprints(golden_dir)
    for path in exclude_dbs:
        seen.update(catalog_fingerprints(path, rpc))
    mark_split(db_path, split)
    seen.update(catalog_fingerprints(db_path, rpc))

    counts = stratum_counts(db_path)
    stats: Counter[str] = Counter(without_skeleton=seen.without_skeleton)
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    newest = list_verified_contracts(http, chain_id, limit=1, sort="desc", sleep_fn=sleep_fn)
    if not newest:
        raise RuntimeError("Sourcify returned no verified contracts")
    max_match_id = int(newest[0]["matchId"])

    rows: list[dict[str, Any]] = []
    ground_truth: dict[str, dict[str, Any]] = {}

    def flush() -> None:
        if rows:
            ingest_verified_contracts(rows, ground_truth, db_path, cli_bin)
            stats["ingested"] += len(rows)
            rows.clear()
            ground_truth.clear()

    def open_strata() -> set[str]:
        return {stratum for stratum, quota in quotas.items() if counts[stratum] < quota}

    def consider(address: str, code: bytes, data: dict[str, Any] | None) -> None:
        _, truth = extract_sourcify_record(data) if data else (None, None)
        if data is None or truth is None:
            stats["no_ground_truth"] += 1
            return
        if seen.has_code(code):  # an earlier contract on this page was a clone
            stats["duplicate_code"] += 1
            return
        settings = (data.get("compilation") or {}).get("compilerSettings") or {}
        stratum = compiler_stratum(
            truth["compiler_version"], truth["compiler"], settings.get("viaIR")
        )
        if stratum not in open_strata():
            stats["stratum_full"] += 1
            return
        interface = interface_fingerprint(truth["contract_name"], data["abi"])
        if interface in seen.interfaces:
            stats["duplicate_interface"] += 1
            return
        rows.append(
            {
                "address": address,
                "bytecode": "0x" + code.hex(),
                "block_number": _deployment_block(data),
            }
        )
        if split == "holdout":
            # Scoring needs only the ABI and compiler settings.
            truth["sources_json"] = json.dumps({"files": {}, "compilerSettings": settings})
        ground_truth[address] = truth
        seen.add(code, truth["contract_name"], data["abi"])
        counts[stratum] += 1

    sourcify_turn = threading.Lock()

    def ask_sourcify(request: Callable[[], Any]) -> Any:
        """Run one paced request; None once it keeps failing.

        A rate limit holds the shared turn while cooling down. Threads backing off on their
        own would keep each other limited.
        """
        for attempt in range(_SOURCIFY_ATTEMPTS):
            with sourcify_turn:
                sleep_fn(_SOURCIFY_INTERVAL_SECONDS)
            try:
                return request()
            except httpx.HTTPError as exc:
                if (
                    isinstance(exc, httpx.HTTPStatusError)
                    and exc.response.status_code not in RETRYABLE_STATUS_CODES
                ):
                    return None
                stats["sourcify_retries"] += 1
                with sourcify_turn:
                    sleep_fn(_SOURCIFY_COOLDOWN_SECONDS * (attempt + 1))
        return None

    def list_page() -> list[dict[str, Any]] | None:
        cursor = rng.randrange(max_match_id)
        return ask_sourcify(
            lambda: list_verified_contracts(
                http, chain_id, after_match_id=cursor, limit=_LIST_LIMIT, max_retries=0
            )
        )

    def fetch(address: str) -> dict[str, Any] | None:
        return ask_sourcify(lambda: fetch_sourcify_contract(address, http, chain_id, max_retries=0))

    try:
        with ThreadPoolExecutor(1) as lister, ThreadPoolExecutor(_SOURCIFY_WORKERS) as fetchers:
            next_page = lister.submit(list_page)
            while open_strata() and stats["pages"] < max_pages:
                if stats["pages"] % _PROGRESS_PAGES == 0:
                    missing = {s: quotas[s] - counts[s] for s in sorted(open_strata())}
                    progress(f"{dict(sorted(stats.items()))} still needed: {missing}")
                stats["pages"] += 1
                page = next_page.result()
                next_page = lister.submit(list_page)
                if page is None:
                    stats["pages_failed"] += 1
                    continue
                # Neighbouring match ids are often one deployer's batch: take a few from each page.
                listed = sorted({a for r in page if (a := normalize_address(r.get("address")))})
                addresses = rng.sample(listed, min(per_page, len(listed)))
                candidates: list[tuple[str, bytes]] = []
                for address, code in fetch_codes(rpc, addresses, sleep_fn).items():
                    stats["candidates"] += 1
                    if not code:
                        stats["no_code"] += 1
                    elif seen.has_code(code):
                        stats["duplicate_code"] += 1
                    elif not possible_strata(code, open_strata()):
                        stats["stratum_full"] += 1
                    else:
                        candidates.append((address, code))
                payloads = fetchers.map(fetch, [address for address, _ in candidates])
                for (address, code), data in zip(candidates, payloads, strict=True):
                    consider(address, code, data)
                if len(rows) >= _INGEST_BATCH:
                    flush()
    finally:
        flush()  # keep accepted contracts if a later page fails; rerunning resumes
    return {
        "split": split,
        "complete": not open_strata(),
        "strata": {stratum: counts[stratum] for stratum in sorted(counts)},
        "stats": dict(sorted(stats.items())),
    }


def check_split(
    db_path: Path, against: list[Path], golden_dir: Path, rpc: ArchiveRpcClient | None
) -> dict[str, Any]:
    """Count contracts shared between `db_path` and each other catalog and the golden corpus."""
    prints = catalog_fingerprints(db_path, rpc)
    others: list[tuple[str, Fingerprints]] = [("golden", golden_fingerprints(golden_dir))]
    others += [(f"catalog {n}", catalog_fingerprints(p, rpc)) for n, p in enumerate(against, 1)]
    overlaps = {label: prints.overlap(other) for label, other in others}
    unchecked = prints.without_skeleton + sum(other.without_skeleton for _, other in others)
    return {
        "contracts": len(prints.codehashes),
        "disjoint": not any(any(overlap.values()) for overlap in overlaps.values()),
        "overlaps": overlaps,
        "without_skeleton": unchecked,
    }
