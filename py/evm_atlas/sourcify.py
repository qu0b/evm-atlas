"""Sourcify v2 verified ground-truth fetcher & importer for evm-atlas."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import httpx

from .code_truth import count_instructions
from .limits import LIMITS, AnswerError
from .rpc import ArchiveRpcClient

SOURCIFY_V2_URL = "https://sourcify.dev/server/v2/contract/{chain_id}/{address}?fields={fields}"
RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 30.0
# For more contracts the API answers 429, "not for bulk collection".
MOST_LOOKUPS = 100
_ADDRESS_RE = re.compile(r"0x[0-9a-f]{40}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _is_executable_file(candidate: Path) -> bool:
    try:
        return candidate.is_file() and os.access(candidate, os.X_OK)
    except OSError:
        return False


def find_rust_cli() -> Path:
    """Locate the `evm-atlas` binary in deterministic precedence order."""
    env_bin = os.environ.get("EVM_ATLAS_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if _is_executable_file(candidate):
            return candidate

    cargo_target_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if cargo_target_dir:
        target_root = Path(cargo_target_dir)
        for profile in ("release", "debug"):
            candidate = target_root / profile / "evm-atlas"
            if _is_executable_file(candidate):
                return candidate

    repo_root = Path(__file__).resolve().parents[2]
    for profile in ("release", "debug"):
        candidate = repo_root / "target" / profile / "evm-atlas"
        if _is_executable_file(candidate):
            return candidate

    which_bin = shutil.which("evm-atlas")
    if which_bin:
        candidate = Path(which_bin)
        if _is_executable_file(candidate):
            return candidate

    raise FileNotFoundError(
        "evm-atlas binary not found: checked EVM_ATLAS_BIN, CARGO_TARGET_DIR, "
        f"{repo_root / 'target'}, and PATH. Run `cargo build --release` first."
    )


def normalize_address(raw: str) -> str | None:
    """Return a canonical lowercase 0x-prefixed 40-hex address, or None if invalid."""
    if not isinstance(raw, str):
        return None
    addr = raw.strip().lower()
    if _ADDRESS_RE.fullmatch(addr) is None:
        return None
    return addr


def _validate_chain_id(chain_id: int) -> int:
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        raise ValueError(f"chain_id must be a positive integer, got {chain_id!r}")
    return chain_id


def _parse_retry_after(value: str | None) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        delay = float(value.strip())
    except ValueError:
        return None
    if not math.isfinite(delay) or delay < 0:
        return None
    return min(delay, MAX_RETRY_AFTER_SECONDS)


def fetch_sourcify_contract(
    address: str,
    client: httpx.Client,
    chain_id: int = 1,
    max_retries: int = 3,
    backoff_base: float = 0.25,
    sleep_fn: Callable[[float], None] | None = None,
    fields: str = "all",
) -> dict[str, Any] | None:
    """Fetch a Sourcify v2 contract payload with retries/backoff for transient failures."""
    _validate_chain_id(chain_id)
    normalized = normalize_address(address)
    if normalized is None:
        return None

    url = SOURCIFY_V2_URL.format(chain_id=chain_id, address=normalized, fields=fields)
    sleeper = time.sleep if sleep_fn is None else sleep_fn
    retries = max(0, max_retries)
    if not math.isfinite(backoff_base) or backoff_base < 0:
        backoff_base = 0.0

    for attempt in range(retries + 1):
        resp: httpx.Response | None = None
        try:
            resp = client.get(url)
        except httpx.TransportError:
            if attempt >= retries:
                raise
        else:
            if resp.status_code == 404:
                return None
            if resp.status_code not in RETRYABLE_STATUS_CODES:
                resp.raise_for_status()
                try:
                    return resp.json()
                except (ValueError, RecursionError):
                    raise AnswerError("Sourcify did not answer with JSON") from None
            if attempt >= retries:
                resp.raise_for_status()

        if attempt < retries:
            retry_after = (
                _parse_retry_after(resp.headers.get("Retry-After")) if resp is not None else None
            )
            delay = retry_after if retry_after is not None else backoff_base * (2**attempt)
            sleeper(max(0.0, delay))
    return None


def lookups(client: httpx.Client, contracts: int, fields: str) -> Callable[[str], Any]:
    """A function that asks the API for one address. It is for single lookups, so for a few `contracts` only."""
    if contracts > MOST_LOOKUPS:
        raise ValueError(
            f"{contracts} contracts are too many for Sourcify's API. Read them from its export with "
            "`evm-atlas-py fetch-sources`, and pass that file as `--sources`"
        )
    return partial(
        fetch_sourcify_contract, client=client, fields=fields, max_retries=7, backoff_base=2.0
    )


def compiler_input(payload: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """`stdJsonInput` and `compilation` of a contract, or two empty ones if Sourcify has none that can be used.

    One odd answer must not end a run over a whole catalog, so each source has a text and the rest its form.
    """
    try:
        request, compilation = payload["stdJsonInput"], payload["compilation"]
        texts = [source["content"].encode() for source in request["sources"].values()]
        parts = compilation, request.get("settings") or {}
    except (AttributeError, KeyError, TypeError, UnicodeEncodeError):
        return {}, {}
    return (request, compilation) if texts and all(isinstance(p, dict) for p in parts) else ({}, {})


def _normalize_runtime_bytecode(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    body = raw[2:] if raw[:2].lower() == "0x" else raw
    if body == "":
        return "0x"
    if len(body) % 2 != 0 or _HEX_RE.fullmatch(body) is None:
        return None
    return "0x" + body.lower()


def extract_sourcify_record(
    data: dict[str, Any],
) -> tuple[str | None, dict[str, Any] | None]:
    """Extract `(runtime_bytecode_hex, ground_truth)` from a Sourcify v2 payload."""
    if not isinstance(data, dict):
        return None, None

    runtime_hex: str | None = None
    runtime = data.get("runtimeBytecode")
    if isinstance(runtime, dict):
        onchain = _normalize_runtime_bytecode(runtime.get("onchainBytecode"))
        recompiled = _normalize_runtime_bytecode(runtime.get("recompiledBytecode"))
        for candidate in (onchain, recompiled):
            if candidate is not None and candidate != "0x":
                runtime_hex = candidate
                break
        if runtime_hex is None and (onchain == "0x" or recompiled == "0x"):
            runtime_hex = "0x"

    abi = data.get("abi")
    if not isinstance(abi, list):
        return runtime_hex, None

    comp = data.get("compilation")
    if not isinstance(comp, dict):
        comp = {}
    sources = data.get("sources")
    if not isinstance(sources, dict):
        sources = {}
    sources_payload = {
        "files": sources,
        "storageLayout": data.get("storageLayout"),
        "compilerSettings": comp.get("compilerSettings"),
    }
    if isinstance(runtime, dict) and comp.get("compiler") == "solc":
        own_instructions = count_instructions(runtime.get("sourceMap"))
        if own_instructions is not None:
            sources_payload["ownInstructions"] = own_instructions
    try:
        abi_json = json.dumps(abi)
        sources_json = json.dumps(sources_payload)
    except (TypeError, ValueError):
        return runtime_hex, None
    ground_truth = {
        "source_provider": "sourcify_v2",
        "contract_name": comp.get("name"),
        "compiler": comp.get("compiler"),
        "compiler_version": comp.get("compilerVersion"),
        "abi_json": abi_json,
        "sources_json": sources_json,
        "match_type": data.get("runtimeMatch") or data.get("match"),
    }
    return runtime_hex, ground_truth


def bootstrap_from_sourcify(
    addresses: list[str],
    db_path: Path,
    rpc_url: str | None = None,
    use_rpc_fallback: bool = True,
    chain_id: int = 1,
    http_transport: httpx.BaseTransport | None = None,
) -> dict[str, int]:
    """Fetch verified contracts from Sourcify v2, run Rust `evm-atlas` analysis,
    and store verified ABI/source/compiler metadata as ground truth in SQLite.
    """
    _validate_chain_id(chain_id)
    cli_bin = find_rust_cli()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    rows_to_ingest: list[dict[str, Any]] = []
    ground_truth_by_addr: dict[str, dict[str, Any]] = {}
    seen_addresses: set[str] = set()
    stats = {"requested": len(addresses), "sourcify_found": 0, "ingested": 0, "skipped": 0}

    rpc: ArchiveRpcClient | None = None
    if use_rpc_fallback:
        try:
            rpc = ArchiveRpcClient(url=rpc_url)
            _ = rpc.chain_id()
        except Exception:
            if rpc:
                rpc.close()
            rpc = None

    try:
        with httpx.Client(
            timeout=30.0, follow_redirects=True, transport=http_transport, **LIMITS
        ) as http:
            for raw_addr in addresses:
                addr = normalize_address(raw_addr)
                if addr is None:
                    stats["skipped"] += 1
                    continue
                if addr in seen_addresses:
                    stats["skipped"] += 1
                    continue
                seen_addresses.add(addr)
                try:
                    data = fetch_sourcify_contract(addr, http, chain_id=chain_id)
                except httpx.HTTPError:
                    data = None
                runtime_hex: str | None = None
                ground_truth: dict[str, Any] | None = None

                if data is not None:
                    stats["sourcify_found"] += 1
                    runtime_hex, ground_truth = extract_sourcify_record(data)

                if (not runtime_hex or runtime_hex == "0x") and rpc is not None:
                    runtime_hex = rpc.get_code(addr)

                if not runtime_hex or runtime_hex == "0x":
                    stats["skipped"] += 1
                    continue

                proxy_impl = None
                if rpc is not None:
                    try:
                        proxy_impl = rpc.probe_proxy_impl(addr)
                    except Exception:
                        proxy_impl = None

                rows_to_ingest.append(
                    {
                        "address": addr,
                        "bytecode": runtime_hex,
                        "proxy_impl_addr": proxy_impl,
                    }
                )
                if ground_truth is not None:
                    ground_truth_by_addr[addr] = ground_truth
    finally:
        if rpc:
            rpc.close()

    if not rows_to_ingest:
        return stats

    ingest_verified_contracts(rows_to_ingest, ground_truth_by_addr, db_path, cli_bin)
    stats["ingested"] = len(rows_to_ingest)
    return stats


def ingest_verified_contracts(
    rows_to_ingest: list[dict[str, Any]],
    ground_truth_by_addr: dict[str, dict[str, Any]],
    db_path: Path,
    cli_bin: Path,
    source: str = "sourcify",
) -> None:
    """Analyze and store bytecode rows, then link their verified ground truth by codehash."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as tmp:
            tmp_path = Path(tmp.name)
            for row in rows_to_ingest:
                tmp.write(json.dumps(row) + "\n")
        subprocess.run(
            [
                str(cli_bin),
                "ingest-jsonl",
                str(tmp_path),
                "--db",
                str(db_path),
                "--source",
                source,
            ],
            check=True,
            stdout=2,  # to stderr: stdout is for the report of the command that ingests
        )
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    # Link verified_ground_truth rows by codehash resolved from addresses table
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        for addr, gt in ground_truth_by_addr.items():
            row = cur.execute(
                "SELECT codehash FROM addresses WHERE address = ?", (addr,)
            ).fetchone()
            if not row:
                continue
            codehash = row[0]
            cur.execute(
                """
                INSERT INTO verified_ground_truth (
                    codehash, source_provider, contract_name, compiler,
                    compiler_version, abi_json, sources_json, match_type
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(codehash) DO UPDATE SET
                    contract_name = excluded.contract_name,
                    compiler = excluded.compiler,
                    compiler_version = excluded.compiler_version,
                    abi_json = excluded.abi_json,
                    sources_json = excluded.sources_json,
                    match_type = excluded.match_type,
                    fetched_at = datetime('now')
                """,
                (
                    codehash,
                    gt["source_provider"],
                    gt["contract_name"],
                    gt["compiler"],
                    gt["compiler_version"],
                    gt["abi_json"],
                    gt["sources_json"],
                    gt["match_type"],
                ),
            )
        conn.commit()
    finally:
        conn.close()
