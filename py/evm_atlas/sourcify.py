"""Sourcify v2 verified ground-truth fetcher & importer for evm-atlas."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx

from .rpc import ArchiveRpcClient

SOURCIFY_V2_URL = "https://sourcify.dev/server/v2/contract/1/{address}?fields=all"


def find_rust_cli() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    for profile in ("release", "debug"):
        cand = repo_root / "target" / profile / "evm-atlas"
        if cand.exists():
            return cand
    raise FileNotFoundError(
        f"evm-atlas binary not found under {repo_root / 'target'}. Run `cargo build --release` first."
    )


def fetch_sourcify_contract(address: str, client: httpx.Client) -> dict[str, Any] | None:
    url = SOURCIFY_V2_URL.format(address=address)
    resp = client.get(url)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def bootstrap_from_sourcify(
    addresses: list[str],
    db_path: Path,
    rpc_url: str | None = None,
    use_rpc_fallback: bool = True,
) -> dict[str, int]:
    """Fetch verified contracts from Sourcify v2, run Rust `evm-atlas` analysis,
    and store verified ABI/source/compiler metadata as ground truth in SQLite.
    """
    cli_bin = find_rust_cli()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    rows_to_ingest: list[dict[str, Any]] = []
    ground_truth_by_addr: dict[str, dict[str, Any]] = {}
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
        with httpx.Client(timeout=30.0, follow_redirects=True) as http:
            for raw_addr in addresses:
                addr = raw_addr.strip().lower()
                if not addr:
                    continue
                data = fetch_sourcify_contract(addr, http)
                runtime_hex: str | None = None

                if data is not None:
                    stats["sourcify_found"] += 1
                    runtime_hex = (data.get("runtimeBytecode") or {}).get("onchainBytecode") or (
                        data.get("runtimeBytecode") or {}
                    ).get("recompiledBytecode")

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
                if data is not None and data.get("abi") is not None:
                    comp = data.get("compilation") or {}
                    sources_payload = {
                        "files": data.get("sources") or {},
                        "storageLayout": data.get("storageLayout"),
                        "compilerSettings": comp.get("compilerSettings"),
                    }
                    ground_truth_by_addr[addr] = {
                        "source_provider": "sourcify_v2",
                        "contract_name": comp.get("name"),
                        "compiler": comp.get("compiler"),
                        "compiler_version": comp.get("compilerVersion"),
                        "abi_json": json.dumps(data["abi"]),
                        "sources_json": json.dumps(sources_payload),
                        "match_type": data.get("runtimeMatch") or data.get("match"),
                    }
    finally:
        if rpc:
            rpc.close()

    if not rows_to_ingest:
        return stats

    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tmp:
        for row in rows_to_ingest:
            tmp.write(json.dumps(row) + "\n")
        tmp_path = Path(tmp.name)

    try:
        subprocess.run(
            [
                str(cli_bin),
                "ingest-jsonl",
                str(tmp_path),
                "--db",
                str(db_path),
                "--source",
                "sourcify",
            ],
            check=True,
        )
        stats["ingested"] = len(rows_to_ingest)
    finally:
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

    return stats
