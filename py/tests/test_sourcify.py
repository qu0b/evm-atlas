"""Offline unit tests for Sourcify v2 ingestion and CLI discovery."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import httpx
import pytest

from evm_atlas import sourcify

ADDR = "0x" + "ab" * 20


def _write_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _fake_repo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    repo_root = tmp_path / "repo"
    module_path = repo_root / "py" / "evm_atlas" / "sourcify.py"
    module_path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(sourcify, "__file__", str(module_path))
    monkeypatch.delenv("EVM_ATLAS_BIN", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    empty_path = tmp_path / "empty_path"
    empty_path.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(empty_path))
    return repo_root


def test_find_rust_cli_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo_root = _fake_repo(monkeypatch, tmp_path)
    path_bin = _write_exe(tmp_path / "path_bin" / "evm-atlas")
    monkeypatch.setenv("PATH", str(path_bin.parent))

    cargo_root = tmp_path / "cargo_target"
    cargo_release = _write_exe(cargo_root / "release" / "evm-atlas")
    cargo_debug = _write_exe(cargo_root / "debug" / "evm-atlas")
    repo_release = _write_exe(repo_root / "target" / "release" / "evm-atlas")
    env_bin = _write_exe(tmp_path / "env_bin" / "evm-atlas")

    monkeypatch.setenv("EVM_ATLAS_BIN", str(env_bin))
    monkeypatch.setenv("CARGO_TARGET_DIR", str(cargo_root))
    assert sourcify.find_rust_cli() == env_bin

    monkeypatch.setenv("EVM_ATLAS_BIN", str(tmp_path / "missing_bin"))
    assert sourcify.find_rust_cli() == cargo_release

    cargo_release.unlink()
    assert sourcify.find_rust_cli() == cargo_debug

    monkeypatch.delenv("CARGO_TARGET_DIR")
    assert sourcify.find_rust_cli() == repo_release

    repo_release.unlink()
    assert sourcify.find_rust_cli() == path_bin

    path_bin.unlink()
    with pytest.raises(FileNotFoundError, match="evm-atlas"):
        sourcify.find_rust_cli()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (ADDR, ADDR),
        ("  0x" + "AB" * 20 + "  ", ADDR),
        ("0X" + "Cd" * 20, "0x" + "cd" * 20),
    ],
)
def test_normalize_address_valid(raw: str, expected: str) -> None:
    assert sourcify.normalize_address(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "abc",
        "0x",
        "0x" + "ab" * 19,
        "0x" + "ab" * 21,
        "0x" + "zz" * 20,
        "ab" * 20,
        None,
    ],
)
def test_normalize_address_invalid(raw: str) -> None:
    assert sourcify.normalize_address(raw) is None


def test_fetch_sourcify_contract_success() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = sourcify.fetch_sourcify_contract(ADDR, client)

    assert data == {"ok": True}
    assert seen == [f"https://sourcify.dev/server/v2/contract/1/{ADDR}?fields=all"]


def test_fetch_sourcify_contract_404_returns_none() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, json={"error": "not found"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert sourcify.fetch_sourcify_contract(ADDR, client) is None
    assert calls == 1


def test_fetch_sourcify_contract_400_raises() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(400, json={"error": "bad request"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            sourcify.fetch_sourcify_contract(ADDR, client)
    assert calls == 1


def test_fetch_sourcify_contract_retries_with_retry_after() -> None:
    responses = [
        httpx.Response(429, headers={"Retry-After": "2"}, json={}),
        httpx.Response(503, json={}),
        httpx.Response(200, json={"found": True}),
    ]
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        resp = responses[calls]
        calls += 1
        return resp

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = sourcify.fetch_sourcify_contract(
            ADDR, client, backoff_base=0.25, sleep_fn=sleeps.append
        )

    assert data == {"found": True}
    assert calls == 3
    assert sleeps[0] == 2.0
    assert sleeps[1] == pytest.approx(0.5)


def test_fetch_sourcify_contract_retries_transport_error() -> None:
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("boom", request=request)
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = sourcify.fetch_sourcify_contract(ADDR, client, sleep_fn=sleeps.append)

    assert data == {"ok": True}
    assert calls == 2
    assert sleeps == [0.25]


def test_fetch_sourcify_contract_custom_chain_id_url() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        sourcify.fetch_sourcify_contract("0x" + "AB" * 20, client, chain_id=10)

    assert seen == [f"https://sourcify.dev/server/v2/contract/10/{ADDR}?fields=all"]


def test_extract_sourcify_record_full_payload() -> None:
    abi = [{"type": "function", "name": "foo", "inputs": []}]
    payload = {
        "runtimeBytecode": {"onchainBytecode": "0x6000", "recompiledBytecode": "0x6001"},
        "abi": abi,
        "compilation": {
            "name": "Foo",
            "compiler": "solc",
            "compilerVersion": "0.8.20",
            "compilerSettings": {"optimizer": {"enabled": True}},
        },
        "sources": {"Foo.sol": {"content": "contract Foo {}"}},
        "storageLayout": {"storage": []},
        "runtimeMatch": "exact_match",
    }

    runtime_hex, gt = sourcify.extract_sourcify_record(payload)

    assert runtime_hex == "0x6000"
    assert gt is not None
    assert gt["source_provider"] == "sourcify_v2"
    assert gt["contract_name"] == "Foo"
    assert gt["compiler"] == "solc"
    assert gt["compiler_version"] == "0.8.20"
    assert json.loads(gt["abi_json"]) == abi
    sources = json.loads(gt["sources_json"])
    assert sources["files"] == payload["sources"]
    assert sources["storageLayout"] == payload["storageLayout"]
    assert sources["compilerSettings"] == {"optimizer": {"enabled": True}}
    assert gt["match_type"] == "exact_match"


def test_extract_sourcify_record_recompiled_fallback() -> None:
    payload = {
        "runtimeBytecode": {"recompiledBytecode": "0x6002"},
        "abi": [],
        "match": "partial_match",
    }
    runtime_hex, gt = sourcify.extract_sourcify_record(payload)
    assert runtime_hex == "0x6002"
    assert gt is not None
    assert gt["contract_name"] is None
    assert gt["compiler"] is None
    assert gt["compiler_version"] is None
    assert json.loads(gt["sources_json"]) == {
        "files": {},
        "storageLayout": None,
        "compilerSettings": None,
    }
    assert gt["match_type"] == "partial_match"


def test_extract_sourcify_record_missing_abi() -> None:
    runtime_hex, gt = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": "0x6000"}}
    )
    assert runtime_hex == "0x6000"
    assert gt is None


def test_extract_sourcify_record_empty_bytecode() -> None:
    runtime_hex, gt = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": "0x"}, "abi": []}
    )
    assert runtime_hex == "0x"
    assert gt is not None
    assert json.loads(gt["abi_json"]) == []


def test_extract_sourcify_record_malformed_dicts() -> None:
    assert sourcify.extract_sourcify_record({}) == (None, None)
    assert sourcify.extract_sourcify_record(
        {"runtimeBytecode": None, "abi": None, "compilation": None, "sources": None}
    ) == (None, None)

    runtime_hex, gt = sourcify.extract_sourcify_record(
        {
            "runtimeBytecode": {"onchainBytecode": None, "recompiledBytecode": 123},
            "abi": [],
            "compilation": "not-a-dict",
            "sources": ["not-a-dict"],
        }
    )
    assert runtime_hex is None
    assert gt is not None
    assert gt["contract_name"] is None
    assert json.loads(gt["sources_json"]) == {
        "files": {},
        "storageLayout": None,
        "compilerSettings": None,
    }


def _write_fake_cli(tmp_path: Path) -> Path:
    stub = tmp_path / "fake_evm_atlas.py"
    script = """
import hashlib
import json
import sqlite3
import sys

args = sys.argv[1:]
jsonl_path = args[1]
db_path = args[args.index("--db") + 1]
conn = sqlite3.connect(db_path)
conn.executescript(
    '''
    CREATE TABLE IF NOT EXISTS addresses (
        address TEXT PRIMARY KEY,
        codehash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS verified_ground_truth (
        codehash TEXT PRIMARY KEY,
        source_provider TEXT NOT NULL,
        contract_name TEXT,
        compiler TEXT,
        compiler_version TEXT,
        abi_json TEXT NOT NULL,
        sources_json TEXT,
        match_type TEXT,
        fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    '''
)
with open(jsonl_path, encoding="utf-8") as fh:
    for line in fh:
        if not line.strip():
            continue
        row = json.loads(line)
        codehash = "0x" + hashlib.sha256(row["bytecode"].encode()).hexdigest()
        conn.execute(
            "INSERT OR REPLACE INTO addresses (address, codehash) VALUES (?, ?)",
            (row["address"], codehash),
        )
conn.commit()
conn.close()
"""
    stub.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    stub.chmod(0o755)
    return stub


def test_bootstrap_from_sourcify_offline_and_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _write_fake_cli(tmp_path)
    monkeypatch.setenv("EVM_ATLAS_BIN", str(stub))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)

    verified_addr = "0x" + "ab" * 20
    missing_addr = "0x" + "cd" * 20
    payload = {
        "runtimeBytecode": {"onchainBytecode": "0x6000"},
        "abi": [{"type": "function", "name": "foo", "inputs": []}],
        "compilation": {
            "name": "Foo",
            "compiler": "solc",
            "compilerVersion": "0.8.20",
        },
        "runtimeMatch": "exact_match",
    }
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if verified_addr in str(request.url):
            return httpx.Response(200, json=payload)
        return httpx.Response(404, json={"error": "not found"})

    transport = httpx.MockTransport(handler)
    db_path = tmp_path / "nested" / "atlas.db"
    addresses = ["0x" + "AB" * 20, missing_addr]

    stats = sourcify.bootstrap_from_sourcify(
        addresses,
        db_path,
        use_rpc_fallback=False,
        chain_id=10,
        http_transport=transport,
    )
    assert stats == {"requested": 2, "sourcify_found": 1, "ingested": 1, "skipped": 1}
    assert any(f"/contract/10/{verified_addr}?fields=all" in url for url in seen_urls)

    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT source_provider, contract_name, compiler, compiler_version, match_type "
            "FROM verified_ground_truth"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("sourcify_v2", "Foo", "solc", "0.8.20", "exact_match")]

    stats_again = sourcify.bootstrap_from_sourcify(
        addresses,
        db_path,
        use_rpc_fallback=False,
        chain_id=10,
        http_transport=transport,
    )
    assert stats_again == stats

    conn = sqlite3.connect(db_path)
    try:
        gt_count = conn.execute("SELECT COUNT(*) FROM verified_ground_truth").fetchone()[0]
        addr_count = conn.execute("SELECT COUNT(*) FROM addresses").fetchone()[0]
    finally:
        conn.close()
    assert gt_count == 1
    assert addr_count == 1
