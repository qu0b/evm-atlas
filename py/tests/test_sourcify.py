"""Offline unit tests for Sourcify v2 ingestion and CLI discovery."""

from __future__ import annotations

import json
import sqlite3
import subprocess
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


def test_find_rust_cli_ignores_directory_non_executable_and_missing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_root = _fake_repo(monkeypatch, tmp_path)
    dir_bin = tmp_path / "dir_bin"
    dir_bin.mkdir()
    non_exec = tmp_path / "non_exec" / "evm-atlas"
    non_exec.parent.mkdir(parents=True)
    non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    non_exec.chmod(0o644)

    monkeypatch.setenv("EVM_ATLAS_BIN", str(dir_bin))
    with pytest.raises(FileNotFoundError, match="evm-atlas"):
        sourcify.find_rust_cli()

    monkeypatch.setenv("EVM_ATLAS_BIN", str(non_exec))
    with pytest.raises(FileNotFoundError, match="evm-atlas"):
        sourcify.find_rust_cli()

    repo_bin = _write_exe(repo_root / "target" / "debug" / "evm-atlas")
    monkeypatch.setenv("EVM_ATLAS_BIN", str(tmp_path / "missing_bin"))
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "no_such_target"))
    assert sourcify.find_rust_cli() == repo_bin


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


@pytest.mark.parametrize("bad_chain_id", [0, -1, True, False, "1", 1.5])
def test_fetch_sourcify_contract_rejects_invalid_chain_id(bad_chain_id: object) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ValueError, match="chain_id"):
            sourcify.fetch_sourcify_contract(ADDR, client, chain_id=bad_chain_id)
    assert calls == 0


def test_fetch_sourcify_contract_invalid_address_skips_request() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert sourcify.fetch_sourcify_contract("0x1234", client) is None
    assert calls == 0


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("soon", None),
        ("-5", None),
        ("nan", None),
        ("inf", None),
        ("0", 0.0),
        ("2.5", 2.5),
        ("999999", sourcify.MAX_RETRY_AFTER_SECONDS),
    ],
)
def test_parse_retry_after_edge_cases(header: str | None, expected: float | None) -> None:
    got = sourcify._parse_retry_after(header)
    if expected is None:
        assert got is None
    else:
        assert got == expected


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


def test_fetch_sourcify_contract_retry_after_negative_invalid_huge() -> None:
    responses = [
        httpx.Response(429, headers={"Retry-After": "-5"}, json={}),
        httpx.Response(503, headers={"Retry-After": "soon"}, json={}),
        httpx.Response(429, headers={"Retry-After": "999999"}, json={}),
        httpx.Response(200, json={"ok": True}),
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

    assert data == {"ok": True}
    assert calls == 4
    assert sleeps == [0.25, 0.5, sourcify.MAX_RETRY_AFTER_SECONDS]


def test_fetch_sourcify_contract_retries_html_error_bodies() -> None:
    responses = [
        httpx.Response(502, text="<html>Bad Gateway</html>"),
        httpx.Response(503, text="<html>Unavailable</html>"),
        httpx.Response(200, json={"ok": True}),
    ]
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        resp = responses[calls]
        calls += 1
        return resp

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = sourcify.fetch_sourcify_contract(ADDR, client, sleep_fn=sleeps.append)

    assert data == {"ok": True}
    assert calls == 3
    assert sleeps == [0.25, 0.5]


def test_fetch_sourcify_contract_max_retries_zero_html_error() -> None:
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            503,
            headers={"Retry-After": "1"},
            text="<html>Service Unavailable</html>",
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError) as excinfo:
            sourcify.fetch_sourcify_contract(ADDR, client, max_retries=0, sleep_fn=sleeps.append)

    assert calls == 1
    assert sleeps == []
    assert excinfo.value.response.status_code == 503


def test_fetch_sourcify_contract_max_retries_zero_transport_error() -> None:
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("boom", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.ConnectError):
            sourcify.fetch_sourcify_contract(ADDR, client, max_retries=0, sleep_fn=sleeps.append)

    assert calls == 1
    assert sleeps == []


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


@pytest.mark.parametrize(
    ("compiler", "source_map", "expected"),
    [("solc", "1:2:0:-:0;;3:4", 3), ("solc", "", None), ("vyper", "1:2:0:-:0;;3:4", None)],
)
def test_extract_sourcify_record_counts_own_instructions(compiler, source_map, expected) -> None:
    payload = {
        "runtimeBytecode": {"onchainBytecode": "0x6000", "sourceMap": source_map},
        "abi": [],
        "compilation": {"compiler": compiler},
    }
    _, gt = sourcify.extract_sourcify_record(payload)
    assert gt is not None
    assert json.loads(gt["sources_json"]).get("ownInstructions") == expected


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


def _with(**changes: object) -> dict[str, object]:
    request = {"language": "Vyper", "sources": {"a.vy": {"content": "x: uint256"}}, "settings": {}}
    given = {"stdJsonInput": request, "compilation": {"compilerVersion": "0.4.0"}}
    return given | {"stdJsonInput": request | changes}


def test_compiler_input_is_returned_as_it_is() -> None:
    for given in (_with(), _with(settings=None), _with(settings={"evmVersion": "paris"})):
        assert sourcify.compiler_input(given) == (given["stdJsonInput"], given["compilation"])


@pytest.mark.parametrize(
    "given",
    [
        None,
        [],
        "text",
        {},
        _with() | {"stdJsonInput": None},
        _with() | {"stdJsonInput": ["x"]},
        _with() | {"compilation": None},
        _with() | {"compilation": ["x"]},
        _with(sources=None),
        _with(sources={}),
        _with(sources=["a.vy"]),
        _with(sources={"a.vy": None}),
        _with(sources={"a.vy": "x: uint256"}),
        _with(sources={"a.vy": {"urls": ["ipfs://x"]}}),
        _with(sources={"a.vy": {"content": None}}),
        _with(sources={"a.vy": {"content": ["x"]}}),
        _with(sources={"a.vy": {"content": "ok"}, "b.vy": {"content": "\ud800"}}),
        _with(settings=["paris"]),
    ],
)
def test_compiler_input_of_another_form_is_none(given: object) -> None:
    assert sourcify.compiler_input(given) == ({}, {})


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


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0x6000", "0x6000"),
        ("0X6000", "0x6000"),
        ("6000", "0x6000"),
        ("  ABcd  ", "0xabcd"),
        ("0x", "0x"),
        ("0X", "0x"),
    ],
)
def test_extract_sourcify_record_bytecode_normalization(raw: str, expected: str) -> None:
    runtime_hex, _ = sourcify.extract_sourcify_record({"runtimeBytecode": {"onchainBytecode": raw}})
    assert runtime_hex == expected


@pytest.mark.parametrize("raw", ["", "   ", "0x123", "0xzz", "zz", "0x600g"])
def test_extract_sourcify_record_invalid_bytecode(raw: str) -> None:
    runtime_hex, gt = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": raw}, "abi": []}
    )
    assert runtime_hex is None
    assert gt is not None


def test_extract_sourcify_record_falls_back_from_empty_or_invalid_onchain() -> None:
    runtime_hex, _ = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": "0x", "recompiledBytecode": "6002"}}
    )
    assert runtime_hex == "0x6002"

    runtime_hex, _ = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": "not-hex", "recompiledBytecode": "0x6002"}}
    )
    assert runtime_hex == "0x6002"


@pytest.mark.parametrize("abi", [{"type": "function"}, "[]", 123, True])
def test_extract_sourcify_record_non_list_abi(abi: object) -> None:
    runtime_hex, gt = sourcify.extract_sourcify_record(
        {"runtimeBytecode": {"onchainBytecode": "0x6000"}, "abi": abi}
    )
    assert runtime_hex == "0x6000"
    assert gt is None


def test_extract_sourcify_record_non_dict_runtime_bytecode() -> None:
    assert sourcify.extract_sourcify_record({"runtimeBytecode": "0x6000"}) == (None, None)
    assert sourcify.extract_sourcify_record({"runtimeBytecode": []}) == (None, None)


def _write_fake_cli(tmp_path: Path) -> Path:
    stub = tmp_path / "fake_evm_atlas.py"
    script = """
import hashlib
import json
import sqlite3
import subprocess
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


def test_bootstrap_from_sourcify_invalid_and_duplicate_addresses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _write_fake_cli(tmp_path)
    monkeypatch.setenv("EVM_ATLAS_BIN", str(stub))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)

    payload = {
        "runtimeBytecode": {"onchainBytecode": "0x6000"},
        "abi": [],
        "compilation": {"name": "Foo"},
        "runtimeMatch": "exact_match",
    }
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, json=payload)

    addresses = [
        "0x" + "AB" * 20,
        ADDR,
        "not-an-address",
        "0x1234",
        "0X" + "ab" * 20,
    ]
    db_path = tmp_path / "atlas.db"
    stats = sourcify.bootstrap_from_sourcify(
        addresses,
        db_path,
        use_rpc_fallback=False,
        http_transport=httpx.MockTransport(handler),
    )
    assert stats == {"requested": 5, "sourcify_found": 1, "ingested": 1, "skipped": 4}
    assert seen_urls == [f"https://sourcify.dev/server/v2/contract/1/{ADDR}?fields=all"]

    conn = sqlite3.connect(db_path)
    try:
        addr_count = conn.execute("SELECT COUNT(*) FROM addresses").fetchone()[0]
        gt_count = conn.execute("SELECT COUNT(*) FROM verified_ground_truth").fetchone()[0]
    finally:
        conn.close()
    assert addr_count == 1
    assert gt_count == 1


def test_the_engine_does_not_write_into_the_report(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    engine = tmp_path / "engine"
    engine.write_text("#!/bin/sh\necho Ingested 1 rows\n", encoding="utf-8")
    engine.chmod(0o755)
    sourcify.ingest_verified_contracts([{"address": ADDR}], {}, tmp_path / "atlas.db", engine)
    assert capfd.readouterr() == ("", "Ingested 1 rows\n")


@pytest.mark.parametrize("bad_chain_id", [0, -1, True, "1"])
def test_bootstrap_from_sourcify_rejects_invalid_chain_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_chain_id: object
) -> None:
    monkeypatch.delenv("EVM_ATLAS_BIN", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    db_path = tmp_path / "atlas.db"
    with pytest.raises(ValueError, match="chain_id"):
        sourcify.bootstrap_from_sourcify(
            [ADDR],
            db_path,
            use_rpc_fallback=False,
            chain_id=bad_chain_id,
            http_transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
        )
    assert not db_path.exists()


def test_bootstrap_from_sourcify_skips_http_error_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _write_fake_cli(tmp_path)
    monkeypatch.setenv("EVM_ATLAS_BIN", str(stub))
    bad_addr = "0x" + "cd" * 20

    def handler(request: httpx.Request) -> httpx.Response:
        if bad_addr in str(request.url):
            return httpx.Response(400, json={"error": "bad request"})
        return httpx.Response(
            200,
            json={"runtimeBytecode": {"onchainBytecode": "0x6000"}, "abi": []},
        )

    stats = sourcify.bootstrap_from_sourcify(
        [bad_addr, ADDR],
        tmp_path / "atlas.db",
        use_rpc_fallback=False,
        http_transport=httpx.MockTransport(handler),
    )
    assert stats == {"requested": 2, "sourcify_found": 1, "ingested": 1, "skipped": 1}


def test_bootstrap_from_sourcify_cleans_temp_jsonl_on_cli_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failing_cli = tmp_path / "failing_evm_atlas.sh"
    failing_cli.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    failing_cli.chmod(0o755)
    monkeypatch.setenv("EVM_ATLAS_BIN", str(failing_cli))
    monkeypatch.setattr(sourcify.tempfile, "tempdir", str(tmp_path))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"runtimeBytecode": {"onchainBytecode": "0x6000"}, "abi": []},
        )

    with pytest.raises(subprocess.CalledProcessError):
        sourcify.bootstrap_from_sourcify(
            [ADDR],
            tmp_path / "atlas.db",
            use_rpc_fallback=False,
            http_transport=httpx.MockTransport(handler),
        )
    assert list(tmp_path.glob("*.jsonl")) == []
