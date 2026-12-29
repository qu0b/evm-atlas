"""Offline tests for the dev/blind-holdout split, stratified sampler, and compile-rate metric."""

from __future__ import annotations

import json
import random
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

import httpx
import pytest
import zstandard

from evm_atlas import cli, compile_rate, sampling
from evm_atlas.eval_loop import evaluate_store, fresh_catalog, keccak256_hex
from evm_atlas.rpc import ArchiveRpcClient, RpcError
from evm_atlas.split import (
    BlindCatalogError,
    Fingerprints,
    blind_strata,
    catalog_fingerprints,
    fetch_codes,
    golden_fingerprints,
    instructions,
    interface_fingerprint,
    is_blind,
    keccak_hex,
    mark_split,
    opcode_skeleton,
    parse_code,
    push_constants,
    require_not_blind,
    split_instructions,
    strip_cbor_metadata,
    strip_trailing_zero_bits,
)

GOLDEN = Path(__file__).resolve().parents[2] / "corpus" / "golden"
SCHEMA = """
CREATE TABLE IF NOT EXISTS bytecodes (
    codehash TEXT PRIMARY KEY, analysis_json TEXT NOT NULL, bytecode_zstd BLOB
);
CREATE TABLE IF NOT EXISTS addresses (
    address TEXT PRIMARY KEY, codehash TEXT NOT NULL, block_number INTEGER
);
CREATE TABLE IF NOT EXISTS verified_ground_truth (
    codehash TEXT PRIMARY KEY, source_provider TEXT, contract_name TEXT, compiler TEXT,
    compiler_version TEXT, abi_json TEXT NOT NULL, sources_json TEXT, match_type TEXT,
    fetched_at TEXT
);
"""


def solc_metadata(minor: int, patch: int, digest: int = 0x11) -> bytes:
    body = (
        b"\xa2\x64ipfs\x58\x22" + bytes([digest]) * 34 + b"\x64solc\x43" + bytes([0, minor, patch])
    )
    return body + len(body).to_bytes(2, "big")


def fn_abi(name: str) -> list[dict]:
    return [{"type": "function", "name": name, "inputs": [], "stateMutability": "view"}]


def add_contract(db: Path, n: int, version: str = "0.8.20", settings: dict | None = None) -> str:
    codehash = f"0x{n:064x}"
    name = f"secretFn{n}"
    selector = keccak256_hex(f"{name}()")[:10]
    analysis = {"dispatch": {"functions": [{"selector": selector, "mutability": "view"}]}}
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA)
    blob = zstandard.ZstdCompressor().compress(bytes([0x60, n]) + b"\x01" * n)
    conn.execute("INSERT INTO bytecodes VALUES (?, ?, ?)", (codehash, json.dumps(analysis), blob))
    conn.execute("INSERT INTO addresses VALUES (?, ?, 1)", (f"0x{n:040x}", codehash))
    conn.execute(
        "INSERT INTO verified_ground_truth (codehash, contract_name, compiler, compiler_version,"
        " abi_json, sources_json) VALUES (?, ?, 'solc', ?, ?, ?)",
        (
            codehash,
            f"SecretName{n}",
            version,
            json.dumps(fn_abi(name)),
            json.dumps({"files": {}, "compilerSettings": settings or {}}),
        ),
    )
    conn.commit()
    conn.close()
    return codehash


def write_exe(path: Path, script: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
    path.chmod(0o755)
    return path


# --- fingerprints -----------------------------------------------------------


def test_skeleton_ignores_immutables_and_metadata():
    a = bytes.fromhex("6001600201") + solc_metadata(8, 20, 0x11)
    b = bytes.fromhex("6007600901") + solc_metadata(8, 20, 0x22)
    assert opcode_skeleton(a) == opcode_skeleton(b)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("6001600201", "6001600203"),  # ADD vs SUB
        ("600101", "61000101"),  # different push width
        ("600101", "60010101"),  # extra opcode
        ("60015b", "605b01"),  # JUMPDEST opcode vs JUMPDEST byte inside an immediate
    ],
)
def test_skeleton_separates_similar_but_different_code(left, right):
    assert opcode_skeleton(bytes.fromhex(left)) != opcode_skeleton(bytes.fromhex(right))


@pytest.mark.parametrize("raw", ["", "00", "7f", "7f01", "60", "ffff", "a10001", "6000fffe"])
def test_fingerprints_tolerate_truncated_code(raw):
    code = bytes.fromhex(raw)
    assert opcode_skeleton(code).startswith("0x")
    assert code.startswith(strip_cbor_metadata(code))


def test_metadata_is_only_stripped_when_length_points_at_a_cbor_map():
    code = bytes.fromhex("6001600201")
    assert strip_cbor_metadata(code + solc_metadata(8, 20)) == code
    not_cbor = code + b"\x00\x11\x22\x00\x03"
    assert strip_cbor_metadata(not_cbor) == not_cbor


@pytest.mark.parametrize("raw", [None, 7, "", "6001", "0x123", "0xzz"])
def test_parse_code_malformed(raw):
    assert parse_code(raw) == b""


def test_interface_fingerprint_needs_same_name_and_abi():
    base = interface_fingerprint("Token", fn_abi("a") + fn_abi("b"))
    assert base == interface_fingerprint("Token", fn_abi("b") + fn_abi("a"))
    assert base != interface_fingerprint("Vault", fn_abi("a") + fn_abi("b"))
    assert base != interface_fingerprint("Token", fn_abi("a"))
    assert interface_fingerprint("Token", []) is None
    assert interface_fingerprint(None, fn_abi("a")) is None


def test_golden_fingerprints_cover_corpus(tmp_path):
    contracts = len(list((GOLDEN / "contracts").glob("*.json")))
    assert len(golden_fingerprints(GOLDEN).codehashes) == contracts
    with pytest.raises(FileNotFoundError):
        golden_fingerprints(tmp_path)


# --- blind marker -----------------------------------------------------------


def test_mark_split_rules(tmp_path):
    fresh = tmp_path / "holdout.db"
    mark_split(fresh, "holdout")
    mark_split(fresh, "holdout")
    with pytest.raises(ValueError, match="relabel"):
        mark_split(fresh, "dev")

    inspected = tmp_path / "dev.db"
    add_contract(inspected, 1)
    with pytest.raises(ValueError, match="relabel"):
        mark_split(inspected, "holdout")
    mark_split(inspected, "dev")
    conn = sqlite3.connect(inspected)
    assert not is_blind(conn)
    conn.close()
    with pytest.raises(ValueError):
        mark_split(tmp_path / "x.db", "test")


def test_blind_strata_pools_until_anonymous():
    assert blind_strata(["a"] * 9 + ["b"] * 5) == {"a": "a", "b": "b"}
    # `c` alone would be recoverable as total - (a + b), so the pool absorbs `b`.
    assert blind_strata(["a"] * 9 + ["b"] * 6 + ["c"]) == {"a": "a", "b": "other", "c": "other"}
    assert blind_strata(["a", "b"]) == {"a": "other", "b": "other"}
    assert blind_strata([]) == {}


def test_blind_eval_publishes_no_contract_details(tmp_path, capsys):
    db = tmp_path / "holdout.db"
    mark_split(db, "holdout")
    for n in range(1, 8):
        add_contract(db, n)
    add_contract(db, 8, "0.4.24")

    report = evaluate_store(db)
    assert report["blind"] is True
    assert report["contracts_evaluated"] == 8
    assert "per_contract" not in report and "by_compiler" not in report
    assert {k: v["contracts"] for k, v in report["by_stratum"].items()} == {"other": 8}

    for argv in (["eval", "--db", str(db)], ["eval", "--db", str(db), "--json"]):
        assert cli.main(argv) == 0
        out = capsys.readouterr().out
        for secret in ("Secret", "secretFn", "0x0000", "0.4"):
            assert secret not in out


def test_dev_eval_keeps_details_and_splits_via_ir(tmp_path):
    db = tmp_path / "dev.db"
    add_contract(db, 1)
    add_contract(db, 2, settings={"viaIR": True})
    report = evaluate_store(db)
    assert "blind" not in report
    assert len(report["per_contract"]) == 2
    assert set(report["by_compiler"]) == {"solidity 0.8"}
    assert set(report["by_stratum"]) == {"solidity 0.8", "solidity 0.8 via-ir"}


def test_via_ir_tolerates_malformed_sources(tmp_path):
    db = tmp_path / "dev.db"
    add_contract(db, 1)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE verified_ground_truth SET sources_json = '{broken'")
    conn.commit()
    conn.close()
    assert set(evaluate_store(db)["by_stratum"]) == {"solidity 0.8"}


@pytest.mark.parametrize("command", ["llm-lift", "llm-diagnose"])
def test_llm_commands_refuse_blind_catalog(tmp_path, capsys, command):
    db = tmp_path / "holdout.db"
    mark_split(db, "holdout")
    with pytest.raises(BlindCatalogError):
        require_not_blind(db, command)
    assert cli.main([command, "--db", str(db), "--model", "m"]) == 2
    assert "blind holdout" in capsys.readouterr().err


# --- fresh measurements -----------------------------------------------------

FAKE_REANALYZE = """
import sqlite3, sys
conn = sqlite3.connect(sys.argv[sys.argv.index("--db") + 1])
if sys.argv[1] == "reanalyze":
    conn.execute("UPDATE bytecodes SET analysis_json = '{}'")
    conn.commit()
    raise SystemExit
"""
FAKE_EMIT_STORED = """
print("bad" if conn.execute("SELECT analysis_json FROM bytecodes").fetchone()[0] == "{}" else "ok")
"""


def test_fresh_catalog_reanalyzes_a_private_copy(tmp_path):
    db = tmp_path / "dev.db"
    add_contract(db, 1)
    engine = write_exe(tmp_path / "engine", FAKE_REANALYZE)
    with fresh_catalog(db, engine) as copy:
        assert evaluate_store(copy)["selectors"]["recall"] == 0.0
    assert not copy.exists()
    assert evaluate_store(db)["selectors"]["recall"] == 1.0

    broken = write_exe(tmp_path / "broken", "raise SystemExit(3)\n")
    with pytest.raises(subprocess.CalledProcessError), fresh_catalog(db, broken):
        pass
    with pytest.raises(FileNotFoundError), fresh_catalog(tmp_path / "typo.db", engine):
        pass
    assert not (tmp_path / "typo.db").exists()


def test_fresh_applies_to_every_measurement(tmp_path, monkeypatch, capsys):
    """Without `--fresh` both commands use the stored analysis, with it this engine's."""
    db = tmp_path / "holdout.db"
    mark_split(db, "holdout")
    add_contract(db, 1)
    solc = str(write_exe(tmp_path / "solc", FAKE_SOLC % "3546"))
    engine = write_exe(tmp_path / "engine", FAKE_REANALYZE + FAKE_EMIT_STORED)
    monkeypatch.setattr(cli, "find_rust_cli", lambda: engine)

    def run(*argv):
        assert cli.main([*argv, "--db", str(db)]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["blind"] is True  # the private copy keeps the marker
        return report

    assert run("compile-rate", "--solc", solc)["compiled"] == 1
    assert run("compile-rate", "--solc", solc, "--fresh")["compiled"] == 0
    assert run("eval", "--json")["selectors"]["recall"] == 1.0
    assert run("eval", "--json", "--fresh")["selectors"]["recall"] == 0.0


# --- compile rate -----------------------------------------------------------

FAKE_SOLC = """
import json, sys
if "--version" in sys.argv:
    print("solc\\nVersion: 0.8.28")
    raise SystemExit
source = json.load(sys.stdin)["sources"]["emitted.sol"]["content"]
errors = [{"severity": "warning", "type": "Warning", "errorCode": "1", "message": "w"}]
if source.startswith("bad"):
    errors.append({"severity": "error", "type": "ParserError", "errorCode": "%s",
                   "message": "secretFn"})
abi = [{"type": "function", "name": "secretFn1", "inputs": [], "stateMutability": "view"}]
contracts = {"emitted.sol": {"C": {"abi": abi, "storageLayout": {"storage": [], "types": None}}}}
print(json.dumps({"errors": errors, "contracts": contracts}))
"""
FAKE_EMIT = """
import sys
from collections import Counter
n = int(sys.argv[sys.argv.index("--codehash") + 1], 16)
if n == 3:
    raise SystemExit(1)
print("bad" if n == 2 else "good")
"""


def test_compile_rate_dev_and_blind(tmp_path):
    solc = str(write_exe(tmp_path / "solc", FAKE_SOLC % "3546"))
    engine = write_exe(tmp_path / "engine", FAKE_EMIT)
    dev, holdout = tmp_path / "dev.db", tmp_path / "holdout.db"
    mark_split(holdout, "holdout")
    for db in (dev, holdout):
        for n in range(1, 7):
            add_contract(db, n)

    report = compile_rate.measure_compile_rate(dev, engine, solc)
    assert (report["compiled"], report["contracts"], report["rate"]) == (4, 6, 0.6667)
    assert report["errors"] == {"ParserError 3546": 1, "EmitFailed": 1}
    assert report["failures"] == {
        f"0x{2:064x}": "ParserError 3546",
        f"0x{3:064x}": "EmitFailed",
    }
    # The fake solc reports `secretFn1` for the four that compile; only contract 1 has it. The two
    # failures declare nothing but still count as truth.
    functions = report["interface"]["functions"]
    assert (functions["tp"], functions["pred"], functions["gt"]) == (1, 4, 6)
    assert report["by_stratum"]["solidity 0.8"]["interface"]["functions"] == functions

    blind = compile_rate.measure_compile_rate(holdout, engine, solc)
    assert blind["blind"] is True and blind["rate"] == 0.6667
    assert "failures" not in blind and "secretFn" not in json.dumps(blind)


def test_only_a_skeleton_that_asks_for_via_ir_gets_it(tmp_path):
    solc = write_exe(
        tmp_path / "solc",
        """import json, sys
via_ir = json.load(sys.stdin)["settings"].get("viaIR", False)
errors = [] if via_ir else [{"severity": "error", "message": "Stack too deep."}]
contracts = {"emitted.sol": {"C": {"abi": []}}} if via_ir else {}
print(json.dumps({"errors": errors, "contracts": contracts}))""",
    )
    asks = "// Compile with `solc --via-ir`: a signature is too wide.\n"
    contract = "\ncontract C {{ {} }}\n"
    for source, error in (
        (asks + contract.format(""), None),
        (contract.format(""), "StackTooDeep"),
        # Only the header counts, not what the contract contains.
        (contract.format("\n" + asks), "StackTooDeep"),
    ):
        assert compile_rate.compile_skeleton(str(solc), source).error == error


def test_a_skeleton_without_an_end_is_a_result(tmp_path, monkeypatch):
    monkeypatch.setattr(compile_rate, "_EMIT_TIMEOUT_SECONDS", 1.0)
    hangs = "import sys, time\nif int(sys.argv[3], 16) == 2: time.sleep(60)\n" + FAKE_EMIT
    engine = write_exe(tmp_path / "engine", hangs)
    solc = str(write_exe(tmp_path / "solc", FAKE_SOLC % "3546"))
    for n in range(1, 4):
        add_contract(tmp_path / "dev.db", n)
    report = compile_rate.measure_compile_rate(tmp_path / "dev.db", engine, solc)
    assert (report["compiled"], report["contracts"]) == (1, 3)
    assert report["errors"] == {"EmitTimeout": 1, "EmitFailed": 1}


def test_compile_rate_rejects_solc_that_cannot_satisfy_pragma(tmp_path):
    solc = str(write_exe(tmp_path / "solc", FAKE_SOLC % "5333"))
    engine = write_exe(tmp_path / "engine", FAKE_EMIT)
    add_contract(tmp_path / "dev.db", 2)
    with pytest.raises(ValueError, match="pragma"):
        compile_rate.measure_compile_rate(tmp_path / "dev.db", engine, solc)


def test_compile_skeleton_rejects_output_without_exactly_one_contract(tmp_path):
    solc = write_exe(tmp_path / "solc", "import json; print(json.dumps({'contracts': {}}))")
    with pytest.raises(ValueError, match="one contract"):
        compile_rate.compile_skeleton(str(solc), "")


# --- sampler ----------------------------------------------------------------


class FakeChain:
    """An archive RPC and a Sourcify export over the same fake contracts."""

    def __init__(self, contracts: dict[str, dict]) -> None:
        self.contracts = contracts
        self.rate_limited = 0

    def rpc(self) -> ArchiveRpcClient:
        def handler(request: httpx.Request) -> httpx.Response:
            calls = json.loads(request.content)
            if self.rate_limited:
                self.rate_limited -= 1
                error = {"code": -32005, "message": "rate-limit exceeded"}
                return httpx.Response(200, json=[{"id": c["id"], "error": error} for c in calls])
            codes = {a: c["code"] for a, c in self.contracts.items()}
            return httpx.Response(
                200,
                json=[{"id": c["id"], "result": codes.get(c["params"][0], "0x")} for c in calls],
            )

        return ArchiveRpcClient(url="http://rpc.invalid", transport=httpx.MockTransport(handler))

    def candidates(self, rng) -> list[sampling.Candidate]:
        return [
            sampling.Candidate(
                a, a, 123, True, "solc", c["version"], c.get("via_ir", False), "2026-01-01", "f"
            )
            for a, c in self.contracts.items()
        ]

    def details(self, candidates) -> dict[str, sampling.Details]:
        chosen = {c.compilation_id: self.contracts[c.compilation_id] for c in candidates}
        return {
            a: sampling.Details(
                c["name"],
                c["abi"],
                {"viaIR": c.get("via_ir", False)},
                c.get("layout"),
                c.get("source_map"),
            )
            for a, c in chosen.items()
            if c["abi"] is not None
        }


INGEST_STUB = """
import json, sqlite3, sys, zstandard
from Crypto.Hash import keccak
conn = sqlite3.connect(sys.argv[sys.argv.index("--db") + 1])
conn.executescript('''@SCHEMA@''')
for line in open(sys.argv[2], encoding="utf-8"):
    row = json.loads(line)
    code = bytes.fromhex(row["bytecode"][2:])
    codehash = "0x" + keccak.new(digest_bits=256, data=code).hexdigest()
    conn.execute("INSERT OR REPLACE INTO bytecodes VALUES (?, '{}', ?)",
                 (codehash, zstandard.ZstdCompressor().compress(code)))
    conn.execute("INSERT OR REPLACE INTO addresses VALUES (?, ?, ?)",
                 (row["address"], codehash, row["block_number"]))
conn.commit()
""".replace("@SCHEMA@", SCHEMA)


def contract(body: str, version: str = "0.8.20", name: str = "C", **extra) -> dict:
    minor, patch = (int(part) for part in version.split(".")[1:3])
    code = bytes.fromhex(body) + solc_metadata(minor, patch, len(name))
    return {
        "code": "0x" + code.hex(),
        "version": version,
        "name": name,
        "abi": fn_abi(name),
    } | extra


def sample(
    db: Path,
    chain: FakeChain,
    exclude: list[Path],
    quotas: dict,
    split: str = "holdout",
    progress=lambda _: None,
) -> dict:
    return sampling.sample_catalog(
        db, split, quotas, exclude, GOLDEN, source=chain, rpc=chain.rpc(), seed=1, progress=progress
    )


@pytest.fixture
def ingest_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "ingest", INGEST_STUB)))
    monkeypatch.setattr("time.sleep", lambda _: None)


def test_sampler_rejects_clones_and_respects_strata(tmp_path, ingest_engine):
    dev, holdout = tmp_path / "dev.db", tmp_path / "holdout.db"
    known = contract("6001600201", name="Known")
    sample(dev, FakeChain({"0x" + "01" * 20: known}), [], {"solidity 0.8": 1}, split="dev")

    chain = FakeChain(
        {
            "0x" + "01" * 20: known,
            "0x" + "02" * 20: contract("6007600901", name="ImmutableClone"),
            "0x" + "03" * 20: contract("600160020101", name="Known"),  # same source, rebuilt
            "0x" + "04" * 20: contract(
                "600160020303", name="Fresh", layout={"storage": []}, source_map="1:2;;;"
            ),
            "0x" + "05" * 20: contract("600160020404", name="FreshIr", via_ir=True),
            "0x" + "06" * 20: contract("600160020505", "0.6.12", name="Unwanted"),
            "0x" + "07" * 20: {"code": "0x", "version": "0.8.20", "name": "Gone", "abi": []},
            "0x" + "08" * 20: contract("600160020606", name="NoAbi") | {"abi": None},
        }
    )
    chain.rate_limited = 2
    quotas = {"solidity 0.8": 5, "solidity 0.8 via-ir": 5}
    lines: list[str] = []
    result = sample(holdout, chain, [dev], quotas, progress=lines.append)

    assert result["strata"] == {"solidity 0.8": 1, "solidity 0.8 via-ir": 1}
    assert result["complete"] is False
    assert result["without_quota"] == {"solidity 0.6": 1}
    assert result["stats"] == {
        "candidates": 7,
        "duplicate_codehash": 1,
        "duplicate_interface": 1,
        "duplicate_skeleton": 1,
        "ingested": 2,
        "no_code": 1,
        "no_ground_truth": 1,
        "without_layout": 1,
    }
    published = json.dumps(result) + "".join(lines)
    assert lines and "0x" not in published and "Fresh" not in published
    conn = sqlite3.connect(holdout)
    names = {row[0] for row in conn.execute("SELECT contract_name FROM verified_ground_truth")}
    sources = [
        json.loads(r[0]) for r in conn.execute("SELECT sources_json FROM verified_ground_truth")
    ]
    assert is_blind(conn)
    conn.close()
    assert names == {"Fresh", "FreshIr"}
    assert all(s["files"] == {} for s in sources)
    assert {s["compilerSettings"]["viaIR"]: s["storageLayout"] for s in sources} == {
        False: {"storage": []},
        True: None,
    }
    assert {s["compilerSettings"]["viaIR"]: s["ownInstructions"] for s in sources} == {
        False: 4,
        True: None,
    }

    check = sampling.check_split(holdout, [dev], GOLDEN)
    assert check["disjoint"] is True
    # Negative: a catalog is never disjoint from itself.
    assert sampling.check_split(dev, [dev], GOLDEN)["disjoint"] is False


def test_sampler_counts_contracts_whose_storage_no_score_can_judge(tmp_path, ingest_engine):
    layouts = [
        # No variable is something to know, too.
        {"storage": [], "types": {}},
        # Vyper's own format
        {"vaults": {"slot": 0, "type": "HashMap[address, Vault]", "n_slots": 1}},
        None,
    ]
    chain = FakeChain(
        {
            f"0x{n:040x}": contract(f"60016002{op}", name=f"C{n}", layout=layout)
            for n, (op, layout) in enumerate(zip(("01", "02", "03"), layouts, strict=True), start=1)
        }
    )
    result = sample(tmp_path / "dev.db", chain, [], {"solidity 0.8": 3}, split="dev")
    assert result["stats"]["ingested"] == 3 and result["stats"]["without_layout"] == 2


def test_sampler_stops_at_quota_and_resumes(tmp_path, ingest_engine):
    db = tmp_path / "dev.db"
    opcodes = ("01", "02", "03", "04", "16", "17")
    chain = FakeChain(
        {
            f"0x{n:040x}": contract(f"60016002{op}", name=f"C{n}")
            for n, op in enumerate(opcodes, start=1)
        }
    )
    assert sample(db, chain, [], {"solidity 0.8": 2}, split="dev")["strata"] == {"solidity 0.8": 2}
    result = sample(db, chain, [], {"solidity 0.8": 5}, split="dev")
    assert result["complete"] is True and result["strata"] == {"solidity 0.8": 5}
    assert result["stats"]["ingested"] == 3


def test_sampler_compares_candidates_within_a_batch(tmp_path, ingest_engine):
    chain = FakeChain(
        {
            "0x" + "01" * 20: contract("6001600201", name="A"),
            "0x" + "02" * 20: contract("6003600401", name="B"),  # opcode clone of A
            "0x" + "03" * 20: contract("6001600202", name="Same"),
            "0x" + "04" * 20: contract("6001600203", name="Same"),  # same name and ABI
        }
    )
    result = sample(tmp_path / "dev.db", chain, [], {"solidity 0.8": 4}, split="dev")
    assert result["strata"] == {"solidity 0.8": 2}
    assert result["stats"]["duplicate_skeleton"] == 1
    assert result["stats"]["duplicate_interface"] == 1


def test_sampler_keeps_only_proxies(tmp_path, ingest_engine, monkeypatch):
    chain = FakeChain(
        {f"0x{n:040x}": contract(f"60{n:02x}" + "5f" * n, name=f"C{n}") for n in range(1, 5)}
    )
    wanted = {f"0x{n:040x}" for n in (2, 3)}
    monkeypatch.setattr(sampling, "find_proxies", lambda _, codes: wanted & codes.keys())
    db = tmp_path / "proxies.db"
    result = sampling.sample_catalog(
        db,
        "holdout",
        {"solidity 0.8": 9},
        [],
        GOLDEN,
        source=chain,
        rpc=chain.rpc(),
        proxies_only=True,
    )
    assert result["stats"]["ingested"] == 2 and result["stats"]["not_proxy"] == 2
    assert result["complete"] is False
    assert {a for (a,) in sqlite3.connect(db).execute("SELECT address FROM addresses")} == wanted


def test_export_queries_against_local_parquet(tmp_path):
    """Runs with `uv run --with duckdb pytest`; DuckDB is not a locked dependency."""
    duckdb = pytest.importorskip("duckdb")
    db = duckdb.connect()

    def write(table: str, name: str, query: str) -> None:
        (tmp_path / table).mkdir(exist_ok=True)
        db.execute(f"COPY ({query}) TO '{tmp_path / table / f'{table}_{name}.parquet'}'")

    write(
        "contract_deployments",
        "0_10",
        """SELECT * FROM (VALUES
            ('d1', 1, from_hex('AA'), 5), ('d2', 1, from_hex('BB'), 6),
            ('d3', 10, from_hex('CC'), 7), ('d4', 1, from_hex('DD'), NULL)
        ) t(id, chain_id, address, block_number)""",
    )
    write(
        "verified_contracts",
        "0_10",
        """SELECT * FROM (VALUES
            ('d1', 'c1', true, false), ('d2', 'c1', true, true),
            ('d3', 'c2', true, true), ('d4', 'c3', false, false)
        ) t(deployment_id, compilation_id, runtime_match, runtime_metadata_match)""",
    )
    write(
        "compiled_contracts",
        "0_10",
        """SELECT id, 'solc' AS compiler, '0.8.20+commit.x' AS version, name,
                  settings AS compiler_settings, artifacts AS compilation_artifacts,
                  '{"sourceMap": "1:2:0:-:0;;"}' AS runtime_code_artifacts,
                  TIMESTAMP_NS '2026-01-01 00:00:00.123456789' AS created_at
           FROM (VALUES
            ('c1', 'One', '{"viaIR": true}',
             '{"abi": [{"type": "fallback"}], "storageLayout": {"storage": [], "types": null}}'),
            ('c2', 'L2', '{}', '{"abi": []}'), ('c3', 'NoMatch', '{}', '{"abi": []}')
        ) t(id, name, settings, artifacts)""",
    )

    export = sampling.SourcifyExport(str(tmp_path))
    [candidate] = export.candidates(random.Random(1))
    # One row per compilation, taken consistently from a single deployment.
    assert (candidate.compilation_id, candidate.address) == ("c1", "0xaa")
    assert (candidate.block_number, candidate.exact_match) == (5, False)
    assert candidate.stratum == "solidity 0.8 via-ir"
    details = export.details([candidate])
    layout = {"storage": [], "types": None}
    assert details == {
        "c1": sampling.Details(
            "One", [{"type": "fallback"}], {"viaIR": True}, layout, "1:2:0:-:0;;"
        )
    }
    no_layout = sampling.Candidate(
        "c2", "", 1, True, "solc", "", False, candidate.created_at, candidate.file
    )
    assert export.details([no_layout])["c2"].storage_layout is None
    assert export.details([]) == {}


def test_rare_compilers_survive_the_limit_on_candidates(tmp_path, monkeypatch):
    """Runs with `uv run --with duckdb pytest`, like the test above."""
    duckdb = pytest.importorskip("duckdb")
    db = duckdb.connect()

    def write(table: str, name: str, query: str) -> None:
        (tmp_path / table).mkdir(exist_ok=True)
        db.execute(f"COPY ({query}) TO '{tmp_path / table / f'{table}_{name}.parquet'}'")

    # Two row ranges: 100 contracts of a common compiler, and one each of two rare ones in the second range.
    for name, first, last in (("0_100", 0, 100), ("100_200", 100, 102)):
        write(
            "contract_deployments",
            name,
            f"SELECT 'd' || i AS id, 1 AS chain_id, from_hex(printf('%040x', i)) AS address, "
            f"i AS block_number FROM range({first}, {last}) t(i)",
        )
        write(
            "verified_contracts",
            name,
            "SELECT 'd' || i AS deployment_id, 'c' || i AS compilation_id, true AS runtime_match, "
            f"true AS runtime_metadata_match FROM range({first}, {last}) t(i)",
        )
    write(
        "compiled_contracts",
        "0_200",
        """SELECT 'c' || i AS id, if(i = 101, 'solar', 'solc') AS compiler,
                  if(i = 100, '0.1.6+commit.x', '0.8.' || (i % 30) || '+commit.x') AS version,
                  '{"viaIR": false}' AS compiler_settings, now()::TIMESTAMP_NS AS created_at
           FROM range(102) t(i)""",
    )
    monkeypatch.setattr(sampling, "MOST_CANDIDATES", 10)

    def drawn(seed: int, **options) -> list[sampling.Candidate]:
        return sampling.SourcifyExport(str(tmp_path), **options).candidates(random.Random(seed))

    found = drawn(1)
    assert Counter(c.stratum for c in found) == {
        "solidity 0.8": 10,
        "solidity 0.1": 1,
        "solar 0.8": 1,
    }
    # The choice among the common ones is random, and repeats for a seed.
    assert drawn(1) == found
    assert {c.address for c in drawn(2)} != {c.address for c in found}
    assert len({c.stratum for c in drawn(1, ranges=1)}) < 3


def test_check_split_cli_exit_code(tmp_path, capsys):
    db = tmp_path / "dev.db"
    add_contract(db, 1)
    argv = ["check-split", "--db", str(db), "--against", str(db)]
    assert cli.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["overlaps"]["catalog 1"]["codehash"] == 1


def test_check_split_counts_code_that_does_not_have_its_codehash(tmp_path, capsys):
    db, other = tmp_path / "dev.db", tmp_path / "holdout.db"
    add_contract(other, 99)
    codes = [bytes([0x60, n]) + b"\x01" * n for n in range(1, 5)]
    for n in range(1, 5):
        add_contract(db, n)
    conn = sqlite3.connect(db)
    for n, code in enumerate(codes, 1):
        conn.execute(
            "UPDATE bytecodes SET codehash = ? WHERE codehash = ?",
            (keccak_hex(code), f"0x{n:064x}"),
        )
    conn.commit()
    argv = ["check-split", "--db", str(db), "--against", str(other)]
    assert cli.main(argv) == 0  # the damaged code of the other catalog is its own problem
    assert json.loads(capsys.readouterr().out)["damaged"] == 0

    replaced = zstandard.ZstdCompressor().compress(codes[0][:-1] + b"\x02")
    for codehash, blob in ((codes[0], replaced), (codes[1], b"no zstd frame")):
        conn.execute(
            "UPDATE bytecodes SET bytecode_zstd = ? WHERE codehash = ?",
            (blob, keccak_hex(codehash)),
        )
    conn.commit()
    conn.close()
    assert cli.main(argv) == 1
    result = json.loads(capsys.readouterr().out)
    assert (result["contracts"], result["damaged"], result["disjoint"]) == (4, 2, True)


def test_catalog_fingerprints_use_stored_bytecode(tmp_path):
    """Contracts that self-destructed since they were sampled still count."""
    db = tmp_path / "dev.db"
    add_contract(db, 1)
    assert catalog_fingerprints(db).skeletons == {opcode_skeleton(bytes.fromhex("600101"))}


def test_fetch_codes_gives_up_after_persistent_rate_limit():
    chain = FakeChain({})
    chain.rate_limited = 10**6
    with pytest.raises(RpcError):
        fetch_codes(chain.rpc(), ["0x" + "01" * 20], lambda _: None)


def test_fingerprint_overlap_counts():
    left, right = Fingerprints(), Fingerprints()
    left.add(bytes.fromhex("600101"), "A", fn_abi("a"))
    right.add(bytes.fromhex("600201"), "B", fn_abi("b"))
    assert left.overlap(right) == {"codehash": 0, "skeleton": 1, "interface": 0}


@pytest.mark.parametrize("raw", ["solidity 0.8", "=3", "vyper 0.3=x", "vyper 0.3=-1"])
def test_quota_validation(raw):
    with pytest.raises(cli.argparse.ArgumentTypeError):
        cli.parse_quota(raw)
    assert cli.parse_quota("solidity 0.8 via-ir=35") == ("solidity 0.8 via-ir", 35)


def test_code_is_cut_where_the_evm_cuts_it():
    def walk(code):
        at = 0
        while at < len(code):
            width = code[at] - 0x5F if 0x60 <= code[at] <= 0x7F else 0
            yield code[at], code[at + 1 : at + 1 + width]
            at += 1 + width

    rng = random.Random(87)
    # Line ends and signs with a meaning in patterns are ordinary bytes here.
    odd = b"\x0a\x0d\x00\x5b\x5c\x5d\x5e\x5f\x60\x61\x7b\x7c\x7d\x7e\x7f\x80\xff"
    codes = [
        bytes(rng.choices(pool, k=rng.randrange(80)))
        for pool in (range(256), odd)
        for _ in range(2000)
    ]
    codes += [bytes([opcode]) + b"\x0a" * size for opcode in range(256) for size in range(34)]
    for code in codes:
        expected = list(walk(code))
        assert list(instructions(code)) == expected, code.hex()
        assert split_instructions(code) == [bytes([op]) + rest for op, rest in expected]
        assert push_constants(code) == {
            strip_trailing_zero_bits(int.from_bytes(rest))
            for _, rest in walk(strip_cbor_metadata(code))
            if rest
        }
