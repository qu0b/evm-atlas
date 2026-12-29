"""Offline tests for compiling real contracts again with other settings."""

import json
import random
import shutil
import sqlite3
import sys

import httpx
import pytest
from test_flow_truth import catalog

from evm_atlas import cli, recompiled
from evm_atlas.generated import MAX_CODE_SIZE, Compiler, load_compiler
from evm_atlas.recompiled import _choose_compiler, recompile, recompile_catalog
from evm_atlas.source_truth import evaluate_sources
from evm_atlas.split import is_blind, keccak_hex

ADDRESS = "0x" + "aa" * 20
SOURCE = """
import "lib/Sums.sol";
contract Main {
    address immutable owner = msg.sender;
    uint stored;
    event Changed(uint);
    function set(uint a) external { stored = Sums.twice(a); emit Changed(a); }
    function who() external view returns (address) { return owner; }
}
interface Other { function act() external; }
"""
LIBRARY = "library Sums { function twice(uint a) external pure returns (uint) { return a * 2; } }"


def given(name="Main", version="0.8.20+commit.a1b79de6", **more):
    return {
        "stdJsonInput": {
            "language": "Solidity",
            "sources": {"a.sol": {"content": SOURCE}, "deps/Sums.sol": {"content": LIBRARY}},
            "settings": {"remappings": ["lib/=deps/"], "optimizer": {"enabled": False}},
            **more,
        },
        "compilation": {"compilerVersion": version, "fullyQualifiedName": f"a.sol:{name}"},
    }


def compilers(*versions, name="solc"):
    return [Compiler(f"/{version}", version, name) for version in versions]


def answer(code="5b", **contract):
    contract = {"abi": [], "evm": {"deployedBytecode": {"object": code}}, **contract}
    return {"contracts": {"a.sol": {"Main": contract}}}


def failure(message, severity="error"):
    return {"errors": [{"severity": severity, "message": message}]}


@pytest.fixture
def requests(monkeypatch):
    """Notes what a compiler is asked, and answers with the next entry of `answers`."""

    class Requests(list):
        answers = [answer()]

    made = Requests()

    def run(compiler, request):
        made.append((compiler, request))
        return made.answers[min(len(made), len(made.answers)) - 1]

    monkeypatch.setattr(recompiled, "run_standard_json", run)
    return made


def test_a_newer_release_is_from_the_same_line():
    some = compilers("0.7.6", "0.8.4", "0.8.20", "0.8.28", "0.9.0")
    drawn = {
        _choose_compiler(random.Random(n), (0, 8, 20), some, newer=True).version for n in range(40)
    }
    assert drawn == {(0, 8, 20), (0, 8, 28)}
    assert _choose_compiler(random.Random(1), (0, 8, 20), some, newer=False).version == (0, 8, 20)
    # Without the own release, as for Solar, which stands for its newest one only.
    assert _choose_compiler(random.Random(1), (0, 8, 21), some, newer=False).version == (0, 8, 28)
    assert _choose_compiler(random.Random(1), (0, 8, 29), some, newer=True) is None


def test_only_what_the_sources_need_is_kept_of_the_settings(requests):
    done = recompile(ADDRESS, given(), compilers("0.8.20"), random.Random(1))
    _, request = requests[0]
    assert request["sources"] == given()["stdJsonInput"]["sources"]
    assert request["settings"]["remappings"] == ["lib/=deps/"]
    assert "libraries" not in request["settings"]
    assert request["settings"]["outputSelection"] == {
        "a.sol": {"Main": ["abi", "evm.deployedBytecode", "storageLayout"]}
    }
    assert "outputSelection" not in done.settings and done.settings["optimizer"]
    drawn = set()
    for seed in range(20):
        recompile(ADDRESS, given(), compilers("0.8.20"), random.Random(seed))
        settings = requests[-1][1]["settings"]
        drawn.add((settings["optimizer"]["enabled"], settings.get("viaIR", False)))
    assert len(drawn) == 4


@pytest.mark.parametrize("rare", [False, True])
def test_code_without_metadata_has_the_same_other_settings(requests, rare):
    for seed in range(20):
        for metadata in (True, False):
            rng = random.Random(seed)
            recompile(ADDRESS, given(), compilers("0.8.20"), rng, rare=rare, metadata=metadata)
        with_metadata, without = (request["settings"] for _, request in requests[-2:])
        assert without.pop("metadata") == {"bytecodeHash": "none", "appendCBOR": False}
        with_metadata.pop("metadata", None)
        assert without == with_metadata


def test_old_releases_cannot_leave_the_metadata_out(requests):
    old = given(version="0.8.17+commit.8df45f5f")
    rng = random.Random(1)
    assert recompile(ADDRESS, old, compilers("0.8.17"), rng, metadata=False) == "no_compiler"
    assert requests == []
    for seed in range(9):
        both = compilers("0.8.17", "0.8.18")
        done = recompile(ADDRESS, old, both, random.Random(seed), metadata=False)
        assert done.compiler.version == (0, 8, 18)


def test_old_releases_are_not_asked_for_a_layout(requests):
    old = given(version="0.5.12+commit.7709ece9")
    assert recompile(ADDRESS, old, compilers("0.5.12"), random.Random(1)).name == "Main"
    assert requests[0][1]["settings"]["outputSelection"]["a.sol"]["Main"] == [
        *("abi", "evm.deployedBytecode")
    ]


def test_a_refusal_is_followed_by_the_own_release(requests):
    refused = failure("Source file requires different compiler version")
    requests.answers = [refused, refused, answer()]
    both = compilers("0.8.20", "0.8.28")
    done = [recompile(ADDRESS, given(), both, random.Random(n)) for n in range(1)]
    assert [item.compiler.version for item in done] == [(0, 8, 20)]
    assert len(requests) == 3 and requests[2][0].version == (0, 8, 20)


@pytest.mark.parametrize(
    ("answers", "outcome", "asked"),
    [
        ([None], "solc crashed or timed out", 4),
        ([failure("Stack too deep, try removing locals")], "stack_too_deep", 4),
        ([failure("Source file requires different compiler version")], "other_release", 4),
        ([failure("Undeclared identifier")], "refused", 4),
        ([answer("5b" * (MAX_CODE_SIZE + 1))], "too_large", 4),
        ([answer("")], "no_code", 1),
        ([{"contracts": {}}], "no_target", 1),
        ([failure("Unused variable", "warning") | answer()], None, 1),
        ([answer("5b" * MAX_CODE_SIZE)], None, 1),
    ],
)
def test_outcomes(requests, answers, outcome, asked):
    requests.answers = answers
    result = recompile(ADDRESS, given(), compilers("0.8.20"), random.Random(1))
    assert (result if isinstance(result, str) else None) == outcome
    assert len(requests) == asked


@pytest.mark.parametrize(
    ("payload", "outcome"),
    [
        (None, "no_sources"),
        ({}, "no_sources"),
        (given(sources={}), "no_sources"),
        ({**given(), "compilation": {}}, "no_sources"),
        (given(version="unknown"), "no_sources"),
        (given(language="Yul"), "not_solidity"),
        (given(version="0.7.6"), "no_compiler"),
    ],
)
def test_what_cannot_be_compiled(requests, payload, outcome):
    assert recompile(ADDRESS, payload, compilers("0.8.20"), random.Random(1)) == outcome
    assert not requests


@pytest.mark.parametrize("place", ["__$" + "ab" * 17 + "$__", "__lib/Sums.sol:Sums" + "_" * 21])
def test_libraries_get_an_address(requests, place):
    assert len(place) == 40
    requests.answers = [answer(f"73{place}5b73{place}00")]
    code = recompile(ADDRESS, given(), compilers("0.8.20"), random.Random(1)).code
    assert len(code) == 44 and code[1:21] == code[23:43] and code[1:21].count(0) < 5
    assert (code[0], code[21], code[22], code[43]) == (0x73, 0x5B, 0x73, 0x00)


def origin(tmp_path, split=None):
    codes = [bytes([0x60, n]) for n in range(4)]
    rows = [("0x" + f"{n:02x}" * 20, code, 7) for n, code in enumerate(codes)]
    db = catalog(tmp_path / "origin.db", rows, split)
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE verified_ground_truth (codehash, compiler, compiler_version)")
    versions = [
        ("solc", "0.8.20"),
        ("solc", "v0.8.28+commit"),
        ("solc", "0.4.10"),
        ("vyper", "0.8.20"),
    ]
    for code, (compiler, version) in zip(codes, versions, strict=True):
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, ?, ?)",
            (keccak_hex(code), compiler, version),
        )
    conn.commit()
    conn.close()
    return db


def test_a_blind_holdout_is_refused(tmp_path):
    with pytest.raises(ValueError, match="blind holdout"):
        recompile_catalog(
            origin(tmp_path, "holdout"), tmp_path / "new.db", compilers("0.8.28"), 5, seed=1
        )
    assert not (tmp_path / "new.db").exists()


def test_vyper_alone_is_refused(tmp_path):
    some = compilers("0.4.0", name="vyper")
    with pytest.raises(ValueError, match="no compiler for Solidity"):
        recompile_catalog(origin(tmp_path), tmp_path / "new.db", some, 5, seed=1)


def test_the_catalog_links_code_to_its_truth_and_sources(tmp_path, monkeypatch, requests):
    ingested = []
    monkeypatch.setattr(recompiled, "find_rust_cli", lambda: "engine")
    monkeypatch.setattr(
        recompiled, "ingest_verified_contracts", lambda *a, **k: ingested.append((*a, k))
    )
    requests.answers = [answer("600160025b", storageLayout={"storage": []})]
    asked = []

    def fetch(address):
        asked.append(address)
        if address.startswith("0x01"):
            raise httpx.ConnectError("down")
        return given()

    db, some = tmp_path / "new.db", compilers("0.8.20", "0.8.28")
    report = recompile_catalog(origin(tmp_path), db, some, 9, seed=1, fetch=fetch)
    # Neither Vyper nor a release without a compiler of its line is drawn.
    assert sorted(asked) == ["0x" + "00" * 20, "0x" + "01" * 20]
    assert report == {"chosen": 2, "recompiled": 1, "not_recompiled": {"not_fetched": 1}}
    [(records, truth, path, engine, options)] = ingested
    assert (path, engine, options) == (db, "engine", {"source": "recompiled"})
    [record] = records
    assert record["bytecode"] == "0x600160025b"
    entry = truth[record["address"]]
    details = json.loads(entry["sources_json"])
    assert (entry["contract_name"], entry["compiler"]) == ("Main", "solc")
    assert details["sourcesOf"] == "0x" + "00" * 20
    assert details["storageLayout"] == {"storage": []}
    conn = sqlite3.connect(db)
    assert not is_blind(conn)
    conn.close()


def test_a_stopped_run_keeps_what_it_has_finished(tmp_path, monkeypatch, requests):
    monkeypatch.setattr(recompiled, "find_rust_cli", lambda: "engine")
    monkeypatch.setattr(recompiled, "_BATCH", 1)
    stored = []

    def ingest(records, truth, *_, **__):
        assert [record["address"] for record in records] == list(truth)
        stored.extend(json.loads(entry["sources_json"])["sourcesOf"] for entry in truth.values())

    monkeypatch.setattr(recompiled, "ingest_verified_contracts", ingest)
    db, some = origin(tmp_path), compilers("0.8.28")
    requests.answers = [answer("5b"), answer("5b5b")]
    asked = []

    def fetch(address):
        asked.append(address)
        if len(asked) == stops_at:
            raise KeyboardInterrupt
        return given()

    stops_at = 2
    with pytest.raises(KeyboardInterrupt):
        recompile_catalog(db, tmp_path / "a.db", some, 9, seed=1, fetch=fetch, jobs=1)
    assert len(asked) == 2 and stored == asked[:1]
    # Without a stop, every contract is stored once, whether the last batch is full or not.
    for size in (1, 2, 3):
        monkeypatch.setattr(recompiled, "_BATCH", size)
        stored.clear()
        asked.clear()
        requests.clear()
        stops_at = 0
        report = recompile_catalog(
            db, tmp_path / f"{size}.db", some, 9, seed=1, fetch=fetch, jobs=1
        )
        assert stored == asked and report["recompiled"] == len(asked) == 2


def test_the_seed_decides(tmp_path, monkeypatch, requests):
    monkeypatch.setattr(recompiled, "find_rust_cli", lambda: "engine")
    monkeypatch.setattr(recompiled, "ingest_verified_contracts", lambda *a, **k: None)
    db = origin(tmp_path)

    def settings(seed):
        requests.clear()
        new = tmp_path / f"{len(list(tmp_path.iterdir()))}.db"
        some = compilers("0.8.20", "0.8.28")
        recompile_catalog(db, new, some, 9, seed=seed, fetch=lambda _: given(), jobs=1)
        return [(compiler.version, request["settings"]) for compiler, request in requests]

    assert settings(1) == settings(1)
    assert len({json.dumps(settings(seed)) for seed in range(5)}) > 3


def test_sources_of_recompiled_code_are_those_of_the_origin(tmp_path):
    db = catalog(tmp_path / "new.db", [("0x" + "bb" * 20, b"\x01", None)])
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json")
    analysis = {"dispatch": {"events": [{"topic0": "0x" + "12" * 32}]}}
    conn.execute("UPDATE bytecodes SET analysis_json = ?", (json.dumps(analysis),))
    conn.execute(
        "CREATE TABLE verified_ground_truth "
        "(codehash, contract_name, compiler, compiler_version, abi_json, sources_json)"
    )
    conn.execute(
        "INSERT INTO verified_ground_truth VALUES (?, 'Main', 'solc', '0.8.28', '[]', ?)",
        (keccak_hex(b"\x01"), json.dumps({"sourcesOf": ADDRESS})),
    )
    conn.commit()
    conn.close()
    asked = []

    def fetch(address):
        asked.append(address)
        return {"sources": {"a.sol": {"content": "event Changed(uint);"}}}

    report = evaluate_sources(db, fetch)
    assert asked == [ADDRESS]
    assert (report["no_sources"], report["events"]["absent"]) == (0, 1)


def test_cli(tmp_path, monkeypatch, capsys):
    solc = tmp_path / "solc"
    solc.write_text(f"#!{sys.executable}\nprint('Version: 0.8.28+commit.7893614a')\n")
    solc.chmod(0o755)
    calls = []

    def run(*args, **options):
        calls.append((args, options))
        return {"chosen": 3}

    monkeypatch.setattr(cli, "recompile_catalog", run)
    options = ["--count", "3", "--seed", "4", "--rare-settings", "--jobs", "2", "--no-metadata"]
    code = cli.main(
        ["recompile-catalog", "--db", "n.db", "--origin", "o.db", "--solc", str(solc), *options]
    )
    assert code == 0 and json.loads(capsys.readouterr().out) == {"chosen": 3}
    [((from_db, to_db, [compiler], count), options)] = calls
    assert (from_db.name, to_db.name, compiler.version, count) == ("o.db", "n.db", (0, 8, 28), 3)
    assert options == {"seed": 4, "jobs": 2, "rare": True, "metadata": False, "fetch": None}


@pytest.mark.skipif(shutil.which("solc") is None, reason="needs solc")
def test_with_a_real_compiler():
    compiler = load_compiler(shutil.which("solc"))
    payload = given(version=compiler.full_version)
    done = recompile(ADDRESS, payload, [compiler], random.Random(3))
    assert {item["name"] for item in done.output["abi"]} == {"Changed", "set", "who"}
    assert done.output["storageLayout"]["storage"][0]["label"] == "stored"
    assert bytes.fromhex(keccak_hex(ADDRESS.encode())[2:42]) in done.code
    bare = recompile(ADDRESS, payload, [compiler], random.Random(3), metadata=False)
    assert b"solc" in done.code and b"solc" not in bare.code
    other = given("Other", compiler.full_version)
    assert recompile(ADDRESS, other, [compiler], random.Random(3)) == "no_code"
