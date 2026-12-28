"""Offline tests for scoring inferred parameter and result types against verified ABIs."""

from __future__ import annotations

import json
import sqlite3

import pytest
import zstandard
from test_split import write_exe

from evm_atlas import cli
from evm_atlas.eval_loop import keccak256_hex
from evm_atlas.split import keccak_hex, mark_split
from evm_atlas.type_truth import declared_functions, evaluate_types

# Every contract has one right list, one wrong word, and one list that is too short.
SCORER = """
import json, sys
assert sys.argv[1:] == ["types", "--jobs", "2"]
for line in sys.stdin:
    c = json.loads(line)
    selector, = c["functions"]
    types = c["functions"][selector]
    assert types["inputs"] == [{"type": "uint8", "components": []}] and types["outputs"] == []
    found = dict(selector=selector, words="parameters", declared="uint256", inferred="uint8")
    counts = dict(declared=4, right=1, wrong=2, words_right=1, words_unknown=1, words_wrong=1)
    nothing = dict.fromkeys(counts, 0)
    differences = [{**found, "problem": "wrong_type"}] * (1 + (c["bytecode"][:4] == "0x00"))
    differences.append({**found, "declared": c["codehash"], "problem": "missing_at_the_end"})
    print(json.dumps(dict(codehash=c["codehash"], parameters=counts, results=nothing,
                          differences=differences)))
"""
TAKES_ENUM = {
    "type": "function",
    "name": "set",
    "inputs": [{"type": "uint8", "internalType": "enum Kind"}],
    "outputs": [],
}


def catalog(path, versions, split=None):
    """Create a catalog with one contract for each `(compiler, version, via_ir)`."""
    if split:
        mark_split(path, split)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE bytecodes (codehash, bytecode_zstd)")
    conn.execute(
        "CREATE TABLE verified_ground_truth"
        " (codehash, compiler, compiler_version, abi_json, sources_json)"
    )
    for n, (compiler, version, via_ir) in enumerate(versions):
        code = bytes([n, 1, 2])
        sources = json.dumps({"compilerSettings": {"viaIR": via_ir}})
        row = (keccak_hex(code), compiler, version, json.dumps([TAKES_ENUM]), sources)
        blob = zstandard.ZstdCompressor().compress(code)
        conn.execute("INSERT INTO bytecodes VALUES (?, ?)", (keccak_hex(code), blob))
        conn.execute("INSERT INTO verified_ground_truth VALUES (?, ?, ?, ?, ?)", row)
    conn.commit()
    conn.close()
    return path


@pytest.fixture
def scorer(tmp_path, monkeypatch):
    path = write_exe(tmp_path / "evm-eval", SCORER)
    monkeypatch.setenv("EVM_EVAL_BIN", str(path))
    return path


def test_report(tmp_path, scorer):
    versions = [
        ("vyper", "0.3.10+commit.91361694", False),
        ("vyper", "0.3.7", False),
        ("solc", "v0.8.28+commit.7893614a", True),
        ("solc", None, False),
    ]
    report = evaluate_types(catalog(tmp_path / "dev.db", versions), scorer, 2)
    assert report["contracts"] == 4
    assert report["parameters"] == {
        "declared": 16,
        "right": 4,
        "wrong": 8,
        "words_right": 4,
        "words_unknown": 4,
        "words_wrong": 4,
        "precision": 0.3333,
        "recall": 0.25,
        "f1": 0.2857,
    }
    assert report["results"]["declared"] == 0 == report["results"]["precision"]
    strata = {name: found["contracts"] for name, found in report["by_stratum"].items()}
    assert strata == {"solidity 0.8 via-ir": 1, "unknown": 1, "vyper 0.3": 2} or strata == {
        "solidity 0.8 via-ir": 1,
        "solidity": 1,
        "vyper 0.3": 2,
    }

    # Equal differences of one compiler are one pattern, whatever they are called in each contract.
    first, second = report["patterns"][:2]
    assert (first["count"], first["contracts"]) == (3, 2)
    assert (first["words"], first["problem"]) == ("parameters", "wrong_type")
    assert (first["declared"], first["inferred"]) == ("uint256", "uint8")
    assert first["compiler"] == "vyper 0.3" and first["versions"] == ["0.3.10", "0.3.7"]
    assert first["example"]["selector"] == keccak256_hex("set(uint8)")[:10]
    assert (second["problem"], second["count"]) == ("missing_at_the_end", 2)
    assert "declared" not in second


def test_holdout_yields_aggregates_only(tmp_path, scorer, capsys):
    versions = [("solc", "0.8.28", False)] * 6 + [("vyper", "0.3.10", False)]
    db = catalog(tmp_path / "holdout.db", versions, "holdout")
    assert cli.main(["type-eval", "--db", str(db), "--jobs", "2"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["blind"] is True and report["parameters"]["wrong"] == 14
    assert list(report["by_stratum"]) == ["other"]  # one contract alone cannot stay anonymous
    assert "0x" not in out and "patterns" not in report


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_scorer_errors_name_a_contract_only_on_dev(tmp_path, split):
    broken = write_exe(tmp_path / "evm-eval", "import sys\nsys.exit('0xabc: malformed')")
    db = catalog(tmp_path / "c.db", [("solc", "0.8.28", False)], split)
    with pytest.raises(RuntimeError, match="evm-eval types failed") as error:
        evaluate_types(db, broken)
    assert ("0xabc" in str(error.value)) == (split == "dev")


def test_missing_catalog_is_not_created(tmp_path, scorer):
    with pytest.raises(FileNotFoundError):
        evaluate_types(tmp_path / "typo.db", scorer)
    assert not (tmp_path / "typo.db").exists()


def test_types_of_libraries_are_those_that_are_encoded():
    members = [{"name": "a", "type": "Kind", "internalType": "enum Kind"}, {"type": "uint256[]"}]
    order = {"type": "tuple", "internalType": "struct Orders.Order", "components": members}
    inputs = [
        order,
        {"type": "Orders.Kind[2]", "internalType": "enum Orders.Kind[2]"},
        {"type": "IERC20", "internalType": "contract IERC20"},
        {"type": "mapping(uint256 => bool) storage", "internalType": "mapping(uint256 => bool)"},
    ]
    abi = [
        {"type": "function", "name": "total", "inputs": inputs, "outputs": [{"type": "uint"}]},
        {"type": "function", "name": "none"},
        {"type": "event", "name": "total", "inputs": inputs},
    ]
    signature = "total(Orders.Order,Orders.Kind[2],IERC20,mapping(uint256 => bool) storage)"
    selector = keccak256_hex(signature)[:10]
    code = bytes.fromhex("63" + selector[2:])  # the selector with the name of the struct
    found = declared_functions(abi, code)
    assert set(found) == {selector, keccak256_hex("none()")[:10]}
    assert [p["type"] for p in found[selector]["inputs"]] == [
        "tuple",
        "uint8[2]",
        "address",
        "uint256",
    ]
    assert [p["type"] for p in found[selector]["inputs"][0]["components"]] == ["uint8", "uint256[]"]
    assert found[keccak256_hex("none()")[:10]] == {"inputs": [], "outputs": []}


def test_malformed_abis_declare_nothing():
    for abi in (None, {}, "", [None, 1, {"type": "function"}, {"type": "event", "name": "x"}]):
        assert all(
            types == {"inputs": [], "outputs": []}
            for types in declared_functions(abi, b"").values()
        )
