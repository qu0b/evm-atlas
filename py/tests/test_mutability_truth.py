"""Offline tests for finding the strictest state mutability that solc accepts."""

from __future__ import annotations

import json
import shutil
import sqlite3
import stat
from pathlib import Path

import httpx
import pytest
from test_flow_truth import catalog

from evm_atlas import cli, mutability_truth, sourcify, split
from evm_atlas.mutability_truth import (
    LABELS,
    NotJudged,
    Solc,
    _Labels,
    evaluate_mutability,
    load_releases,
    strictest_labels,
)
from evm_atlas.split import keccak_hex

A, B = "0x" + "aa" * 20, "0x" + "bb" * 20
needs_solc = pytest.mark.skipif(not shutil.which("solc"), reason="needs solc")

SOURCE = """
// Two bytes for one character: é, and view in a comment
interface Other { function look() external view returns (uint); function act() external; }
library Sums { function twice(uint a) internal view returns (uint) { return a * 2; } }
function free(uint a) view returns (uint) { return a + 1; }
abstract contract Base {
    uint internal stored;
    function hook() internal virtual {}
    function runHook() external { hook(); }
    function kept() external virtual returns (uint) { return 1; }
    function shared() public virtual returns (uint) { return 1; }
    function price() external virtual returns (uint) { return 1; }
}
contract Main is Base {
    uint public constant FIXED = 7;
    uint public immutable burned = 8;
    uint public changing;
    Other other;
    modifier onlyKnown() { require(stored > 0); _; }
    constructor() { stored = 1; }
    function number() external view returns (uint) { return Sums.twice(free(FIXED)); }
    function guarded() external onlyKnown returns (uint) { return 1; }
    function reads() public returns (uint) { return stored; }
    function readsThrough() external returns (uint) { return this.reads() + reads(); }
    function looks() external returns (uint) { return other.look(); }
    function acts() external { other.act(); }
    function writes(uint a) external { stored = a; }
    function writes(uint a, uint b) external pure returns (uint) { return a + b; }
    function byHand() external { assembly { sstore(0, 1) } }
    function paid() external payable {}
    function takes(function () external view returns (uint) f) external /* view */ returns (uint) {
        return f();
    }
    function ignores(function () external view returns (uint)) external view returns (uint) {
        return 1;
    }
    function kept() external override returns (uint) { return stored; }
    function gives() external returns (function () external view returns (uint)) {
        return this.changing;
    }
    function uses() external returns (uint) { return this.gives()(); }
    function before() external returns (uint) { return 1; }
    uint public override price;
    receive() external payable {}
}
contract Stranger {
    function shared() public returns (uint) { return 1; }
}
contract Unrelated is Base {
    function shared() public override returns (uint) { return stored++; }
}
"""
EXPECTED = {
    "FIXED()": ("pure", "check"),
    "burned()": ("view", "immutable"),
    "changing()": ("view", "check"),
    "number()": ("pure", ""),
    "guarded()": ("view", "check"),
    "reads()": ("view", "check"),
    "looks()": ("view", "check"),
    "acts()": ("nonpayable", "check"),
    "writes(uint256)": ("nonpayable", "check"),
    "writes(uint256,uint256)": ("pure", ""),
    "byHand()": ("nonpayable", "check"),
    "takes(function)": ("view", "check"),
    "ignores(function)": ("pure", ""),
    "kept()": ("view", "check"),
    "runHook()": ("pure", ""),
    "gives()": ("view", "check"),
    "uses()": ("view", "check"),  # as long as `gives` still returns a `view` function
    # A complaint about the variable behind it is not one about this function.
    "before()": ("pure", ""),
    "price()": ("view", "check"),
    # Another contract overrides it, so this says nothing about the body.
    "shared()": ("nonpayable", "override"),
}


def selector(signature):
    return keccak_hex(signature.encode())[:10]


def given(source=SOURCE, name="Main", version="0.8.28+commit.7893614a"):
    return {
        "stdJsonInput": {"language": "Solidity", "sources": {"a.sol": {"content": source}}},
        "compilation": {"compilerVersion": version, "fullyQualifiedName": f"a.sol:{name}"},
    }


@needs_solc
def test_the_compiler_finds_the_strictest_labels():
    found = strictest_labels(Solc("solc", given()["stdJsonInput"]), "a.sol:Main")
    names = {selector(signature): signature for signature in [*EXPECTED, "readsThrough()"]}
    assert {names.get(key, key): truth for key, truth in found.items()} == {
        **EXPECTED,
        "readsThrough()": ("view", "check"),
    }


@needs_solc
def test_an_override_does_not_change_functions_of_the_same_name():
    found = strictest_labels(Solc("solc", given()["stdJsonInput"]), "a.sol:Stranger")
    assert found == {selector("shared()"): ("pure", "")}


@needs_solc
def test_no_label_can_be_stricter():
    solc = Solc("solc", given()["stdJsonInput"])
    asts = {"a.sol": solc.run(solc.sources, {"*": {"": ["ast"]}})["sources"]["a.sol"]["ast"]}
    labels = _Labels(solc, asts)
    labels.solve()

    def refused():
        errors = solc.run(labels.text(), {}).get("errors", ())
        return any(error["severity"] == "error" for error in errors)

    assert not refused()
    tried = 0
    for number, level in enumerate(labels.levels):
        if level:
            labels.levels[number] = level - 1
            assert refused(), labels.functions[number]
            labels.levels[number] = level
            tried += 1
    assert tried >= 10


@needs_solc
@pytest.mark.parametrize(
    ("source", "name", "reason"),
    [
        ("contract Main { function f() external pure { missing(); } }", "Main", "sources_refused"),
        ("contract Main {}", "Absent", "no_target"),
    ],
)
def test_contracts_that_cannot_be_judged(source, name, reason):
    with pytest.raises(NotJudged, match=reason):
        strictest_labels(Solc("solc", given(source)["stdJsonInput"]), f"a.sol:{name}")


OLD = """contract Base {
  function f() public;
}
contract Main is Base {
  function g() public { h; } function f() public { 1; }
}
"""


def old_ast():
    def function(name, body):
        start = OLD.index(name, OLD.index("Main"))
        parameters = OLD.index("()", start)
        opening = OLD.index("{", start)
        closing = OLD.index("}", start)
        return {
            "nodeType": "FunctionDefinition",
            "name": name.split()[1],
            "visibility": "public",
            "stateMutability": "nonpayable",
            "src": f"{start}:{closing + 1 - start}:0",
            "parameters": {"parameters": [], "src": f"{parameters}:2:0"},
            "returnParameters": {"parameters": [], "src": f"{opening}:0:0"},
            "body": {"src": f"{opening}:{closing + 1 - opening}:0", "nodeType": "Block"},
        }

    nodes = [function("function g", "h"), function("function f", "1")]
    values = {"FIXED": {"isPure": True}, "COMPUTED": {"isPure": False}, "NAMED": {}}
    for name, value in values.items():
        nodes.append(
            {
                "nodeType": "VariableDeclaration",
                "name": name,
                "visibility": "public",
                "constant": True,
                "value": value,
                "src": "0:0:0",
            }
        )
    contract = {
        "nodeType": "ContractDefinition",
        "id": 1,
        "name": "Main",
        "linearizedBaseContracts": [1],
        "nodes": nodes,
    }
    return {"nodeType": "SourceUnit", "nodes": [contract]}


def test_old_releases_tell_places_only_in_the_message(monkeypatch):
    """0.4.18 has no `sourceLocation` here, only warns, and overrides must keep the label."""

    def run(self, sources, outputs):
        if outputs:
            return {"sources": {"a.sol": {"ast": old_ast()}}}
        line = sources["a.sol"].decode().splitlines()[4]
        messages = []
        g, f = line.split("function f")
        if "pure" in f or "view" in f:
            label = "pure" if "pure" in f else "view"
            text = f'Overriding function changes state mutability from "nonpayable" to "{label}".'
            place = f"a.sol:5:{len(g) + 1}: TypeError: {text}\n  code\na.sol:2:3: here:\n  code\n"
            messages.append({"severity": "error", "message": text, "formattedMessage": place})
        if "pure" in g:
            text = 'Function declared as pure, but this expression reads and requires "view".'
            place = f"a.sol:5:{g.index('h;') + 1}: Warning: {text}\n"
            messages.append({"severity": "warning", "message": text, "formattedMessage": place})
        return {"errors": messages}

    monkeypatch.setattr(Solc, "run", run)
    solc = Solc("solc", given(OLD)["stdJsonInput"])
    found = strictest_labels(solc, "a.sol:Main", pure_constants=False)
    assert found == {
        ("g", 0): ("view", "check"),
        ("f", 0): ("nonpayable", "override"),
        ("FIXED", 0): ("pure", "check"),
        # `10 ** uint(decimals)`, which these releases compute again at each use
        ("COMPUTED", 0): ("view", "check"),
        # NAMED is that of another constant or of a variable, and the compiler does not say which.
    }
    # Later releases refuse such a constant.
    judge = mutability_truth._judge
    versions = {(0, 4, 26): "0.4.26+commit.4563c3fc", (0, 5, 0): "0.5.0+commit.1d4f565a"}
    labels = [judge(given(OLD, version=v), {k: "solc"})["COMPUTED", 0] for k, v in versions.items()]
    assert labels == [("view", "check"), ("pure", "check")]
    assert strictest_labels(solc, "a.sol:Main")["COMPUTED", 0] == ("pure", "check")


def test_an_overridden_function_without_a_place_is_found_by_name():
    ast = old_ast()
    functions = ast["nodes"][0]["nodes"]
    functions[0]["name"] = functions[1]["name"]
    labels = _Labels(Solc("solc", given(OLD)["stdJsonInput"]), {"a.sol": ast})
    message = 'Overriding function changes state mutability from "pure" to "view".'
    place = {"file": "a.sol", "start": labels.starts["a.sol"][1]}
    assert labels._loosen({"message": message, "sourceLocation": place}, {})
    assert labels.levels == [1, 1]
    assert not labels._loosen({"message": message, "sourceLocation": place}, {})


def test_overloads_without_selectors_are_unknown(monkeypatch):
    ast = old_ast()
    functions = ast["nodes"][0]["nodes"]
    functions[0]["name"] = functions[1]["name"]
    answer = {"sources": {"a.sol": {"ast": ast}}}
    monkeypatch.setattr(Solc, "run", lambda *args: answer if args[2] else {})
    found = strictest_labels(Solc("solc", given(OLD)["stdJsonInput"]), "a.sol:Main")
    assert ("f", 0) not in found and ("FIXED", 0) in found


def test_a_complaint_about_something_else_is_not_ignored(monkeypatch):
    def run(self, sources, outputs):
        if outputs:
            return {"sources": {"a.sol": {"ast": old_ast()}}}
        return {"errors": [{"severity": "error", "message": "Stack too deep."}]}

    monkeypatch.setattr(Solc, "run", run)
    with pytest.raises(NotJudged, match="labels_refused"):
        strictest_labels(Solc("solc", given(OLD)["stdJsonInput"]), "a.sol:Main")


def verified(tmp_path, reported, split=None):
    """The same contract twice, and one from Vyper."""
    rows = [(A, b"\x01", 7), (B, b"\x02", 7), ("0x" + "cc" * 20, b"\x03", 7)]
    db = catalog(tmp_path / "catalog.db", rows, split)
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json")
    conn.execute(
        "CREATE TABLE verified_ground_truth "
        "(codehash, contract_name, compiler, compiler_version, abi_json, sources_json)"
    )
    abi = [
        {"type": "function", "name": name, "inputs": [], "stateMutability": label}
        for name, label in (("pays", "payable"), ("f", "view"), ("g", "view"), ("h", "view"))
    ]
    functions = [
        {"selector": selector(f"{name}()"), "mutability": label} for name, label in reported.items()
    ]
    analysis = json.dumps({"dispatch": {"functions": functions}})
    conn.execute("UPDATE bytecodes SET analysis_json = ?", (analysis,))
    for code, compiler in ((b"\x01", "solc"), (b"\x02", "solc"), (b"\x03", "vyper")):
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, 'Main', ?, '0.8.28', ?, NULL)",
            (keccak_hex(code), compiler, json.dumps([*abi, "malformed"])),
        )
    conn.commit()
    conn.close()
    return db


@pytest.fixture
def truth(monkeypatch):
    answers = {
        selector("f()"): ("pure", ""),
        selector("g()"): ("view", "check"),
        ("h", 0): ("view", "immutable"),
        selector("pays()"): ("pure", ""),
    }
    monkeypatch.setattr(mutability_truth, "strictest_labels", lambda *_, **__: answers)


REPORTED = {"pays": "nonpayable", "f": "pure", "g": "nonpayable", "h": "pure"}


def test_labels_are_compared_to_the_strictest(tmp_path, truth):
    db = verified(tmp_path, REPORTED)
    report = evaluate_mutability(db, {(0, 8, 28): "solc"}, lambda _: given())
    assert (report["contracts"], report["judged"], report["functions"]) == (2, 2, 6)
    assert report["reported"] == {
        "strictest": 2,
        "too_loose": 2,
        "unproven": 2,
        "accuracy": 0.3333,
    }
    assert report["declared"] == {"strictest": 4, "too_loose": 2, "unproven": 0, "accuracy": 0.6667}
    assert report["unproven_because"] == {"immutable": 2, "override": 0, "check": 0}
    assert report["confusion"]["view"] == {"nonpayable": 2, "pure": 2}
    assert {d["function"] for d in report["differences"]} == {"g()", "h()"}
    assert evaluate_mutability(db, {(0, 8, 28): "solc"}, lambda _: given(), contracts=1)[
        "functions"
    ] == (3)


def test_a_blind_holdout_yields_totals_only(tmp_path, truth):
    db = verified(tmp_path, REPORTED, "holdout")
    report = evaluate_mutability(db, {(0, 8, 28): "solc"}, lambda _: given())
    assert report["blind"] and "differences" not in report
    assert list(report["by_stratum"]) == ["other"]
    text = json.dumps(report)
    assert "0x" not in text and "Main" not in text


def test_strata_of_a_holdout_are_named_from_a_number_of_contracts_on(tmp_path, truth, monkeypatch):
    monkeypatch.setattr(split, "MIN_BLIND_STRATUM", 2)
    db = verified(tmp_path, REPORTED, "holdout")
    report = evaluate_mutability(db, {(0, 8, 28): "solc"}, lambda _: given())
    assert list(report["by_stratum"]) == ["solidity 0.8"]


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (None, "no_sources"),
        ({"stdJsonInput": {"sources": {"a.sol": {"urls": []}}}, "compilation": {}}, "no_sources"),
        (given(version="0.4.16+commit.d7661dd9"), "release_does_not_check"),
        (given(version="0.8.27+commit.40a35a09"), "no_compiler"),
        (httpx.ConnectError("down"), "not_fetched"),
    ],
)
def test_what_is_not_judged_is_counted(tmp_path, truth, answer, reason):
    def fetch(_):
        if isinstance(answer, Exception):
            raise answer
        return answer

    report = evaluate_mutability(verified(tmp_path, REPORTED), {(0, 8, 28): "solc"}, fetch)
    assert report["not_judged"] == {reason: 2}
    assert report["functions"] == 0 and report["reported"]["accuracy"] is None


def fake_solc(tmp_path, output):
    path = tmp_path / "fake-solc"
    path.write_text(f"#!/bin/sh\necho '{output}'\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_a_broken_compiler_is_not_a_wrong_label(tmp_path):
    with pytest.raises(NotJudged, match="compiler_failed"):
        strictest_labels(Solc(fake_solc(tmp_path, "oops"), given()["stdJsonInput"]), "a.sol:Main")


def test_releases_are_told_by_the_binaries(tmp_path):
    path = fake_solc(tmp_path, "solc\nVersion: 0.4.26+commit.4563c3fc.Linux.g++")
    assert load_releases([path]) == {(0, 4, 26): path}
    with pytest.raises(ValueError, match="does not report"):
        load_releases([fake_solc(tmp_path, "vyper 0.4.0")])


def test_cli(tmp_path, truth, monkeypatch, capsys):
    db = verified(tmp_path, REPORTED)
    path = fake_solc(tmp_path, "Version: 0.8.28+commit.7893614a")
    monkeypatch.setattr(sourcify, "fetch_sourcify_contract", lambda *_, **__: given())
    assert cli.main(["mutability-eval", "--db", str(db), "--solc", path, "--contracts", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["functions"] == 3
    assert set(LABELS) == {"pure", "view", "nonpayable"} and Path(path).exists()
