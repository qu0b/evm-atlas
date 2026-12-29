"""Functions of libraries are hashed with the names of structs, which their ABI does not show."""

import json
import sqlite3
import sys
import tomllib
from pathlib import Path

import pytest
import zstandard
from test_abi_calls import verified_catalog

from evm_atlas import behavior_truth, cli, compile_rate, dispatch_truth
from evm_atlas.abi_calls import make_calls
from evm_atlas.call_truth import shape
from evm_atlas.eval_loop import (
    abi_signature,
    as_hashed,
    evaluate_contract,
    evaluate_store,
    keccak256_hex,
)
from evm_atlas.skeleton_abi import declared_types
from evm_atlas.slot_trace import is_library
from evm_atlas.split import parse_code

_IDIOM = "corpus/idioms/dispatch/library-selectors-hash-struct-names.toml"
IDIOM = tomllib.loads((Path(__file__).parents[2] / _IDIOM).read_text())["reproduction"]
LIBRARY, CONTRACT = json.loads(IDIOM["abi"]), json.loads(IDIOM["abi_caller"])
CODE = parse_code(IDIOM["runtime"])
# As solc lists them in `evm.methodIdentifiers`.
TOTAL, ASK, TOTAL_OF_MEMBERS = "0x64f776b1", "0x99341bd5", "0xc4529a63"
BAD = keccak256_hex("Bad((uint256,uint8))")[:10]


def selectors(abi):
    items = [item for item in abi if item["type"] == "function"]
    return {keccak256_hex(abi_signature(item))[:10] for item in items}


def push(selector):
    return b"\x63" + bytes.fromhex(selector[2:])


@pytest.mark.parametrize(
    ("abi", "runtime", "functions"),
    [
        (LIBRARY, "runtime", {TOTAL, ASK}),
        (LIBRARY, "runtime_via_ir", {TOTAL, ASK}),
        (CONTRACT, "runtime_caller", {TOTAL_OF_MEMBERS}),
        (CONTRACT, "runtime_caller_via_ir", {TOTAL_OF_MEMBERS}),
    ],
)
def test_the_truth_has_the_selectors_that_solc_reports(abi, runtime, functions):
    code = parse_code(IDIOM[runtime])
    assert selectors(as_hashed(abi, code)) == functions
    analysis = {
        "dispatch": {"functions": [{"selector": s, "mutability": "pure"} for s in functions]},
        "symbolic": {"revert_selectors": [BAD]},
    }
    result, _ = evaluate_contract(abi, analysis, code=code)
    assert result.tp_selectors == result.gt_selectors == len(functions)
    assert (result.missed_selectors, result.extra_selectors) == ([], [])
    # Errors of a library hash the members, like those of a contract.
    assert result.tp_errors == result.gt_errors == (abi is LIBRARY)


def test_a_library_is_known_by_its_start_or_by_one_selector():
    # Without enums and contracts, the ABI of a library is the same as that of a contract.
    [total] = CONTRACT
    start = b"\x73" + bytes(20) + b"\x30\x14"
    named, members = push(TOTAL), push(TOTAL_OF_MEMBERS)
    for code, expected in (
        (start + named, TOTAL),
        (start + named + members, TOTAL),  # it calls a contract with the same function
        (start, TOTAL),  # neither is there: the function stays missed, under its right name
        (named, TOTAL),
        (members, TOTAL_OF_MEMBERS),
        (named + members, TOTAL_OF_MEMBERS),  # a contract that calls the library looks like this
        (b"", TOTAL_OF_MEMBERS),
        (None, TOTAL_OF_MEMBERS),
    ):
        assert selectors(as_hashed([total], code)) == {expected}
    # Once known, it applies to all functions, also to those that the code has both selectors of.
    other = {**total, "name": "other"}
    named_other = push(keccak256_hex("other(Orders.Order)")[:10])
    found = selectors(as_hashed([total, other], named + members + named_other))
    assert found == {TOTAL, "0x" + named_other[1:].hex()}


def test_nothing_else_in_an_abi_changes():
    without_name = [{"type": "tuple", "components": [{"type": "uint256"}]}]
    abi = [
        {"type": "function", "name": "old", "inputs": without_name},
        {"type": "function", "name": "odd", "inputs": [None, 1, {}, {"internalType": "struct A"}]},
        {"type": "function", "name": "none"},
        *({**item, "type": "event"} for item in LIBRARY),
        "x",
        None,
    ]
    assert as_hashed(abi, CODE) is abi
    for malformed in (None, {}, "x", 1):
        assert as_hashed(malformed, CODE) is malformed
    before = json.dumps(LIBRARY)
    changed = as_hashed(LIBRARY, CODE)
    assert json.dumps(LIBRARY) == before
    assert [item for item in changed if item["type"] == "error"] == LIBRARY[:1]


def test_arguments_of_library_functions_can_be_made_up():
    types = declared_types(as_hashed(LIBRARY, CODE))
    [(_, total), _] = types[TOTAL]
    assert [shape(param) for param in total] == [
        ("tuple", 64, [("word", 32, "uint256"), ("word", 32, "uint8")])
    ]
    [(_, ask), _] = types[ASK]
    element = ("tuple", 64, [("word", 32, "uint256"), ("word", 32, "uint8")])
    assert [shape(param) for param in ask] == [("list", None, element), ("word", 32, "uint160")]
    assert all(data[:4].hex() == ASK[2:] for _, data in make_calls(ASK, ask, [], ""))


@pytest.fixture
def catalog(tmp_path):
    db = verified_catalog(tmp_path / "library.db", [(CODE, LIBRARY, "0.8.28")])
    analysis = {
        "dispatch": {"functions": [{"selector": s, "mutability": "pure"} for s in (TOTAL, ASK)]}
    }
    conn = sqlite3.connect(db)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(bytecodes)")}
    if "analysis_json" not in columns:
        conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json")
    conn.execute("ALTER TABLE verified_ground_truth ADD COLUMN contract_name")
    packed = zstandard.ZstdCompressor().compress(CODE)
    conn.execute(
        "UPDATE bytecodes SET analysis_json = ?, bytecode_zstd = ?", (json.dumps(analysis), packed)
    )
    conn.commit()
    conn.close()
    return db


def test_every_score_uses_these_selectors(catalog, tmp_path, monkeypatch):
    report = evaluate_store(catalog)["selectors"]
    assert (report["tp"], report["pred"], report["gt"]) == (2, 2, 2)

    monkeypatch.setattr(dispatch_truth, "answered", lambda *_, **__: set())
    report = dispatch_truth.evaluate_dispatch(catalog, None, block=1)
    assert (report["in_abi"], report["unconfirmed"], report["not_in_code"]) == (2, 0, 0)

    declared = [
        {"type": "function", "name": f"unresolved_{s[2:]}", "inputs": [], "stateMutability": "pure"}
        for s in (TOTAL, ASK)
    ]
    monkeypatch.setattr(compile_rate, "emit", lambda *_: "")
    monkeypatch.setattr(
        compile_rate, "compile_skeleton", lambda *_: compile_rate.Compiled(None, abi=declared)
    )
    report = compile_rate.measure_compile_rate(catalog, tmp_path, sys.executable)
    assert report["interface"]["mutability"]["checked"] == 2

    class Asked(Exception):
        pass

    def calls_from_abi(_, known, block):
        [(_, abi, _)] = known.values()
        raise Asked(selectors(abi))

    monkeypatch.setattr(behavior_truth, "calls_from_abi", calls_from_abi)
    with pytest.raises(Asked) as asked:
        behavior_truth.evaluate_behavior(catalog, tmp_path, None, block=1)
    assert asked.value.args == ({TOTAL, ASK},)


@pytest.mark.parametrize("asks", [False, True])
@pytest.mark.parametrize(("version", "implied"), [("0.3.6", True), ("0.4.11", False)])
def test_every_score_knows_that_old_functions_accept_ether(
    catalog, tmp_path, monkeypatch, version, implied, asks
):
    get = {"type": "function", "name": "get", "inputs": [], "outputs": [], "constant": True}
    [selector] = selectors([get])
    functions = [{"selector": selector, "mutability": "payable"}]
    conn = sqlite3.connect(catalog)
    conn.execute(
        "UPDATE verified_ground_truth SET abi_json = ?, compiler_version = ?",
        (json.dumps([get]), version),
    )
    analysis = {"dispatch": {"functions": functions, "has_fallback_or_receive": True}}
    conn.execute("UPDATE bytecodes SET analysis_json = ?", (json.dumps(analysis),))
    # Code that looks at the value may refuse it, `if (msg.value > 0) throw;`, and the ABI does not say so.
    code = zstandard.compress(bytes.fromhex("3400" if asks else "3300"))
    conn.execute("UPDATE bytecodes SET bytecode_zstd = ?", (code,))
    conn.commit()
    conn.close()
    is_open = asks and implied
    report = evaluate_store(catalog)
    labels = report["mutability"]
    assert (labels["checked"], labels.get("unlabelled")) == (not is_open, is_open or None)
    assert ("does not say if they take ether" in cli.format_eval_summary(report)) == is_open
    exact = implied and not is_open
    assert (labels["exact"], report["fallback"]["pred"]) == (exact, not implied)

    skeleton = [
        {**get, "stateMutability": "payable"},
        {"type": "fallback", "stateMutability": "payable"},
    ]
    monkeypatch.setattr(compile_rate, "emit", lambda *_: "")
    monkeypatch.setattr(
        compile_rate, "compile_skeleton", lambda *_: compile_rate.Compiled(None, abi=skeleton)
    )
    report = compile_rate.measure_compile_rate(catalog, tmp_path, sys.executable)["interface"]
    assert report["mutability"]["checked"] == (not is_open)
    assert (report["mutability"]["exact"], report["fallbacks"]["pred"]) == (exact, not implied)

    asked = []

    def calls_from_abi(_, known, block):
        asked.extend(behavior_truth.payable_functions(abi) for _, abi, _ in known.values())
        raise InterruptedError

    monkeypatch.setattr(behavior_truth, "calls_from_abi", calls_from_abi)
    with pytest.raises(InterruptedError):
        behavior_truth.evaluate_behavior(catalog, tmp_path, None, block=1)
    assert asked == [{selector} if implied else set()]


def test_the_via_ir_library_does_not_start_like_one():
    assert is_library(CODE) and not is_library(parse_code(IDIOM["runtime_via_ir"]))
