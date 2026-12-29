"""Offline tests for checking declared types against the data of calls."""

from __future__ import annotations

import json
import sqlite3

import pytest
from test_flow_truth import SOLC, A, B, catalog, frame
from test_split import EMIT_IN_PAIRS, write_exe

from evm_atlas import call_truth, cli, compile_rate
from evm_atlas.call_truth import (
    calls_in,
    compare,
    evaluate_calls,
    score_calls,
    shape,
    trace_calls,
)
from evm_atlas.compile_rate import Compiled
from evm_atlas.skeleton_abi import declared_types
from evm_atlas.split import keccak_hex

SEL = "0x11223344"
ADDRESS = 0xA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48


def words(*values: int | bytes) -> bytes:
    """Numbers as words, bytes as they are."""
    return b"".join(
        v if isinstance(v, bytes) else (v % (1 << 256)).to_bytes(32, "big") for v in values
    )


def check(types: list, data: bytes) -> str:
    """Types are names, lists of the members of a tuple, or ABI parameters."""

    def param(t):
        if isinstance(t, dict):
            return t
        if isinstance(t, list):
            return {"type": "tuple", "components": [param(m) for m in t]}
        return {"type": t}

    return compare([shape(param(t)) for t in types], data)


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [
        ("address", ADDRESS, ADDRESS << 8),
        ("bool", 1, 2),
        ("uint8", 255, 256),
        ("uint256", -1, None),
        ("int256", -1, None),
        ("int8", -128, -129),
        ("int8", 127, 128),
        ("int24", -1, 1 << 24),
        ("bytes4", 0x11223344 << 224, 0x11223344),
        ("bytes32", -1, None),
        ("function", 1 << 64, 1 << 63),
    ],
)
def test_a_word_has_to_be_in_the_range_of_its_type(name, good, bad):
    assert check([name], words(good)) == "fit"
    if bad is not None:
        assert check([name], words(bad)) == "unfit"


def test_every_byte_has_to_belong_to_a_value():
    data = words(ADDRESS, 7)
    assert check(["address", "uint256"], data) == "fit"
    assert check(["address"], data) == "unread"
    assert check(["address", "uint256", "uint256"], data) == "unfit"
    # A caller can append a tag, which looks like a missing parameter.
    assert check(["address", "uint256"], data + b"\x12\x34") == "unread"
    assert check([], b"") == "fit"


def test_dynamic_values_are_followed():
    text = words(0x40, 9, 3, b"abc".ljust(32, b"\0"))
    assert check(["bytes", "uint256"], text) == "fit"
    assert check(["string", "uint256"], text[:-29]) == "fit"  # without padding
    assert check(["uint256", "uint256"], text) == "unread"
    assert check(["uint256[]", "uint256"], text) == "unfit"  # three words do not follow
    assert check(["uint256", "bytes"], text) == "unfit"

    numbers = words(0x20, 2, 5, 6)
    assert check(["uint256[]"], numbers) == "fit"
    assert check(["bool[]"], numbers) == "unfit"
    assert check(["bytes"], numbers) == "unread"

    # `(address,bytes)[]`: offsets count from the first element.
    calls = {"type": "tuple[]", "components": [{"type": "address"}, {"type": "bytes"}]}
    item = words(ADDRESS, 0x40, 1, b"\xff".ljust(32, b"\0"))
    assert check([calls], words(0x20, 2, 0x40, 0x40 + len(item), item, item)) == "fit"
    assert check([calls], words(0x20, 2, 0x40, 0x41 + len(item), item, item)) == "unfit"


def test_static_arrays_and_structs_lie_in_place():
    assert check(["uint8[2][2]", "bool"], words(1, 2, 3, 4, 1)) == "fit"
    assert check(["uint8[2][2]", "bool"], words(1, 2, 3, 400, 1)) == "unfit"
    assert check([["uint8", "address"], "bool"], words(1, ADDRESS, 1)) == "fit"
    # With a dynamic element, the array itself is behind an offset.
    assert check(["bytes[2]"], words(0x20, 0x40, 0x60, 0, 0)) == "fit"
    assert check(["bytes[2]"], words(0x40, 0x60, 0, 0)) == "unread"


def test_hostile_data_ends():
    def levels(n: int) -> bytes:
        """A list of two lists, which are the same one, and so on: 2**n values in 3 * n words."""
        return words(0x20, *(2, 0x40, 0x40) * n, 0)

    assert check(["uint256[]" + "[]" * 3], levels(3)) == "fit"
    assert check(["uint256[]" + "[]" * 40], levels(40)) == "unfit"
    assert check(["uint256[]"], words(0x20, 1 << 255)) == "unfit"
    assert check(["uint256[]"], words((1 << 256) - 32)) == "unfit"
    assert check(["bytes"], words(0x20, 1 << 200)) == "unfit"
    assert check(["uint256[1000000000]"], words(1)) == "unfit"


def test_an_unknown_type_is_an_error():
    with pytest.raises(ValueError, match="unknown type: Color"):
        check(["Color"], words(1))


def test_only_calls_that_succeeded_are_kept():
    data, result = SEL + words(1).hex(), "0x" + words(2).hex()
    inner = frame(to=B, data=data, kind="DELEGATECALL", output=result)
    root = frame(
        data=SEL,
        calls=[
            inner,
            frame(to=B, data=data, error="execution reverted", output=result),
            frame(to=B, data="0x1122"),
            frame(to=B, data=data, kind="CREATE"),
            frame(to="0x" + "cc" * 20, data=data),
            frame(to=B, data=SEL + "00" * (1 << 15) + "00"),
        ],
    )
    assert list(calls_in([None, root], {A: "a", B: "b"})) == [
        ("a", SEL, b"", b""),
        ("b", SEL, words(1), words(2)),
    ]


class Node:
    def __init__(self, blocks):
        self.blocks = blocks

    def call(self, method, params):
        assert (method, params[1]["tracer"]) == ("debug_traceBlockByNumber", "callTracer")
        return [{"result": root} for root in self.blocks[int(params[0], 16)]] + [{"error": "x"}]


def test_distinct_calls_are_stored_up_to_a_limit(tmp_path):
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01", 5), (B, b"\x02", 6)])
    many = [frame(to=B, data=SEL + words(n).hex(), output="0x") for n in range(40)]
    node = Node({5: [frame(data=SEL, output="0x")] * 3, 6: many})
    want = {"blocks": 2, "functions": 2, "calls": 1 + call_truth._MAX_CALLS}
    for _ in range(2):  # a second run replaces the first
        assert trace_calls(db, node) == want
        rows = sqlite3.connect(db).execute("SELECT * FROM observed_calls").fetchall()
        assert len(rows) == want["calls"]
        assert (keccak_hex(b"\x01"), SEL, b"", b"") in rows
    with pytest.raises(FileNotFoundError):
        trace_calls(tmp_path / "none.db", node)


def function(name, inputs=(), outputs=()):
    return {
        "type": "function",
        "name": name,
        "inputs": [{"type": t} for t in inputs],
        "outputs": [{"type": t} for t in outputs],
        "stateMutability": "view",
    }


def test_types_are_found_by_selector_with_and_without_a_name():
    abi = [function("unresolved_11223344", ["bool"]), function("transfer", ["address", "uint256"])]
    types = declared_types(abi)
    assert {selector: at[0][0] for selector, at in types.items()} == {
        SEL: "bool",
        "0xa9059cbb": "address,uint256",
    }
    assert declared_types(None) == {}


def test_a_function_is_judged_by_its_worst_call():
    abi = [function("unresolved_11223344", ["bool"], ["uint256"]), function("unresolved_00000001")]
    fine, more, broken = words(1), words(1, 9), words(2)
    calls = {SEL: [(fine, fine), (more, fine), (broken, fine)], "0x00000001": [(fine, b"")]}
    counts, wrong = score_calls(abi, calls)
    # The second function declares nothing. That is a gap, and no wrong type.
    assert counts == {
        "parameters_seen": 2,
        "parameters_unfit": 1,
        "returns_seen": 1,
        "returns_fit": 1,
    }
    assert wrong == [
        {
            "selector": SEL,
            "kind": "parameters",
            "types": "bool",
            "outcome": "unfit",
            "calls": "1 of 3",
            "data": "0x" + broken.hex(),
        }
    ]
    assert score_calls(abi, {SEL: [(fine, b""), (more, b"")]})[1][0]["outcome"] == "unread"
    # Calls that the skeleton has no function for were forwarded, or handled by a fallback.
    assert score_calls(abi, {"0x99999999": [(fine, fine)]}) == ({}, [])


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_a_holdout_gives_totals_only(tmp_path, monkeypatch, capsys, split):
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01" + SOLC, 5), (B, b"\x02", 5)], split=split)
    bad = frame(data=SEL + words(2).hex(), output="0x" + words(1).hex())
    trace_calls(db, Node({5: [bad, frame(to=B, data=SEL)]}))
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "print('source')")))
    skeleton = Compiled(None, [function("unresolved_11223344", ["bool"], ["bool"])])
    solcs = []
    monkeypatch.setattr(
        call_truth, "compile_skeleton", lambda solc, *_, **__: solcs.append(solc) or skeleton
    )
    assert cli.main(["call-eval", "--db", str(db), "--solc", "mysolc", "--no-sigs"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert solcs == ["mysolc"] * 2
    assert (report["contracts"], report["failed"]) == (2, 0)
    assert report["parameters"] == {
        "seen": 1,
        "declared": 2,
        "fit": 0,
        "unread": 0,
        "unfit": 2,  # the second call has no data for the parameter
        "fit_rate": 0.0,
        "coverage": 0.0,
    }
    assert report["returns"]["fit"] == 1
    if split == "dev":
        assert {f["codehash"] for f in report["failures"]} >= {keccak_hex(b"\x02")}
    else:
        assert report["blind"] is True
        assert "failures" not in report
        assert keccak_hex(b"\x02") not in out and SEL not in out


def test_a_missing_catalog_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        evaluate_calls(tmp_path / "none.db", tmp_path / "evm-atlas")


def test_contracts_without_a_skeleton_are_counted(tmp_path, monkeypatch):
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01" + SOLC, 5), (B, b"\x02", 5)])
    good = frame(data=SEL + words(1).hex(), output="0x" + words(1).hex())
    trace_calls(db, Node({5: [good, frame(to=B, data=SEL + words(1).hex())]}))
    monkeypatch.setattr(compile_rate, "_EMIT_TIMEOUT_SECONDS", 1.0)
    slow = keccak_hex(b"\x02")
    hangs = f"import sys, time\nif sys.argv[3] == '{slow}': time.sleep(60)"
    engine = write_exe(tmp_path / "evm-atlas", hangs)
    skeleton = Compiled(None, [function("unresolved_11223344", ["uint256"], ["uint256"])])
    monkeypatch.setattr(call_truth, "compile_skeleton", lambda *_, **__: skeleton)
    report = evaluate_calls(db, engine, no_sigs=True)
    assert (report["contracts"], report["failed"]) == (2, 1)
    # As with calls that a proxy forwards, only functions that a skeleton declares are compared.
    assert (report["parameters"]["seen"], report["parameters"]["fit"]) == (1, 1)


def test_skeletons_with_names_are_emitted_at_the_same_time(tmp_path, monkeypatch):
    db = tmp_path / "active.db"
    catalog(db, [(A, b"\x01" + SOLC, 5), (B, b"\x02", 5)])
    call = frame(data=SEL + words(1).hex(), output="0x" + words(1).hex())
    trace_calls(db, Node({5: [call, frame(to=B, data=SEL + words(1).hex())]}))
    engine = write_exe(tmp_path / "evm-atlas", EMIT_IN_PAIRS)
    skeleton = Compiled(None, [function("unresolved_11223344", ["uint256"], ["uint256"])])
    monkeypatch.setattr(call_truth, "compile_skeleton", lambda *_, **__: skeleton)
    report = evaluate_calls(db, engine, jobs=2)
    assert (report["contracts"], report["failed"]) == (2, 0)
