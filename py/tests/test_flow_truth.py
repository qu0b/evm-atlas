"""Offline tests for recording the jumps of traced calls and scoring control flow against them."""

from __future__ import annotations

import json
import sqlite3

import pytest
import zstandard
from test_split import write_exe

from evm_atlas import cli
from evm_atlas.flow_truth import (
    JUMP_TRACER,
    distinct_calls,
    evaluate_flow,
    find_scorer,
    trace_flow,
)
from evm_atlas.split import keccak_hex, mark_split

A, B = "0x" + "aa" * 20, "0x" + "bb" * 20
SEL = "0x11223344"
SOLC = b"\x64solc\x43\x00\x08\x1c\x00\x33"

# Reports one miss per contract, and one covered function per call.
SCORER = """
import json, sys
assert sys.argv[1:] == ["flow", "--jobs", "2"]
for line in sys.stdin:
    c = json.loads(line)
    n = len(c["calls"])
    counts = dict(functions=n + 1, entered=n + 1, not_judged=1, covered=n - 1, claimed_complete=1,
                  claimed_complete_wrongly=0, blocks=10, blocks_reached=9, computed_jumps=4,
                  computed_jumps_resolved=3, out_of_states=0)
    miss = dict(selector=c["calls"][0]["selector"], kind="unknown_target", from_block=1,
                to_block=2, claimed_complete=False)
    print(json.dumps(dict(codehash=c["codehash"], counts=counts, misses=[miss],
                          unresolved_jumps=[[1, 2]], not_entered=[])))
"""


def frame(to=A, data=SEL + "00" * 32, kind="CALL", calls=(), **extra):
    return {"type": kind, "to": to, "input": data, "calls": list(calls), **extra}


class FakeNode:
    """Each block holds one transaction, given as `(callTracer frame, jumps per frame)`."""

    def __init__(self, blocks):
        self.blocks = blocks

    def call(self, method, params):
        assert method == "debug_traceBlockByNumber"
        root, jumps = self.blocks[int(params[0], 16)]
        result = jumps if params[1]["tracer"] == JUMP_TRACER else root
        return [{"result": result}, {"error": "tracer timeout"}]


def catalog(path, rows, split=None):
    """Create a catalog from `(address, code, block)` rows."""
    if split:
        mark_split(path, split)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE addresses (address, codehash, block_number, source)")
    conn.execute("CREATE TABLE bytecodes (codehash, bytecode_zstd)")
    for address, code, block in rows:
        blob = zstandard.ZstdCompressor().compress(code)
        conn.execute(
            "INSERT INTO addresses VALUES (?, ?, ?, 'trace')", (address, keccak_hex(code), block)
        )
        conn.execute("INSERT INTO bytecodes VALUES (?, ?)", (keccak_hex(code), blob))
    conn.commit()
    conn.close()
    return path


def stored(path):
    conn = sqlite3.connect(path)
    try:
        return set(conn.execute("SELECT * FROM observed_jumps"))
    finally:
        conn.close()


def test_jumps_are_attributed_to_the_code_that_took_them(tmp_path):
    inner = [
        frame(B, "0x", "DELEGATECALL"),
        frame(B, SEL, error="execution reverted"),
        frame(B, "0xAABBCCDD", error="out of gas"),
        frame(B, "0x60006000", "CREATE"),
        frame("0x" + "cc" * 20),
    ]
    node = FakeNode(
        {
            7: (frame(A.upper().replace("X", "x"), calls=inner), ["1:2", "3:4", "5:6", *"789"]),
            8: (frame(B), ["9:10"]),
        }
    )
    db = catalog(tmp_path / "dev.db", [(A, b"\x01", 7), (B, b"\x02", 7)])
    a, b = keccak_hex(b"\x01"), keccak_hex(b"\x02")
    assert trace_flow(db, node) == {"blocks": 1, "contracts": 2, "calls": 3}
    # Code can stop anywhere in a block when it runs out of gas, and init code is not the contract's.
    assert stored(db) == {(a, SEL, "1:2"), (b, "", "3:4"), (b, SEL, "5:6")}

    trace_flow(db, node)
    assert len(stored(db)) == 3  # replaced, not appended


def test_an_address_counts_only_in_the_block_it_was_sampled_from(tmp_path):
    node = FakeNode({7: (frame(B), ["1:2"]), 8: (frame(B), ["3:4"])})
    db = catalog(tmp_path / "dev.db", [(A, b"\x01", 7), (B, b"\x02", 8)])
    trace_flow(db, node)
    assert stored(db) == {(keccak_hex(b"\x02"), SEL, "3:4")}


def test_calls_that_add_no_jump_are_dropped():
    long, part, other = "1:2 3:4 5:6", "5:6 1:2", "1:2 3:9"
    calls = [("c", SEL, jumps) for jumps in (part, long, other, long)]
    assert distinct_calls(calls) == [("c", SEL, long), ("c", SEL, other)]
    # Another function or contract needs its own evidence.
    assert len(distinct_calls([*calls, ("c", "", part), ("d", SEL, part)])) == 4


@pytest.fixture
def scorer(tmp_path, monkeypatch):
    path = write_exe(tmp_path / "evm-eval", SCORER)
    monkeypatch.setenv("EVM_EVAL_BIN", str(path))
    return path


def traced(path, count, split=None):
    db = catalog(path, [(A, bytes([n]) + SOLC, 1) for n in range(count)], split)
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE observed_jumps (codehash, selector, jumps)")
    for n in range(count):
        codehash = keccak_hex(bytes([n]) + SOLC)
        conn.executemany(
            "INSERT INTO observed_jumps VALUES (?, ?, '1:2')", [(codehash, SEL), (codehash, "")]
        )
    conn.commit()
    conn.close()
    return db


def test_report(tmp_path, scorer):
    report = evaluate_flow(traced(tmp_path / "dev.db", 3), scorer, 2)
    # One function of each contract is not judged, and no rate counts it.
    assert (report["contracts"], report["functions"], report["covered"]) == (3, 9, 3)
    assert report["not_judged"] == 3
    assert report["function_coverage"] == 0.5
    assert report["block_recall"] == 0.9
    assert report["computed_jump_recall"] == 0.75
    assert report["misses"] == {"unknown_target": 3}
    assert list(report["by_stratum"]) == ["solidity 0.8"]
    assert len(report["failures"]) == 3
    assert "not_entered" not in report["failures"][0]


def test_holdout_yields_aggregates_only(tmp_path, scorer, capsys):
    db = traced(tmp_path / "holdout.db", 6, "holdout")
    assert cli.main(["flow-eval", "--db", str(db), "--jobs", "2"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["blind"] is True and report["contracts"] == 6
    assert "0x" not in out and "failures" not in report


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_scorer_errors_name_a_contract_only_on_dev(tmp_path, split):
    broken = write_exe(tmp_path / "evm-eval", "import sys\nsys.exit('0xabc: malformed')")
    with pytest.raises(RuntimeError) as error:
        evaluate_flow(traced(tmp_path / "c.db", 1, split), broken)
    assert ("0xabc" in str(error.value)) == (split == "dev")


def test_scorer_lookup(tmp_path, scorer, monkeypatch):
    assert find_scorer() == scorer
    monkeypatch.delenv("EVM_EVAL_BIN")
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "")))
    assert find_scorer() == scorer  # the one built along with that engine
    scorer.unlink()
    with pytest.raises(FileNotFoundError, match="cargo build"):
        find_scorer()


def test_missing_catalog_is_not_created(tmp_path, scorer):
    for run in (lambda db: evaluate_flow(db, scorer), lambda db: trace_flow(db, FakeNode({}))):
        with pytest.raises(FileNotFoundError):
            run(tmp_path / "typo.db")
    assert not (tmp_path / "typo.db").exists()
