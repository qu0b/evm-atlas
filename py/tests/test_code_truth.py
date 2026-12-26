"""Scoring operations against the contract's own code: where it ends, what counts, bad input."""

import json
import sqlite3

import pytest
import zstandard

from evm_atlas import cli
from evm_atlas.code_truth import count_instructions, own_code, score_code
from evm_atlas.eval_loop import evaluate_store
from evm_atlas.split import mark_split

# PUSH1 0xff, CALL, STOP; the separator; then data that decodes to CREATE and SELFDESTRUCT.
CODE = bytes.fromhex("60fff100fef0ff")
OWN = 3


def analysis(calls=0, creates=0, selfdestructs=0, functions=(), events=()):
    return {
        "dispatch": {
            "functions": [{"selector": f"0x{pc:08x}", "entry_pc": pc} for pc in functions],
            "events": [{"topic0": f"0x{pc:064x}", "pc": pc} for pc in events],
        },
        "symbolic": {
            "external_call_count": calls,
            "create_count": creates,
            "selfdestruct_count": selfdestructs,
        },
    }


@pytest.mark.parametrize(
    ("source_map", "expected"),
    [("1:2:0:-:0", 1), ("1:2:0:-:0;;;5", 4), ("", None), (None, None), ({}, None), (";;", None)],
)
def test_count_instructions(source_map, expected):
    assert count_instructions(source_map) == expected


def test_own_code_excludes_immediates_and_data():
    own = own_code(CODE, OWN)
    assert own is not None
    opcodes, end = own
    assert dict(opcodes) == {0x60: 1, 0xF1: 1, 0x00: 1}
    assert end == 4
    assert own_code(CODE[:4], OWN) == own  # without metadata nothing follows


@pytest.mark.parametrize(
    ("code", "instructions"),
    [
        (CODE, 1),  # ends before CALL, so the count does not fit the code
        (CODE, 7),  # more instructions than there are
        (b"", 1),
        (CODE, 0),
        (CODE, -1),
        (CODE, None),
        (CODE, "3"),
        (CODE, True),
    ],
)
def test_unknown_boundaries_are_not_judged(code, instructions):
    assert own_code(code, instructions) is None
    assert score_code(analysis(calls=1), code, instructions) is None


# CALLVALUE; PUSH1 6; JUMPI; PUSH0; STOP; JUMPDEST; CALL; RETURN, and then data without a separator:
# PUSH1 1; JUMPDEST; SELFDESTRUCT.
CLOSED = bytes.fromhex("346006575f005bf1f3" + "60015bff")


def test_code_that_execution_cannot_leave_needs_no_separator():
    own = own_code(CLOSED, 8)
    assert own is not None
    opcodes, end = own
    assert end == 9 and opcodes[0xF1] == 1 and not opcodes[0xFF]
    judged = score_code(analysis(calls=1, selfdestructs=1), CLOSED, 8)
    assert judged is not None and judged["extra_operations"] == ["selfdestruct"]
    # PUSH0; CALLDATALOAD; JUMP: where a computed jump goes is not known, as for each return of a function.
    computed = own_code(bytes.fromhex("5f3556") + CLOSED[9:], 3)
    assert computed is not None and computed[1] == 3


@pytest.mark.parametrize(
    ("change", "instructions"),
    [
        ({}, 7),  # runs on behind CALL
        ({}, 9),  # runs on into the data
        ({2: 11}, 8),  # jumps to the JUMPDEST in the data
        ({2: 5}, 8),  # jumps to no JUMPDEST
        ({3: 0x56, 2: 11}, 8),  # the same with JUMP
        ({6: 0x5F}, 8),  # its JUMPDEST is gone
    ],
)
def test_open_code_without_a_separator_is_not_judged(change, instructions):
    code = bytes(change.get(at, byte) for at, byte in enumerate(CLOSED))
    assert own_code(code, instructions) is None
    # A separator still counts more: solc's own code can contain such jumps.
    if instructions == 8:
        assert own_code(code[:9] + b"\xfe" + code[9:], instructions) is not None


def test_truncated_push_at_the_end():
    own = own_code(bytes.fromhex("0061ff"), 2)
    assert own is not None and own[1] == 3


def test_operations_in_data_are_extra():
    right = score_code(analysis(calls=5), CODE, OWN)
    assert right is not None
    assert (right["missed_operations"], right["extra_operations"]) == ([], [])

    wrong = score_code(analysis(creates=1, selfdestructs=2), CODE, OWN)
    assert wrong is not None
    assert wrong["missed_operations"] == ["call"]
    assert wrong["extra_operations"] == ["create", "selfdestruct"]


def test_functions_and_events_in_data_are_misplaced():
    result = score_code(analysis(functions=(0, 5), events=(3, 4)), CODE, OWN)
    assert result is not None
    assert result["misplaced"] == {"functions": ["0x00000005"], "events": [f"0x{4:064x}"]}


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {"symbolic": None, "dispatch": []},
        {"symbolic": {"external_call_count": "1"}, "dispatch": {"functions": None, "events": [1]}},
        {"dispatch": {"functions": [{"selector": "0x", "entry_pc": "9"}]}},
    ],
)
def test_malformed_analyses_report_nothing(bad):
    result = score_code(bad, CODE, OWN)
    assert result is not None
    assert result["missed_operations"] == ["call"]
    assert not result["extra_operations"] and not any(result["misplaced"].values())


def make_catalog(path, known, unknown, split="dev"):
    mark_split(path, split)
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE bytecodes (codehash TEXT PRIMARY KEY, analysis_json TEXT, bytecode_zstd BLOB)"
    )
    conn.execute(
        "CREATE TABLE verified_ground_truth (codehash TEXT, contract_name TEXT, compiler TEXT,"
        " compiler_version TEXT, abi_json TEXT, sources_json TEXT)"
    )
    code = zstandard.ZstdCompressor().compress(CODE)
    report = json.dumps(analysis(calls=1, selfdestructs=1, events=(5,)))
    for n in range(known + unknown):
        conn.execute("INSERT INTO bytecodes VALUES (?, ?, ?)", (hex(n), report, code))
        sources = json.dumps({"ownInstructions": OWN} if n < known else {})
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, 'Name', 'solc', '0.8.20', '[]', ?)",
            (hex(n), sources),
        )
    conn.commit()
    conn.close()


def test_eval_scores_operations(tmp_path, capsys):
    db = tmp_path / "dev.db"
    make_catalog(db, known=2, unknown=1)
    report = evaluate_store(db)
    code = report["code"]
    assert (code["contracts"], code["misplaced_functions"], code["misplaced_events"]) == (2, 0, 2)
    assert (code["call"]["precision"], code["call"]["recall"]) == (1.0, 1.0)
    assert (code["selfdestruct"]["pred"], code["selfdestruct"]["precision"]) == (2, 0.0)
    assert report["by_stratum"]["solidity 0.8"]["code"] == code
    assert [c["code"] is None for c in report["per_contract"]] == [False, False, True]

    assert cli.main(["eval", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert "2 contracts whose own code is known" in out
    assert "selfdestruct: P=0.0000" in out
    assert "delegatecall" not in out  # neither present nor reported
    assert "placed in data: 0 functions and 2 events" in out


@pytest.mark.parametrize(("known", "published"), [(4, False), (5, True)])
def test_blind_eval_hides_operations_of_few_contracts(tmp_path, known, published):
    db = tmp_path / "holdout.db"
    make_catalog(db, known, unknown=6, split="holdout")
    report = evaluate_store(db)
    assert ("code" in report) is published
    assert "0x" not in json.dumps(report)
