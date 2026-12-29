"""Scoring operations against the contract's own code: where it ends, what counts, bad input."""

import json
import random
import sqlite3
import sys

import pytest
import zstandard

from evm_atlas import cli
from evm_atlas.code_truth import (
    OPERATIONS,
    count_instructions,
    own_code,
    own_length,
    score_code,
)
from evm_atlas.eval_loop import evaluate_contract, evaluate_store
from evm_atlas.split import instructions, mark_split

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
    assert own_length(CODE, OWN) == 4 and own_length(CODE, 1) is None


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


@pytest.mark.parametrize(
    ("code", "instructions", "decided"),
    [
        # STOP; JUMPDEST; CALL; STOP: nothing pushes the address 1.
        ("005bf100fe", 4, False),
        # PUSH1 3; STOP; JUMPDEST; CALL; STOP: a pushed address can be a stored function pointer.
        ("6003005bf100fe", 5, True),
        # The same with a wider PUSH, and with an address that is one off.
        ("62000005005bf100fe", 5, True),
        ("6004005bf100fe", 5, False),
        # Only part of the constant is the address.
        ("610104005bf100fe", 5, False),
        # The function that pushes the address is not named itself. Then it is, by its own code.
        ("005b6005005bf100fe", 7, False),
        ("60045b005b6007005bf100fe", 9, False),
        ("60046000505b6003005b6010005bf100fe", 12, False),
        # PUSH1 4; STOP; JUMPDEST; PUSH1 7; JUMP; JUMPDEST; CALL; STOP: one function names the next.
        ("6003005b600756" + "5bf100fe", 8, True),
        # Runs on into the JUMPDEST: behind CALLVALUE, JUMPI, and an undefined opcode.
        ("345bf100fe", 4, True),
        ("5f5f575bf100fe", 6, True),
        ("0c5bf100fe", 4, True),
        # An endless loop: JUMPDEST; PUSH1 0; JUMP, and then CALL.
        ("5b600056f100fe", 5, False),
    ],
)
def test_operations_that_no_code_names_are_undecided(code, instructions, decided):
    for calls in (0, 1):
        judged = score_code(analysis(calls=calls), bytes.fromhex(code), instructions)
        assert judged is not None
        assert judged["undecided_operations"] == ([] if decided else ["call"])
        assert judged["missed_operations"] == (["call"] if decided and not calls else [])
        assert judged["extra_operations"] == []
        counts = judged["counts"]
        assert (counts.get("gt_call", 0), counts["undecided"]) == (int(decided), int(not decided))
        assert counts.get("pred_call", 0) == int(decided and calls)


def test_code_of_solar_is_decided_everywhere():
    # Its jump tables can be in the data, packed into one constant, or a sum with a multiple of the index.
    judged = score_code(analysis(), bytes.fromhex("005bf100fe"), 4, pushes_targets=False)
    assert judged is not None
    assert (judged["missed_operations"], judged["undecided_operations"]) == (["call"], [])


def test_a_named_use_decides_an_operation_with_unnamed_ones():
    # CALL; STOP; JUMPDEST; CALL; STOP, and then a CREATE in the data, which stays extra.
    judged = score_code(analysis(creates=1), bytes.fromhex("f1005bf100fef0"), 5)
    assert judged is not None
    assert judged["missed_operations"] == ["call"]
    assert (judged["extra_operations"], judged["undecided_operations"]) == (["create"], [])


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
    assert "undecided" not in out
    assert "placed in data: 0 functions and 2 events" in out


@pytest.mark.parametrize(
    ("compiler", "undecided"), [("solc", 1), ("solar", 0), ("Solar", 0), ("", 1)]
)
def test_eval_knows_which_compiler_writes_jump_tables(compiler, undecided):
    # STOP; JUMPDEST; CALL; STOP
    result, _ = evaluate_contract(
        [],
        analysis(),
        compiler=compiler,
        compiler_version="0.8.38",
        code=bytes.fromhex("005bf100fe"),
        own_instructions=4,
    )
    assert result.code is not None
    assert result.code["counts"]["undecided"] == undecided


def test_eval_prints_undecided_operations(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys.modules[__name__], "CODE", bytes.fromhex("005bf100fe"))
    monkeypatch.setattr(sys.modules[__name__], "OWN", 4)
    make_catalog(tmp_path / "dev.db", known=3, unknown=0)
    assert cli.main(["eval", "--db", str(tmp_path / "dev.db")]) == 0
    assert "undecided   : 3, in functions that no code names" in capsys.readouterr().out


@pytest.mark.parametrize(("known", "published"), [(4, False), (5, True)])
def test_blind_eval_hides_operations_of_few_contracts(tmp_path, known, published):
    db = tmp_path / "holdout.db"
    make_catalog(db, known, unknown=6, split="holdout")
    report = evaluate_store(db)
    assert ("code" in report) is published
    assert "0x" not in json.dumps(report)


def _runs_by_walking(own):
    """What `score_code` calls real, found one instruction after the other."""
    starts, at = {}, 0
    for index, (opcode, immediate) in enumerate(own):
        if opcode == 0x5B:
            starts[at] = index
        at += 1 + len(immediate)
    seen, work = set(), [0]
    while work:
        for index in range(work.pop(), len(own)):
            if index in seen:
                break
            seen.add(index)
            opcode, immediate = own[index]
            if immediate and int.from_bytes(immediate) in starts:
                work.append(starts[int.from_bytes(immediate)])
            if opcode in (0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF):
                break
    return {own[index][0] for index in seen}


def test_undecided_operations_are_those_that_no_walk_reaches():
    rng = random.Random(87)
    pieces = [
        b"\x5b",
        b"\x00",
        b"\x56",
        b"\xfd",
        b"\xf1",
        b"\xfa",
        b"\xf4",
        b"\xf0",
        b"\xff",
        b"\x01",
    ]
    undecided = reached = 0
    for _ in range(3000):
        code = b"".join(
            bytes((0x60, rng.randrange(30))) if rng.random() < 0.4 else rng.choice(pieces)
            for _ in range(rng.randint(1, 24))
        )
        own = list(instructions(code))
        judged = score_code(analysis(), code, len(own))
        if judged is None:
            continue
        there, runs = {opcode for opcode, _ in own}, _runs_by_walking(own)
        expected = [name for name, (_, ops) in OPERATIONS.items() if ops & there and not ops & runs]
        assert judged["undecided_operations"] == expected, code.hex()
        undecided += bool(expected)
        reached += len(runs) > 3
    assert undecided > 300 and reached > 300  # so both answers were asked for
