"""Storage scoring against compiler layouts: what counts, what does not, and malformed input."""

import json
import sqlite3
from collections import Counter

import pytest

from evm_atlas import cli
from evm_atlas.eval_loop import evaluate_store
from evm_atlas.split import mark_split
from evm_atlas.storage_truth import (
    Slots,
    Variable,
    declared_variables,
    score_storage,
    summarize_storage,
)

TYPES = {
    "uint": {"encoding": "inplace", "numberOfBytes": "32"},
    "bool": {"encoding": "inplace", "numberOfBytes": "1"},
    "string": {"encoding": "bytes", "numberOfBytes": "32"},
    "uint[]": {"encoding": "dynamic_array", "numberOfBytes": "32", "base": "uint"},
    "map": {"encoding": "mapping", "numberOfBytes": "32", "key": "uint", "value": "uint"},
    "gap": {"encoding": "inplace", "numberOfBytes": "1600", "base": "uint"},
    "huge": {"encoding": "inplace", "numberOfBytes": str(32 * 10**29), "base": "uint"},
    "bool[40]": {"encoding": "inplace", "numberOfBytes": "64", "base": "bool"},
    "map[3]": {"encoding": "inplace", "numberOfBytes": "96", "base": "map"},
    "struct": {
        "encoding": "inplace",
        "numberOfBytes": "96",
        "members": [
            {"type": "bool", "slot": "0"},
            {"type": "map", "slot": "1"},
            {"type": "string", "slot": "2"},
        ],
    },
    "struct[2]": {"encoding": "inplace", "numberOfBytes": "192", "base": "struct"},
    "struct[2][2]": {"encoding": "inplace", "numberOfBytes": "384", "base": "struct[2]"},
}


def layout(*variables):
    return {"types": TYPES, "storage": [{"type": t, "slot": str(slot)} for t, slot in variables]}


def analysis(values=(), mappings=()):
    slots = [{"slot": hex(s), "is_mapping": False} for s in values]
    slots += [{"slot": hex(s), "is_mapping": True} for s in mappings]
    return {"symbolic": {"storage_slots": slots}}


def value(start, *arrays, root=None):
    return Variable("values", Slots(start, arrays), start if root is None else root)


def mapping(start, *arrays, root=None):
    return Variable("mappings", Slots(start, arrays), start if root is None else root)


@pytest.mark.parametrize(
    ("variables", "expected"),
    [
        ([("bool", 0), ("bool", 0)], {value(0)}),  # packed into one slot
        ([("string", 1), ("uint[]", 2)], {value(1), value(2)}),
        ([("map", 3)], {mapping(3)}),
        ([("gap", 4)], {value(4, (50, 1))}),
        ([("bool[40]", 4)], {value(4, (2, 1))}),  # packed elements
        ([("map[3]", 5)], {mapping(5, (3, 1))}),
        ([("struct", 5)], {value(5), mapping(6, root=5), value(7, root=5)}),
        (
            [("struct[2]", 5)],
            {value(5, (2, 3)), mapping(6, (2, 3), root=5), value(7, (2, 3), root=5)},
        ),
        ([], set()),
    ],
)
def test_declared_variables(variables, expected):
    assert declared_variables(layout(*variables)) == expected


def score(variables, found, code="", **expected):
    result = score_storage(layout(*variables), found, bytes.fromhex(code))
    assert result is not None
    counts = {k: v for k, v in result["counts"].items() if v and k in expected}
    assert counts == {k: v for k, v in expected.items() if v}
    return result


def test_kinds_are_not_interchangeable():
    result = score(
        [("uint", 0), ("map", 1)],
        analysis(values=[1], mappings=[0]),
        pred_values=1,
        correct_values=0,
        found_values=0,
        pred_mappings=1,
        correct_mappings=0,
        found_mappings=0,
    )
    assert result["extra_values"] == ["0x1"] and result["extra_mappings"] == ["0x0"]


def test_array_elements_count_as_one_variable():
    score([("gap", 4)], analysis(values=[4, 53]), correct_values=2, found_values=1, gt_values=1)
    # The slot after the array is not part of it.
    score([("gap", 4)], analysis(values=[54]), pred_values=1, correct_values=0, found_values=0)


def test_members_of_array_elements_keep_their_own_slots():
    # Two elements of three slots each: 5 and 8, 6 and 9 (the mapping), 7 and 10.
    arrays = [("struct[2]", 5)]
    score(arrays, analysis([5, 10], [9]), found_values=2, found_mappings=1, correct_values=2)
    score(arrays, analysis([8]), correct_values=1, found_values=1, gt_values=2)
    result = score(arrays, analysis([4, 6, 9, 11], [8, 10, 12]), correct_values=0, found_mappings=0)
    assert result["extra_values"] == ["0x4", "0x6", "0x9", "0xb"]
    assert result["extra_mappings"] == ["0x8", "0xa", "0xc"]


def test_nested_arrays():
    (_, mapped, _) = sorted(
        declared_variables(layout(("struct[2][2]", 5))) or (), key=lambda v: v.slots.start
    )
    assert [slot for slot in range(30) if slot in mapped.slots] == [6, 9, 12, 15]


def test_undeclared_hashed_slots_are_not_judged():
    eip1967 = 0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC
    found = analysis(values=[0, eip1967])
    score([("uint", 0)], found, pred_values=1, correct_values=1, unlisted=1)


def test_exact_layouts_judge_every_slot():
    known = {**layout(("uint", 0)), "exact": True}
    result = score_storage(known, analysis(values=[0, 1 << 200], mappings=[1 << 200]), b"")
    assert result is not None
    assert result["extra_values"] == result["extra_mappings"] == [hex(1 << 200)]
    assert result["counts"]["unlisted"] == 0


def accesses(*entries):
    slots = [{"slot": hex(s), "is_mapping": m, "access": a} for s, m, a in entries]
    return {"symbolic": {"storage_slots": slots}}


def test_writes_are_compared_per_slot():
    known = layout(("bool", 0), ("bool", 0), ("map", 1), ("uint", 2), ("gap", 3), ("uint", 60))
    for entry, written in zip(
        known["storage"], (False, True, False, True, True, True), strict=True
    ):
        entry["written"] = written
    found = accesses(
        (0, False, "write"),  # one of two packed variables is written
        (1, True, "read_write"),
        (2, False, "read"),
        (7, False, "read"),  # an element of the array
        (1, False, "write"),  # of the wrong kind, so already an error
    )
    result = score_storage(known, found, b"")
    assert result is not None
    assert (result["missed_writes"], result["extra_writes"]) == (["0x2", "0x7"], ["0x1"])
    summary = summarize_storage(Counter(result["counts"]))
    assert summary["writes"] == {"checked": 4, "missed": 2, "extra": 1}


def test_real_layouts_do_not_judge_writes_or_namespaces():
    result = score_storage(layout(("uint", 0)), accesses((0, False, "write")), b"")
    assert result is not None
    assert not {"writes", "namespaces"} & summarize_storage(Counter(result["counts"])).keys()


def test_namespaces():
    known = {**layout(("uint", 0x1100)), "namespaces": ["0x1100", "0x2200"]}
    found = {"symbolic": {"erc7201_slots": ["0x1100", "0x3300", "0x4400"]}}
    result = score_storage(known, found, b"")
    assert result is not None
    assert result["missed_namespaces"] == ["0x2200"]
    assert result["extra_namespaces"] == ["0x3300", "0x4400"]
    scores = summarize_storage(Counter(result["counts"]))["namespaces"]
    assert (scores["precision"], scores["recall"]) == (0.3333, 0.5)


def test_declared_slots_beyond_a_huge_array_are_judged():
    found = analysis(values=[10**29 + 1])
    score(
        [("huge", 1), ("uint", 10**29 + 1)],
        found,
        pred_values=1,
        correct_values=1,
        gt_values=2,
        found_values=1,
        unlisted=0,
    )


@pytest.mark.parametrize(
    ("variable", "code", "attainable"),
    [
        (("uint", 7), "6007", 1),
        (("uint", 0), "", 1),  # zero may be DUP, PUSH0, RETURNDATASIZE, ...
        (("uint", 7), "6008", 0),
        (("uint", 0x5B), "5b", 0),  # an opcode, not a literal
        (("uint", 7), "61", 0),  # truncated PUSH
        (("gap", 4), "6020", 0),  # another number inside the unused array
        (("gap", 4), "6004", 1),
    ],
)
def test_attainable_values(variable, code, attainable):
    result = score([variable], {}, code, attainable_values=attainable, gt_values=1)
    assert len(result["missed_values"]) == attainable


def test_attainable_struct_members():
    # Members at 6 (mapping) and 7 (string) of a struct at 5, addressed as 5 + 1 and as 7.
    score([("struct", 5)], {}, "60056001", attainable_mappings=1, attainable_values=1)
    score([("struct", 5)], {}, "6007", attainable_mappings=0, attainable_values=1)
    # An offset alone is just a small number.
    score([("struct", 5)], {}, "60016002", attainable_mappings=0, attainable_values=0)


def test_attainable_slots_in_a_data_section():
    base = 0x98959BB54005B8795FAB611E1E3A03488F96E0B56D178A89B4F1FD37D7502900
    data = f"600100fe{base:064x}"
    score([("uint", base)], {}, data, attainable_values=1)
    assert len(score([("struct", base)], {}, data)["missed_mappings"]) == 1  # base + 1
    score([("uint", base + 1)], {}, data, attainable_values=0)


@pytest.mark.parametrize(
    ("label", "variable", "attainable"),
    [
        ("__gap", "gap", 0),
        ("______gap", "gap", 0),
        ("__GAP", "gap", 0),
        ("__gapUUPS", "gap", 0),
        # Only the name and the type together say that an array is a reserve.
        ("gaps", "gap", 1),
        ("balances", "gap", 1),
        ("total__gap", "gap", 1),
        ("__gap", "uint", 1),
        ("__gap", "uint[]", 1),
    ],
)
def test_reserved_slots_are_not_attainable(label, variable, attainable):
    declared = layout((variable, 1))
    declared["storage"][0]["label"] = label
    code = bytes.fromhex("6001")
    result = score_storage(declared, analysis(), code)
    assert result["counts"]["gt_values"] == 1
    assert result["counts"]["attainable_values"] == attainable
    assert len(result["missed_values"]) == attainable

    # One that the analysis does report is found like any other variable.
    counts = score_storage(declared, analysis(values=[1]), code)["counts"]
    assert counts["found_values"] == counts["attainable_values"] == 1


def test_attainable_never_falls_below_what_was_found():
    # solc may precompute keccak256(key . slot), which leaves no literal for the slot.
    score([("map", 9)], analysis(mappings=[9]), found_mappings=1, attainable_mappings=1)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "{}",
        {"storage": None},
        {"storage": [{"type": "uint"}], "types": TYPES},
        {"storage": [{"type": "missing", "slot": "0"}], "types": TYPES},
        {"storage": [{"type": "uint", "slot": "x"}], "types": TYPES},
        {"storage": [{"type": "uint", "slot": "0"}], "types": None},
        {"storage": [], "types": None},  # valid, but only assembly could use storage
    ],
)
def test_layouts_that_cannot_judge_a_contract(bad):
    assert score_storage(bad, analysis(values=[0]), b"") is None


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {"symbolic": None},
        {"symbolic": {"storage_slots": "0x0"}},
        {"symbolic": {"storage_slots": [None, {}, {"slot": 0, "is_mapping": False}]}},
        {"symbolic": {"storage_slots": [{"slot": "mapping", "is_mapping": True}]}},
    ],
)
def test_malformed_analyses_recover_nothing(bad):
    score([("uint", 0)], bad, pred_values=0, pred_mappings=0, gt_values=1)


def test_summary_without_predictions_or_bytecode():
    result = score_storage(layout(("uint", 0)), {}, None)
    assert result is not None
    summary = summarize_storage(Counter(result["counts"]))
    assert summary["values"] == {
        "correct": 0,
        "pred": 0,
        "found": 0,
        "gt": 1,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }


def make_catalog(path, layouts, split="dev"):
    mark_split(path, split)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE bytecodes (codehash TEXT PRIMARY KEY, analysis_json TEXT)")
    conn.execute(
        "CREATE TABLE verified_ground_truth (codehash TEXT, contract_name TEXT, compiler TEXT,"
        " compiler_version TEXT, abi_json TEXT, sources_json TEXT)"
    )
    for n, known in enumerate(layouts):
        conn.execute("INSERT INTO bytecodes VALUES (?, ?)", (hex(n), json.dumps(analysis([0]))))
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, 'Name', 'solc', '0.8.20', '[]', ?)",
            (hex(n), json.dumps({"storageLayout": known})),
        )
    conn.commit()
    conn.close()


def test_eval_reports_storage_only_for_contracts_with_a_layout(tmp_path, capsys):
    db = tmp_path / "dev.db"
    make_catalog(db, [layout(("uint", 0), ("map", 1)), None])
    report = evaluate_store(db)
    assert report["contracts_evaluated"] == 2
    assert report["storage"]["contracts"] == 1
    assert report["storage"]["values"]["f1"] == 1.0
    assert report["storage"]["mappings"]["recall"] == 0.0
    assert report["by_stratum"]["solidity 0.8"]["storage"] == report["storage"]
    assert [c["storage"] is None for c in report["per_contract"]] == [False, True]
    assert cli.main(["eval", "--db", str(db)]) == 0
    assert "1 contracts with a known layout (1 have none)" in capsys.readouterr().out
    # Without this number, nobody notices a compiler that is missing in the score.
    assert report["without_layout"] == report["by_stratum"]["solidity 0.8"]["without_layout"] == 1

    for number, (known, without) in enumerate([(None, 1), (layout(), 0), ("unusable", 1)]):
        empty = tmp_path / f"empty{number}.db"
        make_catalog(empty, [known])
        report = evaluate_store(empty)
        assert "storage" not in report and report["without_layout"] == without


@pytest.mark.parametrize(("without", "published"), [(0, True), (1, False), (4, False), (5, True)])
def test_blind_eval_hides_few_contracts_without_a_layout(tmp_path, without, published):
    db = tmp_path / "holdout.db"
    make_catalog(db, [layout(("uint", 0))] * 6 + [None] * without, split="holdout")
    report = evaluate_store(db)
    assert report["storage"]["contracts"] == 6
    assert report.get("without_layout", "few") == (without if published else "few")


@pytest.mark.parametrize(("known", "published"), [(4, False), (5, True)])
def test_blind_eval_hides_storage_of_few_contracts(tmp_path, known, published):
    db = tmp_path / "holdout.db"
    make_catalog(db, [layout(("uint", 0))] * known + [None] * 6, split="holdout")
    report = evaluate_store(db)
    assert ("storage" in report) is published
    assert "0x" not in json.dumps(report)
