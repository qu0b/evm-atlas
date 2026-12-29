"""Scoring the types of declared storage variables: grades, packing, nesting, and what is not judged."""

import json
import re
import shutil
from itertools import islice
from pathlib import Path

import pytest

from evm_atlas.compile_rate import compile_skeleton
from evm_atlas.skeleton_storage import (
    GRADES,
    SAME_KEYS,
    score_storage_types,
    storage_type_differences,
    summarize_storage_types,
    typed_variables,
    value_places,
)

DECLARED_TYPES = Path(__file__).resolve().parents[2] / "crates/evm-eval/tests/declared_types.json"
SIZES = {
    "address": 20,
    "bool": 1,
    "uint8": 1,
    "uint64": 8,
    "uint128": 16,
    "int128": 16,
    "bytes4": 4,
}
WORD = 32


def named(label, size=WORD, **more):
    return {"label": label, "encoding": "inplace", "numberOfBytes": str(size), **more}


TYPES = {
    **{name: named(name, size) for name, size in SIZES.items()},
    **{name: named(name) for name in ("uint256", "bytes32", "int256")},
    "t_contract(IERC20)1": named("contract IERC20", 20),
    "payable": named("address payable", 20),
    "enum": named("enum C.Phase", 1),
    "pointer": named("function (uint256) view", 8),
    "t_userDefinedValueType(Currency)1": named("Currency", 20),
    "t_userDefinedValueType(Id)1": named("Id"),
    "string": named("string", encoding="bytes"),
    "bytes": named("bytes", encoding="bytes"),
    "address[]": named("address[]", encoding="dynamic_array", base="address"),
    "uint64[5]": named("uint64[5]", 64, base="uint64"),
    "uint64[2]": named("uint64[2]", 32, base="uint64"),
    "uint256[3]": named("uint256[3]", 96, base="uint256"),
}


def add_mapping(name, key, value):
    TYPES[name] = named(name, encoding="mapping", key=key, value=value)


def add_struct(name, size, *members):
    entries = [{"type": t, "slot": str(slot), "offset": offset} for t, slot, offset in members]
    TYPES[name] = named(f"struct {name}", size, members=entries)


add_mapping("guess", "uint256", "uint256")
add_mapping("balances", "address", "uint256")
add_mapping("owners", "t_contract(IERC20)1", "bytes32")
add_mapping("allowances", "address", "balances")
add_mapping("flags", "address", "bool")
add_mapping("texts", "string", "uint256")
add_mapping("tree", "uint256", "Node")
add_struct("Node", 64, ("uint256", 0, 0), ("tree", 1, 0))
add_struct("Ledger", 32, ("balances", 0, 0))
add_mapping("ledgers", "address", "Ledger")
add_struct("Pair", 64, ("address", 0, 0), ("bool", 0, 20), ("uint256", 1, 0))
add_mapping("pairs", "address", "Pair")
TYPES["Pair[2]"] = named("struct Pair[2]", 128, base="Pair")


def layout(*variables):
    """Lay out `variables`, each a type and a slot, and maybe an offset."""
    entries = [{"type": t, "slot": str(s), "offset": o[0] if o else 0} for t, s, *o in variables]
    return {"types": TYPES, "storage": entries}


def analysis(values=(), mappings=()):
    slots = [{"slot": hex(s), "is_mapping": False} for s in values]
    return {
        "symbolic": {
            "storage_slots": slots + [{"slot": hex(s), "is_mapping": True} for s in mappings]
        }
    }


def score(truth, skeleton, values=(), mappings=()):
    counts = score_storage_types(layout(*truth), skeleton, analysis(values, mappings))
    return summarize_storage_types(counts)


def agreement(truth, declared):
    """The grades to which one variable of type `declared` is right about one of type `truth`."""
    kind = "mappings" if TYPES[truth]["encoding"] == "mapping" else "values"
    report = score([(truth, 0)], layout((declared, 0)), **{kind: [0]})[kind]
    assert (report["pred"], report["gt"]) == (1, 1)
    grades = {name for name, entry in report.items() if isinstance(entry, dict)}
    for name in grades:
        assert report[name]["precision"] == report[name]["recall"] in (0.0, 1.0)
    return {name for name in grades if report[name]["f1"]}


EXACT, ENCODING, BYTES = GRADES


@pytest.mark.parametrize(
    ("truth", "declared", "expected"),
    [
        ("uint256", "uint256", {EXACT, ENCODING, BYTES}),
        ("bytes32", "uint256", {ENCODING, BYTES}),
        ("string", "bytes", {ENCODING, BYTES}),
        ("uint128", "int128", {BYTES}),
        ("uint8", "bool", {BYTES}),
        ("bool", "uint256", set()),
        ("string", "uint256", set()),  # the slot is as large, but is no number
        ("address[]", "uint256", set()),
        # Names that only the source knows
        ("t_contract(IERC20)1", "address", {EXACT, ENCODING, BYTES}),
        ("payable", "address", {EXACT, ENCODING, BYTES}),
        ("enum", "uint8", {EXACT, ENCODING, BYTES}),
        ("t_userDefinedValueType(Currency)1", "address", {EXACT, ENCODING, BYTES}),
        ("t_userDefinedValueType(Id)1", "bytes32", {ENCODING, BYTES}),
        ("pointer", "uint64", {BYTES}),
        # Mappings
        ("balances", "balances", {EXACT, ENCODING, BYTES, SAME_KEYS}),
        ("owners", "balances", {ENCODING, BYTES, SAME_KEYS}),
        ("balances", "guess", {BYTES}),  # any key of a value type fills a word
        ("flags", "balances", {SAME_KEYS}),
        ("allowances", "balances", set()),  # not nested deeply enough
        ("balances", "allowances", set()),
        ("texts", "guess", set()),
        ("ledgers", "allowances", {EXACT, ENCODING, BYTES, SAME_KEYS}),  # stored alike
        ("pairs", "balances", {SAME_KEYS}),
        ("pairs", "pairs", {EXACT, ENCODING, BYTES, SAME_KEYS}),
        ("tree", "tree", {EXACT, ENCODING, BYTES, SAME_KEYS}),
    ],
)
def test_grades(truth, declared, expected):
    assert agreement(truth, declared) == expected


def test_variables_that_share_a_slot_are_separate():
    truth = [("address", 0), ("bool", 0, 20)]
    merged = score(truth, layout(("uint256", 0)), [0])["values"]
    assert (merged["pred"], merged["gt"], merged[BYTES]["f1"]) == (1, 2, 0.0)
    half = score(truth, layout(("address", 0)), [0])["values"][EXACT]
    assert (half["precision"], half["recall"]) == (1.0, 0.5)
    swapped = score(truth, layout(("bool", 0), ("address", 0, 1)), [0])["values"]
    assert swapped[BYTES]["correct"] == 0


def test_only_found_slots_are_judged():
    truth = [("bool", 0), ("balances", 1), ("address", 2)]
    skeleton = layout(("uint256", 0), ("uint256", 1), ("address", 2), ("uint256[3]", 3))
    # Slot 1 was found with the wrong kind, 3 does not exist, and 0 was not found.
    report = score(truth, skeleton, values=[1, 2, 3])
    assert (report["values"]["pred"], report["values"]["gt"]) == (1, 1)
    assert report["values"][EXACT]["f1"] == 1.0
    assert (report["mappings"]["pred"], report["mappings"]["gt"]) == (0, 0)


def test_a_slot_too_large_to_lay_out_is_not_judged():
    slot = 1 << 200
    report = score([("address", slot), ("bool", 0)], layout(), values=[slot])
    assert report["contracts"] == 1 and report["values"]["gt"] == 0


def test_skeleton_that_does_not_compile_declares_nothing():
    report = score([("address", 0), ("balances", 1)], None, [0], [1])
    for kind in ("values", "mappings"):
        assert (report[kind]["pred"], report[kind]["gt"]) == (0, 1)
        assert report[kind][EXACT]["recall"] == 0.0


@pytest.mark.parametrize(
    ("unusable", "without"),
    [
        (None, 1),
        ({}, 1),
        # Here the layout is known, and there is nothing to judge.
        (layout(), 0),
        ({"types": None, "storage": []}, 0),
        # Generated Vyper has no labels, because Solidity types cannot describe its storage.
        (
            {
                "types": {"word": {"encoding": "inplace", "numberOfBytes": "32"}},
                "storage": [{"type": "word", "slot": "0"}],
            },
            1,
        ),
    ],
)
def test_layouts_that_cannot_judge(unusable, without):
    counts = score_storage_types(unusable, layout(("uint256", 0)), analysis([0]))
    assert dict(counts) == {"without_layout": without}
    judged = score_storage_types(layout(("bool", 0)), layout(("bool", 0)), analysis([0]))
    report = summarize_storage_types(judged + counts + counts)
    assert (report["contracts"], report["without_layout"]) == (1, 2 * without)
    assert not storage_type_differences(unusable, layout(("uint256", 0)), analysis([0]))


def places(name):
    variables = typed_variables(layout((name, 4)), EXACT)
    return {(v.type, slot, v.offset) for v in variables for slot in range(20) if slot in v.slots}


def test_array_elements_keep_their_places():
    # Four elements fill the first slot, and the fifth is alone in the second.
    expected = {("uint64", 4, offset) for offset in (0, 8, 16, 24)} | {("uint64", 5, 0)}
    assert places("uint64[5]") == expected
    assert len(typed_variables(layout(("uint64[2]", 4)), EXACT)) == 2  # the slot has room for more
    pair = {("address", 0, 0), ("bool", 0, 20), ("uint256", 1, 0)}
    assert places("Pair[2]") == {(t, 4 + n + s, o) for t, s, o in pair for n in (0, 2)}


def test_elements_declared_as_single_variables_are_right():
    skeleton = layout(("uint256", 4), ("uint256", 6))
    report = score([("uint256[3]", 4)], skeleton, [4, 6])["values"]
    assert (report["pred"], report["gt"], report[EXACT]["f1"]) == (2, 1, 1.0)


def test_elements_that_were_not_found_are_not_judged():
    skeleton = layout(("uint256", 4), ("address", 5))
    report = score([("uint256[3]", 4)], skeleton, [4])["values"]
    assert (report["pred"], report[EXACT]["precision"]) == (1, 1.0)


@pytest.mark.parametrize(
    ("right", "wrong", "expected"),
    [
        (1, 3, 1),
        (2, 2, 0),
        (0, 3, 0),
        (0, 4, 1),
        (4, 0, 0),
    ],  # half is not most, and three are too few
)
@pytest.mark.parametrize(
    ("kind", "good", "bad"),
    [
        ("values", ("bytes32", "uint256"), ("string", "uint256")),
        ("mappings", ("owners", "balances"), ("balances", "guess")),
    ],
)
def test_contracts_with_mostly_wrong_types(kind, good, bad, right, wrong, expected):
    slots = [good] * right + [bad] * wrong
    truth, declared = (
        layout(*((pair[side], slot) for slot, pair in enumerate(slots))) for side in (0, 1)
    )
    found = analysis(**{kind: range(len(slots))})
    counts = score_storage_types(truth, declared, found)
    report = summarize_storage_types(counts + counts)
    assert report[kind]["mostly_wrong_contracts"] == 2 * expected
    other = "mappings" if kind == "values" else "values"
    assert report[other]["mostly_wrong_contracts"] == 0


def test_types_that_were_not_declared_are_not_wrong():
    counts = score_storage_types(layout(*(("bool", n) for n in range(9))), None, analysis(range(9)))
    assert summarize_storage_types(counts)["values"]["mostly_wrong_contracts"] == 0


def test_differences_name_what_a_slot_holds():
    truth = layout(("address", 0), ("bool", 0, 20), ("allowances", 1), ("bytes32", 2))
    skeleton = layout(("uint256", 0), ("guess", 1), ("uint256", 2))
    assert storage_type_differences(truth, skeleton, analysis([0, 2], [1])) == {
        "values: address + bool -> uint256": 1,
        "mappings: mapping(address => mapping(address => uint256)) -> mapping(uint256 => uint256)": 1,
    }


def test_layouts_of_a_real_solc():
    solc = shutil.which("solc") or next(
        map(str, Path.home().glob(".solc-select/artifacts/solc-0.8.28/solc-0.8.28")), None
    )
    if solc is None:
        pytest.skip("no solc")
    source = """pragma solidity >=0.8.0;
type Id is bytes32; enum Phase { Idle, Open }
contract C {
struct Node { uint64[5] parts; mapping(Id => Node) next; Node[] rest; }
C token; bool open; Phase phase; string text; Node node; mapping(address => Node[2]) nodes;
function() internal hook; function() external callback;
}"""
    compiled = compile_skeleton(solc, source)
    if compiled.error:
        pytest.skip(f"solc cannot compile this: {compiled.error}")
    found = {}
    for variable in typed_variables(compiled.storage_layout, EXACT):
        found.setdefault(variable.slots.start, []).append((variable.offset, variable.type))
    node = "{0.0 uint64*2, 0.8 uint64*1, 0.16 uint64*1, 0.24 uint64*1, "
    node += "2.0 mapping(uint256 => recursive), 3.0 recursive[]}"
    assert found[0] == [(0, "address"), (20, "bool"), (21, "uint8")]
    assert found[1] == [(0, "string")]
    assert found[2] == [(offset, "uint64") for offset in (0, 8, 16, 24)]
    assert found[4] == [(0, f"mapping(uint256 => {node})")]
    assert found[5] == [(0, f"{node}[]")]
    assert found[7] == [(0, "bytes8"), (8, "bytes24")]


def test_places_of_values_are_those_that_the_gate_reads_from_a_skeleton():
    """The Rust tests read the same places from the declarations, of which solc printed this layout."""
    table = json.loads(DECLARED_TYPES.read_text())
    types = table["layout"]["types"]
    for kind in types.values():
        if "members" in kind:
            kind["members"] = [m for m in kind["members"] if not m["label"].startswith("__gap_")]
    found = {}
    for entry in table["layout"]["storage"]:
        if not entry["label"].startswith("__gap_"):
            start = int(entry["slot"]), int(entry["offset"])
            for place, name in value_places(types, entry["type"], *start):
                slot, rest = re.fullmatch(r"(?:\+(\d+))?(.*)", place).groups()
                found.setdefault(hex(int(slot or 0)), {})[rest] = name
    assert found == table["places"]
    assert sum(len(places) for places in found.values()) > 40


def test_a_struct_with_a_mapping_to_itself_has_no_end():
    types = {
        "t_uint256": named("uint256"),
        "loop": named("mapping", encoding="mapping", key="t_uint256", value="node"),
        "node": named("struct", 32, members=[{"type": "loop", "slot": "0", "offset": 0}]),
    }
    places = [place for place, _ in islice(value_places(types, "node"), 3)]
    assert places == ["/key", "/value/key", "/value/value/key"]
