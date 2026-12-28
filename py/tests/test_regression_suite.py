"""The generated contracts in git: the form of their ground truth, and how they are replaced."""

import json
import re
from pathlib import Path

import pytest

from evm_atlas import cli, regression_suite
from evm_atlas.generated import Compiler, Generated
from evm_atlas.regression_suite import fixture, storage_facts, write_suite
from evm_atlas.split import keccak_hex
from evm_atlas.storage_truth import KINDS

SUITE = Path(__file__).resolve().parents[2] / "corpus" / "generated"
TYPES = {
    "word": {"encoding": "inplace", "numberOfBytes": "32"},
    "half": {"encoding": "inplace", "numberOfBytes": "16"},
    "map": {"encoding": "mapping", "numberOfBytes": "32"},
    "pair": {
        "encoding": "inplace",
        "numberOfBytes": "64",
        "members": [{"slot": "0", "type": "map"}, {"slot": "1", "type": "word"}],
    },
    "pairs": {"encoding": "inplace", "numberOfBytes": "192", "base": "pair"},
}


def layout(*entries, **extra):
    storage = [
        {"slot": str(slot), "type": kind} | ({} if written is None else {"written": written})
        for slot, kind, written in entries
    ]
    return {"storage": storage, "types": TYPES, **extra}


def contract(name="solc", version="0.8.28", code=b"\x00", **changes):
    compiler = Compiler("/bin/false", f"{version}+commit.0", name)
    values = {"settings": {}, "source": "source\n", "abi": [], "storage_layout": None} | changes
    return Generated(compiler, code=code, **values)


def test_storage_facts_list_every_slot_of_a_variable():
    facts = storage_facts(layout((1, "pairs", True), (0, "map", False), exact=True))
    assert facts == {
        "mappings": [
            {"slots": ["0x0"], "written": False},
            {"slots": ["0x1", "0x3", "0x5"], "written": True},
        ],
        "values": [{"slots": ["0x2", "0x4", "0x6"], "written": True}],
        "exact": True,
    }


@pytest.mark.parametrize("order", [(True, False), (False, True)])
def test_variables_in_one_slot_are_written_together(order):
    facts = storage_facts(layout(*((3, "half", written) for written in order)))
    assert facts["values"] == [{"slots": ["0x3"], "written": True}]


def named(label, size, **more):
    return {"label": label, "encoding": "inplace", "numberOfBytes": str(size), **more}


def test_variables_have_the_types_of_their_first_slot():
    types = {
        "address": named("address", 20),
        "bool": named("bool", 1),
        "bytes32": named("bytes32", 32),
        "flags": named("bool[70]", 96, base="bool"),
        "long": named("bytes32[1000000000]", 32 * 10**9, base="bytes32"),
        "map": named("mapping", 32, key="address", value="flags") | {"encoding": "mapping"},
        "huge": named("mapping", 32, key="address", value="long") | {"encoding": "mapping"},
    }
    places = [
        ("address", 0, 0),
        ("bool", 0, 20),
        ("map", 1, 0),
        ("huge", 2, 0),
        ("flags", 3, 0),
        ("address", 1 << 64, 0),
    ]
    storage = [{"type": t, "slot": str(slot), "offset": offset} for t, slot, offset in places]
    facts = storage_facts({"storage": storage, "types": types})
    mapping, huge = facts["mappings"]
    packed, flags, hashed = facts["values"]
    assert packed == {"slots": ["0x0"], "types": {"": "address", ".20": "bool"}}
    assert mapping["types"] == {"/key": "address"} | {
        f"/value{f'+{n // 32}' * (n > 31)}{f'.{n % 32}' * (n % 32 > 0)}": "bool" for n in range(70)
    }
    # The last of its slots has room for more than is there.
    assert flags["slots"] == ["0x3", "0x4", "0x5"] and len(flags["types"]) == 32
    # Too long to list, and a slot that no skeleton can declare.
    assert huge == {"slots": ["0x2"]} and hashed == {"slots": [hex(1 << 64)]}


@pytest.mark.parametrize("members", [["list"], ["list", "word"], ["word", "list"], ["map"]])
def test_a_struct_that_contains_itself_has_slots_and_no_types(members):
    """`struct Node { Node[] children; }` is a type of Solidity, and its values have no end."""
    types = {
        "word": named("uint256", 32),
        "list": named("struct C.Node[]", 32, base="node") | {"encoding": "dynamic_array"},
        "map": named("mapping", 32, key="word", value="node") | {"encoding": "mapping"},
        "node": named("struct C.Node", 32 * len(members))
        | {"members": [{"type": t, "slot": str(n), "offset": 0} for n, t in enumerate(members)]},
    }
    storage = [
        {"type": "node", "slot": "0", "offset": 0},
        {"type": "word", "slot": "5", "offset": 0},
    ]
    facts = storage_facts({"storage": storage, "types": types})
    found = {fact["slots"][0]: fact.get("types") for kind in KINDS for fact in facts[kind]}
    own = {"word": {"": "uint256"}}
    assert found == {hex(n): own.get(t) for n, t in enumerate(members)} | {"0x5": own["word"]}


def test_facts_that_are_not_known_are_left_out():
    assert storage_facts(None) is None
    facts = storage_facts(layout((0, "word", None)))
    assert facts == {"mappings": [], "values": [{"slots": ["0x0"]}], "exact": False}
    namespaced = storage_facts(layout(namespaces=["0x00AB00"]))
    assert namespaced["namespaces"] == ["0xab00"]
    assert fixture(contract(name="vyper"))["truth"] == {}


def test_a_layout_with_too_many_slots_is_not_judged():
    """Vyper has room for an array of a billion elements, and a fixture has a line for each slot."""
    entries = layout((0, "word", None), (1, "pairs", None))
    for count, is_judged in ((2000, True), (10**9, False)):
        types = {**TYPES, "pairs": {**TYPES["pairs"], "numberOfBytes": str(64 * count)}}
        assert (storage_facts({**entries, "types": types}) is not None) == is_judged


def test_fixture_separates_code_from_data():
    # CALL, then a separator and data that contains SELFDESTRUCT.
    code = bytes.fromhex("f100feff")
    truth = fixture(contract(code=code, own_instructions=2))["truth"]
    assert truth == {"code_length": 2, "operations": ["call"]}


def test_fixture_drops_only_names_and_source_types_of_parameters():
    parameter = {"name": "a", "type": "address", "internalType": "contract A", "indexed": True}
    nested = {"name": "t", "type": "tuple", "internalType": "struct T", "components": [parameter]}
    item = {"type": "event", "name": "E", "anonymous": False, "inputs": [nested]}
    kept = {"type": "tuple", "components": [{"type": "address", "indexed": True}]}
    assert fixture(contract(abi=[item]))["abi"] == [item | {"inputs": [kept]}]


def test_write_suite_replaces_contracts_but_not_the_known_errors(tmp_path, monkeypatch, capsys):
    new = [contract(code=b"\x01"), contract("vyper", "0.4.0", code=b"\x02")]
    calls = []

    def generate(compilers, count, *, seed, jobs):
        calls.append((compilers, count, seed, jobs))
        return new, {"stack too deep": 1}

    monkeypatch.setattr(regression_suite, "generate_contracts", generate)
    monkeypatch.setattr(cli, "load_compiler", lambda path: path)
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "old.json").write_text("{}")
    (tmp_path / "known-errors.json").write_text("known")
    arguments = ["--out", str(tmp_path), "--seed", "7", "--solc", "a", "--vyper", "b"]
    assert cli.main(["generate-suite", *arguments]) == 0

    assert calls == [(["a", "b"], 2, 7, 4)]
    names = [
        f"00-solc-0.8.28-{keccak_hex(bytes([1]))[2:10]}",
        f"01-vyper-0.4.0-{keccak_hex(bytes([2]))[2:10]}",
    ]
    files = {str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file()}
    assert files == {
        "known-errors.json",
        *(f"contracts/{name}.json" for name in names),
        f"sources/{names[0]}.sol",
        f"sources/{names[1]}.vy",
    }
    assert (tmp_path / "known-errors.json").read_text() == "known"
    assert json.loads(capsys.readouterr().out) == {
        "contracts": 2,
        "bytecode_bytes": 2,
        "rejected": {"stack too deep": 1},
    }


def test_added_contracts_follow_those_that_are_there(tmp_path, monkeypatch, capsys):
    def files():
        return {str(p.relative_to(tmp_path)): p.read_text() for p in tmp_path.rglob("*.*")}

    drawn = [contract(code=b"\x01"), contract("solar", "0.8.39", code=b"\x02")]
    monkeypatch.setattr(
        regression_suite, "generate_contracts", lambda compilers, *_, **__: ([compilers.pop()], {})
    )
    monkeypatch.setattr(cli, "load_compiler", lambda path: drawn[int(path)])
    arguments = ["generate-suite", "--out", str(tmp_path), "--seed", "7", "--solc"]
    # There is nothing to keep yet.
    assert cli.main([*arguments, "0", "--add"]) == 0
    before = files()
    assert [name.split("-")[0] for name in sorted(before)] == ["contracts/00", "sources/00"]
    assert cli.main([*arguments, "1", "--add"]) == 0
    after = files()
    assert before.items() < after.items()
    name = f"01-solar-0.8.39-{keccak_hex(bytes([2]))[2:10]}"
    assert after.keys() - before.keys() == {f"contracts/{name}.json", f"sources/{name}.sol"}
    # Without the option, only the new one is left, and counts from zero.
    assert cli.main([*arguments, "1"]) == 0
    assert sorted(files()) == [n.replace("/01-", "/00-") for n in sorted(after.keys() - before)]
    capsys.readouterr()


def test_same_contracts_give_the_same_files(tmp_path, monkeypatch):
    monkeypatch.setattr(
        regression_suite, "generate_contracts", lambda *_args, **_options: ([contract()], {})
    )
    texts = []
    for _ in range(2):
        write_suite(tmp_path, [], seed=1)
        texts.append({p.name: p.read_text() for p in tmp_path.rglob("*.*") if p.is_file()})
    assert texts[0] == texts[1] and len(texts[0]) == 2


def test_the_contracts_in_git_have_the_types_of_their_variables():
    count = 0
    for file in (SUITE / "contracts").iterdir():
        storage = json.loads(file.read_text())["truth"].get("storage", {})
        for kind in ("mappings", "values"):
            for variable in storage.get(kind, ()):
                is_mapping = "/key" in variable.get(
                    "types", {"/key": ""} if kind == "mappings" else {}
                )
                assert is_mapping == (kind == "mappings"), (file, variable)
                count += "types" in variable
    assert count > 200


def test_the_names_in_git_match_the_code():
    files = sorted((SUITE / "contracts").iterdir())
    assert files
    for file in files:
        entry = json.loads(file.read_text())
        codehash = keccak_hex(bytes.fromhex(entry["bytecode"][2:]))
        assert re.fullmatch(rf"\d\d-(solc|solar|vyper)-[\d.]+-{codehash[2:10]}", file.stem)
        assert entry["compiler"].split("+")[0] == " ".join(file.stem.split("-")[1:3])
