"""Offline tests for generated functions that do something else at certain sizes."""

from __future__ import annotations

import json
import random
import re
import sqlite3

import pytest
from test_generated import _installed_solc, write_solc

from evm_atlas import cli, generated
from evm_atlas.eval_loop import abi_names
from evm_atlas.generated_sizes import _DYNAMIC, SizeGenerator
from evm_atlas.split import BlindCatalogError, mark_split

FUNCTION = re.compile(r"function (odd|plain)_(([a-z]+)\d+_\w+)\((.*)\) external(.*) \{ (.*) \}")


def pairs(seed):
    """The two forms of each function in a contract, as `name -> form -> (kind, head, body)`."""
    found = {}
    for form, name, kind, parameters, modifiers, body in FUNCTION.findall(
        SizeGenerator(random.Random(seed)).source()
    ):
        found.setdefault(name, {})[form] = kind, parameters, modifiers, body
    return found


def test_each_function_stands_next_to_one_without_its_condition():
    kinds, effects = set(), set()
    for seed in range(60):
        made = pairs(seed)
        assert made == pairs(seed) and len(made) == 6
        for forms in made.values():
            kind, parameters, _, odd = forms["odd"]
            assert forms["plain"][:2] == (kind, parameters)
            plain = forms["plain"][3].strip()
            effect = odd.removesuffix(plain.split("; ", 1)[-1] if kind == "answer" else plain)
            assert effect != odd, "both end in the same way"
            assert re.search(r"length|_both|_word", effect)
            assert not re.search(r"77|owner|size", plain)
            kinds.add(kind)
            effects.add(re.search(r"require\((?!done)|owner|77", effect)[0])
    assert len(effects) == 3
    assert kinds == {
        *("exact", "order", "modulo", "product", "calldata", "stored", "answer"),
        *("joined", "counted", "alike", "sum", "then", "chain"),
        *("place", "inside", "further", "shared", "swapped"),
    }


def test_conditions_on_places_ask_for_the_offsets_of_texts_and_lists():
    kinds = set()
    for seed in range(200):
        for forms in pairs(seed).values():
            kind, parameters, _, body = forms["odd"]
            asked = [int(at) for at in re.findall(r"_word\((\d+)\)", body)]
            named = [parameter.split()[0] for parameter in parameters.split(", ")]
            if not asked:
                assert kind not in ("place", "inside", "further", "shared", "swapped")
                continue
            kinds.add(kind)
            offsets = [4 + 32 * at for at, name in enumerate(named) if name in _DYNAMIC]
            assert set(asked) <= set(offsets) and asked[0] == offsets[0]
            if kind in ("shared", "swapped"):  # a place is never asked for twice
                assert len(set(asked)) == 2
            else:
                (place,) = re.findall(r"_word\(\d+\) [=!<>]+ (\d+)", body)
                more = int(place) - 32 * len(named)
                assert more in (1, 32, 64, 100, 320) if kind == "further" else more == 0
    assert len(kinds) == 5


def test_two_lengths_that_are_joined_are_not_the_same():
    # One length is never 4 and 256, so the plain function would be right about it.
    found = [
        re.search(r"_both\((.+?), \d+, (.+?), \d+\)", forms["odd"][3])
        for seed in range(200)
        for forms in pairs(seed).values()
        if forms["odd"][0] == "joined"
    ]
    assert len(found) > 20 and all(match[1] != match[2] for match in found)


def test_no_condition_asks_for_more_items_than_a_list_gets():
    """Otherwise the function would do the same as the one without the condition."""
    seen = set()
    for seed in range(400):
        for forms in pairs(seed).values():
            kind, parameters, _, body = forms["odd"]
            condition = body.partition(";")[0]
            for name in re.findall(r"\w+\[\] calldata (\w+)", parameters):
                for length in re.findall(
                    rf"\b{name}\.length(?: \* 32)?(?: [=<>]+ |, )(\d+)", condition
                ):
                    assert int(length) < 32 * 256 if kind == "product" else int(length) <= 200
                    seen.add(kind)
    assert {"exact", "order", "product", "joined"} <= seen


def test_a_contract_only_has_what_it_uses():
    for seed in range(60):
        source = SizeGenerator(random.Random(seed)).source()
        for declared, used in (
            ("address internal owner;", "owner ="),
            ("uint256 internal counter;", "counter +="),
        ):
            assert (declared in source) == (used in source)
        assert ("setText" in source) == ("string internal text;" in source) == ("(text)" in source)
        for helper in ("_both", "_word"):
            assert (f"function {helper}" in source) == (source.count(f"{helper}(") > 1)


def test_the_layout_says_that_every_variable_is_written():
    generator = SizeGenerator(random.Random(1))
    assert generator.storage_truth(None, None) is None
    truth = generator.storage_truth({"storage": [{"label": "owner"}], "types": None}, None)
    assert truth["storage"] == [{"label": "owner", "written": True}]
    assert (truth["types"], truth["exact"]) == ({}, True)


@pytest.mark.skipif(_installed_solc() is None, reason="needs solc")
def test_solc_accepts_every_program_and_no_stricter_mutability():
    compiler = _installed_solc()
    contracts, rejected = generated.generate_contracts([compiler], 6, seed=1, only="sizes")
    assert rejected == {}
    for made in contracts:
        assert made.storage_layout["exact"]
        names = {item["name"].split("_")[0] for item in made.abi}
        assert {"odd", "plain"} <= names <= {"odd", "plain", "setText"}


@pytest.mark.parametrize("version", ["0.6.12+commit.27d51765", "vyper"])
def test_only_compilers_that_know_the_syntax_are_accepted(tmp_path, version):
    compiler = generated.Compiler("path", "0.4.3" if version == "vyper" else version)
    if version == "vyper":
        compiler = generated.Compiler("path", "0.4.3", "vyper")
    with pytest.raises(ValueError, match=r"need solc 0\.7\.0"):
        generated.generate_contracts([compiler], 1, seed=1, only="sizes")


def test_the_command_passes_the_option_on(tmp_path, monkeypatch, capsys):
    seen = []

    def generate(compiler, rng, *, rare, only):
        seen.append((rare, only))
        return generated.Generated(compiler, {}, "source", b"\x01", [], None)

    monkeypatch.setattr(generated, "generate_contract", generate)
    monkeypatch.setattr(generated, "ingest_verified_contracts", lambda *_, **__: None)
    monkeypatch.setattr(generated, "find_rust_cli", lambda: None)
    argv = ["generate-catalog", "--db", str(tmp_path / "g.db"), "--count", "1", "--seed", "1"]
    solc = write_solc(tmp_path / "solc", {})
    for only in ("sizes", "flags"):
        assert cli.main([*argv, f"--{only}", "--solc", solc]) == 0
        assert seen.pop() == (False, only)
    with pytest.raises(SystemExit):
        cli.main([*argv, "--sizes", "--flags", "--solc", solc])
    capsys.readouterr()


def test_the_names_of_a_catalog_can_be_imported(tmp_path, capsys):
    db = tmp_path / "names.db"
    mark_split(db, "dev")
    struct = {"type": "tuple[]", "components": [{"type": "uint"}, {"type": "address"}]}
    abi = [
        {"type": "function", "name": "take", "inputs": [struct, {"type": "bytes"}]},
        {"type": "event", "name": "Taken", "inputs": [{"type": "uint8", "indexed": True}]},
        {"type": "error", "name": "Refused", "inputs": []},
        {"type": "constructor", "inputs": [{"type": "address"}]},
        {"type": "fallback"},
    ]
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE verified_ground_truth (codehash, abi_json)")
    rows = [("0x1", json.dumps(abi)), ("0x2", json.dumps(abi[:1])), ("0x3", None)]
    conn.executemany("INSERT INTO verified_ground_truth VALUES (?, ?)", rows)
    conn.commit()
    conn.close()
    names = ["Refused()", "Taken(uint8)", "take((uint256,address)[],bytes)"]
    assert abi_names(db) == names
    assert cli.main(["abi-names", "--db", str(db)]) == 0
    assert capsys.readouterr().out.splitlines() == names
    mark_split(tmp_path / "blind.db", "holdout")
    with pytest.raises(BlindCatalogError):
        abi_names(tmp_path / "blind.db")
