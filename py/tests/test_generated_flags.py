"""Offline tests for generated functions that use numbers and flags in the same way."""

from __future__ import annotations

import json
import random
import re

import pytest
from test_generated import _installed_solc

from evm_atlas import generated
from evm_atlas.generated_flags import _USES, FlagGenerator

FUNCTION = re.compile(
    r"function (number|flag)(\d+)_([a-z]+)\((.*)\) external(.*) returns .* \{ (.*) \}"
)


def contract(seed):
    generator = FlagGenerator(random.Random(seed))
    return generator, generator.source()


def test_each_number_stands_next_to_a_flag_that_is_used_in_the_same_way():
    seen = set()
    for seed in range(80):
        _, source = contract(seed)
        assert source == contract(seed)[1]
        pairs = {}
        for kind, number, use, parameters, level, body in FUNCTION.findall(source):
            pairs.setdefault((number, use), {})[kind] = parameters, level, body
        assert len(pairs) == 5
        for (number, use), pair in pairs.items():
            seen.add(use)
            assert pair["number"][:2] == pair["flag"][:2]  # same parameters and mutability
            numbers, flags = (re.sub(r"take_\w+", "take", pair[k][2]) for k in ("number", "flag"))
            numbers = re.sub(r"uint(?:8|256)\((number\d)\)", r"\1", numbers)
            flags = re.sub(r"\((flag\d) \? 1 : 0\)", r"\1", flags).replace("false", "0")
            assert numbers.replace("Stage.None", "0").replace("number", "flag") == flags
            for kind in pair:  # nothing else reads the variable
                assert len(re.findall(rf"\b{kind}{number}\b", source)) == 1 + len(
                    re.findall(rf"\b{kind}{number}\b", pair[kind][2])
                )
    assert seen == set(_USES)


def test_variables_have_all_types_and_places():
    declared = [
        re.findall(r"(\S+) internal ((?:number|flag|beside)\w+);", contract(seed)[1])
        for seed in range(80)
    ]
    types = {kind for contract in declared for kind, name in contract if name.startswith("number")}
    assert {"uint8", "uint16", "Stage", "uint8)", "uint16)", "Stage)"} == types
    assert {kind for c in declared for kind, name in c if name.startswith("flag")} == {
        "bool",
        "bool)",
    }
    firsts = {contract[0][1].rstrip("0123456789") for contract in declared}
    assert {"number", "flag", "beside"} <= firsts


def test_the_layout_says_what_is_written():
    for seed in range(40):
        generator, source = contract(seed)
        labels = re.findall(r" internal (\w+);", source)
        truth = generator.storage_truth(
            {"storage": [{"label": at} for at in labels], "types": None}, None
        )
        written = {entry["label"] for entry in truth["storage"] if entry["written"]}
        assert written == {
            label for label in labels if label.endswith(("Copy", "Of")) or label == "total"
        }
        assert (truth["types"], truth["exact"], truth["namespaces"]) == ({}, True, [])
    assert generator.storage_truth(None, None) is None


@pytest.mark.skipif(_installed_solc() is None, reason="needs solc")
def test_solc_accepts_every_program_and_no_stricter_mutability():
    contracts, rejected = generated.generate_contracts(
        [_installed_solc()], 12, seed=1, only="flags"
    )
    assert rejected == {}
    for made in contracts:
        types = {entry["label"]: entry["type"] for entry in made.storage_layout["storage"]}
        for label, kind in types.items():
            if re.fullmatch(r"flag\d", label):
                assert kind == "t_bool"
            if re.fullmatch(r"number\d", label):
                assert kind in ("t_uint8", "t_uint16") or kind.startswith("t_enum")
        assert "t_bool" in types.values() and json.dumps(made.abi)


def test_older_compilers_are_refused():
    compiler = generated.Compiler("path", "0.4.26+commit.4563c3fc")
    with pytest.raises(ValueError, match=r"with flags need solc 0\.5\.0"):
        generated.generate_contracts([compiler], 1, seed=1, only="flags")
