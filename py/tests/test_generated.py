"""Generated catalogs: reproducible sources, usable ground truth, and what is rejected."""

import json
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from evm_atlas import cli, generated
from evm_atlas.code_truth import own_code
from evm_atlas.generated import (
    Compiler,
    load_compiler,
    random_settings,
    random_yul_steps,
    rare_settings,
)
from evm_atlas.split import keccak_hex

VERSIONS = [
    (0, 4, 22),
    (0, 5, 0),
    (0, 6, 0),
    (0, 7, 0),
    (0, 8, 0),
    (0, 8, 13),
    (0, 8, 28),
    (0, 8, 29),
]


def source(seed, version=(0, 8, 28)):
    return generator(seed, version).source()


def generator(seed, version=(0, 8, 28)):
    return generated._Generator(random.Random(seed), version)


def body_of(text):
    """The part that describes `Generated` itself, without the contracts it deploys."""
    return text[re.search(r"^contract Generated (layout at \w+ )?\{", text, re.M).start() :]


def names(text, pattern):
    return re.findall(pattern, body_of(text), re.M)


@pytest.mark.parametrize("version", VERSIONS)
def test_every_declared_item_is_used(version):
    for seed in range(30):
        contract = generator(seed, version)
        text = body_of(contract.source())
        for variable, visibility in [
            (name, visibility) for visibility, name in names(text, r" (public|internal) (var\d+);$")
        ]:
            assert visibility == "public" or len(re.findall(rf"\b{variable}\b", text)) > 1
        assert names(text, r"^event (\w+)") == [event.name for event in contract.events]
        for event in contract.events:
            assert f"emit {event.name}(" in text or f", {event.hash}" in text
        assert names(text, r"^error (\w+)") == [error.name for error in contract.errors]
        for error in contract.errors:
            assert (
                f"revert {error.name}(" in text
                or f"mstore(0x00, {error.hash[:10]}" in text
                or (f"mstore(add(pointer, 0x00), {error.hash[:10]}" in text)
            )


def by_hand(version=(0, 8, 28)):
    """A contract whose next statements are all inline assembly."""
    contract = generator(0, version)
    contract.uses_assembly = True
    contract.picks_assembly = lambda variable=None: True
    return contract


def test_hand_written_errors_revert_with_the_abi_encoding():
    signature = generated._Signature("Failed", ["uint256", "address"])
    assert signature.hash[:10] == "0x" + keccak_hex(b"Failed(uint256,address)")[2:10]
    seen = set()
    for attempt in range(20):
        contract = by_hand()
        contract.rng = random.Random(attempt)
        code = contract.raise_error(signature)
        memory, pointer = bytearray(256), 0x80
        words = {"word0": b"\x11" * 32, "word1": b"\x22" * 32}
        for base, offset, value in re.findall(
            r"mstore\((?:(add)\(pointer, )?(0x\w+)\)?, (\w+)\)", code
        ):
            data = words.get(value) or int(value, 16).to_bytes(32, "big")
            place = int(offset, 16) + (pointer if base else 0)
            memory[place : place + 32] = data
        base, start, size = re.search(
            r"revert\((?:(add)\(pointer, )?(0x\w+)\)?, (\w+)\)", code
        ).groups()
        place = int(start, 16) + (pointer if base else 0)
        expected = bytes.fromhex(signature.hash[2:10]) + words["word0"] + words["word1"]
        assert memory[place : place + int(size, 16)] == expected
        seen.add((bool(base), start))
    assert seen == {(False, "0x1c"), (False, "0x00"), (True, "0x00")}


def rare_generator(seed, version=(0, 8, 28), *, create2=True):
    return generated._Generator(random.Random(seed), version, create2=create2, rare=True)


@pytest.mark.parametrize("create2", [True, False])
def test_packed_errors_are_chosen_by_the_place_of_the_word(create2):
    """Both are raised, each by one value of the parameter, and nothing else raises them."""
    contracts = [rare_generator(seed, create2=create2) for seed in range(60)]
    packed = [contract for contract in contracts if contract.packed]
    assert len(packed) > 5
    fronts = set()
    for contract in packed:
        selectors = [error.hash[2:10] for error in contract.packed]
        assert contract.packed == contract.errors[:2]
        text = body_of(contract.source())
        for error in contract.packed:
            assert f"error {error.name}();" in text
            assert f"revert {error.name}(" not in text
        raised = re.findall(
            r"uint256 word0 = (free\d+); assembly [^{]*\{ "
            r"mstore\((\w+)\((\d), iszero\(word0\)\), 0x(\w{16})\) revert\(0x1c, 0x04\)",
            text,
        )
        assert raised
        for _, operation, operand, word in raised:
            assert operation == ("shl" if create2 else "mul")
            seen = []
            for parameter in (0, 1):
                chosen = int(parameter == 0)
                at = chosen << int(operand) if create2 else chosen * int(operand)
                memory = bytearray(64)
                memory[at : at + 32] = bytes.fromhex(word).rjust(32, b"\0")
                seen.append(memory[0x1C:0x20].hex())
            assert sorted(seen) == sorted(selectors)
            fronts.add(seen.index(selectors[0]))
    assert fronts == {0, 1}


def crowded_generator(seed, *, crowded=True, version=(0, 8, 28)):
    return generated._Generator(
        random.Random(seed), version, create2=True, rare=True, crowded=crowded
    )


def test_crowded_functions_keep_all_variables_alive():
    seen = 0
    for seed in range(40):
        text = crowded_generator(seed).source()
        assert "crowd0" not in crowded_generator(seed, crowded=False).source()
        for line in text.splitlines():
            if "uint256 crowd0" not in line:
                continue
            seen += 1
            names = re.findall(r"uint256 (crowd\d+) =", line)
            assert 12 <= len(names) == len(set(names)) <= 24
            given, used = re.search(
                r"abi\.encode\((free\d+), 0\).*require\((crowd[^!]*) !=", line
            ).groups()
            assert used.split(" ^ ") == names
            assert line.count(f"abi.encode({given}, ") == len(names)
            # solc cannot move variables of a function that calls itself.
            name = re.search(r"function (\w+)\(", line)[1]
            assert line.count(f"{name}(") == 1
    assert seen > 10


def test_assembly_of_crowded_contracts_keeps_out_of_private_memory():
    """One block that solc cannot trust is enough for it to keep nothing in memory."""
    blocks = 0
    for seed in range(60):
        text = body_of(crowded_generator(seed).source())
        for start, code in re.findall(r"assembly ([^{]*)\{(.*?)\} \}", text):
            if "mstore" not in code:
                continue
            blocks += 1
            assert start == '("memory-safe") '
            for address in re.findall(r"mstore\((0x\w+),", code):
                assert int(address, 16) <= 0x24  # so the word ends in front of 0x44, or
                assert int(address, 16) + 32 <= 0x40 or "revert" in code
    assert blocks > 50


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ({"viaIR": True, "optimizer": {"enabled": True}}, True),
        ({"optimizer": {"enabled": True}}, False),
        ({"viaIR": True, "optimizer": {"enabled": False}}, False),
        (
            {
                "viaIR": True,
                "optimizer": {
                    "enabled": True,
                    "details": {"yulDetails": {"stackAllocation": False}},
                },
            },
            False,
        ),
        ({"viaIR": True, "optimizer": {"enabled": True, "details": {"cse": True}}}, True),
    ],
)
def test_solc_moves_variables_only_with_these_settings(settings, expected):
    assert generated._moves_variables(settings) is expected


def test_only_rare_contracts_that_solc_can_compile_are_crowded(tmp_path, monkeypatch):
    output = {"errors": [{"severity": "error", "message": "stop here"}]}
    compiler = load_compiler(write_solc(tmp_path / "solc", output))
    drawn = []

    class Recorder(generated._Generator):
        def __init__(self, *args, **options):
            if "depth" not in options:
                drawn.append(options["crowded"])
            super().__init__(*args, **options)

    monkeypatch.setattr(generated, "_Generator", Recorder)
    for name in ("random_settings", "rare_settings"):
        settings = {"optimizer": {"enabled": True}, "viaIR": True}
        monkeypatch.setattr(generated, name, lambda *_, settings=settings: settings)
    for rare in (False, True):
        drawn.clear()
        for seed in range(12):
            generated.generate_contract(compiler, random.Random(seed), rare=rare)
        assert set(drawn) == ({False, True} if rare else {False})
    settings.pop("viaIR")
    drawn.clear()
    for seed in range(12):
        generated.generate_contract(compiler, random.Random(seed), rare=True)
    assert set(drawn) == {False}


def test_packed_errors_need_the_option():
    for seed in range(30):
        assert not generator(seed).packed
        # `rare` changes nothing where there is neither assembly nor a key that could use it.
        plain = source(seed, (0, 6, 0))
        if "mapping(string" not in plain:
            assert rare_generator(seed, (0, 6, 0), create2=False).source() == plain


def test_some_rare_contracts_read_slots_at_the_hash_of_a_text():
    sources = [body_of(rare_generator(seed).source()) for seed in range(60)]
    using = [text for text in sources if "load_at(" in text]
    assert len(using) > 3
    for text in using:
        assert text.count("function load_at(bytes32 slot)") == 1
        # The text is a variable: a literal would be hashed at compile time.
        assert re.search(r"load_at\(keccak256\(abi\.encode\((namespace\d\(\)\.)?var\d", text)
        assert "assembly" in text
    assert not any("load_at(" in body_of(source(seed)) for seed in range(60))
    # A mapping would show the order in which the compiler hashes, so some contracts have none.
    without = [rare_generator(seed) for seed in range(120)]
    without = [g for g in without if not g.has_mappings]
    assert any("load_at(" in g.source() for g in without)
    kinds = {kind for g in without for v in g.variables for kind in (*v.keys, v.value)}
    assert not kinds & {generated._SET, generated._LEDGER}
    assert not any(v.keys for g in without for v in g.variables)
    assert all(generator(seed).has_mappings for seed in range(60))


def test_rare_contracts_have_keys_of_whole_words():
    keys = []
    for seed in range(300):  # about 0.43 keys each, in any draw of the generator
        assert "string(abi.encode(" not in body_of(source(seed))
        rare = body_of(rare_generator(seed).source())
        for line in rare.splitlines():
            # Up to the parenthesis that closes `string(`.
            for start in (found.end() for found in re.finditer(r"string\(abi\.encode\(", line)):
                assert line[: start - len("string(abi.encode(")].endswith("[")
                depth, commas, at = 1, 0, start
                while depth:
                    depth += {"(": 1, ")": -1}.get(line[at], 0)
                    commas += line[at] == "," and depth == 1
                    at += 1
                assert line[at : at + 2] == ")]"
                keys.append(commas + 1)
    assert set(keys) == {1, 2, 3} and len(keys) > 100


def test_hand_written_logs_have_the_topics_of_the_event():
    event = generated._Signature("Moved", ["address", "uint256", "bool"], frozenset({0, 2}))
    code = by_hand().log(event)
    assert re.search(rf"log3\(.*0x20, {event.hash}, word0, word2\)", code)
    assert re.search(r"mstore\(.*0x00\)?, word1\)", code)


def test_strings_and_packed_members_are_left_to_solidity():
    contract = generator(0)
    contract.uses_assembly = True
    text = generated._Signature("Said", ["string"])
    variable = generated._Variable
    for seed in range(20):
        contract.rng = random.Random(seed)
        assert contract.log(text).startswith("emit ")
        assert contract.raise_error(text).startswith("revert ")
        for unsupported in (
            variable("a", ("string",), "", "uint256"),
            variable("a", (), "[]", "uint256"),
            variable("a", (), "", "Record"),
            variable("a", (), "", "uint8", "namespace0"),
        ):
            assert not contract.picks_assembly(unsupported)


def test_source_depends_only_on_seed_and_version():
    assert source(1) == source(1)
    assert source(1) != source(2)


@pytest.mark.parametrize("version", VERSIONS)
def test_only_uses_what_the_version_supports(version):
    text = "\n".join(source(seed, version) for seed in range(30))
    assert ("\nerror " in text) == (version >= (0, 8, 4))
    assert (" immutable " in text) == (version >= (0, 6, 5))
    assert ("unchecked {" in text) == (version >= (0, 8, 0))
    assert ("receive()" in text) == (version >= (0, 6, 0))
    assert ("\nfunction() external" in text) == (version < (0, 6, 0))
    drawn = [random_settings(random.Random(seed), version) for seed in range(200)]
    assert any("viaIR" in s for s in drawn) == (version >= (0, 8, 13))
    assert ("s.slot := slot" in text) == (version >= (0, 7, 0))
    assert ("sstore(" in text) == (version >= (0, 7, 0))
    assert ('("memory-safe")' in text) == (version >= (0, 8, 13))
    assert (" layout at " in text) == (version >= (0, 8, 29))
    assert (" calldata " in text) == (version >= (0, 6, 9))
    forks = {s["evmVersion"] for s in drawn if "evmVersion" in s}
    assert forks == {f for f, first in generated._EVM_VERSIONS.items() if version >= first}


def test_checks_can_pass_and_fail():
    """Each compares a parameter nothing else uses with something that does not mention it."""
    for seed in range(30):
        text = source(seed)
        conditions = re.findall(r"(?:require\(|if \()(free\d+) (==|!=|<|>) (.*)", text)
        assert conditions
        for name, operator, rest in conditions:
            assert not rest.startswith(name)
            if operator in "<>":
                assert int(re.match(r"\d+", rest)[0]) > 0
        for line in text.splitlines():
            used = re.findall(r"(?:require\(|if \(|i < )(free\d+)\b", line)
            assert len(used) == len(set(used))


def test_writes_do_not_store_what_is_there_already():
    """The optimizer deletes such a write, and the function that does it is `view` then."""
    for seed in range(60):
        text = source(seed)
        for name, value in re.findall(r"\b(var\d+) = (.*?);", text):
            assert not re.search(rf"\b(load_)?{name}\b", value)
        for added in re.findall(r"sstore\(slot, add\(sload\(slot\), (.*?)\)\) ", text):
            assert re.fullmatch(r"or\(word\d, 1\)", added)


def test_checked_arithmetic_cannot_always_overflow():
    for seed in range(30):
        for right in re.findall(r" [-+*] ([^ )]+\)?)", body_of(source(seed))):
            assert right.startswith("argument") or right.startswith("uint256(0)")


def test_draws_every_construct():
    """One missing from all of these seeds is no longer generated."""
    text = "\n".join(source(seed) for seed in range(60))
    functions = re.findall(r"^function (\w+)\(.*?\{(.*)", text, re.M)
    assert any(f"{name}(" in body for name, body in functions)  # recursion
    for construct in (
        *(r"\btarget\(", r" catch \{", r"while \(", r"&& \(", r"\.length; i\+\+"),
        *(r"\.add\(", r"\.remove\(", r"\.rank\(", r"\.move\(", r"\.balances\["),
        *(r"^receive\(\)", r"^fallback\(\) external \{", r"^fallback\(\) external payable \{"),
        *(r"keccak256\(\"generated\.namespace", r"_SLOT = 0x", r"namespace\d\(\)\.var"),
        *("sha256", "ripemd160", r"\bdelete var", "Record storage", " locked "),
        *(r"revert\(0x1c, ", r"revert\(add\(pointer", r" log[1-4]\(0x00", r" log[1-4]\(add\("),
        *(r"load_var\d+\(", r"sstore\(var\d+\.slot, ", r"sstore\(keccak256\(0x00, 0x40\)"),
        *(r"call\(gas\(\)", r"mstore\(0x20, keccak256\(0x00, 0x40\)\)", r"place\.slot"),
    ):
        assert re.search(construct, text, re.M), construct


@pytest.mark.parametrize("version", VERSIONS)
def test_structs_need_the_newer_abi_coder(version):
    """The older one supports neither structs nor arrays of dynamic types."""
    signature = re.compile(
        r"^function function\d+_\w+\((.*?)\) public.*?(?: returns \((.*?)\))? \{"
    )
    unsupported = r"Record|Note|(string|bytes|\])\[|\]\["
    pragma = {True: "pragma experimental ABIEncoderV2;", False: "pragma abicoder v1;"}
    for structured in (True, False):
        text = "\n".join(
            generated._Generator(random.Random(seed), version, structured=structured).source()
            for seed in range(40)
        )
        found = [t for m in map(signature.match, text.splitlines()) if m for t in m.groups()]
        assert any(re.search(unsupported, types or "") for types in found) == structured
        assert (pragma[structured] in text) == (structured == (version < (0, 8, 0)))


def test_forks_that_solc_dropped_are_not_drawn():
    drawn = [random_settings(random.Random(seed), (0, 9, 0)) for seed in range(200)]
    forks = {s["evmVersion"] for s in drawn if "evmVersion" in s}
    assert forks == set(generated._EVM_VERSIONS) - {"byzantium"}


def test_the_older_abi_coder_is_only_drawn_where_it_exists():
    def drawn(version, **settings):
        draws = (random.Random(seed) for seed in range(50))
        return {generated._picks_newer_coder(rng, version, settings) for rng in draws}

    assert drawn((0, 4, 22)) == drawn((0, 8, 28)) == {True, False}
    assert drawn((0, 8, 28), viaIR=True) == drawn((0, 9, 0)) == {True}


def test_functions_return_many_types():
    text = "\n".join(source(seed) for seed in range(120))
    returned = {
        kind.removesuffix(" memory")
        for types in re.findall(r"^function function\d+.* returns \((.*?)\) \{", text, re.M)
        for kind in types.split(", ")
    }
    assert returned >= set(generated._INTERFACE_TYPES)
    assert returned >= {"string", "bytes", "Record", "Note", "string[]", "Record[]", "bytes[2]"}
    assert any(re.fullmatch(r"\w+\[\d\]\[\]", kind) for kind in returned)
    assert re.search(r"return \((namespace\d\(\)\.)?var\d+\)", text)  # all of a variable


def test_a_function_returns_as_many_values_as_it_declares():
    for seed in range(60):
        contract = generator(seed)
        kinds = ["uint256", "string[]", "Phase", "Note"]
        text = contract.conclude(kinds, 0, lambda kind: f"main_{kind}")
        assert re.search(r"return \(main_uint256, made1, [^;]*, made3\);$", text)
        assert "string[] memory made1 = new string[](free" in text and "Note memory made3;" in text


def test_conversions_keep_the_size_of_byte_strings():
    """solc converts between `bytesN` and an integer only if both have the same width."""
    convert = generator(0).convert
    assert convert("x", "uint256", "bytes16") == "bytes16(uint128(x))"
    assert convert("x", "bytes20", "address") == "address(uint160(uint256(uint160(x))))"
    assert convert("x", "int8", "int128") == "int128(int256(uint256(int256(x))))"
    assert convert("x", "uint24", "Phase") == "Phase((uint256(x)) % 3)"
    assert convert("x", "bytes32", "uint256") == "uint256(x)"


def test_deploys_each_child_with_the_arguments_of_its_constructor():
    depths = set()
    for seed in range(40):
        generator = generated._Generator(random.Random(seed), (0, 8, 28), create2=seed % 2 == 0)
        text = generator.source()
        assert ("{salt: " in text) <= generator.create2
        pending = [(generator, 0)]
        while pending:
            parent, depth = pending.pop()
            depths.add(depth)
            body = text.split(f"contract {parent.name} {{")[1].split("\ncontract ")[0]
            declared = re.search(r"^constructor\((.*?)\)", body, re.M)[1]
            assert [p.split()[0] for p in declared.split(", ") if p] == parent.constructor
            for child in parent.children:
                assert re.search(rf"new {child.name}(\{{salt: .*\}})?\(", body)
                pending.append((child, depth + 1))
    assert depths == {0, 1, 2}


def test_hashes_that_look_like_erc7201_count_as_such():
    text = next(t for t in map(str, range(9999)) if generated._keccak_int(t.encode()) & 0xFF == 0)
    contract = crowded_generator(1, crowded=False)
    contract.layout_base = None
    contract.namespaces = [generated._Namespace("N", name, False, []) for name in (text, "other")]
    probe = {"storage": [{"type": "t"}] * 2, "types": {"t": {"members": []}}}
    truth = contract.storage_truth({"storage": [], "types": {}}, probe)
    assert truth["namespaces"] == [hex(contract.namespaces[0].slot)]


def test_erc7201_slot():
    # The constant in OpenZeppelin's ERC20Upgradeable.
    slot = 0x52C63247E1F47DB19D5CE0460030C497F067CA4CEBF71BA98EEADABE20BACE00
    assert generated.erc7201_slot("openzeppelin.storage.ERC20") == slot


def test_storage_truth_places_the_namespaced_structs():
    generators = (_parsed(seed) for seed in range(200))
    generator = next(g for g in generators if [n.is_erc7201 for n in g.namespaces] == [True, False])
    first, second = generator.namespaces
    types = {
        "s1": {"members": [{"label": first.variables[0].name, "slot": "2", "type": "uint"}]},
        "s2": {"members": [{"label": second.variables[0].name, "slot": "0", "type": "uint"}]},
    }
    probe = {"storage": [{"type": "s1"}, {"type": "s2"}], "types": types}
    generator.written = {"var0", first.variables[0].name}
    plain = {"storage": [{"label": "var0", "slot": "0", "type": "uint"}], "types": {"uint": {}}}
    truth = generator.storage_truth(plain, probe)
    assert [(int(e["slot"]), e["written"]) for e in truth["storage"]] == [
        (0, True),
        (first.slot + 2, True),
        (second.slot, False),
    ]
    assert truth["namespaces"] == [hex(first.slot)] and first.slot & 0xFF == 0
    assert truth["types"].keys() == {"uint", "s1", "s2"}
    assert generator.storage_truth(None, None) is None  # before solc 0.5.13


def _parsed(seed):
    generator = generated._Generator(random.Random(seed), (0, 8, 28))
    generator.source()
    return generator


def test_constructors_read_no_immutables():
    for seed in range(60):
        for line in re.findall(r"^constructor.*", source(seed), re.M):
            assert "IMMUTABLE" not in line and "free" not in line


def test_locks_are_declared_and_only_transient_on_request():
    def locks(**options):
        texts = [
            generated._Generator(random.Random(seed), (0, 8, 28), **options).source()
            for seed in range(40)
        ]
        assert all((" locked " in t) == ("internal lock;" in t) for t in texts)
        return {t for text in texts for t in re.findall(r"^(.*) internal lock;$", text, re.M)}

    assert locks() == {"uint256", "bool"}
    assert locks(transient=True) == {"uint256", "uint256 transient"}


def test_calls_never_target_a_constant():
    """A constant can be the address of a precompile, and calling one changes no state."""
    calls = [t for seed in range(60) for t in re.findall(r"ICallee\((.*?)\)\.", source(seed))]
    assert calls
    assert all(
        re.search(r"argument|msg|block|var\d|namespace\d|IMMUTABLE", target) for target in calls
    )


def test_deploy_fills_in_immutables():
    runtime = {
        "object": "7f" + "00" * 32 + "5b" + "7f" + "00" * 32,
        "immutableReferences": {"7": [{"start": 1, "length": 32}, {"start": 35, "length": 32}]},
    }
    code = generated.deploy({"evm": {"deployedBytecode": runtime}})
    assert code[1:13] == bytes(12) and code[13:33].count(0) < 5  # an address
    assert code[1:33] == code[35:67]
    assert (code[0], code[33], code[34]) == (0x7F, 0x5B, 0x7F)
    # Solar pushes an address with 20 bytes. Writing 32 would move everything behind it.
    runtime = {
        "object": "73" + "00" * 20 + "5b",
        "immutableReferences": {"7": [{"start": 1, "length": 20}]},
    }
    assert generated.deploy({"evm": {"deployedBytecode": runtime}}) == (
        b"\x73" + code[13:33] + b"\x5b"
    )


def test_solar_is_known_by_the_version_that_it_stands_for(tmp_path):
    path = tmp_path / "solar"
    version = "0.8.39+commit.a849fe3d.solar.0.3.1"
    lines = (
        f"solar 0.3.1+commit.a849fe3d\nSolidity Version: 0.8.39\nSolc-Compatible Version: {version}"
    )
    path.write_text(f"#!{sys.executable}\nprint({lines!r})", encoding="utf-8")
    path.chmod(0o755)
    compiler = load_compiler(str(path))
    assert (compiler.name, compiler.full_version, compiler.version) == (
        "solar",
        version,
        (0, 8, 39),
    )


def write_solc(path, output, version="0.8.28+commit.7893614a"):
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"if '--version' in sys.argv: print('Version: {version}')\n"
        f"else: print({json.dumps(output)!r})\n"
    )
    path.chmod(0o755)
    return str(path)


def test_load_compiler(tmp_path):
    solc = write_solc(tmp_path / "solc", {})
    assert load_compiler(solc) == Compiler(solc, "0.8.28+commit.7893614a")
    assert load_compiler(solc).version == (0, 8, 28)
    with pytest.raises(ValueError, match="older than 0.4.22"):
        load_compiler(write_solc(tmp_path / "old", {}, "0.4.21+commit.dfe3193c"))
    with pytest.raises(ValueError, match="does not report"):
        load_compiler(write_solc(tmp_path / "other", {}, "unknown"))


@pytest.mark.parametrize(
    ("severity", "message", "expected"),
    [
        ("error", "Stack too deep, try removing locals", "stack too deep"),
        ("error", "Undeclared identifier.\nmore", "Undeclared identifier."),
        (
            "warning",
            "Function state mutability can be restricted to view",
            "Function state mutability can be restricted to view",
        ),
    ],
)
def test_rejects_programs_without_tight_ground_truth(tmp_path, severity, message, expected):
    output = {"errors": [{"severity": severity, "message": message}]}
    compiler = load_compiler(write_solc(tmp_path / "solc", output))
    assert generated.generate_contract(compiler, random.Random(1)) == expected


def test_rejects_code_that_could_not_be_deployed(tmp_path):
    def outcome(size):
        contract = {"abi": [], "evm": {"deployedBytecode": {"object": "5b" * size}}}
        output = {"contracts": {"generated.sol": {"Generated": contract}}}
        compiler = load_compiler(write_solc(tmp_path / "solc", output))
        return generated.generate_contract(compiler, random.Random(1))

    assert outcome(24_577) == "larger than EIP-170 allows"
    assert len(outcome(24_576).code) == 24_576


def test_crashing_solc_is_a_rejection(tmp_path):
    path = tmp_path / "solc"
    path.write_text("#!/bin/sh\necho Segfault\n")
    path.chmod(0o755)
    outcome = generated.generate_contract(Compiler(str(path), "0.8.28"), random.Random(1))
    assert outcome == "solc crashed or timed out"


def test_generate_catalog_replaces_rejected_programs(tmp_path, monkeypatch, capsys):
    calls = []

    def generate(compiler, rng, *, rare, only):
        assert only is None
        calls.append((compiler.path, rare))
        draw = rng.random()
        if draw < 0.5:
            return "stack too deep"
        return generated.Generated(compiler, {}, "source", repr(draw).encode(), [], None)

    ingested = {}

    def ingest(rows, truth, db_path, cli_bin, source):
        ingested.update(rows=rows, truth=truth, source=source)

    monkeypatch.setattr(generated, "generate_contract", generate)
    monkeypatch.setattr(generated, "ingest_verified_contracts", ingest)
    monkeypatch.setattr(generated, "find_rust_cli", lambda: None)
    solcs = [write_solc(tmp_path / name, {}) for name in ("a", "b")]
    db = tmp_path / "generated.db"
    argv = ["generate-catalog", "--db", str(db), "--solc", *solcs, "--count", "6", "--seed", "1"]
    assert cli.main(argv) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats == {"generated": 6, "rejected": {"stack too deep": len(calls) - 6}}
    assert set(calls) == {(solc, False) for solc in solcs}
    assert ingested["source"] == "generated"
    assert {row["address"] for row in ingested["rows"]} == set(ingested["truth"])
    split = sqlite3.connect(db).execute("SELECT value FROM catalog_meta").fetchone()
    assert split == ("dev",)

    first = ingested["rows"]
    calls.clear()
    assert cli.main([*argv, "--rare-settings"]) == 0
    assert ingested["rows"] == first
    assert {rare for _, rare in calls} == {True}


def test_a_compiler_that_rejects_everything_is_an_error(tmp_path):
    """solc 0.8.4 does so for a setting that it does not know. Drawing again would never end."""
    output = {"errors": [{"severity": "error", "message": 'Unknown key "inliner"'}]}
    compiler = load_compiler(write_solc(tmp_path / "solc", output))
    with pytest.raises(ValueError, match='solc rejected 200 .* Unknown key "inliner"'):
        generated.generate_contracts([compiler], 1, seed=1)


def test_all_workers_stop_once_a_compiler_gave_up(monkeypatch):
    runs = []

    def reject(*_, **__):
        runs.append(1)
        time.sleep(0.0001)  # a compiler does not hold the interpreter lock either
        return "ParserError"

    monkeypatch.setattr(generated, "generate_contract", reject)
    with pytest.raises(ValueError, match="rejected 200 programs"):
        generated.generate_contracts([Compiler("solc", "0.8.28")], 300, seed=1, jobs=4)
    assert len(runs) <= 4 * 200


@pytest.mark.parametrize("version", [*VERSIONS, (0, 6, 6), (0, 8, 35)])
def test_rare_settings_are_those_that_the_version_supports(version):
    drawn = [rare_settings(random.Random(seed), version) for seed in range(200)]
    assert any("debug" in s for s in drawn) == (version >= (0, 6, 3))
    assert any("viaSSACFG" in s for s in drawn) == (version >= (0, 8, 35))
    assert all({"viaIR", "experimental"} <= s.keys() for s in drawn if "viaSSACFG" in s)
    details = [s["optimizer"]["details"] for s in drawn if "details" in s["optimizer"]]
    assert bool(details) == (version >= (0, 5, 5))
    assert any("yul" in d for d in details) == (version >= (0, 6, 0))
    assert any("inliner" in d for d in details) == (version >= (0, 8, 5))
    pipelines = [d["yulDetails"].get("optimizerSteps") for d in details if d.get("yul")]
    assert any(p is not None for p in pipelines) == (version >= (0, 6, 7))
    metadata = [s["metadata"] for s in drawn if "metadata" in s]
    assert {m["bytecodeHash"] for m in metadata} == (
        {"none", "bzzr1"} if version >= (0, 6, 0) else set()
    )
    # solc refuses a hash in metadata that it does not append.
    without = [m for m in metadata if not m.get("appendCBOR", True)]
    assert bool(without) == (version >= (0, 8, 18))
    assert all(m["bytecodeHash"] == "none" for m in without)
    # via-IR needs the Yul optimizer to make room on the stack.
    assert all(s["optimizer"].get("details", {}).get("yul", True) for s in drawn if "viaIR" in s)


def _depth_of_brackets(pipeline):
    depth = deepest = 0
    for char in pipeline:
        depth += {"[": 1, "]": -1}.get(char, 0)
        assert depth >= 0
        deepest = max(deepest, depth)
    assert depth == 0
    return deepest


@pytest.mark.parametrize(
    ("version", "newest_step", "missing_steps", "depth"),
    [
        ((0, 6, 7), "V", "pFES", 1),
        ((0, 7, 1), "V", "pFES", 1),
        ((0, 7, 2), "p", "FES", 1),
        ((0, 8, 3), "p", "FES", 1),
        ((0, 8, 4), "F", "ES", 1),
        ((0, 8, 9), "F", "ES", 1),
        ((0, 8, 10), "F", "ES", 2),
        ((0, 8, 11), "F", "ES", 2),
        ((0, 8, 12), "E", "S", 2),
        ((0, 8, 13), "S", "", 2),
        ((0, 8, 17), "S", "", 2),
        ((0, 8, 18), "S", "", 2),
    ],
)
def test_yul_pipelines_have_what_the_version_supports(version, newest_step, missing_steps, depth):
    drawn = [random_yul_steps(random.Random(seed), version) for seed in range(300)]
    assert any(newest_step in p for p in drawn)
    assert not any(step in p for p in drawn for step in missing_steps)
    assert max(map(_depth_of_brackets, drawn)) == depth
    assert max(p.count(":") for p in drawn) == (version >= (0, 8, 18))
    assert all("[" not in p.partition(":")[2] for p in drawn)
    # The pipeline that projects use, and none at all.
    assert {"u", ""} <= set(drawn)


def _installed_solc():
    path = shutil.which("solc")
    try:
        return load_compiler(path) if path else None
    except (ValueError, OSError, subprocess.CalledProcessError):
        return None


@pytest.mark.skipif(_installed_solc() is None, reason="needs solc")
def test_ground_truth_from_a_real_compiler():
    compiler = _installed_solc()
    with ThreadPoolExecutor(max_workers=6) as pool:
        draws = [
            pool.submit(generated.generate_contract, compiler, random.Random(n)) for n in range(12)
        ]
        outcomes = [draw.result() for draw in draws]
    contracts = [o for o in outcomes if isinstance(o, generated.Generated)]
    rejected = {o for o in outcomes if isinstance(o, str)}
    assert rejected <= {"stack too deep", "larger than EIP-170 allows"}
    assert contracts
    for contract in contracts:
        assert contract.code
        own = own_code(contract.code, contract.own_instructions)
        assert own is not None
        opcodes, end = own
        # Metadata always follows, and generated programs contain neither of these.
        assert end < len(contract.code) and not opcodes[0xF4] and not opcodes[0xFF]
        layout = contract.storage_layout
        for slot in layout["namespaces"]:
            base = int(slot, 16)
            assert any(0 <= int(entry["slot"]) - base < 64 for entry in layout["storage"])
        functions = [item for item in contract.abi if item["type"] == "function"]
        assert len({f["name"] for f in functions}) == len(functions) > 0
    results = {r["type"] for c in contracts for f in c.abi for r in f.get("outputs", ())}
    assert len(results) > 5


@pytest.mark.parametrize("version", [(0, 5, 17), (0, 6, 8), (0, 6, 9), (0, 8, 28)])
def test_each_contract_with_structs_reads_behind_two_offsets(version):
    """Types are read off other code there than for a struct alone, and hardly any random function has it."""
    newest, places, members = "calldata" if version >= (0, 6, 9) else "memory", set(), set()
    for seed in range(40):
        text = source(seed, version)
        found = set()
        for line in text.splitlines():
            for place, name in re.findall(r"Note\[\] (memory|calldata) (free\d+)[,)]", line):
                members |= set(re.findall(name + r"\[[^;]* % \d\]\.(text|tags)\)?\.length", line))
                found.add(place)
        has_structs = "ABIEncoderV2" in text or (version >= (0, 8, 0) and "abicoder v1" not in text)
        assert (newest in found) == bool(found) == has_structs
        places |= found
    assert places == {"memory", newest} and members == {"text", "tags"}


@pytest.mark.parametrize("version", [(0, 5, 17), (0, 8, 28)])
def test_each_contract_with_structs_returns_two_that_look_like_a_list_or_a_text(version):
    """An engine that takes the first member for a length reads them as a list, and no random function has one alone."""
    seen = set()
    for seed in range(40):
        text = source(seed, version)
        header = r"^function function\d+_\w+\(.*?\) public pure returns \((\w+) memory\) \{"
        alone = [k for k in re.findall(header, text, re.M) if k in generated._RESULT_STRUCTS]
        has_structs = "ABIEncoderV2" in text or (version >= (0, 8, 0) and "abicoder v1" not in text)
        contracts = [
            name for name in re.findall(r"^contract (\w+)", text, re.M) if name != generated._PROBE
        ]
        assert len(alone) == 2 * has_structs * len(contracts)
        for kind in alone:
            assert f"struct {kind} {{" in text and f"function filled{kind}(" in text
        seen |= set(alone)
    assert seen == set(generated._RESULT_STRUCTS)
