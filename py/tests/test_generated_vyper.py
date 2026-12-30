"""Generated Vyper: tight ground truth, version-specific syntax, and layout translation."""

import json
import random
import re
import shutil
import subprocess

import pytest

from evm_atlas import generated
from evm_atlas.generated import Compiler, load_compiler
from evm_atlas.generated_vyper import (
    _EVM_VERSIONS,
    Generator,
    Variable,
    _arguments,
    _deploy,
    checksummed,
    generate_vyper,
    random_settings,
)
from evm_atlas.skeleton_storage import typed_variables
from evm_atlas.storage_truth import UNUSED, declared_variables

VERSIONS = [(0, 2, 4), (0, 2, 16), (0, 3, 1), (0, 3, 4), (0, 3, 10), (0, 4, 0), (0, 4, 3)]


def source(seed, version=(0, 4, 3)):
    return Generator(random.Random(seed), version).source()


def functions(text):
    """Yield the decorators, name, parameters, and body of each function."""
    for chunk in text.split("\n\n"):
        match = re.match(r"((?:@.*\n)+)def (\w+)\((.*)\).*:\n((?:.|\n)*)", chunk)
        if match:
            yield match.groups()


@pytest.mark.parametrize("version", VERSIONS)
def test_every_declared_item_is_used(version):
    for seed in range(30):
        text = source(seed, version)
        for name, kind in re.findall(r"^(var\d+): (.*)$", text, re.M):
            assert kind.startswith("public(") or f"self.{name}" in text
        for event in re.findall(r"^event (\w+):", text, re.M):
            assert f"log {event}(" in text


@pytest.mark.parametrize("version", VERSIONS)
def test_mutability_is_tight(version):
    """What a function does must rule out every stricter declaration."""
    reads = r"self\.(?:var|result)|owner\(|msg\.|block\.|IMMUTABLE"
    effects = r"self\.(?:var|result).* = |\.append\(|log |notify\(|send\(|create_"
    for seed in range(30):
        bodies = {name: body for _, name, _, body in functions(source(seed, version))}
        for decorators, name, _, body in functions(source(seed, version)):
            if "@external" not in decorators or name.startswith("__"):
                continue
            body = bodies.get(f"_{name}", body)
            if "@pure" in decorators:
                assert not re.search(reads, body)
            elif "@view" in decorators:
                assert re.search(r"return .*self\.var", body)
                assert not re.search(effects, body)
            else:
                assert re.search(effects, body)


def test_reading_a_struct_reads_every_member():
    """The layout lists each member as a variable of its own."""
    kinds = set()
    for seed in range(20):
        generator = Generator(random.Random(seed), (0, 4, 3))
        kind, text = generator.read(Variable("var0", (), 0, False, "Record"))
        kinds.add(kind)
        if kind == "Record":
            assert text == "self.var0"
        else:
            assert all(f"self.var0.{member}" in text for member in ("count", "owner", "open"))
    assert kinds == {"Record", "uint256"}


def test_a_function_returns_as_many_values_as_it_declares():
    seen = set()
    for seed in range(60):
        text = source(seed)
        for kinds, value in re.findall(r"-> (.*):\n(?:    .*\n)*?    return (.*)", text):
            names = re.sub(r"[\[(][^\[()]*?, \d+\]", "", kinds)  # `DynArray[uint256, 5]`
            seen |= {re.sub(r"\d+", "N", kind) for kind in names.strip("()").split(", ")}
            depth = count = 0
            for character in value:
                depth += (character in "([{") - (character in ")]}")
                count += character == "," and depth == 0
            assert value.startswith("self._") or count == names.count(",")
    assert seen >= {"uintN", "bool", "address", "Record", "String[N]", "uintN[N]"}


def test_checks_can_pass_and_fail():
    """A default would let the compiler decide the check on the parameter that has it."""
    seen = optional = 0
    for seed in range(60):
        for _, name, parameters, body in functions(source(seed)):
            optional += " = " in parameters
            assert not re.search(r"free\d+: uint256 = ", parameters)
            free = re.findall(r"(?:assert|if) (free\d+) (?:==|!=|<|>) ", body)
            assert len(free) == len(set(free))
            assert all(f"{f}: uint256" in parameters for f in free) or name.startswith("__")
            seen += len(free)
    assert seen and optional


@pytest.mark.parametrize("version", VERSIONS)
def test_only_uses_what_the_version_supports(version):
    text = "\n\n".join(source(seed, version) for seed in range(40))
    assert ("immutable(" in text) == (version >= (0, 3, 1))
    assert ("DynArray[" in text) == (version >= (0, 3, 2))
    assert ("@deploy" in text) == ("extcall " in text) == (version >= (0, 4, 0))
    assert ('@nonreentrant("' in text) == (version < (0, 4, 0))
    # Releases up to 0.3.7 refuse names of opcodes. These are the ones that a person would choose.
    opcodes = {"address", "balance", "caller", "gas", "log", "number", "origin", "timestamp"}
    assert not opcodes & set(re.findall(r"(?<!-> )\b(\w+): ", text))
    if version < (0, 3, 4):
        internal = [body for d, _, _, body in functions(text) if "@internal" in d]
        assert internal and not any("msg.sender" in body for body in internal)
        assert not any("self." in body for d, _, _, body in functions(text) if "@pure" in d)
    drawn = [random_settings(random.Random(seed), version) for seed in range(200)]
    forks = {s["evmVersion"] for s in drawn if "evmVersion" in s}
    assert forks == {f for f, (a, b) in _EVM_VERSIONS.items() if a <= version <= b}
    assert any(s.get("optimize") == "codesize" for s in drawn) == (version >= (0, 3, 10))
    assert any("experimentalCodegen" in s for s in drawn) == (version >= (0, 4, 1))


@pytest.mark.parametrize("version", VERSIONS)
def test_some_values_are_not_compared_after_they_were_computed(version):
    """The type of such a value cannot be read off a check, so the corpus needs all kinds of them."""
    text = "\n\n".join(source(seed, version) for seed in range(40))
    returned = "\n".join(re.findall(r"^    return (.*)$", text, re.M))
    assert re.search(r"(?:^|[ (])-[a-z(]", returned, re.M)
    assert re.search(r"(?:^|[ (])convert\((?:free\d+|block\.timestamp), int128\)", returned, re.M)
    assert "convert(keccak256(convert(" in returned and "% 2**" in returned
    assert ("unsafe_" in text) == (version >= (0, 3, 3))
    # What the code knows may never fit, and then the function always fails.
    narrowed = re.findall(r"convert\((\w+)[\w.]*, u?int(?!256)\d+\)", text)
    assert {re.sub(r"\d+", "", name) for name in narrowed} <= {"free", "block", "self", "word"}
    words = re.findall(r"^ +word: \w+ = (?:convert\()*(\w+)", text, re.M)
    assert words and {re.sub(r"\d+", "", name) for name in words} <= {"free", "block"}
    for _, name, parameters, body in functions(text):
        assert set(re.findall(r"free\d+", body)) <= set(re.findall(r"free\d+", parameters)), name


@pytest.mark.parametrize("version", VERSIONS)
def test_every_contract_stores_narrow_values_that_nothing_else_shows(version):
    """Each of these variables is written in one place, and its getter tells whether its type is known."""
    narrow = {"int128"} | ({"uint8", "uint64", "uint128"} if version >= (0, 3, 10) else set())
    for seed in range(20):
        text = source(seed, version)
        kept = dict(re.findall(r"^(result\d+): public\((.*)\)$", text, re.M))
        assert all(len(re.findall(rf"self\.{name}\b", text)) == 1 for name in kept)

        def stored(pattern, kept=kept, text=text):
            return {kept[name] for name in re.findall(pattern, text, re.M)}

        assert stored(r"^ +for n(?:: \w+)? in range\(\d\):\n +self\.(result\d+) = n$") == narrow
        # A word as it is, and the same word converted.
        pairs = re.findall(
            r"self\.(result\d+) = (.+)\n +self\.(result\d+) = convert\(\2, (\w+)\)", text
        )
        pairs += [
            (raw, word, cut, kind)
            for cut, word, kind, raw in re.findall(
                r"self\.(result\d+) = convert\((.+), (\w+)\)(?: \+ 1)?\n +self\.(result\d+) = (?=\2$)",
                text,
                re.M,
            )
        ]
        assert {kind for _, _, _, kind in pairs} == narrow | {"address"}, text
        for raw, _, cut, kind in pairs:
            source_type = "bytes32" if kind == "address" else "uint256"
            assert (kept[raw], kept[cut]) == (source_type, kind)
        operator = r"\^" if version >= (0, 3, 8) else r"bitwise_xor\(|, "
        assert re.search(rf"self\.result\d+(?:\[| = ).*owner\(\).*(?:{operator}).*owner\(\)", text)
        assert stored(r"self\.(result\d+)\[by_whom\] = ") == {"HashMap[address, uint256]"}
        assert text.count("by_whom: address = msg.sender)") == 1


@pytest.mark.parametrize("version", VERSIONS)
def test_structs_and_arrays_are_overwritten_in_memory(version):
    """Whoever does not see one of these writes takes the word before it for the one that is returned."""
    forms = {
        "result of a function": r"group\d+.* = self\._fill\d\(",
        "cleared": r"group\d+.* = empty\(",
        "copy": r"group\d+: .* = group\d+$",
        "loop": r"for place.* in range\(\d\):\n +group\d+\[place\] = ",
        "unknown index": r"group\d+\[free\d+ % \d\] = ",
        "member": r"group\d+\.(?:count|owner|open) = ",
        "block": r"^        group\d+: ",
    }
    seen = set()
    for seed in range(20):
        bodies = [body for *_, body in functions(source(seed, version)) if "group" in body]
        assert len(bodies) == 3
        for body in bodies:
            [returned] = re.findall(r"\bgroup\d+\b", re.findall("return .*", body)[-1])
            assert re.search(rf"^    {returned}: ", body, re.M), "its block has ended"
        text = "\n".join(bodies)
        seen |= {name for name, form in forms.items() if re.search(form, text, re.M)}
    assert seen == set(forms)


@pytest.mark.parametrize("version", VERSIONS)
def test_functions_that_fill_a_group_do_not_call_themselves(version):
    """Vyper refuses recursion, and old releases need each function before its first use."""
    for seed in range(20):
        chunks = source(seed, version).split("\n\n")
        fills = [chunk for chunk in chunks if "\ndef _fill" in chunk]
        assert fills and not any("self._fill" in chunk for chunk in fills)
        users = [n for n, chunk in enumerate(chunks) if "self._fill" in chunk]
        assert max(chunks.index(chunk) for chunk in fills) < min(users, default=len(chunks))


@pytest.mark.parametrize("version", VERSIONS)
def test_each_contract_reads_words_behind_the_arguments(version):
    """One such function made an engine see another parameter in every function that takes a text."""
    for seed in range(40):
        found = []
        for _, _, parameters, body in functions(source(seed, version)):
            end = 4 + 32 * len(re.findall(r"\w+: ", parameters))
            for place in re.findall(r"slice\(msg\.data, (.+), 32\)", body):
                found.append("behind all" if place == str(end) else place)
        expected = ["behind all", "len(msg.data) - 32"] if version >= (0, 3, 3) else []
        assert sorted(found) == expected


def test_default_functions_accept_everything():
    text = "\n\n".join(source(seed) for seed in range(40))
    defaults = re.findall(r"@external\n(@payable\n)?def __default__\(\):\n    (\w+)", text)
    assert {payable for payable, _ in defaults} == {"", "@payable\n"}
    assert {statement for _, statement in defaults} == {"pass", "log"}


def test_old_compilers_get_functions_in_calling_order():
    for seed in range(20):
        kinds = ["@internal" in d for d, *_ in functions(source(seed, (0, 2, 8)))]
        assert kinds == sorted(kinds, reverse=True)


def test_settings_become_arguments():
    assert _arguments({}) == []
    assert _arguments({"optimize": False}) == ["--no-optimize"]
    settings = {"evmVersion": "paris", "optimize": "none", "experimentalCodegen": True}
    expected = ["--evm-version", "paris", "--optimize", "none", "--experimental-codegen"]
    assert _arguments(settings) == expected


def test_checksummed_matches_eip55():
    for address in (
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    ):
        assert checksummed(address.lower()) == address


def test_deploy_appends_immutables():
    code = _deploy("0x6001", [("uint256", "A"), ("address", "B")])
    assert code[:2] == bytes.fromhex("6001") and len(code) == 2 + 64
    assert code[2:14] == bytes(12) and code[2:34] != code[34:66]


def test_variable_types():
    variables = [
        Variable("var1", (), 3, False, "uint256"),
        Variable("var2", ("bool", "address"), 4, True, "Record"),
        Variable("var3", (), 0, False, "String[40]"),
        Variable("var4", (), 2, True, "uint256"),
    ]
    assert [v.type for v in variables] == [
        "uint256[3]",
        "HashMap[bool, HashMap[address, DynArray[Record, 4]]]",
        "String[40]",
        "DynArray[uint256, 2]",
    ]


def write_vyper(path, output="", error="", version="0.4.3+commit.bff19ea2"):
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"if '--version' in sys.argv: print({version!r}); sys.exit()\n"
        f"print({output!r}); print({error!r}, file=sys.stderr); sys.exit({int(bool(error))})\n"
    )
    path.chmod(0o755)
    return str(path)


def test_load_compiler_recognizes_vyper(tmp_path):
    vyper = write_vyper(tmp_path / "vyper")
    assert load_compiler(vyper) == Compiler(vyper, "0.4.3+commit.bff19ea2", "vyper")
    # 0.3.1 was released without a commit in its version.
    assert load_compiler(write_vyper(tmp_path / "b", version="0.3.1")).version == (0, 3, 1)
    with pytest.raises(ValueError, match="older than 0.2.4"):
        load_compiler(write_vyper(tmp_path / "old", version="0.1.0b17"))


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (
            "Error compiling: x\nvyper.exceptions.InvalidType: DynArray\n  line 3",
            "InvalidType: DynArray",
        ),
        ("Segmentation fault", "vyper crashed"),
    ],
)
def test_rejections(tmp_path, error, reason):
    vyper = load_compiler(write_vyper(tmp_path / "vyper", error=error))
    assert generated.generate_contract(vyper, random.Random(1)) == reason


def names(contract):
    return set(re.findall(r"^(var\d+): ", contract.source, re.M))


@pytest.mark.parametrize("release", ["0.2.8", "0.2.12", "0.2.15"])
def test_a_compiler_that_prints_no_layout(tmp_path, release):
    path = write_vyper(tmp_path / "vyper", output='[{"type": "function"}]\n0x6001')
    contract = generated.generate_contract(Compiler(path, release, "vyper"), random.Random(1))
    assert contract.abi == [{"type": "function"}] and contract.code == b"\x60\x01"
    storage = contract.storage_layout["storage"]
    assert names(contract) <= {entry["label"] for entry in storage}
    assert not any(UNUSED in entry for entry in storage)
    assert typed_variables(contract.storage_layout, "same_encoding")


def test_a_release_whose_layout_nobody_knows(tmp_path):
    path = write_vyper(tmp_path / "vyper", output='[{"type": "function"}]\n0x6001')
    contract = generated.generate_contract(Compiler(path, "0.2.13", "vyper"), random.Random(1))
    assert contract.code == b"\x60\x01" and contract.storage_layout is None


@pytest.mark.parametrize("release", ["0.2.16", "0.3.7", "0.4.3"])
def test_what_the_compiler_prints_is_its_layout(tmp_path, release):
    """The generated source is the same for each run with the same seed, so the slots can be made up."""
    version = tuple(map(int, release.split(".")))
    random_settings(rng := random.Random(1), version)
    text = Generator(rng, version).source()
    kinds = dict(re.findall(r"^(var\d+): (?:public\()?(.*?)\)?$", text, re.M))
    slots = {
        name: {"type": kind, "slot": 10**12 * n} for n, (name, kind) in enumerate(kinds.items())
    }
    printed = json.dumps({"storage_layout": slots})
    path = write_vyper(tmp_path / "vyper", output=f"[]\n0x6001\n{printed}")
    contract = generated.generate_contract(Compiler(path, release, "vyper"), random.Random(1))
    assert contract.source == text and len(names(contract)) == len(slots) > 2
    entries = contract.storage_layout["storage"]
    assert {e["label"]: int(e["slot"]) for e in entries} == {k: v["slot"] for k, v in slots.items()}


@pytest.mark.skipif(shutil.which("vyper") is None, reason="needs vyper")
def test_ground_truth_from_a_real_compiler():
    try:
        compiler = load_compiler(shutil.which("vyper"))
    except (ValueError, OSError, subprocess.CalledProcessError):
        pytest.skip("unusable vyper")
    outcomes = [
        generate_vyper(compiler.path, compiler.version, random.Random(seed)) for seed in range(6)
    ]
    contracts = [o for o in outcomes if not isinstance(o, str)]
    assert contracts
    for _, _, code, abi, layout in contracts:
        assert code and json.dumps(abi)
        assert layout is None or declared_variables(layout)
        assert layout is None or typed_variables(layout, "exact")
