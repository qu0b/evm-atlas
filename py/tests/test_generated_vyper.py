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
    storage_layout,
)
from evm_atlas.storage_truth import declared_variables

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
    reads = r"self\.var|msg\.|block\.|IMMUTABLE"
    effects = r"self\.var.* = |\.append\(|log |notify\(|send\(|create_"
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
    if version < (0, 3, 4):
        internal = [body for d, _, _, body in functions(text) if "@internal" in d]
        assert internal and not any("msg.sender" in body for body in internal)
        assert not any("self." in body for d, _, _, body in functions(text) if "@pure" in d)
    drawn = [random_settings(random.Random(seed), version) for seed in range(200)]
    forks = {s["evmVersion"] for s in drawn if "evmVersion" in s}
    assert forks == {f for f, (a, b) in _EVM_VERSIONS.items() if a <= version <= b}
    assert any(s.get("optimize") == "codesize" for s in drawn) == (version >= (0, 3, 10))
    assert any("experimentalCodegen" in s for s in drawn) == (version >= (0, 4, 1))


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


VARIABLES = [
    Variable("var0", (), 0, False, "address"),
    Variable("var1", (), 3, False, "uint256"),
    Variable("var2", ("bool", "address"), 4, True, "Record"),
    Variable("var3", (), 0, False, "String[40]"),
    Variable("var4", (), 2, True, "uint256"),
    Variable("var5", (), 0, False, "Record"),
]


def test_variable_types():
    assert [v.type for v in VARIABLES[1:5]] == [
        "uint256[3]",
        "HashMap[bool, HashMap[address, DynArray[Record, 4]]]",
        "String[40]",
        "DynArray[uint256, 2]",
    ]


def length(slots):
    return 1 + sum((count - 1) * size for count, size in slots.arrays)


def translated(locks, version=(0, 3, 10), settings=None, nested=True):
    first = 4
    slots = dict(zip((v.name for v in VARIABLES), (4, 5, 8, 9, 12, 15), strict=True))
    assert min(slots.values()) == first
    printed = {name: {"type": "ignored", "slot": slot} for name, slot in slots.items()}
    printed |= {f"nonreentrant.{n}": {"slot": slot} for n, slot in enumerate(locks)}
    printed = {"storage_layout": printed, "code_layout": {}} if nested else printed
    variables = declared_variables(storage_layout(VARIABLES, printed, version, settings or {}))
    # Without the members of array elements, each variable covers one run of slots.
    return {(v.kind, v.slots.start, v.slots.start + length(v.slots)) for v in variables}


def test_storage_layout():
    variables = {
        ("values", 4, 5),
        ("values", 5, 8),
        ("mappings", 8, 9),
        ("values", 9, 12),  # a length and two words of text
        ("values", 12, 15),  # a length and two elements
        ("values", 15, 16),
        ("values", 16, 17),
        ("values", 17, 18),
    }
    assert translated([]) == translated([], (0, 3, 0), nested=False) == variables
    assert translated([2, 3]) == variables | {("values", 2, 3), ("values", 3, 4)}
    # Each function had its own lock slot, and all but the last one per key are missing.
    every = variables | {("values", n, n + 1) for n in range(4)}
    assert translated([3], (0, 3, 0), nested=False) == every
    # Transient storage holds the lock, but 0.3.10 lists it anyway.
    assert translated([3], settings={"evmVersion": "cancun"}) == variables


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


def test_output_of_a_compiler_without_layouts(tmp_path):
    path = write_vyper(tmp_path / "vyper", output='[{"type": "function"}]\n0x6001')
    contract = generated.generate_contract(Compiler(path, "0.2.8", "vyper"), random.Random(1))
    assert contract.abi == [{"type": "function"}]
    assert contract.code == b"\x60\x01" and contract.storage_layout is None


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
