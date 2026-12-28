"""Offline tests for storage layouts of Vyper contracts, whose slots were checked with the compilers."""

import json
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

import pytest
from test_layout_truth import contracts, layouts

from evm_atlas import cli, vyper_layouts
from evm_atlas.generated import Compiler, load_compiler
from evm_atlas.layout_truth import refine_layouts
from evm_atlas.skeleton_storage import score_storage_types, typed_variables
from evm_atlas.storage_truth import UNUSED, declared_variables
from evm_atlas.vyper_layouts import (
    LOCK,
    PRINTED,
    Unsupported,
    declarations,
    refine_vyper_layout,
    vyper_layout,
)

SOLC = Compiler("/solc", "0.8.20", "solc")

# Every slot that the tests below name for this contract is what the release itself puts into its code.
SOURCE = """
# struct Point: this is no struct
struct Inner:
    z: uint256
    k: uint256[3]
struct Point:
    y: uint256
    x: address
    inner: Inner  # behind the others, whatever its name
    b: uint256
a: Point
m: HashMap[address, Point]
arr: uint256[3][4]
name: public(String[40])
open: bool
last: uint256

@external
def __init__():
    self.open = True

@external
@nonreentrant("lock")
def s1():
    \"\"\"
struct Point:
    x: bool
    \"\"\"
    self.a.y = 111

@external
@nonreentrant('lock')
def s2(n: uint256):
    self.arr[n][1] = 666

@external
@nonreentrant("other")
def s3():
    self.m[msg.sender].b = 777
    self.last = 888
"""


def variables(layout):
    return {entry["label"]: int(entry["slot"]) for entry in layout["storage"]}


def locks(layout):
    return [int(entry["slot"]) for entry in layout["storage"] if entry["label"] == LOCK]


def derived(source, release, printed=None, **more):
    return vyper_layout({"a.vy": source}, "a.vy", release, printed, **more)


def types(source, release, printed=None):
    """What the scorer of types reads: variables without the arrays and structs around them."""
    found = typed_variables(derived(source, release, printed), "same_encoding")
    return {(v.kind, v.slots.start, v.offset, v.type, v.slots.arrays) for v in found}


def test_each_variable_has_one_slot_up_to_0_2_12():
    layout = derived(SOURCE, (0, 2, 8))
    names = {"a": 0, "m": 1, "arr": 2, "name": 3, "open": 4, "last": 5}
    assert variables(layout).items() >= names.items()
    assert locks(layout) == [0xFFFFFF, 0xFFFFFF + 1]  # one for each key
    assert locks(derived(SOURCE, (0, 2, 11))) == locks(derived(SOURCE, (0, 2, 12))) == [6, 7]
    point = "{0.0 uint256, 1.0 address, 2.0 {0.0 uint256, 1.0 uint256[]}[], 3.0 uint256}[]"
    assert types(SOURCE, (0, 2, 12)) == {
        ("values", 0, 0, point, ()),
        ("mappings", 1, 0, f"mapping(address => {point})", ()),
        ("values", 2, 0, "uint256[][]", ()),
        ("values", 3, 0, "uint256[]", ()),  # a length and the text behind the same hash
        ("values", 4, 0, "bool", ()),
        ("values", 5, 0, "uint256", ()),
        ("values", 6, 0, "uint256", ()),
        ("values", 7, 0, "uint256", ()),
    }


def test_variables_lie_in_a_row_from_0_2_13_on():
    layout = derived(SOURCE, (0, 2, 15))
    # `m` is a single slot, and the text has a slot that it does not need.
    names = {"a": 3, "m": 10, "arr": 11, "name": 23, "open": 27, "last": 28}
    assert variables(layout).items() >= names.items()
    assert locks(layout) == [0, 1, 2]  # one for each function
    point = "{0.0 uint256, 1.0 address, 2.0 uint256, 3.0 uint256*3, 6.0 uint256}"
    assert types(SOURCE, (0, 2, 15)) == {
        *(("values", n, 0, "uint256", ()) for n in (0, 1, 2, 3, 5, 9, 23, 28)),
        ("values", 4, 0, "address", ()),
        ("values", 6, 0, "uint256", ((3, 1),)),
        ("mappings", 10, 0, f"mapping(address => {point})", ()),
        ("values", 11, 0, "uint256", ((4, 3), (3, 1))),
        ("values", 24, 0, "uint256", ((2, 1),)),
        ("values", 27, 0, "bool", ()),
    }


def test_slots_behind_huge_arrays_are_not_exact():
    source = "a: uint256\nhistory: uint256[4 * 10**29]\nb: uint256[3]\nc: uint256"
    places = {"a": 0, "history": 1, "b": 399999999999999965732603428865}
    assert variables(derived(source, (0, 2, 15))) == places | {"c": places["b"] + 3}


def printed(**slots):
    """Vyper's own format: a type and a slot for each name."""
    return {name: {"type": kind, "slot": slot} for name, (kind, slot) in slots.items()}


@pytest.mark.parametrize(
    ("release", "wrap"),
    [
        ((0, 2, 16), lambda layout: layout),
        ((0, 3, 10), lambda layout: {"storage_layout": layout, "code_layout": {}}),
        ((0, 4, 3), lambda layout: layout),  # as Sourcify has it
    ],
)
def test_what_the_compiler_prints_decides(release, wrap):
    layout = derived(SOURCE, release, wrap(printed(last=("uint256", 9), open=("bool", 4))))
    assert variables(layout) == {"open": 4, "last": 9}
    assert [entry.get(UNUSED) for entry in layout["storage"]] == [True, None]


def test_only_immutables():
    assert derived(SOURCE, (0, 3, 7), {"code_layout": printed(x=("uint256", 0))})["storage"] == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Point", "point"),
        ("Point declaration object", "point"),
        ("Roles", "uint256"),
        ("enum Roles('A','B')", "uint256"),
        ("flag Roles('A','B')", "uint256"),
        ("Vault", "address"),
        ("ERC20", "address"),
        ("Token", "address"),
        ("interface Vault", "address"),
        ("interface /tmp/_MEI1/vyper/builtins/interfaces/IERC20.vyi", "address"),
        ("src/interfaces/IFactory.vyi", "address"),
        ("HashMap[src/interfaces/IFactory.vyi, bool]", "mapping(address => bool)"),
        ("HashMap[address, uint256][address, uint256]", "mapping(address => uint256)"),
        (
            "HashMap[address, HashMap[int128, bool][int128, bool]]"
            "[address, HashMap[int128, bool][int128, bool]]",
            "mapping(address => mapping(int128 => bool))",
        ),
        ("HashMap[String[64], decimal]", "mapping(bytes => int168)"),
        ("HashMap[uint256, Point declaration object]", "mapping(uint256 => point)"),
        ("HashMap[enum Roles('A','B'), uint8]", "mapping(uint256 => uint8)"),
        ("map(address, uint256(wei))", "mapping(address => uint256)"),
        ("timestamp", "uint256"),
        ("wei_value", "uint256"),
    ],
)
def test_names_of_types(text, expected):
    source = (
        "from vyper.interfaces import ERC20\nimport interfaces.token as Token\n"
        "interface Vault:\n    def f(): view\n"
        "enum Roles:\n    A\n    B\n"
        "struct Point:\n    x: uint256\n    y: address\n"
    )
    layout = derived(source, (0, 3, 10), printed(x=(text, 5)))
    found = [v.type for v in typed_variables(layout, "same_encoding")]
    point = "{0.0 uint256, 1.0 address}"
    assert found == (
        ["uint256", "address"] if expected == "point" else [expected.replace("point", point)]
    )


def test_values_that_are_smaller_than_a_slot():
    source = "a: bool[3]\nb: DynArray[address, 5]\nc: bytes4\nd: Bytes[33]\ne: uint8"
    slots = printed(
        a=("bool[3]", 0),
        b=("DynArray[address, 5]", 3),
        c=("bytes4", 9),
        d=("Bytes[33]", 10),
        e=("uint8", 13),
    )
    assert types(source, (0, 3, 10), slots) == {
        ("values", 0, 0, "bool", ((3, 1),)),  # solc would put these into one slot
        ("values", 3, 0, "uint256", ()),
        ("values", 4, 0, "address", ((5, 1),)),
        ("values", 9, 28, "bytes4", ()),  # the upper bytes of the slot
        ("values", 10, 0, "uint256", ()),
        ("values", 11, 0, "uint256", ((2, 1),)),
        ("values", 13, 0, "uint8", ()),
    }
    starts = {
        v.slots.start: v.slots for v in declared_variables(derived(source, (0, 3, 10), slots))
    }
    assert 2 in starts[0] and 3 not in starts[0] and 8 in starts[4] and 9 not in starts[4]


def test_locks_that_the_compiler_prints():
    lock = {"nonreentrant.lock": {"type": "nonreentrant lock", "slot": 2}}
    layout = printed(a=("uint256", 3)) | lock
    source = "a: public(uint256)"
    # Each function has its own, and all but the last one of a key are missing.
    assert locks(derived(source, (0, 3, 0), layout)) == [0, 1, 2]
    assert locks(derived(source, (0, 3, 1), layout)) == [2]
    # The same without any variable.
    alone = lock | {"nonreentrant.other": {"type": "nonreentrant lock", "slot": 1}}
    assert locks(derived("", (0, 3, 0), alone)) == [0, 1, 2]
    assert locks(derived("", (0, 3, 1), alone)) == [1, 2]
    assert locks(derived(source, (0, 3, 0), printed(a=("uint256", 0)))) == []
    # Transient storage has it, but 0.3.10 prints it all the same.
    assert locks(derived(source, (0, 3, 10), layout, evm_version="cancun")) == []
    pragma = "#pragma evm-version {}\n" + source
    assert locks(derived(pragma.format("cancun"), (0, 3, 10), layout, evm_version="paris")) == []
    assert locks(derived(pragma.format("paris"), (0, 3, 10), layout, evm_version="cancun")) == [2]
    assert locks(derived(source, (0, 4, 0), layout, evm_version="cancun")) == [2]


def test_modules():
    files = {
        "a.vy": "import owned\nstruct Point:\n    x: bool\nlist: Point",
        "owned.vy": "struct Point:\n    x: uint256[9]\nstruct Offer:\n    to: address\nowner: Offer",
        "b.vy": "N: constant(uint256) = 2\nstruct Two:\n    x: uint256[N]\nstruct Same:\n    y: bool",
        "c.vy": "struct Same:\n    y: address",
    }
    slots = {"owned": printed(owner=("Offer", 0)), **printed(list=("Point", 1), two=("Two", 2))}
    layout = vyper_layout(files, "a.vy", (0, 4, 0), {"storage_layout": slots})
    assert variables(layout) == {"owned.owner": 0, "list": 1, "two": 2}
    kinds = {v.slots.start: v.type for v in typed_variables(layout, "exact")}
    assert kinds == {0: "address", 1: "bool", 2: "uint256"}
    assert [UNUSED in entry for entry in layout["storage"]] == [False, True, True]
    with pytest.raises(Unsupported):  # two files disagree about it
        vyper_layout(files, "a.vy", (0, 4, 0), printed(same=("Same", 0)))
    with pytest.raises(Unsupported, match="overlap"):  # so the struct is another one
        vyper_layout(files, "owned.vy", (0, 4, 0), printed(p=("Point", 0), q=("bool", 1)))


def test_declarations():
    found = declarations(
        "implements: ERC20\nunits: {share: 'a share'}\nevent: uint256\nflag: public(bool)\n"
        "Transfer: event({to: indexed(address)})\nNothing: event()\n"
        "event Sent:\n    to: address\nflag Kind:\n    A\n"
        "N: constant(uint256) = 2 * (3 + 1)\nM: public(constant(uint256)) = N\n"
        "OWNER: immutable(address)\nkey: transient(uint256)\nx: public(reentrant(uint256))\n"
        "wide: public(\n    HashMap[address, uint256]  # for each\n)\n"
        "@external\n@nonreentrant\ndef f():\n    self.used.append(self.also)\n    other.unused = 1\n"
        "@deploy\ndef __init__():\n    self.early = 1\n"
    )
    assert list(found.variables) == ["event", "flag", "x", "wide"]
    assert found.variables["wide"] == "HashMap [ address , uint256 ]"
    assert found.used == {"flag", "x", "wide", "used", "also"}
    assert found.constants == {"N": "2 * ( 3 + 1 )", "M": "N"}
    assert (found.transient, found.enums, found.locks) == ({"key"}, {"Kind"}, [""])


def test_transient_variables_are_printed_too():
    source = "a: transient(uint256)\nb: uint256"
    layout = derived(source, (0, 3, 10), printed(a=("uint256", 0), b=("uint256", 0)))
    assert variables(layout) == {"b": 0}


@pytest.mark.parametrize(
    ("length", "expected"),
    [
        ("7", 7),
        ("N", 8),
        ("N + 1", 9),
        ("N - 1", 7),
        ("N // 2", 4),
        ("2**4", 16),
        ("MAX_UINT256", 2**256 - 1),
        ("max_value(uint8)", 255),
        ("max_value(int128)", 2**127 - 1),
        ("LOOP", None),
        ("MISSING", None),
        ("1 // 0", None),
        ("9**99999999", None),
        ("-1", None),
        ("'a'", None),
        ("True", None),
    ],
)
def test_lengths(length, expected):
    source = f"N: constant(uint256) = 2 * M\nM: constant(uint256) = 4\nLOOP: constant(uint256) = LOOP\nx: uint256[{length}]"
    if expected is None:
        with pytest.raises(Unsupported):
            derived(source, (0, 2, 15))
    else:
        [found] = typed_variables(derived(source, (0, 2, 15)), "exact")
        assert found.slots.arrays == ((expected, 1),)


@pytest.mark.parametrize(
    ("source", "release"),
    [
        ("x: uint256", (0, 2, 13)),  # not checked with a compiler
        ("x: uint256", (0, 2, 16)),  # prints its layout
        ("x: uint256\n@nonreentrant('a')\ndef f(): pass", (0, 2, 9)),
        ("x: Unknown", (0, 2, 8)),
        ("x: uint256[address]", (0, 1, 0)),  # how 0.1 wrote mappings at first
        ("x: HashMap[address]", (0, 2, 15)),
        ("x: HashMap[address, bool, bool]", (0, 2, 15)),
        ("x: DynArray[uint256, 3]", (0, 2, 12)),
        ("x: List[uint256, 3]", (0, 2, 15)),
        ("x: f(3)", (0, 2, 15)),
        ("x: 'uint256'", (0, 2, 15)),
        ("x: uint256 uint256", (0, 2, 15)),
        ("x: (uint256", (0, 2, 15)),
        ("def f():\n        a\n    b", (0, 2, 15)),
    ],
)
def test_unsupported(source, release):
    with pytest.raises(Unsupported):
        derived(source, release)


def test_a_release_without_known_locks_is_fine_without_locks():
    assert variables(derived("x: uint256", (0, 2, 9))) == {"x": 0}


def payload(source=SOURCE, version="0.2.8+commit.069936f", name="a.vy:a", **settings):
    files = {"a.vy": {"content": source}}
    return {
        "compilation": {"compilerVersion": version, "fullyQualifiedName": name},
        "stdJsonInput": {"language": "Vyper", "sources": files, "settings": settings},
    }


def write_vyper(path, output="{}", status=0):
    """A compiler that keeps its arguments and prints a layout behind a warning."""
    path.write_text(
        "#!/usr/bin/env python3\nimport os, sys\n"
        f"open({str(path)!r} + '.log', 'w').write(' '.join(sys.argv[1:]) + '|' + ' '.join("
        "sorted(os.path.relpath(os.path.join(a, f)) for a, _, b in os.walk('.') for f in b)))\n"
        f"print('Warning: x'); print({output!r}); sys.exit({status})\n"
    )
    path.chmod(0o755)
    return str(path)


def test_refining_a_contract():
    layout, counts = refine_vyper_layout(payload(), None, [])
    assert layout == derived(SOURCE, (0, 2, 8))
    assert counts == {"variables": 6, "unused_variables": 1, "derived": 1, "vyper": 1}
    # The only file is meant if Sourcify has another name for it.
    assert refine_vyper_layout(payload(name="Token"), None, [])[0] == layout
    # A second run gives the same.
    assert refine_vyper_layout(payload(), layout, []) == (layout, counts)


def test_refining_what_the_compiler_printed(tmp_path):
    slots = printed(last=("uint256", 9))
    given = payload("last: uint256", "v0.3.10+commit.9136169")
    layout, counts = refine_vyper_layout(given, slots, [])
    assert layout[PRINTED] == slots and variables(layout) == {"last": 9}
    assert counts == {"variables": 1, "unused_variables": 1, "derived": 0, "vyper": 1}
    assert refine_vyper_layout(given, layout, []) == (layout, counts)

    path = write_vyper(tmp_path / "vyper", json.dumps({"storage_layout": slots}))
    vypers = [Compiler("/none", "0.3.9", "vyper"), Compiler(path, "0.3.10", "vyper")]
    assert refine_vyper_layout(given, None, vypers)[0]["storage"] == layout["storage"]
    assert Path(path + ".log").read_text() == "-f layout a.vy|a.vy"
    assert refine_vyper_layout(given, None, vypers[:1]) == "no_compiler"


def test_slots_that_sourcify_rounds(tmp_path):
    source = "list: uint256[2**64]\na: uint256\nb: uint256"
    exact = printed(
        list=("uint256[18446744073709551616]", 0), a=("uint256", 2**64), b=("uint256", 2**64 + 1)
    )
    rounded = printed(
        list=("uint256[18446744073709551616]", 0), a=("uint256", 18446744073709552000)
    )
    rounded |= printed(b=("uint256", 18446744073709552000))
    given = payload(source, "0.4.3")
    assert refine_vyper_layout(given, rounded, []) == "no_compiler"
    path = write_vyper(tmp_path / "vyper", json.dumps(exact))
    layout, _ = refine_vyper_layout(given, rounded, [Compiler(path, "0.4.3", "vyper")])
    assert variables(layout) == {"list": 0, "a": 2**64, "b": 2**64 + 1}
    # What the compiler itself printed is exact, so a second run needs none.
    assert refine_vyper_layout(given, layout, [])[0] == layout


def test_arguments_of_the_compiler(tmp_path):
    folders = ["lib", ".", "../outside", "/etc"]
    given = payload("a: uint256", "0.4.0+commit.e9db8d9f", evmVersion="paris", search_paths=folders)
    given["stdJsonInput"]["sources"]["/lib/b.vy"] = {"content": "b: uint256"}
    path = write_vyper(tmp_path / "vyper", '{"storage_layout": {}}')
    refine_vyper_layout(given, None, [Compiler(path, "0.4.0", "vyper")])
    arguments, files = Path(path + ".log").read_text().split("|")
    paths = [part for part in arguments.split() if part.startswith("/")]
    assert arguments.replace(os.path.dirname(paths[0]), "ROOT").split() == [
        *["-f", "layout", "--evm-version", "paris"],
        *["-p", "ROOT/lib", "-p", "ROOT", "a.vy"],
    ]
    assert files == "a.vy lib/b.vy"
    older = payload("a: uint256", "0.3.10", search_paths=folders)
    path = write_vyper(tmp_path / "older", '{"storage_layout": {}}')
    refine_vyper_layout(older, None, [Compiler(path, "0.3.10", "vyper")])
    assert Path(path + ".log").read_text() == "-f layout a.vy|a.vy"


def test_sources_stay_in_their_folder(tmp_path, monkeypatch):
    (tmp_path / "temporary").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "temporary"))
    path = write_vyper(tmp_path / "vyper", json.dumps(printed(a=("uint256", 0))))
    vypers = [Compiler(path, "0.3.10", "vyper")]
    given = payload("a: uint256", "0.3.10")
    assert variables(refine_vyper_layout(given, None, vypers)[0]) == {"a": 0}
    given["stdJsonInput"]["sources"]["../outside.vy"] = {"content": "b: uint256"}
    assert refine_vyper_layout(given, None, vypers) == "refused"
    assert not list(tmp_path.rglob("outside.vy"))


def test_reasons_for_no_layout(tmp_path):
    refused = Compiler(write_vyper(tmp_path / "a", status=1), "0.3.10", "vyper")
    silent = Compiler(write_vyper(tmp_path / "b", ""), "0.3.9", "vyper")
    missing = Compiler(str(tmp_path / "missing"), "0.3.7", "vyper")
    vypers = [refused, silent, missing]
    for version in ("0.3.10", "0.3.9", "0.3.7"):
        assert refine_vyper_layout(payload(version=version), None, vypers) == "refused"
    nested = "struct A:\n    a: HashMap[bool, B]\nstruct B:\n    b: A\nx: A"
    for source in ("x: Unknown", nested):
        assert refine_vyper_layout(payload(source), None, []) == "layout_refused"
    several = payload(name="b.vy:b")
    several["stdJsonInput"]["sources"]["c.vy"] = {"content": ""}
    for given in (
        None,
        {},
        payload(version="nightly"),
        several,
        {**payload(), "stdJsonInput": None},
    ):
        assert refine_vyper_layout(given, None, []) == "no_sources"


@pytest.mark.parametrize(
    "path", ["a.vy/b.vy", "b\0.vy", "b" * 300 + ".vy", "", "."], ids=lambda path: path[:9]
)
def test_a_path_that_cannot_exist_is_refused(tmp_path, path):
    vypers = [Compiler(write_vyper(tmp_path / "vyper", "{}"), "0.3.10", "vyper")]
    given = payload("a: uint256", "0.3.10")
    assert isinstance(refine_vyper_layout(given, None, vypers), tuple)
    given["stdJsonInput"]["sources"][path] = {"content": "b: uint256"}
    assert refine_vyper_layout(given, None, vypers) == "refused"


def test_one_odd_contract_does_not_stop_the_others(tmp_path):
    db = tmp_path / "c.db"
    odd_layouts = [{"storage_layout": {"a": 1}}, {"storage_layout": {"a": "slot"}}]
    contracts(db, *[None] * 5, *odd_layouts, None)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE verified_ground_truth SET compiler = 'vyper', compiler_version = '0.2.8'")
    conn.commit()
    odd_answers = [
        {"stdJsonInput": {"sources": {"a.vy": None}}, "compilation": {}},
        {"stdJsonInput": {"sources": ["a.vy"]}, "compilation": ["0.2.8"]},
        payload() | {"stdJsonInput": {"sources": {"a.vy": {"urls": []}}}},
        payload() | {"compilation": "0.2.8"},
        payload(folders=5) | {"compilation": None},
    ]
    answers = [*odd_answers, payload(), payload(), payload()]
    report = refine_layouts(db, [SOLC], fetch=lambda address: answers[int(address[3:])], jobs=1)
    assert report["no_sources"] == 5 and report["layout_refused"] == 2 and report["refined"] == 1
    assert layouts(db)[:7] == [*[None] * 5, *odd_layouts] and variables(layouts(db)[7])


def test_a_struct_is_read_once(monkeypatch):
    """Structs inside of each other would take twice as long with each level."""
    made, struct = [], vyper_layouts._Types.struct

    def count(self, label, members, spare=0):
        made.append(label)
        return struct(self, label, members, spare)

    monkeypatch.setattr(vyper_layouts._Types, "struct", count)
    levels = ["struct S0:\n    a: uint256\n    b: bool"]
    levels += [f"struct S{n}:\n    a: S{n - 1}\n    b: S{n - 1}" for n in range(1, 9)]
    for release in ((0, 2, 8), (0, 2, 15)):
        made.clear()
        layout = derived("\n".join([*levels, "x: S8", "y: uint256"]), release)
        assert variables(layout) == {"x": 0, "y": 1 if release == (0, 2, 8) else 2**9}
        assert sorted(made) == [f"struct S{n}" for n in range(9)]


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_a_catalog(tmp_path, split):
    db = tmp_path / "c.db"
    slots = printed(last=("uint256", 9))
    contracts(db, None, None, slots, None, {"storage": [], "types": {}, "exact": True}, split=split)
    conn = sqlite3.connect(db)
    versions = ["0.2.8+commit.069936f", "0.3.7", "0.4.3", "0.3.10", "0.4.3"]
    rows = [(version, hex(n)) for n, version in enumerate(versions)]
    conn.executemany(
        "UPDATE verified_ground_truth SET compiler = 'vyper', compiler_version = ? WHERE codehash = ?",
        rows,
    )
    conn.commit()
    asked = []

    def fetch(address):
        asked.append(address)
        return payload("last: uint256", versions[int(address[3:])])

    vyper = write_vyper(tmp_path / "vyper", json.dumps(slots))
    known = [SOLC, Compiler(vyper, "0.3.10", "vyper")]
    report = refine_layouts(db, known, fetch=fetch, jobs=1)
    assert asked == ["0xa0", "0xa2", "0xa3"]  # nothing is fetched without a compiler
    assert report == {
        "layouts": 3,
        "derived": 1,
        "no_compiler": 1,
        "refined": 3,
        "unused_variables": 3,
        "variables": 3,
        "vyper": 3,
        **({"blind": True} if split == "holdout" else {}),
    }
    made = layouts(db)
    assert made[1] is None and made[4]["exact"]
    assert [variables(made[n])["last"] for n in (0, 2, 3)] == [0, 9, 9]
    # Again, without any compiler: what it printed is still known.
    again = refine_layouts(db, [SOLC], fetch=fetch, jobs=1)
    assert again["refined"] == 3 and layouts(db) == made


def test_the_command_takes_both_compilers(tmp_path, monkeypatch, capsys):
    solc, vyper = tmp_path / "solc", tmp_path / "vyper"
    solc.write_text("#!/bin/sh\necho 'Version: 0.8.20+commit.a1b79de6'\n")
    vyper.write_text("#!/bin/sh\necho '0.3.10+commit.9136169'\n")
    for path in (solc, vyper):
        path.chmod(0o755)
    seen = []
    monkeypatch.setattr(cli, "refine_layouts", lambda db, known, **_: seen.extend(known) or {})
    command = ["refine-layouts", "--db", "c.db", "--solc", str(solc), "--vyper", str(vyper)]
    assert cli.main(command) == 0 and capsys.readouterr().out == "{}\n"
    assert [(c.name, c.version) for c in seen] == [("solc", (0, 8, 20)), ("vyper", (0, 3, 10))]


def solidity(*variables):
    """A layout as solc prints it, from names, slots, offsets, and types."""
    sizes = {"bool": 1, "address": 20, "uint96": 12, "uint248": 31, "uint256": 32}
    kinds = {
        k: {"encoding": "inplace", "label": k, "numberOfBytes": str(n)} for k, n in sizes.items()
    }
    entries = [dict(zip(("label", "slot", "offset", "type"), v, strict=True)) for v in variables]
    return {"storage": entries, "types": kinds}


def score(layout, skeleton, slots):
    slots = [{"slot": hex(n), "is_mapping": False} for n in slots]
    counts = score_storage_types(layout, skeleton, {"symbolic": {"storage_slots": slots}})
    return tuple(counts[f"{name}_values"] for name in ("gt", "pred", "correct_same_encoding"))


def test_types_are_scored():
    layout = derived("a: bool[3]\nb: uint256", (0, 2, 15))
    assert score(layout, solidity(("x", "0", 0, "bool")), (0, 3)) == (2, 1, 1)


def test_a_gap_is_wrong_only_where_a_variable_is():
    layout = derived("a: bool\nb: bool", (0, 2, 15))
    gaps = (("__gap_0_1", "0", 1, "uint248"), ("__gap_1_1", "1", 1, "uint248"))
    both = (("x", "0", 0, "bool"), ("y", "1", 0, "bool"))
    # Without the gaps solc would put both into slot 0.
    assert score(layout, solidity(*both, *gaps), (0, 1)) == (2, 2, 2)
    assert score(layout, solidity(*both, ("__pad", "0", 1, "uint248")), (0, 1)) == (2, 3, 2)
    assert score(layout, solidity(("__gap_0_0", "0", 0, "uint256")), (0, 1)) == (2, 1, 0)
    # Other variables of solc are in the gaps.
    packed = solidity(("a", "0", 0, "bool"), ("b", "0", 12, "address"), ("c", "1", 0, "bool"))
    found = solidity(("__gap_0_0", "0", 0, "uint96"), ("x", "0", 12, "address"))
    assert score(packed, found, (0, 1)) == (3, 2, 1)
    behind = solidity(("x", "1", 0, "bool"), ("__gap_1_1", "1", 1, "uint248"))
    assert score(packed, behind, (0, 1)) == (3, 1, 1)
    assert score(packed, None, (0, 1)) == (3, 0, 0)


def test_a_gap_in_a_struct_is_wrong_only_where_a_member_is():
    """In `mapping(address => struct)`, where the member of a slot leaves some of its bytes unused."""

    def layout(*members):
        sizes = {"bool": 1, "address": 20, "uint96": 12, "uint248": 31, "uint256": 32}
        types = {
            f"t_{name}": {"encoding": "inplace", "label": name, "numberOfBytes": str(size)}
            for name, size in sizes.items()
        }
        parts = [
            dict(label=label, slot=str(slot), offset=offset, type=f"t_{name}")
            for label, slot, offset, name in members
        ]
        types["t_struct"] = dict(
            encoding="inplace", label="struct S", numberOfBytes="96", members=parts
        )
        types["t_mapping"] = dict(
            encoding="mapping",
            label="mapping",
            numberOfBytes="32",
            key="t_address",
            value="t_struct",
        )
        return {"storage": [dict(label="m", slot="0", offset=0, type="t_mapping")], "types": types}

    def right(truth, skeleton):
        slots = {"symbolic": {"storage_slots": [{"slot": "0x0", "is_mapping": True}]}}
        counts = score_storage_types(truth, skeleton, slots)
        assert (counts["gt_mappings"], counts["pred_mappings"]) == (1, 1)
        found = counts["correct_same_encoding_mappings"], counts["found_same_encoding_mappings"]
        assert found[0] == found[1]
        return found[0]

    owner, count, gap = (
        ("a", 0, 0, "address"),
        ("b", 1, 0, "uint256"),
        ("__gap_0_20", 0, 20, "uint96"),
    )
    assert right(layout(owner, count), layout(owner, gap, count)) == 1
    assert right(layout(owner, count), layout(owner, ("rest", 0, 20, "uint96"), count)) == 0
    # A member that the skeleton takes for a gap, one that it does not have, and one too many.
    flagged = layout(owner, ("c", 0, 20, "bool"), count)
    assert right(flagged, layout(owner, gap, count)) == right(flagged, layout(owner, count)) == 0
    assert right(layout(owner), layout(owner, gap, count)) == 0
    # A struct with one member is stored like that one.
    flag = layout(("a", 0, 0, "bool"))
    assert right(flag, layout(("x", 0, 0, "bool"), ("__gap_0_1", 0, 1, "uint248"))) == 1


@pytest.mark.skipif(shutil.which("vyper") is None, reason="needs vyper")
def test_a_real_compiler_agrees():
    try:
        compiler = load_compiler(shutil.which("vyper"))
    except (ValueError, OSError):
        pytest.skip("unusable vyper")
    if compiler.version < (0, 4, 0):
        pytest.skip("an older syntax")
    source = SOURCE.replace("@external\ndef __init__", "@deploy\ndef __init__")
    source = source.replace('@nonreentrant("lock")', "@nonreentrant").replace(
        "@nonreentrant('lock')", ""
    )
    source = source.replace('@nonreentrant("other")', "")
    given = payload(source, compiler.full_version, evmVersion="cancun")
    layout, _ = refine_vyper_layout(given, None, [compiler])
    names = {"a": 0, "m": 7, "arr": 8, "name": 20, "open": 23, "last": 24}
    assert variables(layout) == names
