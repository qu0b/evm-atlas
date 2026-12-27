"""Offline tests for the layouts of contracts whose compiler prints none.

The syntax trees are written by hand, because CI has no old solc. `test_what_old_compilers_really_print` runs where
one is installed.
"""

import json
import shutil
import sqlite3
from itertools import count
from pathlib import Path

import pytest
from test_layout_truth import PLAIN, SOLC, compilation, contracts, layouts

from evm_atlas import layout_truth, older_layouts
from evm_atlas.generated import Compiler, load_compiler, run_standard_json
from evm_atlas.layout_truth import refine_layout, refine_layouts
from evm_atlas.older_layouts import (
    DERIVED,
    FIRST_WITH_TREE,
    accepted_by_later,
    layout_from_tree,
    modernize,
    probe,
)
from evm_atlas.storage_truth import UNUSED

ARTIFACTS = Path.home() / ".solc-select" / "artifacts"
needs_solc = pytest.mark.skipif(shutil.which("solc") is None, reason="needs solc")


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("pragma solidity ^0.4.8;\ncontract A {}", " " * 23 + "\ncontract A {}"),
        (
            "pragma solidity\n>=0.4.0\n<0.6.0; contract A {}",
            " " * 15 + "\n       \n       " + " contract A {}",
        ),
        ("pragma experimental ABIEncoderV2;", "pragma experimental ABIEncoderV2;"),
        ("modifier m { if (a) _ }", "modifier m { if (a) _; }"),
        ("modifier m { _\n}", "modifier m { _;\n}"),
        ("modifier m { _ ; } modifier n { _; }", "modifier m { _ ; } modifier n { _; }"),
        (
            "uint _a; uint a_; a._; f(_, 1); (, _) = g();",
            "uint _a; uint a_; a._; f(_, 1); (, _) = g();",
        ),
        ("// pragma solidity ^0.4.8; _ x", "// pragma solidity ^0.4.8; _ x"),
        ("/* _ x\n pragma solidity ^0.4.8; */", "/* _ x\n pragma solidity ^0.4.8; */"),
        ('s = "pragma solidity 1; _ x \\" _ y"; _ }', 's = "pragma solidity 1; _ x \\" _ y"; _; }'),
        ("s = 'it // is'; _ }", "s = 'it // is'; _; }"),
    ],
)
def test_sources_for_later_releases(source, expected):
    assert accepted_by_later(source) == expected


class Tree:
    """Builds syntax trees in the format of solc 0.4.12 to 0.5.17."""

    def __init__(self):
        self.nodes, self.numbers = {}, count(1)

    def add(self, kind, **more):
        node = {"nodeType": kind, "id": next(self.numbers), **more}
        self.nodes[node["id"]] = node
        return node

    def type(self, name, **more):
        return self.add(
            "ElementaryTypeName", name=name, typeDescriptions={"typeString": name}, **more
        )

    def variable(self, name, kind, visibility="internal", **more):
        return self.add(
            "VariableDeclaration", name=name, typeName=kind, visibility=visibility, **more
        )

    def state(self, name, kind, visibility="internal", **more):
        return self.variable(name, kind, visibility, stateVariable=True, **more)

    def to(self, node):
        return self.add("UserDefinedTypeName", referencedDeclaration=node["id"])

    def mapping(self, key, value):
        return self.add("Mapping", keyType=key, valueType=value)

    def array(self, base, length=None):
        inner = base.get("typeDescriptions", {}).get("typeString", "struct A.B storage ref")
        text = f"{inner.removesuffix(' storage pointer')}[{length or ''}] storage pointer"
        given = None if length is None else self.add("Identifier", referencedDeclaration=0)
        described = {"typeString": text}
        return self.add("ArrayTypeName", baseType=base, length=given, typeDescriptions=described)

    def names(self, node):
        return self.add("Identifier", referencedDeclaration=node["id"], name=node.get("name"))

    def function(
        self, name, types=(), uses=(), visibility="public", kind="FunctionDefinition", **more
    ):
        parameters = [{"typeDescriptions": {"typeString": text}} for text in types]
        body = {"nodeType": "Block", "statements": [self.names(node) for node in uses]}
        return self.add(
            kind,
            name=name,
            parameters={"parameters": parameters},
            visibility=visibility,
            body=body,
            **more,
        )

    def contract(self, name, *parts, bases=(), kind="contract"):
        node = self.add("ContractDefinition", name=name, nodes=list(parts), contractKind=kind)
        node["linearizedBaseContracts"] = [node["id"], *(base["id"] for base in bases)]
        return node


def printed(tree, contract, compiler=None):
    compiler = compiler or load_compiler(shutil.which("solc"))
    return layout_from_tree(tree.nodes, contract["linearizedBaseContracts"], compiler)


def by_name(layout):
    return [
        (e["label"], int(e["slot"]), e["offset"], layout["types"][e["type"]]["label"])
        for e in layout["storage"]
    ]


@needs_solc
def test_a_layout_has_the_names_and_types_of_the_source():
    tree = Tree()
    uint, address = tree.type("uint"), tree.type("address")
    other = tree.contract("Other", kind="interface")
    choice = tree.add("EnumDefinition", canonicalName="Base.Choice", members=[{}, {}, {}])
    members = [
        tree.variable("owner", tree.type("address", stateMutability="payable")),
        tree.variable("small", tree.type("uint8")),
        tree.variable("text", tree.type("string")),
    ]
    item = tree.add("StructDefinition", canonicalName="Base.Item", members=members)
    members.append(tree.variable("children", tree.mapping(uint, tree.to(item))))
    base = tree.contract(
        "Base",
        item,
        choice,
        tree.state("SKIPPED", uint, constant=True),
        tree.state("same", uint),
        tree.state("choice", tree.to(choice)),
        tree.state("other", tree.to(other)),
        tree.state("raw", tree.type("byte")),
    )
    main = tree.contract(
        "Main",
        tree.state("same", address),
        tree.state("items", tree.array(tree.to(item), 3)),
        tree.state("list", tree.array(tree.array(uint, 2))),
        tree.state("grid", tree.array(tree.array(uint, 2), 3)),
        tree.state("seen", tree.mapping(address, tree.array(tree.type("uint8"), 40))),
        tree.state("inside", tree.add("FunctionTypeName", visibility="internal")),
        tree.state("outside", tree.add("FunctionTypeName", visibility="external")),
        tree.function("f", uses=members),
        bases=[base],
    )
    layout = printed(tree, main)
    assert layout[DERIVED] is True
    assert by_name(layout) == [
        ("same", 0, 0, "uint256"),
        ("choice", 1, 0, "enum Base.Choice"),
        ("other", 1, 1, "contract Other"),
        ("raw", 1, 21, "bytes1"),
        ("same", 2, 0, "address"),
        ("items", 3, 0, "struct Base.Item[3]"),
        ("list", 12, 0, "uint256[2][]"),
        ("grid", 13, 0, "uint256[2][3]"),
        ("seen", 19, 0, "mapping(address => uint8[40])"),
        ("inside", 20, 0, "function ()"),
        ("outside", 20, 8, "function () external"),  # 8 and 24 bytes share a slot
    ]
    [struct] = [kind for kind in layout["types"].values() if "members" in kind]
    assert [(m["label"], m["slot"], m["offset"]) for m in struct["members"]] == [
        ("owner", "0", 0),
        ("small", "0", 20),
        ("text", "1", 0),
        ("children", "2", 0),
    ]
    assert [m["astId"] for m in struct["members"]] == [m["id"] for m in members]
    assert layout["types"][struct["members"][0]["type"]]["label"] == "address payable"
    assert (
        layout["types"][struct["members"][3]["type"]]["label"]
        == "mapping(uint256 => struct Base.Item)"
    )
    # Nothing is left of the names that the probe uses.
    assert not any(
        f"{letter}{n}" in kind["label"]
        for kind in layout["types"].values()
        for letter in "CES"
        for n in tree.nodes
    )


@needs_solc
@pytest.mark.parametrize(("size", "is_known"), [(256, True), (257, False)])
def test_an_enum_that_needs_two_bytes_gives_no_layout(size, is_known):
    """Old releases accepted that many values, current ones do not, and one byte would be wrong."""
    tree = Tree()
    kind = tree.add("EnumDefinition", canonicalName="Main.Kind", members=[{}] * size)
    main = tree.contract("Main", kind, tree.state("a", tree.to(kind)))
    assert (printed(tree, main) is not None) is is_known


@needs_solc
def test_a_contract_without_variables():
    tree = Tree()
    main = tree.contract("Main", tree.state("ONE", tree.type("uint"), constant=True))
    assert printed(tree, main) == {"storage": [], "types": {}, DERIVED: True}


@pytest.mark.parametrize("answer", [None, {"errors": [{"severity": "error"}]}, {"contracts": {}}])
def test_a_refused_probe(monkeypatch, answer):
    monkeypatch.setattr(older_layouts, "run_standard_json", lambda *_: answer)
    tree = Tree()
    assert printed(tree, tree.contract("Main", tree.state("a", tree.type("uint"))), SOLC) is None


def test_what_is_not_known_to_be_a_type_gives_no_layout(monkeypatch):
    monkeypatch.setattr(older_layouts, "run_standard_json", lambda *_: pytest.fail("asked"))
    tree = Tree()
    uint = tree.type("uint")
    unclear = tree.array(uint, 2) | {"typeDescriptions": {"typeString": "uint256[] memory"}}
    missing = tree.add("UserDefinedTypeName", referencedDeclaration=10_000)
    for kind in (tree.add("Unheard"), tree.to(tree.function("f")), unclear, missing):
        main = tree.contract("Main", tree.state("a", tree.mapping(uint, kind)))
        assert printed(tree, main, SOLC) is None


def reachable(tree, contract):
    """The functions that `layout_truth` takes for part of the contract, and the variables it takes for used."""
    trees = {"a.sol": {"nodeType": "SourceUnit", "nodes": list(tree.nodes.values())}}
    program = layout_truth._Program(trees, "a.sol", contract["name"], old=True)
    return {node["id"] for node in program.functions}, program.used


def test_overrides_follow_from_names_and_parameters():
    tree = Tree()
    uint = tree.type("uint")
    a, b, c, d, e, f = (tree.state(name, uint) for name in "abcdef")
    first = tree.function("run", uses=[a])
    other = tree.function("run", ["uint256"], uses=[b])
    hook = tree.function("hook", uses=[c], visibility="internal")
    caller = tree.function("call", uses=[hook])
    made = tree.function("Base", uses=[d], isConstructor=True)
    guard = tree.function("guard", uses=[f], visibility="internal", kind="ModifierDefinition")
    base = tree.contract("Base", first, other, hook, caller, made, guard, a, b, c, d, e, f)
    second = tree.function("run")
    last_hook = tree.function("hook", uses=[e], visibility="internal")
    main = tree.contract("Main", second, last_hook, bases=[base])
    functions, used = reachable(tree, main)
    assert functions == {node["id"] for node in (other, caller, second, last_hook)}
    assert {b["id"], e["id"]} <= used and not {a["id"], c["id"], d["id"], f["id"]} & used
    # Without anything that replaces them, the first ones run.
    functions, used = reachable(tree, base)
    assert functions == {node["id"] for node in (first, other, hook, caller)}
    assert {a["id"], b["id"], c["id"]} <= used and not {d["id"], e["id"], f["id"]} & used


@pytest.mark.parametrize("visibility", ["public", "internal"])
def test_a_modifier_that_no_function_has_does_not_run(visibility):
    """solc 0.4.12 calls all of them public."""
    tree = Tree()
    a, b = (tree.state(name, tree.type("uint")) for name in "ab")
    kind = {"visibility": visibility, "kind": "ModifierDefinition"}
    used, unused = (
        tree.function("used", uses=[a], **kind),
        tree.function("unused", uses=[b], **kind),
    )
    main = tree.contract("Main", a, b, used, unused, tree.function("run", uses=[used]))
    assert reachable(tree, main)[1] & {a["id"], b["id"]} == {a["id"]}


def test_of_three_versions_only_the_last_one_runs():
    tree = Tree()
    uint = tree.type("uint")
    variables = [tree.state(name, uint) for name in "abc"]
    versions = [tree.function("hook", uses=[v], visibility="internal") for v in variables]
    lowest = tree.contract("A", versions[0], tree.function("run", uses=[versions[0]]), *variables)
    middle = tree.contract("B", versions[1], bases=[lowest])
    main = tree.contract("C", versions[2], bases=[middle, lowest])
    assert {v["id"] for v in variables} & reachable(tree, main)[1] == {variables[2]["id"]}


@pytest.mark.parametrize(
    ("parameters", "kind", "is_replaced"),
    [
        ([], lambda t: t.type("uint"), True),
        (["address"], lambda t: t.mapping(t.type("address"), t.type("uint")), True),
        (
            ["address", "uint256"],
            lambda t: t.mapping(t.type("address"), t.array(t.type("uint"))),
            True,
        ),
        ([], lambda t: t.mapping(t.type("address"), t.type("uint")), False),
        (["address"], lambda t: t.type("uint"), False),
    ],
)
def test_the_getter_of_a_variable_replaces_a_function(parameters, kind, is_replaced):
    """`uint public totalSupply` next to a `totalSupply()` of a base that reads another variable."""
    tree = Tree()
    hidden = tree.state("total_", tree.type("uint"))
    function = tree.function("total", parameters, uses=[hidden])
    base = tree.contract("Base", hidden, function)
    main = tree.contract("Main", tree.state("total", kind(tree), "public"), bases=[base])
    functions, used = reachable(tree, main)
    assert (function["id"] not in functions, hidden["id"] not in used) == (is_replaced,) * 2


def test_what_a_getter_replaces_can_still_be_called_from_inside():
    tree = Tree()
    hidden = tree.state("total_", tree.type("uint"))
    function = tree.function("total", uses=[hidden])
    base = tree.contract("Base", hidden, function, tree.function("mint", uses=[function]))
    main = tree.contract("Main", tree.state("total", tree.type("uint"), "public"), bases=[base])
    assert hidden["id"] in reachable(tree, main)[1]


def test_only_the_last_of_two_variables_with_one_name_has_a_getter():
    tree = Tree()
    first = tree.state("total", tree.type("uint"), "public")
    last = tree.state("total", tree.type("uint"), "public")
    base = tree.contract("Base", first)
    main = tree.contract("Main", last, bases=[base])
    assert reachable(tree, main)[1] & {first["id"], last["id"]} == {last["id"]}


def test_assembly_names_variables():
    tree = Tree()
    a, b, c = (tree.state(name, tree.type("uint")) for name in "abc")
    old = [{"a_slot": {"declaration": a["id"], "isSlot": True}}]
    assembly = tree.add("InlineAssembly", externalReferences=old)
    newer = tree.add("InlineAssembly", externalReferences=[{"declaration": b["id"], "src": "1"}])
    function = tree.function("f")
    function["body"]["statements"] += [assembly, newer, tree.add("InlineAssembly")]
    main = tree.contract("Main", a, b, c, function)
    assert reachable(tree, main)[1] & {a["id"], b["id"], c["id"]} == {a["id"], b["id"]}


def test_a_probe_declares_the_variables_of_bases_first():
    tree = Tree()
    a, b, c = (tree.state(name, tree.type("uint")) for name in "abc")
    first = tree.contract("A", a)
    second = tree.contract("B", b)
    main = tree.contract("C", c, bases=[second, first])
    order = main["linearizedBaseContracts"]
    lines = [line.strip() for line in probe(tree.nodes, order).splitlines()]
    assert lines[1:-1] == [f"uint v{v['id']};" for v in (a, b, c)]
    modernize(tree.nodes, order)
    assert probe(tree.nodes, order).splitlines()[1:-1] == lines[1:-1]


def older(version="0.4.18+commit.9cf6e910", name="a.sol:Main", source="contract Main { uint a; }"):
    request = {"language": "Solidity", "sources": {"a.sol": {"content": source}}, "settings": {}}
    return {
        "stdJsonInput": request,
        "compilation": {"compilerVersion": version, "fullyQualifiedName": name},
    }


def simple():
    tree = Tree()
    main = tree.contract("Main", tree.state("a", tree.type("uint")))
    return {"sources": {"a.sol": {"ast": {"nodeType": "SourceUnit", "nodes": [main]}}}}


def releases(*versions):
    return [Compiler(f"/{version}", version) for version in versions]


REFUSAL = {"errors": [{"severity": "error"}]}


@pytest.mark.parametrize(
    ("release", "available", "answers", "asked"),
    [
        # Its own release or the next one, and then the last one of its line.
        ("0.4.18", ["0.4.12", "0.4.18", "0.4.26", "0.5.17"], [REFUSAL, simple()], ["0.4.18", "0.4.26"]),
        ("0.4.19", ["0.4.12", "0.4.18", "0.4.26", "0.5.17"], [simple()], ["0.4.26"]),
        ("0.4.18", ["0.4.18", "0.4.20", "0.4.26"], [simple()], ["0.4.18"]),
        ("0.4.18", ["0.4.18", "0.4.20", "0.4.26"], [REFUSAL, REFUSAL], ["0.4.18", "0.4.26"]),
        ("0.4.26", ["0.4.26"], [REFUSAL], ["0.4.26"]),
        ("0.5.3", ["0.4.26", "0.5.17", "0.5.4"], [None, simple()], ["0.5.4", "0.5.17"]),
        # Before 0.4.12 there is no tree of this format.
        ("0.1.3", ["0.4.11", "0.4.26", "0.4.12", "0.5.0"], [REFUSAL, simple()], ["0.4.12", "0.4.26"]),
        ("0.4.4", ["0.4.4", "0.4.13"], [simple()], ["0.4.13"]),
        ("0.4.18", ["0.4.12", "0.5.17"], [], []),
    ],
)  # fmt: skip
def test_which_compilers_are_asked(monkeypatch, release, available, answers, asked):
    known = compilation(monkeypatch, *answers)
    made = []

    def run(compiler, request):
        made.append(compiler.full_version)
        return {"contracts": {"Layout__": {"Layout__": {"storageLayout": PLAIN | {"types": None}}}}}

    monkeypatch.setattr(older_layouts, "run_standard_json", run)
    outcome = refine_layout(older(release), None, releases(*available, "0.8.20", "0.6.0"))
    assert [compiler.full_version for compiler, _ in known] == asked
    if asked and answers[-1] and "sources" in answers[-1]:
        layout, counts = outcome
        assert layout == PLAIN | {DERIVED: True} and counts["derived"] == 1
        assert made == ["0.8.20"]
    else:
        assert outcome == ("refused" if asked else "no_compiler") and not made


def test_a_layout_of_an_earlier_run_is_made_again(monkeypatch):
    compilation(monkeypatch, simple())
    made = PLAIN | {"storage": [{"label": "a", "slot": "0"}], DERIVED: True}
    monkeypatch.setattr(layout_truth, "layout_from_tree", lambda *_: made)
    stale = PLAIN | {"storage": [{"label": "b", "slot": "1"}], DERIVED: True}
    layout, counts = refine_layout(older(), stale, releases("0.4.18", "0.8.20"))
    assert [entry["label"] for entry in layout["storage"]] == ["a"] and counts["derived"] == 1


def test_sources_are_changed_for_old_releases_only(monkeypatch):
    source = "pragma solidity ^0.4.18; contract Main { uint a; }"
    known = compilation(monkeypatch, REFUSAL, REFUSAL, REFUSAL)
    refine_layout(older(source=source), None, releases("0.4.18", "0.4.26", "0.8.20"))
    refine_layout(older("0.8.20", source=source), PLAIN, releases("0.8.20"))
    texts = [request["sources"]["a.sol"]["content"] for _, request in known]
    assert texts == [accepted_by_later(source)] * 2 + [source]


@pytest.mark.parametrize(
    ("release", "available", "outcome"),
    [
        # Layouts of releases that print one are not made up here.
        ("0.5.13", ["0.5.17", "0.8.20"], "no_layout"),
        ("0.8.20", ["0.8.20"], "no_layout"),
        # Structs outside of contracts need 0.6.
        ("0.4.18", ["0.4.18", "0.5.17"], "no_layout"),
    ],
)
def test_no_layout(monkeypatch, release, available, outcome):
    known = compilation(monkeypatch)
    assert refine_layout(older(release), None, releases(*available)) == outcome and not known


@pytest.mark.parametrize(
    ("name", "files", "is_found"),
    [("a.sol:Main", 1, True), (":Main", 1, True), (":Main", 2, False), ("b.sol:Main", 1, False)],
)
def test_the_only_file_needs_no_name(monkeypatch, name, files, is_found):
    answer = simple()
    answer["sources"] |= {f"{n}.sol": {"ast": {"nodeType": "SourceUnit"}} for n in range(1, files)}
    compilation(monkeypatch, answer)
    monkeypatch.setattr(layout_truth, "layout_from_tree", lambda *_: PLAIN)
    outcome = refine_layout(older(name=name), None, releases("0.4.18", "0.8.20"))
    assert (outcome != "no_sources") is is_found


def test_a_layout_that_is_not_made(monkeypatch):
    compilation(monkeypatch, simple(), simple())
    monkeypatch.setattr(layout_truth, "layout_from_tree", lambda *_: None)
    known = releases("0.4.18", "0.8.20")
    assert refine_layout(older(), None, known) == "layout_refused"
    assert refine_layout(older(name="a.sol:Missing"), None, known) == "layout_refused"


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_a_catalog_gets_layouts_for_old_releases_only(tmp_path, monkeypatch, split):
    db = tmp_path / "c.db"
    contracts(db, None, None, None, None, None, {**PLAIN, DERIVED: True}, split=split)
    conn = with_versions(db, ["0.4.18", "0.5.12", "0.5.13", "nightly", "0.4.18", "0.3.6"])
    conn.execute("UPDATE verified_ground_truth SET compiler = 'vyper' WHERE codehash = '0x4'")
    conn.execute(
        """UPDATE verified_ground_truth SET sources_json = '["a.sol"]' WHERE codehash = '0x1'"""
    )
    conn.commit()
    made = {**PLAIN, "storage": [{"label": "a"}], DERIVED: True}
    given = []

    def refine(payload, layout, compilers):
        given.append((payload, layout))
        return made, {"derived": 1}

    monkeypatch.setattr(layout_truth, "refine_layout", refine)
    known = [SOLC, *releases("0.4.26", "0.5.17")]
    report = refine_layouts(db, known, fetch=lambda address: address, jobs=1)
    assert given == [("0xa0", None), ("0xa1", None), ("0xa5", {**PLAIN, DERIVED: True})]
    assert layouts(db) == [made, made, None, None, None, made]
    blind = {"blind": True} if split == "holdout" else {}
    # Of the Vyper contract nobody has the compiler.
    assert report == {"layouts": 3, "derived": 3, "no_compiler": 1, "refined": 3, **blind}
    [(text,)] = conn.execute(
        "SELECT sources_json FROM verified_ground_truth WHERE codehash = '0x1'"
    )
    assert json.loads(text)["files"] == ["a.sol"]


def test_nothing_is_fetched_without_a_compiler(tmp_path):
    db = tmp_path / "c.db"
    contracts(db, None, None, {**PLAIN, DERIVED: True})
    with_versions(db, ["0.4.18", "0.5.3", "0.3.6"]).close()
    report = refine_layouts(db, [SOLC], fetch=lambda address: pytest.fail("fetched"))
    assert report == {"layouts": 0, "no_compiler": 3}
    assert layouts(db) == [None, None, {**PLAIN, DERIVED: True}]


def with_versions(path, versions):
    conn = sqlite3.connect(path)
    rows = [(version, hex(n)) for n, version in enumerate(versions)]
    conn.executemany(
        "UPDATE verified_ground_truth SET compiler_version = ? WHERE codehash = ?", rows
    )
    conn.commit()
    return conn


OLD_SOURCE = """
pragma solidity {pragma};
contract Lib {{ uint only; }}
contract Base {{
    uint constant N = {length};
    enum Kind {{ A, B }}
    struct Item {{ address owner; uint8 small; mapping(uint => Item) children; uint[{array}] three; }}
    uint total_;
    uint forgotten;
    bool flag;
    Kind kind;
    Lib lib;
    function {replaced}() public {{ total_ = 1; }}
    function other() public {{ flag = true; }}
}}
contract Main is Base {{
    Item item;
    uint public total;
    mapping(address => uint) seen;
    uint viaAssembly;
    function run() public {{ item.small = 1; assembly {{ sstore(viaAssembly_slot, 1) }} }}
}}
"""


@needs_solc
@pytest.mark.parametrize("version", ["0.4.12", "0.4.18", "0.4.26", "0.5.0", "0.5.12", "0.5.17"])
def test_what_old_compilers_really_print(version):
    path = ARTIFACTS / f"solc-{version}" / f"solc-{version}"
    if not path.is_file():
        pytest.skip("needs this release")
    old = load_compiler(str(path), FIRST_WITH_TREE)
    # Older ones want a number there, and from 0.5 on no variable can have the name of a function.
    array = "N" if old.version >= (0, 4, 22) else "3"
    replaced = "total" if old.version < (0, 5, 0) else "setTotal"
    source = OLD_SOURCE.format(pragma=f"={version}", length=3, array=array, replaced=replaced)
    payload = older(old.full_version, source=source)
    given = None
    if version == "0.5.17":  # solc prints it here, so the two can be compared
        settings = {"outputSelection": {"a.sol": {"Main": ["storageLayout"]}}}
        output = run_standard_json(old, payload["stdJsonInput"] | {"settings": settings})
        given = output["contracts"]["a.sol"]["Main"]["storageLayout"]
        trees = layout_truth._trees((0, 5, 17), payload["stdJsonInput"], [old])[2]
        program = layout_truth._Program(trees, "a.sol", "Main", old=True)
        newest = load_compiler(shutil.which("solc"))
        assert by_name(layout_from_tree(program.nodes, program.order, newest)) == by_name(given)
    layout, counts = refine_layout(payload, given, [old, load_compiler(shutil.which("solc"))])
    assert by_name(layout) == [
        ("total_", 0, 0, "uint256"),
        ("forgotten", 1, 0, "uint256"),
        ("flag", 2, 0, "bool"),
        ("kind", 2, 1, "enum Base.Kind"),
        ("lib", 2, 2, "contract Lib"),
        ("item", 3, 0, "struct Base.Item"),
        ("total", 8, 0, "uint256"),
        ("seen", 9, 0, "mapping(address => uint256)"),
        ("viaAssembly", 10, 0, "uint256"),
    ]
    unused = {entry["label"] for entry in layout["storage"] if entry.get(UNUSED)}
    hidden = {"total_"} if replaced == "total" else set()
    assert unused == {"forgotten", "kind", "lib", "seen"} | hidden
    assert counts["derived"] == (given is None)
