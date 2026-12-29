"""Offline tests for completing storage layouts from the syntax trees of the sources."""

import json
import shutil
import sqlite3
import sys
from collections import Counter

import httpx
import pytest
from test_storage_truth import make_catalog

from evm_atlas import cli, layout_truth
from evm_atlas.generated import Compiler, load_compiler, run_standard_json
from evm_atlas.layout_truth import refine_layout, refine_layouts
from evm_atlas.skeleton_storage import typed_variables
from evm_atlas.split import keccak_hex
from evm_atlas.storage_truth import KEYED, PLACED, UNUSED, declared_variables, score_storage

SOLC = Compiler("/solc", "0.8.20", "solc")
STATE = """
library State {
    type Price is uint128;
    struct Point { uint128 x; Price y; }
    struct Main { address owner; mapping(string => uint) ids; Point at; uint[2] pair; uint last; }
    function main() internal pure returns (Main storage $) {
        bytes32 slot = keccak256("app.main");
        assembly { $.slot := slot }
    }
}
struct Flag { bool value; }
struct Named { uint a; }
struct Other { uint a; }
library Slots {
    function flag(bytes32 at) internal pure returns (Flag storage f) { assembly { f.slot := at } }
    function outside() public pure returns (Other storage o) { assembly { o.slot := 77 } }
}
"""
SOURCE = """
import "lib/State.sol";
contract Child { function a() external { Other storage o; assembly { o.slot := 66 } o.a = 1; } }
abstract contract Base {
    uint own;
    uint forgotten;
    uint public getter;
    uint written;
    uint256 viaAssembly;
    uint onlyInConstructor;
    uint private twice;
    mapping(address => uint) forgottenMap;
    State.Point point;
    State.Point public shown;
    bytes32 constant ONE = bytes32(uint256(keccak256("app.one")) - 1);
    bytes32 constant NAMED =
        keccak256(abi.encode(uint256(keccak256("app.named")) - 1)) & ~bytes32(uint256(0xff));
    function hook() internal virtual { Other storage o; assembly { o.slot := 55 } o.a = 1; }
    function named() private pure returns (Named storage n) {
        bytes32 at = NAMED;
        assembly { n.slot := at }
    }
    function run() external { hook(); named().a = 2; own = 1; twice = 1; written += 1; point.y = State.Price.wrap(1); }
    function gone() public virtual { Other storage o; assembly { o.slot := 22 } o.a = 1; }
    function low() external { assembly { sstore(viaAssembly.slot, 1) } }
    function kept() public virtual { Other storage o; assembly { o.slot := 88 } o.a = 1; }
}
contract Main is Base {
    uint private twice;
    using Slots for bytes32;
    constructor() { Other storage o; assembly { o.slot := 44 } o.a = onlyInConstructor; }
    function two() private pure returns (bytes32) { return bytes32(uint256(0x7_00)); }
    function hook() internal override { Slots.flag(ONE).value = true; two().flag().value = true; }
    function owner() external returns (address) { new Child(); return State.main().owner; }
    function set(string memory k) external { State.main().ids[k] = State.main().at.x; }
    function any(uint at) external returns (uint) {
        Other storage o; assembly { o.slot := at } return o.a;
    }
    function gone() public override {}
    function call(Base other) external { other.gone(); }
    function kept() public override { super.kept(); }
    function keyed(string memory key) external {
        bytes32 slot = keccak256("app.keyed");
        slot = keccak256(abi.encodePacked(key, slot));
        Other storage o; assembly { o.slot := slot } o.a = 1;
    }
    function ofLibrary() external { Slots.outside(); }
    function changed(bytes32 at) private {
        at = keccak256(abi.encode(at));
        Other storage o; assembly { o.slot := at } o.a = 1;
    }
    function change() external { changed(ONE); }
    function inAssembly(uint key) external {
        bytes32 slot = keccak256("app.keyed");
        Other storage o; assembly { slot := add(slot, key) o.slot := slot } o.a = 1;
    }
    function dead() private { Other storage o; assembly { o.slot := 33 } o.a = 1; }
}
"""
MAIN = int(keccak_hex(b"app.main"), 16)
NAMED = int(keccak_hex((int(keccak_hex(b"app.named"), 16) - 1).to_bytes(32, "big")), 16) & ~0xFF
PLAIN = {"storage": [], "types": {}}
needs_solc = pytest.mark.skipif(shutil.which("solc") is None, reason="needs solc")


def given(name="Main", version="0.8.20+commit.a1b79de6", source=SOURCE, **more):
    return {
        "stdJsonInput": {
            "language": "Solidity",
            "sources": {"a.sol": {"content": source}, "deps/State.sol": {"content": STATE}},
            "settings": {"remappings": ["lib/=deps/"], "viaIR": True},
            **more,
        },
        "compilation": {"compilerVersion": version, "fullyQualifiedName": f"a.sol:{name}"},
    }


@pytest.fixture(scope="module")
def real():
    compiler = load_compiler(shutil.which("solc"))
    payload = given(version=compiler.full_version)
    outputs = {"outputSelection": {"a.sol": {"Main": ["storageLayout"]}}}
    request = payload["stdJsonInput"]
    request = request | {"settings": {"remappings": request["settings"]["remappings"], **outputs}}
    layout = run_standard_json(compiler, request)["contracts"]["a.sol"]["Main"]["storageLayout"]
    refined, counts = refine_layout(payload, layout, [compiler])
    # What an earlier run added is replaced.
    old = refined | {"types": refined["types"] | {"t_old:placed": {"label": "uint256"}}}
    assert refine_layout(payload, old, [compiler]) == (refined, counts)
    assert not any(mark in json.dumps(layout) for mark in (":placed", PLACED, UNUSED))
    return refined, counts


@needs_solc
@pytest.mark.parametrize(
    ("change", "slots"),
    [
        ("slot++;", []),
        ("--slot;", []),
        ("delete slot;", []),
        ("other++; delete other; slot + other;", [7]),
        ("other = -int(slot);", [7]),
    ],
)
def test_a_slot_that_an_operator_changes_has_no_constant_place(change, slots):
    source = f"""pragma solidity >=0.8.0; struct Flag {{ bool on; }}
contract Main {{ function f() external returns (int other) {{
    int slot = 7; {change} Flag storage o; assembly {{ o.slot := slot }} o.on = true;
}} }}"""
    compiler = load_compiler(shutil.which("solc"))
    payload = given(version=compiler.full_version, source=source)
    layout, counts = refine_layout(payload, PLAIN, [compiler])
    assert [int(entry["slot"]) for entry in layout["storage"]] == slots
    assert counts["slots_not_constant"] == 1 - len(slots)


@needs_solc
def test_only_what_the_contract_itself_can_run_counts(real):
    layout, counts = real
    placed = [entry for entry in layout["storage"] if entry.get(PLACED)]
    places = {(entry["label"], int(entry["slot"])) for entry in placed}
    assert places == {
        ("State.Main", MAIN),
        ("Flag", int(keccak_hex(b"app.one"), 16) - 1),
        ("Flag", 0x700),
        ("Named", NAMED),
        ("Other", 88),
    }
    # Not constant: `any`, `keyed`, `changed`, and `inAssembly`.
    assert (counts["structs"], counts["slots_not_constant"]) == (5, 4)


@needs_solc
def test_members_have_the_places_and_marks_that_the_sources_give(real):
    layout, _ = real
    found = {
        (v.kind, v.slots.start - MAIN): (v.used, v.slots.arrays)
        for v in declared_variables(layout)
        if v.root == MAIN
    }
    assert found == {
        ("values", 0): (True, ()),
        ("mappings", 1): (True, ()),
        ("values", 2): (True, ()),  # `x` is used, `y` in the same slot is not
        ("values", 3): (False, ((2, 1),)),
        ("values", 5): (False, ()),
    }


@needs_solc
def test_types_of_members_are_read_as_in_other_layouts(real):
    layout, _ = real
    types = {(v.slots.start - MAIN, v.offset): v.type for v in typed_variables(layout, "exact")}
    assert types[0, 0] == "address" and types[1, 0] == "mapping(string => uint256)"
    assert types[2, 0] == types[2, 16] == "uint128"  # the second is a `Price`


@needs_solc
def test_variables_that_no_function_mentions_are_marked(real):
    layout, counts = real
    own = [entry for entry in layout["storage"] if not entry.get(PLACED)]
    unused = {entry["label"] for entry in own if entry.get(UNUSED)}
    assert unused == {"forgotten", "onlyInConstructor", "forgottenMap", "twice"}
    assert [bool(e.get(UNUSED)) for e in own if e["label"] == "twice"] == [False, True]
    assert (counts["variables"], counts["unused_variables"]) == (len(own), 4) == (11, 4)
    used = {v.slots.start: v.used for v in declared_variables(layout) if v.root < 100}
    slots = {entry["label"]: int(entry["slot"]) for entry in own}
    assert [used[slots[name]] for name in ("own", "getter", "viaAssembly", "shown")] == [True] * 4
    assert not used[slots["forgottenMap"]] and not used[slots["forgotten"]]


def compilation(monkeypatch, *outputs):
    """Pretend that solc gives these answers, and return what it is asked."""
    asked, answers = [], list(outputs)

    def run(compiler, request):
        asked.append((compiler, request))
        return answers.pop(0)

    monkeypatch.setattr(layout_truth, "run_standard_json", run)
    return asked


@pytest.mark.parametrize(
    ("payload", "outcome"),
    [
        (None, "no_sources"),
        ({"compilation": {"fullyQualifiedName": "a.sol:Main"}}, "no_sources"),
        (given(language="Yul"), "not_solidity"),
        (given(version="0.5.17"), "no_compiler"),
        (given(version="0.8.21"), "no_compiler"),
        (given(version="0.7.6"), "no_compiler"),
    ],
)
def test_what_is_not_compiled(monkeypatch, payload, outcome):
    asked = compilation(monkeypatch)
    assert refine_layout(payload, PLAIN, [SOLC]) == outcome
    assert not asked


@pytest.mark.parametrize("answer", [None, {"errors": [{"severity": "error"}]}])
def test_a_refusal(monkeypatch, answer):
    asked = compilation(monkeypatch, answer)
    newer = [Compiler(f"/{v}", v, "solc") for v in ("0.8.28", "0.8.22", "0.8.19")]
    assert refine_layout(given(), PLAIN, newer) == "refused"
    [(compiler, request)] = asked
    assert compiler.version == (0, 8, 22)  # the next release
    assert request["settings"].keys() == {"remappings", "outputSelection"}


WORD = {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}
BASE = 1 << 200


def placed(*members, own=()):
    kinds = {
        "word": WORD,
        "struct": {
            "encoding": "inplace",
            "label": "struct S",
            "numberOfBytes": str(32 * len(members)),
            "members": [
                {"label": f"m{n}", "slot": str(n), "offset": 0, "type": "word", **more}
                for n, more in enumerate(members)
            ],
        },
    }
    storage = [{"slot": str(slot), "offset": 0, "type": "word"} for slot in own]
    struct = {"slot": str(BASE), "offset": 0, "type": "struct", PLACED: True}
    return {"storage": [*storage, struct], "types": kinds}


def found(*slots):
    return {"symbolic": {"storage_slots": [{"slot": hex(s), "is_mapping": False} for s in slots]}}


@pytest.mark.parametrize(
    ("own", "slot", "judged"),
    [
        ((), BASE + 2, True),  # behind the last member, so it is a wrong one
        ((), BASE + 255, True),
        ((), BASE + 256, False),  # another hash
        ((), BASE - 1, False),
        ((), 5, False),  # without variables, assembly picks the small slots as well
        ((0,), 5, True),
    ],
)
def test_slots_near_a_struct_are_judged(own, slot, judged):
    result = score_storage(placed({}, {}, own=own), found(BASE, slot), None)
    assert result["extra_values"] == ([hex(slot)] if judged else [])
    assert result["counts"]["unlisted"] == (not judged)


@pytest.mark.parametrize("marks", [({}, {UNUSED: True}), ({UNUSED: True}, {})])
def test_a_slot_is_used_if_one_of_its_members_is(marks):
    layout = placed(*marks)
    for member in layout["types"]["struct"]["members"]:
        member["slot"] = "0"
    assert [v.used for v in declared_variables(layout)] == [True]


def test_nothing_in_an_unused_struct_is_used():
    layout = placed({}, {})
    layout["storage"][0][UNUSED] = True
    assert [v.used for v in declared_variables(layout)] == [False, False]


def test_a_mapping_at_the_slot_of_a_keyed_struct_is_neither_right_nor_wrong():
    def score(layout, *slots, is_mapping=True):
        analysis = {"symbolic": {"storage_slots": []}}
        for slot in slots:
            entry = {"slot": hex(slot), "is_mapping": is_mapping}
            analysis["symbolic"]["storage_slots"].append(entry)
        return score_storage(layout, analysis, None)

    assert score(placed({}, {}), BASE)["extra_mappings"] == [hex(BASE)]
    keyed = placed({}, {})
    keyed["types"]["struct"][KEYED] = True
    result = score(keyed, BASE, BASE + 1)
    assert result["extra_mappings"] == [hex(BASE + 1)]  # only its own slot
    counts = result["counts"]
    assert (counts["correct_mappings"], counts["pred_mappings"], counts["unlisted"]) == (0, 1, 1)
    assert counts["gt_mappings"] == counts["attainable_mappings"] == 0  # and it is not missed
    # A value behind the members is wrong as before.
    assert score(keyed, BASE + 2, is_mapping=False)["extra_values"] == [hex(BASE + 2)]
    # So is a value where its first member is a mapping.
    types = keyed["types"]
    types["struct"]["members"][0]["type"] = "map"
    types["map"] = {"encoding": "mapping", "numberOfBytes": "32", "key": "word", "value": "word"}
    assert score(keyed, BASE, is_mapping=False)["extra_values"] == [hex(BASE)]
    assert score(keyed, BASE)["counts"]["correct_mappings"] == 1
    types["struct"]["members"][0]["type"] = "word"
    # Inside another struct, and in an array.
    types["pair"] = {"encoding": "inplace", "numberOfBytes": "128", "base": "struct"}
    members = [
        {"label": "a", "slot": "0", "type": "word"},
        {"label": "b", "slot": "1", "type": "pair"},
    ]
    types["outer"] = {"encoding": "inplace", "numberOfBytes": "160", "members": members}
    keyed["storage"][0]["type"] = "outer"
    assert score(keyed, BASE, BASE + 1)["extra_mappings"] == [hex(BASE)]


KEYS = """
struct Seeded { uint a; }
struct Alias { uint a; }
struct Keyed { uint a; }
struct Alone { uint a; }
struct Cut { uint a; }
struct Gone { uint a; }
struct Moved { uint a; }
struct Unknown { uint a; }
struct Dead { uint a; }
struct Replaced { uint a; }
struct InMemory { uint a; }
contract Main {
    Seeded seeded; Alias aliased; Keyed keyed; Alone alone; Cut cut; Gone gone; Moved moved; Unknown unknown; Dead dead;
    Replaced replaced; InMemory inMemory;
    function root(Seeded storage s) private pure returns (bytes32 r) {
        assembly { mstore(0x04, 0x978aab92) mstore(0x00, s.slot) r := keccak256(0x00, 0x24) }
    }
    function cast(Alias storage s) private pure returns (Seeded storage c) { assembly { c.slot := s.slot } }
    function run(uint k) external returns (bytes32 r) {
        r = root(seeded) ^ root(cast(aliased));
        Keyed storage b = keyed; Alone storage d = alone; Cut storage e = cut;
        assembly { mstore(0, k) mstore(32, b.slot) r := xor(r, keccak256(0, 64)) }
        assembly { mstore(0, d.slot) r := xor(r, keccak256(0, 32)) }
        assembly { mstore(0, k) mstore(32, e.slot) r := xor(r, keccak256(0, 60)) }
        others(gone, moved, unknown, k);
        more(replaced, inMemory, k);
        assembly { sstore(r, k) }
    }
    function others(Gone storage g, Moved storage m, Unknown storage u, uint k) private returns (bytes32 r) {
        assembly { mstore(0, g.slot) mstore(16, k) r := keccak256(0, 64) }
        assembly { mstore(0, m.slot) mstore(32, k) r := xor(r, keccak256(32, 64)) }
        assembly { mstore(k, u.slot) r := xor(r, keccak256(0, 64)) sstore(r, 1) }
    }
    function more(Replaced storage p, InMemory memory m, uint k) private pure returns (bytes32 r) {
        assembly { mstore(0, p.slot) mstore(0, k) mstore(32, k) r := keccak256(0, 64) }
        assembly { mstore(0, k) mstore(32, m) r := xor(r, keccak256(0, 64)) }
    }
    function unreached(Dead storage s, uint k) private pure returns (bytes32 r) {
        assembly { mstore(0, k) mstore(32, s.slot) r := keccak256(0, 64) }
    }
}
"""


@needs_solc
def test_structs_whose_slot_is_hashed_with_more_are_marked():
    compiler = load_compiler(shutil.which("solc"))
    payload = given(version=compiler.full_version, source=KEYS)
    outputs = {"outputSelection": {"a.sol": {"Main": ["storageLayout"]}}}
    answer = run_standard_json(compiler, payload["stdJsonInput"] | {"settings": outputs})
    layout = answer["contracts"]["a.sol"]["Main"]["storageLayout"]
    refined, counts = refine_layout(payload, layout, [compiler])
    marked = {kind["label"] for kind in refined["types"].values() if kind.get(KEYED)}
    assert marked == {"struct Seeded", "struct Alias", "struct Keyed"}
    assert counts["keyed_structs"] == 3
    # Another run removes marks that the sources do not give.
    old = {k: v | {KEYED: True} if "members" in v else v for k, v in refined["types"].items()}
    assert refine_layout(payload, refined | {"types": old}, [compiler])[0] == refined


def test_members_that_nobody_mentions_are_not_attainable():
    code = b"\x7f" + BASE.to_bytes(32, "big") + bytes.fromhex("6001600254")
    result = score_storage(placed({}, {}, {UNUSED: True}), found(BASE), code)
    assert result["missed_values"] == [hex(BASE + 1)]
    counts = result["counts"]
    assert (counts["gt_values"], counts["attainable_values"]) == (3, 2)
    # An analysis that finds it all the same is right.
    result = score_storage(placed({}, {UNUSED: True}), found(BASE, BASE + 1), code)
    assert result["counts"]["found_values"] == result["counts"]["attainable_values"] == 2


def contracts(path, *layouts, split="dev"):
    make_catalog(path, layouts, split)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE addresses (address TEXT, codehash TEXT)")
    rows = [(address + str(n), hex(n)) for n in range(len(layouts)) for address in ("0xb", "0xa")]
    conn.executemany("INSERT INTO addresses VALUES (?, ?)", rows)
    conn.commit()
    conn.close()


def layouts(path):
    rows = sqlite3.connect(path).execute(
        "SELECT json_extract(sources_json, '$.storageLayout') FROM verified_ground_truth "
        "ORDER BY codehash"
    )
    return [json.loads(text) if text else None for (text,) in rows]


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_a_catalog(tmp_path, monkeypatch, split):
    db = tmp_path / "c.db"
    # Generated contracts list their structs, and without any layout nothing can be judged.
    contracts(db, PLAIN, PLAIN | {"exact": True}, None, PLAIN, PLAIN, split=split)
    struct, asked = placed({}), []
    answers = {
        "0xa0": (struct, Counter(structs=1, slots_not_constant=0)),
        "0xa3": "refused",
        "0xa4": (PLAIN, Counter(structs=2, slots_not_constant=2)),
    }

    def fetch(address):
        asked.append(address)
        return address

    monkeypatch.setattr(layout_truth, "refine_layout", lambda given, *_: answers[given])
    report = refine_layouts(db, [SOLC], fetch=fetch)
    assert sorted(asked) == ["0xa0", "0xa3", "0xa4"]
    assert report == {
        "layouts": 3,
        "refined": 2,
        "refused": 1,
        "slots_not_constant": 2,
        "structs": 3,
        **({"blind": True} if split == "holdout" else {}),
    }
    assert layouts(db) == [struct, PLAIN | {"exact": True}, None, PLAIN, PLAIN]


def test_the_next_address_is_asked_if_one_has_no_sources(tmp_path, monkeypatch):
    db = tmp_path / "c.db"
    contracts(db, PLAIN)
    struct = placed({})
    monkeypatch.setattr(
        layout_truth,
        "refine_layout",
        lambda given, *_: (struct, Counter()) if given else "no_sources",
    )
    refine_layouts(db, [SOLC], fetch=lambda address: address == "0xb0")
    assert layouts(db) == [struct]


def test_a_contract_that_is_not_fetched_keeps_its_layout(tmp_path):
    db = tmp_path / "c.db"
    contracts(db, PLAIN)

    def fetch(address):
        raise httpx.ConnectError("no")

    assert refine_layouts(db, [SOLC], fetch=fetch) == {"layouts": 1, "not_fetched": 1}
    assert layouts(db) == [PLAIN]


def test_other_compilers_alone_are_refused(tmp_path):
    with pytest.raises(ValueError, match="needs solc"):
        refine_layouts(tmp_path / "c.db", [Compiler("/solar", "0.8.28", "solar")])


def test_cli(tmp_path, monkeypatch, capsys):
    solc = tmp_path / "solc"
    solc.write_text(f"#!{sys.executable}\nprint('Version: 0.8.28+commit.7893614a')\n")
    solc.chmod(0o755)
    calls = []

    def run(*args, **options):
        calls.append((args, options))
        return {"layouts": 3}

    monkeypatch.setattr(cli, "refine_layouts", run)
    command = ["refine-layouts", "--db", "c.db", "--solc", str(solc), "--jobs", "2"]
    assert cli.main(command) == 0 and json.loads(capsys.readouterr().out) == {"layouts": 3}
    [((db, [compiler]), options)] = calls
    assert (db.name, compiler.version) == ("c.db", (0, 8, 28))
    assert options == {"fetch": None, "jobs": 2}
