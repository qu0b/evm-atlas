"""Offline tests for finding unlisted events and errors in a contract's sources."""

from __future__ import annotations

import json
import sqlite3

import httpx
import pytest
from test_flow_truth import catalog

from evm_atlas import cli, sourcify
from evm_atlas.source_truth import Sources, evaluate_sources, raised_by_hand
from evm_atlas.split import keccak_hex

A, B, C = ("0x" + digits * 20 for digits in ("aa", "bb", "cc"))
SOURCES = Sources(
    [
        """
        // "not a text" event Commented(uint a);
        /* error Blocked(); */ bytes1 constant ODD = 0x_;
        interface IERC20 { function burn(uint amount, address to) external; }
        type Id is uint128;
        uint256 constant MANY = 3;
        library Orders {
            enum Kind { Buy, Sell }
            struct Order { address payable who; uint[N] amounts; IERC20 token; }
        }
        event Placed(
            Orders.Kind indexed kind, // the "side"
            Orders.Order order,
            Id[MANY] ids
        );
        error Bad(Orders.Order[] orders, bytes);
        event Hidden(uint) anonymous;
        string constant URL = "https://example.org/*"; event AfterUrl(uint);
        event Marked(byte mark, byte[2] marks);
        bytes32 constant TOPIC = keccak256("Spelled(address,uint256)");
        bytes32 constant PLAIN = 0x00ff;
        """,
        """
        uint constant N = 2;
        struct Node { Node[] children; uint value; }
        event Tree(Node root);
        error Deep(Missing m);
        function Encoded(uint a) internal pure returns (bytes memory) {
            return abi.encodeWithSelector(hex"ENCODED", a);
        }
        assembly {
            mstore(0, 0x1234567800000000000000000000000000000000000000000000000000000000)
            mstore(32, 0x82b42900) mstore(36, 0x7a_bb_cc_dd)
        }
        bytes constant RAW = hex"aabbccdd";
        """.replace("ENCODED", keccak_hex(b"Encoded(uint256)")[2:10]),
    ]
)


def topic(signature):
    return keccak_hex(signature.encode())


def selector(signature):
    return topic(signature)[:10]


@pytest.mark.parametrize(
    ("signature", "place"),
    [
        ("Placed(uint8,(address,uint256[2],address),uint128[3])", "declared"),
        ("Placed(Kind,Order,Id[MANY])", "absent"),
        ("AfterUrl(uint256)", "declared"),
        ("AfterUrl(uint)", "absent"),
        ("Marked(bytes1,bytes1[2])", "declared"),
        ("Spelled(address,uint256)", "text"),
        ("Commented(uint256)", "absent"),
        ("Hidden(uint256)", "absent"),
        # A struct that contains itself has no signature.
        ("Tree(((),uint256))", "absent"),
    ],
)
def test_events(signature, place):
    assert SOURCES.place("events", topic(signature)) == place


@pytest.mark.parametrize(
    ("item", "place"),
    [
        (selector("Bad((address,uint256[2],address)[],bytes)"), "declared"),
        (selector("Blocked()"), "absent"),
        # The selector of a call is not an error, wherever else it occurs.
        (selector("burn(uint256,address)"), "function"),
        # Nobody can call an internal function, so this one encodes an error.
        (selector("Encoded(uint256)"), "constant"),
        ("0x12345678", "constant"),
        ("0x82b42900", "constant"),
        ("0x7abbccdd", "constant"),
        ("0xaabbccdd", "constant"),
        ("0x0000ff00", "absent"),
        ("0x12345679", "absent"),
    ],
)
def test_errors(item, place):
    assert SOURCES.place("errors", item) == place


def test_a_name_with_two_meanings_has_two_topics():
    sources = Sources(["enum T { A }", "struct T { bool b; }", "event E(T t);"])
    places = [sources.place("events", topic(f"E({t})")) for t in ("uint8", "(bool)", "address")]
    assert places == ["declared", "declared", "absent"]


def test_many_readings_end():
    types = "".join(f"enum T{i} {{ A }} contract T{i} {{}} " for i in range(40))
    parameters = ",".join(f"T{i} a{i}" for i in range(40))
    assert Sources([f"{types} event E({parameters});"]).place("events", topic("E()")) == "absent"


def test_an_unterminated_comment_ends():
    assert Sources(["/* " * 50_000, '"' * 50_001, "event E(" * 5_000]).texts


def verified(tmp_path, split=None, codes=(b"\x01", b"\x02", b"\x03"), own=None):
    """Two Solidity contracts, one of them built with Solar, and a Vyper one, each with an unlisted event and error."""
    rows = [(A, codes[0], 7), (B, codes[1], 7), (C, codes[2], 7)]
    db = catalog(tmp_path / "catalog.db", rows, split)
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN analysis_json")
    conn.execute(
        "CREATE TABLE verified_ground_truth "
        "(codehash, contract_name, compiler, compiler_version, abi_json, sources_json)"
    )
    abi = [
        {"type": "event", "name": "Listed", "inputs": [{"type": "uint256"}]},
        {"type": "error", "name": "Known", "inputs": []},
        "malformed",
    ]
    events = [{"topic0": topic(s)} for s in ("Listed(uint256)", "Extra()")]
    errors = [selector(s) for s in ("Known()", "Wrong()")]
    events[1]["pc"] = 1
    analysis = {"dispatch": {"events": events}, "symbolic": {"revert_selectors": errors}}
    conn.execute("UPDATE bytecodes SET analysis_json = ?", (json.dumps(analysis),))
    for code, compiler in zip(codes, ("solc", "solar", "vyper"), strict=True):
        conn.execute(
            "INSERT INTO verified_ground_truth VALUES (?, 'Name', ?, '0.8.28', ?, ?)",
            (keccak_hex(code), compiler, json.dumps(abi), json.dumps({"ownInstructions": own})),
        )
    conn.commit()
    conn.close()
    return db


def payload(source):
    return {"sources": {"a.sol": {"content": source}, "b.json": None}}


def test_unlisted_items_are_judged_by_the_sources(tmp_path):
    def fetch(address):
        return payload("event Listed(uint); event Extra();") if address == A else None

    report = evaluate_sources(verified(tmp_path), fetch)
    assert {k: report[k] for k in ("contracts", "with_unlisted", "no_sources", "not_fetched")} == {
        "contracts": 2,
        "with_unlisted": 2,
        "no_sources": 1,
        "not_fetched": 0,
    }
    # Items without sources do not count for or against the analysis.
    events, errors = report["events"], report["errors"]
    assert (events["listed"], events["declared"], events["unjudged"]) == (2, 1, 1)
    assert events["precision"] == 1.0
    assert events["control"] == {"listed": 1, "declared": 1, "embedded": 0}
    assert (errors["absent"], errors["unjudged"], errors["precision"]) == (1, 1, 0.6667)
    # The ABI lists it and the parser does not see it: here `absent` proves little.
    assert errors["control"] == {"listed": 1, "declared": 0, "embedded": 0}
    assert report["wrong"] == [
        {
            "codehash": keccak_hex(b"\x01"),
            "contract": "Name",
            "errors": {selector("Wrong()"): "absent"},
        }
    ]


def test_declared_items_of_embedded_contracts_are_wrong(tmp_path):
    """The sources of a factory also declare what only the contract that it deploys throws."""
    push = bytes.fromhex("63" + selector("Wrong()")[2:])
    # The first contract throws the error itself, the second has it behind its code.
    own, factory = push + b"\xfe\xfe", b"\x5b\xfe" + push
    db = verified(tmp_path, codes=(own, factory, b"\x03"), own=1)
    declared = payload("event Listed(uint); event Extra(); error Known(); error Wrong();")
    report = evaluate_sources(db, lambda _: declared)
    assert (report["errors"]["declared"], report["errors"]["embedded"]) == (1, 1)
    # The Vyper contract does not raise it either, `raw_revert` is nowhere.
    assert {wrong["codehash"] for wrong in report["wrong"]} == {
        keccak_hex(factory),
        keccak_hex(b"\x03"),
    }
    # The analysis found the event at 1, which is behind the code of the factory only.
    assert (report["events"]["declared"], report["events"]["embedded"]) == (1, 1)


def test_the_selector_of_a_function_is_a_wrong_error(tmp_path):
    called = payload("event Extra(); error Known(); interface I { function Wrong() external; }")
    report = evaluate_sources(verified(tmp_path), lambda _: called)
    assert (report["errors"]["function"], report["errors"]["precision"]) == (2, 0.5)
    assert report["wrong"][0]["errors"] == {selector("Wrong()"): "function"}


def test_items_pass_if_the_end_of_the_code_is_unknown(tmp_path):
    code = b"\x5b\xfe\x63" + bytes.fromhex(selector("Wrong()")[2:])
    db = verified(tmp_path, codes=(code, b"\x02", b"\x03"))
    report = evaluate_sources(db, lambda _: payload("error Wrong();"))
    assert (report["errors"]["declared"], report["errors"]["embedded"]) == (2, 0)


def test_a_failed_request_is_not_a_missing_source(tmp_path):
    def fetch(address):
        raise httpx.ConnectError("down")

    report = evaluate_sources(verified(tmp_path), fetch)
    assert (report["no_sources"], report["not_fetched"]) == (0, 2)
    assert report["events"]["unjudged"] == report["errors"]["unjudged"] == 2


def test_a_holdout_yields_totals_only(tmp_path, monkeypatch, capsys):
    db = verified(tmp_path, "holdout")
    seen = []

    def fetch(address, client, *, fields, max_retries, backoff_base):
        assert max_retries > 3 and backoff_base >= 1
        seen.append((address, fields))
        return payload("event Listed(uint);")

    monkeypatch.setattr(sourcify, "fetch_sourcify_contract", fetch)
    assert cli.main(["source-eval", "--db", str(db)]) == 0
    printed = capsys.readouterr().out
    report = json.loads(printed)
    assert report["blind"] is True
    assert report["events"]["absent"] == 2
    assert "wrong" not in report
    assert not any(text in printed for text in ("0x", "Name", "aa" * 20))
    assert sorted(seen) == [(A, "sources"), (B, "sources"), (C, "sources")]


def word(number):
    return number.to_bytes(32, "big")


def hashed(data):
    return int(keccak_hex(data), 16)


ROLES, VAULT = hashed(b"roles"), hashed(b"vault")
PLACED = Sources(
    [
        f"""
        // a slot in a comment: sstore(0x77, 1), "commented.slot"
        bytes32 constant VAULT = {VAULT:#x};
        uint256 private constant SLOT_BASE = 1000000;
        uint256 constant _OWNER_SLOT_NOT = 0x8b78c6d8; uint256 constant PLAIN_SLOT = 0x9b78c6d9;
        bytes32 constant ROLE = keccak256("OPERATOR");
        bytes4 constant ACTION = bytes4(keccak256("Action"));
        string constant NAME = "example.main"; string constant OWNER = "owner";
        address constant TOKEN = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
        function withdraw(uint256 amount) external {{
            bytes32 where = bytes32(uint256(300)); uint256 other = 0x99; uint amountSlots = f(17);
            uint256 location = 400;
            assembly {{
                sstore(0x52, xor(sload(80), 1)) mstore(0x40, 0x60) let at := 0x61
                sstore(not(_OWNER_SLOT_NOT), 1) mstore(0, not(0x1f)) store.slot := 9 let x := tload(at) old_slot := 0x62 self.slot := location r := sload(where)
            }}
        }}
        """
    ]
)
NAMESPACE = hashed(word(hashed(b"example.main") - 1)) & ~0xFF


@pytest.mark.parametrize(
    ("slot", "place"),
    [
        (0x52, "constant"),
        (80, "constant"),
        (9, "constant"),
        (0x61, "constant"),
        (0x62, "constant"),
        (300, "constant"),
        (400, "constant"),
        # Other numbers in the sources, a slot in a comment, and the neighbor of a small slot.
        (0x40, "absent"),
        (0x60, "absent"),
        (0x99, "absent"),
        (17, "absent"),
        (0x77, "absent"),
        (0x53, "absent"),
        (0x51, "absent"),
        (301, "absent"),
        # Structs at a number that no variable reaches, and at hashes.
        (1_000_000, "constant"),
        (1_000_255, "constant"),
        (1_000_256, "absent"),
        (999_999, "absent"),
        (0x8B78C6D8, "constant"),
        (2**256 - 1 - 0x8B78C6D8, "constant"),
        (2**256 - 1 - 0x9B78C6D9, "absent"),
        (2**256 - 1 - 1_000_000, "absent"),
        (2**256 - 1 - 0x1F, "absent"),
        (VAULT, "constant"),
        (VAULT + 255, "constant"),
        (VAULT + 256, "absent"),
        (VAULT - 1, "absent"),
        (hashed(b"example.main"), "text"),
        (hashed(b"example.main") - 1, "text"),
        (NAMESPACE + 2, "text"),
        (NAMESPACE - 1, "absent"),
        (hashed(b"commented.slot"), "absent"),
        # A constant is no slot because it is large.
        (hashed(b"somewhere else"), "absent"),
    ],
)
def test_slots(slot, place):
    assert PLACED.places_of_slots({slot}, set()) == {slot: place}


@pytest.mark.parametrize(
    "key",
    [
        b"owner".ljust(32, b"\0"),
        word(hashed(b"OPERATOR")),
        word(hashed(b"Action"))[:4].ljust(32, b"\0"),
        bytes.fromhex(selector("withdraw(uint256)")[2:]).ljust(32, b"\0"),
        word(0xC02AAA39B223FE8D0A0E5C4F27EAD9083C756CC2),
        word(63),
    ],
)
def test_elements_of_mappings_with_keys_from_the_sources(key):
    known, member = hashed(key + word(7)), hashed(key + word(VAULT + 7))
    behind = hashed(key + word(VAULT + 8))
    slots = {known + 1, member, behind}
    assert PLACED.places_of_slots(slots, {7}) == {
        known + 1: "element",
        member: "element",
        behind: "absent",
    }
    # The mapping has to be there, and the key has to come first.
    swapped = hashed(word(7) + key)
    assert PLACED.places_of_slots({known, swapped}, {6}) == {known: "absent", swapped: "absent"}


@pytest.mark.parametrize(
    ("line", "place"),
    [
        ("bytes32 at = PLACE; assembly { s.slot := at }", "element"),
        ("assembly { s.slot := PLACE }", "element"),
        ("bytes32 at = PLACE; assembly { let x := sload(at) }", "element"),
        # The hash of a text is mostly the name of a role, and so a key.
        ("roles[PLACE][msg.sender] = true;", "absent"),
        ("bytes32 at = PLACE; bytes32 to = OTHER; assembly { s.slot := to }", "absent"),
    ],
)
@pytest.mark.parametrize("hashes", ['keccak256("app.roles")', 'keccak256(bytes("app.roles"))'])
def test_elements_of_mappings_at_the_hash_of_a_text(hashes, line, place):
    source = f"""
    string constant FIRST = ""; bytes32 constant OTHER = keccak256("other");
    bytes32 constant PLACE = {hashes}; bytes32 constant SIGNER = keccak256("SIGNER");
    function f() {{ require(ok, "text"); {line} }}
    """
    key = word(hashed(b"SIGNER"))
    first, last = (hashed(key + word(hashed(b"app.roles") + n)) for n in (0, 7))
    behind = hashed(key + word(hashed(b"app.roles") + 8))
    assert Sources([source]).places_of_slots({first, last, behind}, set()) == {
        first: place,
        last: place,
        behind: "absent",
    }
    # With the key and the place turned around, it is an error of the analysis.
    swapped = hashed(word(hashed(b"app.roles")) + key)
    assert Sources([source]).places_of_slots({swapped}, set()) == {swapped: "absent"}


def test_a_key_that_the_sources_do_not_have_is_no_element():
    slot = hashed(word(65) + word(7))
    assert PLACED.places_of_slots({slot}, {7}) == {slot: "absent"}


def slots_db(tmp_path, layout, slots, split=None):
    db = verified(tmp_path, split)
    conn = sqlite3.connect(db)
    entries = [
        {"slot": hex(slot), "access": "read", "is_mapping": is_mapping}
        for slot, is_mapping in slots
    ]
    analysis = json.dumps({"dispatch": {}, "symbolic": {"storage_slots": entries}})
    conn.execute("UPDATE bytecodes SET analysis_json = ?", (analysis,))
    sources = json.dumps({"storageLayout": layout})
    conn.execute("UPDATE verified_ground_truth SET sources_json = ?", (sources,))
    conn.commit()
    conn.close()
    return db


LAYOUT = {
    "storage": [
        {"label": "owner", "slot": "0", "type": "t_address"},
        {"label": "config", "slot": "1", "type": "t_mapping"},
    ],
    "types": {
        "t_address": {"encoding": "inplace", "numberOfBytes": "20"},
        "t_mapping": {"encoding": "mapping", "numberOfBytes": "32"},
    },
}
FOUND = [
    (0, False),
    (1, True),
    (0x52, False),
    (0x20, False),
    # The same slot as another kind of variable is not the declared one.
    (1, False),
    (hashed(b"owner".ljust(32, b"\0") + word(1)), False),
    (VAULT + 3, True),
]


def test_slots_that_no_layout_lists_are_judged_by_the_sources(tmp_path):
    source = f'assembly {{ sstore(0x52, 1) }} string k = "owner"; bytes32 constant V = {VAULT:#x};'
    report = evaluate_sources(slots_db(tmp_path, LAYOUT, FOUND), lambda _: payload(source))
    # Two of the three contracts are Solidity.
    assert report["slots"] == {
        "listed": 4,
        "constant": 4,
        "text": 0,
        "element": 2,
        "absent": 4,
        "unjudged": 0,
        "precision": 0.7143,
    }
    slots = [wrong["slots"] for wrong in report["wrong"]]
    assert slots == [{"0x1": "absent", "0x20": "absent"}] * 2


def test_elements_belong_to_declared_and_to_recovered_mappings(tmp_path):
    key = b"owner".ljust(32, b"\0")
    # The first mapping only ever has this key, so the analysis does not know it.
    slots = [(hashed(key + word(1)), False)]
    slots += [(VAULT + 20, True), (hashed(key + word(VAULT + 20)), False)]
    source = payload(f'string k = "owner"; bytes32 constant V = {VAULT:#x};')
    report = evaluate_sources(slots_db(tmp_path, LAYOUT, slots), lambda _: source)
    assert (report["slots"]["element"], report["slots"]["absent"]) == (4, 0)


def test_without_a_layout_only_hashes_are_judged(tmp_path):
    slots = [(3, False), (999_999_999_999_999_999_999 * 3 + 7, False), (VAULT, False)]
    report = evaluate_sources(slots_db(tmp_path, None, slots), lambda _: payload(""))
    assert (report["slots"]["listed"], report["slots"]["absent"]) == (0, 2)
    assert report["slots"]["precision"] == 0.0


def test_slots_without_sources_do_not_count(tmp_path):
    report = evaluate_sources(slots_db(tmp_path, LAYOUT, FOUND), lambda _: None)
    assert (report["slots"]["unjudged"], report["slots"]["precision"]) == (10, 1.0)
    assert report["no_sources"] == 2


def test_slots_of_a_holdout_yield_totals_only(tmp_path):
    db = slots_db(tmp_path, LAYOUT, FOUND, "holdout")
    report = evaluate_sources(db, lambda _: payload(""))
    assert report["slots"]["absent"] > 0
    assert "0x" not in json.dumps(report)
    assert "wrong" not in report


RAISED = """
NAMED: constant(bytes4) = method_id("Named(uint256)", output_type=bytes4)
@external
def f():
    raw_revert(_abi_encode(start, "no, sir", method_id=method_id("Direct(uint256,string)")))
    raw_revert(
        _abi_encode("x", method_id=method_id('Lines(string)'))
    )
    raw_revert(concat(NAMED, empty(bytes32)))
    reason: Bytes[68] = _abi_encode(1, method_id=method_id("Local(uint256)"))
    raw_revert(reason)
    raw_revert(errors.ELSEWHERE)
    raw_revert(convert(0xC8FC2725, Bytes[4]))
    raw_revert(x"01020304")
"""
ELSEWHERE = 'ELSEWHERE: constant(Bytes[4]) = method_id("Elsewhere()")'
NOT_RAISED = '''"""
raw_revert(method_id("Docstring()"))
"""
# raw_revert(method_id("Comment()"))
OTHER: constant(bytes4) = method_id("Other()")
def g():
    raw_call(t, _abi_encode(a, method_id=method_id("transfer(address,uint256)")))
    raw_call(
        t,
        _abi_encode(
            a,
            method_id=method_id("approve(address,uint256)")
        ),
    )
    half: uint256 = a // 2  # it is "Quoted()"
    assert half == 1, "Text()"
    raw_revert(_abi_encode(half, "not after", method_id=method_id("Real(uint256,string)")))
    after: Bytes[4] = method_id("After()")
'''


def test_errors_that_vyper_raises_by_hand():
    names = "Named(uint256)|Direct(uint256,string)|Lines(string)|Local(uint256)".split("|")
    raised = {*map(selector, names), "0xc8fc2725", "0x01020304"}
    assert raised_by_hand([RAISED]) == raised
    assert raised_by_hand([RAISED, ELSEWHERE]) == raised | {selector("Elsewhere()")}
    # A call names a function in the same way, and texts, comments, and unused constants raise nothing.
    assert raised_by_hand([NOT_RAISED, ELSEWHERE]) == {selector("Real(uint256,string)")}


@pytest.mark.parametrize(
    ("source", "counts"),
    [
        ('raw_revert(method_id("Wrong()"))', {"raised": 1, "absent": 0, "unjudged": 0}),
        ('raw_call(t, method_id("Wrong()"))', {"raised": 0, "absent": 1, "unjudged": 0}),
        (None, {"raised": 0, "absent": 0, "unjudged": 1}),
    ],
)
def test_vyper_errors_are_judged_by_the_sources(tmp_path, source, counts):
    def fetch(address):
        return payload(source) if source and address == C else None

    report = evaluate_sources(verified(tmp_path), fetch)
    assert report["vyper_errors"] == {"contracts": 1, **counts}
    absent = {"codehash": keccak_hex(b"\x03"), "contract": "Name"}
    absent["errors"] = {selector("Wrong()"): "absent"}
    assert report["wrong"] == [absent] * counts["absent"]
    # The scores of Solidity do not change.
    assert (report["contracts"], report["errors"]["unjudged"]) == (2, 2)


def test_a_broken_vyper_file_ends():
    assert raised_by_hand(['"""' + "raw_revert(" * 20_000, "raw_revert(" * 5_000]) == set()
