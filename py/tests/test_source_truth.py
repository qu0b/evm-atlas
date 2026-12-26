"""Offline tests for finding unlisted events and errors in a contract's sources."""

from __future__ import annotations

import json
import sqlite3

import httpx
import pytest
from test_flow_truth import catalog

from evm_atlas import cli, source_truth
from evm_atlas.source_truth import Sources, evaluate_sources
from evm_atlas.split import keccak_hex

A, B = "0x" + "aa" * 20, "0x" + "bb" * 20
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
    rows = [(A, codes[0], 7), (B, codes[1], 7), ("0x" + "cc" * 20, codes[2], 7)]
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
    assert {wrong["codehash"] for wrong in report["wrong"]} == {keccak_hex(factory)}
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

    def fetch(address, client, *, fields):
        seen.append((address, fields))
        return payload("event Listed(uint);")

    monkeypatch.setattr(source_truth, "fetch_sourcify_contract", fetch)
    assert cli.main(["source-eval", "--db", str(db)]) == 0
    printed = capsys.readouterr().out
    report = json.loads(printed)
    assert report["blind"] is True
    assert report["events"]["absent"] == 2
    assert "wrong" not in report
    assert not any(text in printed for text in ("0x", "Name", "aa" * 20))
    assert sorted(seen) == [(A, "sources"), (B, "sources")]
