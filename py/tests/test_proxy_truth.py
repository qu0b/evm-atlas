"""Offline tests for behavioral proxy labels, against a fake archive node."""

from __future__ import annotations

import json
import sqlite3

import pytest
import zstandard

from evm_atlas import cli, proxy_truth
from evm_atlas.proxy_truth import can_delegate, evaluate_proxies, find_proxies
from evm_atlas.rpc import RpcError
from evm_atlas.split import keccak_hex, mark_split

TARGET = "0x" + "aa" * 20
BEACON = "0x" + "bb" * 20
SLOT = "0x" + "0" * 63 + "7"
DELEGATING = bytes.fromhex("5f5f5f5f5f5af4")


class FakeNode:
    """Contracts are functions from (calldata, storage) to the calls they make."""

    def __init__(self) -> None:
        self.behaviors: dict = {}
        self.codes: dict[str, bytes] = {}
        self.storage: dict[str, dict[str, str]] = {}
        self.traced: set[str] = set()

    def block_number(self) -> int:
        return 100

    def call(self, method: str, params: list):
        if method == "eth_getCode":
            return "0x" + self.codes[params[0]].hex()
        if method == "eth_getStorageAt":
            return "0x" + self.storage[params[0]].get(params[1], "0x0")[2:].rjust(64, "0")
        if method == "eth_call":
            if params[0]["to"] != BEACON:
                raise RpcError(method, "execution reverted", 3)
            return "0x" + TARGET[2:].rjust(64, "0")
        assert method == "debug_traceCall"
        call, block, tracer = params
        assert block == hex(100) and int(call["from"], 16) != 0
        address = call["to"]
        self.traced.add(address)
        self.caller = call["from"]
        override = tracer.get("stateOverrides", {}).get(address, {}).get("stateDiff", {})
        storage = Storage({**self.storage[address], **override})
        calls = self.behaviors[address](call["data"], storage)
        if tracer["tracer"] == "prestateTracer":
            return {address: {"storage": storage.read}}
        return {"type": "CALL", "calls": [{"type": k, "to": t, "input": d} for k, t, d in calls]}


class Storage(dict):
    """Slots that know which of them were read."""

    def __init__(self, slots):
        super().__init__(slots)
        self.read = {}

    def __getitem__(self, slot):
        self.read[slot] = super().__getitem__(slot)
        return self.read[slot]


def forward_to_slot(data, storage):
    target = "0x" + storage[SLOT].removeprefix("0x")[-40:]
    return [("DELEGATECALL", target, data)] if int(target, 16) else []


@pytest.fixture
def world(tmp_path):
    node = FakeNode()
    db = tmp_path / "catalog.db"

    def add(name, behavior, proxy, storage=None, code=DELEGATING, deployed=None, db=db):
        n = len(node.codes) + 1
        code += bytes([0, n])
        address = f"0x{n:040x}"
        node.behaviors[address] = behavior
        node.codes[address] = deployed if deployed is not None else code
        node.storage[address] = storage or {}
        conn = sqlite3.connect(db)
        conn.executescript(
            "CREATE TABLE IF NOT EXISTS bytecodes (codehash, analysis_json, bytecode_zstd);"
            "CREATE TABLE IF NOT EXISTS addresses (address, codehash);"
            "CREATE TABLE IF NOT EXISTS verified_ground_truth (codehash, contract_name);"
        )
        codehash = keccak_hex(code)
        blob = zstandard.ZstdCompressor().compress(code)
        conn.execute(
            "INSERT INTO bytecodes VALUES (?, ?, ?)", (codehash, json.dumps({"proxy": proxy}), blob)
        )
        conn.execute("INSERT INTO addresses VALUES (?, ?)", (address, codehash))
        if name:
            conn.execute("INSERT INTO verified_ground_truth VALUES (?, ?)", (codehash, name))
        conn.commit()
        conn.close()
        return address

    return node, db, add


NOT_PROXY = {"kind": "none"}
CUSTOM = {"kind": "custom_delegatecall_proxy"}


def test_counts_every_proxy_form_and_no_lookalike(world):
    node, db, add = world
    set_slot = {SLOT: TARGET}
    add("slot", forward_to_slot, {**CUSTOM, "slots_to_probe": [SLOT]}, set_slot)
    add("embedded", lambda d, _: [("DELEGATECALL", TARGET, d)], {**CUSTOM, "static_target": TARGET})
    add("args", lambda d, _: [("DELEGATECALL", TARGET, d + "beef")], NOT_PROXY)
    add(
        "beacon",
        lambda d, _: [("STATICCALL", BEACON, "0x5c60da1b"), ("DELEGATECALL", TARGET, d)],
        {**CUSTOM, "slots_to_probe": [SLOT]},
        {SLOT: BEACON},
    )
    add("unset", forward_to_slot, CUSTOM, {SLOT: "0x" + "0" * 64})
    add("unset_unchecked", lambda d, _: [("DELEGATECALL", "0x" + "0" * 40, d)], CUSTOM)
    add("diamond", lambda d, _: [("DELEGATECALL", TARGET, d)] * (d == "0x7a0ed627"), NOT_PROXY)
    # Lookalikes: delegates other calldata, forwards by CALL, and never delegates at all.
    add("multicall", lambda d, _: [("DELEGATECALL", TARGET, "0x12345678")], CUSTOM)
    add("call_forwarder", lambda d, _: [("CALL", TARGET, d)], NOT_PROXY)
    plain = add("plain", None, NOT_PROXY, code=bytes.fromhex("60f45f"))

    report = evaluate_proxies(db, node)
    assert (report["contracts"], report["code_changed"]) == (10, 0)
    assert report["proxies"] == {
        "tp": 5,
        "pred": 6,
        "gt": 7,
        "precision": 0.8333,
        "recall": 0.7143,
        "f1": 0.7692,
    }
    # The unset ones have no target yet, and a diamond has no single one.
    assert report["targets"] == {"resolved": 3, "total": 4, "recall": 0.75}
    errors = {e["contract_name"]: (e["behavior"], e["resolved"]) for e in report["errors"]}
    assert errors == {
        "args": ("forwards", False),
        "diamond": ("routes", None),
        "multicall": ("none", None),
    }
    assert plain not in node.traced


OWNER, OTHER_OWNER = "0x5132a183e9f3cb7c848b0aac5ae0c4f0491b7ab2", "0x" + "d3" * 20


def test_a_proxy_can_be_one_only_for_callers_that_it_knows(world):
    node, db, add = world

    def forwards_for(owner):
        # As the fake knows no caller, the contract stands for all calls that its owner makes.
        def behavior(data, storage):
            storage.get(SLOT) and storage[SLOT]
            return [("DELEGATECALL", TARGET, data)] if node.caller == owner else []

        return behavior

    in_storage = {SLOT: "0x" + OWNER[2:].rjust(64, "0")}
    in_code = bytes.fromhex("73" + OTHER_OWNER[2:]) + DELEGATING
    add("stored", forwards_for(OWNER), {**CUSTOM, "static_target": TARGET}, in_storage)
    add("embedded", forwards_for(OTHER_OWNER), CUSTOM, code=in_code)
    add("stranger", forwards_for("0x" + "77" * 20), CUSTOM, in_storage)
    report = evaluate_proxies(db, node)
    assert (report["proxies"]["gt"], report["proxies"]["tp"]) == (2, 2)
    assert (report["targets"]["resolved"], report["targets"]["total"]) == (1, 2)
    errors = {e["contract_name"]: e["behavior"] for e in report["errors"]}
    assert errors == {"embedded": "forwards", "stranger": "none"}


def test_a_proxy_for_its_owner_can_have_no_implementation_yet(world):
    node, db, add = world
    owner_slot, unset = "0x" + "1".rjust(64, "0"), "0x" + "0" * 64

    def forwards_for_owner(data, storage):
        # Others do not get as far as the slot of the implementation.
        is_owner = storage[owner_slot].endswith(node.caller[2:])
        return forward_to_slot(data, storage) if is_owner else []

    def locked(data, storage):
        is_owner = storage[owner_slot].endswith(node.caller[2:])
        return [("CALL", TARGET, data)] if is_owner and int(storage[SLOT], 16) else []

    owned = {owner_slot: "0x" + OWNER[2:].rjust(64, "0")}
    add("unset", forwards_for_owner, CUSTOM, {**owned, SLOT: unset})
    add("set", forwards_for_owner, CUSTOM, {**owned, SLOT: "0x" + TARGET[2:].rjust(64, "0")})
    add("no_proxy", locked, CUSTOM, {**owned, SLOT: unset})
    report = evaluate_proxies(db, node)
    assert (report["proxies"]["gt"], report["proxies"]["tp"]) == (2, 2)
    assert report["targets"]["total"] == 1  # the unset one has none
    errors = {e["contract_name"]: e["behavior"] for e in report["errors"]}
    assert errors == {"set": "forwards", "no_proxy": "none"}


def test_only_empty_slots_are_filled_to_see_where_a_proxy_would_forward(world):
    node, db, add = world
    flag = "0x" + "1".rjust(64, "0")

    def behavior(data, storage):
        return forward_to_slot(data, storage) if int(storage[flag], 16) == 1 else []

    add("unset", behavior, CUSTOM, {SLOT: "0x" + "0" * 64, flag: "0x" + "1".rjust(64, "0")})
    assert evaluate_proxies(db, node)["proxies"]["gt"] == 1


def test_contracts_that_nobody_verified_are_judged_too(world):
    node, db, add = world
    add(None, lambda d, _: [("DELEGATECALL", TARGET, d)], NOT_PROXY)
    report = evaluate_proxies(db, node)
    assert (report["contracts"], report["proxies"]["gt"]) == (1, 1)
    assert [e["contract_name"] for e in report["errors"]] == [None]


def test_skips_contracts_whose_code_changed(world):
    node, db, add = world
    add("destroyed", None, CUSTOM, deployed=b"")
    report = evaluate_proxies(db, node)
    assert (report["contracts"], report["code_changed"]) == (0, 1)
    assert report["proxies"]["pred"] == 0 and node.traced == set()


def test_blind_catalog_reports_totals_only(world, monkeypatch, capsys):
    node, db, add = world
    mark_split(db, "holdout")
    add("SecretName", lambda d, _: [("DELEGATECALL", TARGET, d)], NOT_PROXY)
    monkeypatch.setattr(proxy_truth.ArchiveRpcClient, "block_number", node.block_number)
    monkeypatch.setattr(proxy_truth.ArchiveRpcClient, "call", lambda _, m, p: node.call(m, p))
    assert cli.main(["proxy-eval", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["blind"] is True and "errors" not in report
    assert report["proxies"]["gt"] == 1
    assert "SecretName" not in out and TARGET not in out


def test_find_proxies_keeps_forwarders_and_routers(world):
    node, _, add = world
    forwarder = add("a", forward_to_slot, NOT_PROXY, {SLOT: TARGET})
    router = add("b", lambda d, _: [("DELEGATECALL", TARGET, d)] * (d == "0x7a0ed627"), NOT_PROXY)
    add("c", lambda d, _: [], NOT_PROXY)
    add("d", None, NOT_PROXY, code=b"\x5f")
    assert find_proxies(node, node.codes) == {forwarder, router}


def test_missing_catalog_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        evaluate_proxies(tmp_path / "typo.db", FakeNode())
    assert not (tmp_path / "typo.db").exists()


def test_can_delegate_ignores_push_data():
    assert can_delegate(bytes.fromhex("5ff4"))
    assert not can_delegate(bytes.fromhex("60f4"))
    assert not can_delegate(bytes.fromhex("7ff4"))  # truncated PUSH32
    assert not can_delegate(b"")
