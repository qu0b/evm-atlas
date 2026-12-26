"""Offline tests for calls that are made up from an ABI and run together."""

from __future__ import annotations

import json
import sqlite3

import pytest
from test_behavior_truth import function, log, result, tree
from test_flow_truth import catalog
from test_split import write_exe

from evm_atlas import behavior_truth, cli
from evm_atlas.abi_calls import MAX_TOGETHER, driver, is_address, make_calls, words_in
from evm_atlas.behavior_truth import (
    _FILLING,
    _ORIGIN,
    _STRANGER,
    Execution,
    evm_version,
    judge,
    outcomes_of,
    replay_together,
)
from evm_atlas.call_truth import compare, shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.skeleton_abi import keccak256_hex
from evm_atlas.split import instructions, keccak_hex

A, OWNER = "0x" + "aa" * 20, "0x" + "0c" * 20
WORD = "0x" + "7".zfill(64)
STRUCT = {"type": "tuple", "components": [{"type": "uint8"}, {"type": "string"}]}
TYPES = [
    "address",
    "bool",
    "uint256",
    "int24",
    "bytes4",
    "bytes32",
    "function",
    "bytes",
    "string",
    "uint8[3]",
    "address[]",
    "bytes[2][]",
]
EVERYTHING = [*({"type": name} for name in TYPES), STRUCT, {**STRUCT, "type": "tuple[]"}]


@pytest.mark.parametrize("inputs", [[], EVERYTHING, *[[param] for param in EVERYTHING]])
def test_made_up_data_has_the_types_of_the_abi(inputs):
    known = [int(OWNER, 16), 5, 1 << 255]
    for seed in map(str, range(20)):
        calls = make_calls("0x11223344", inputs, known, seed)
        assert calls == make_calls("0x11223344", inputs, known, seed)
        assert [value for value, _ in calls] == [0] * (len(calls) - 1) + [1]
        assert all(data[:4].hex() == "11223344" for _, data in calls)
        *plain, (_, longer), (_, paid) = calls
        for data in [paid, *(data for _, data in plain)]:
            assert compare([shape(p) for p in inputs], data[4:]) == "fit"
        assert (
            compare([shape(p) for p in inputs], longer[4:]) == "unread"
        )  # something behind the arguments


def test_what_the_contract_returned_is_used_where_it_fits():
    known = [int(OWNER, 16), 77]
    seen = {"address": set(), "uint8": set()}
    for name, found in seen.items():
        for seed in map(str, range(20)):
            for _, data in make_calls("0x11223344", [{"type": name}], known, seed):
                found.add(int.from_bytes(data[4:36], "big"))
    assert int(OWNER, 16) in seen["address"]
    assert 77 in seen["uint8"] and max(seen["uint8"]) < 256


@pytest.mark.parametrize("name", ["Set.Data storage", "fixed128x18", "mapping(address => bool)"])
def test_types_that_no_caller_can_encode_are_refused(name):
    with pytest.raises(ValueError):
        make_calls("0x11223344", [{"type": name}], [], "")


def test_words_and_addresses():
    owner, ether = int(OWNER, 16), 5 * 10**18
    word = [value.to_bytes(32, "big") for value in (owner, 0, ether)]
    assert words_in([b"".join(word), word[0], b"\x01" * 31, b""]) == sorted([owner, ether])
    others = [0, 1, ether, 1 << 159, int.from_bytes(b"text".ljust(20, b"\0"), "big"), 1 << 200]
    assert [is_address(value) for value in [owner, *others]] == [True] + [False] * 6


def run_driver(code: bytes, caller: int, origin: int) -> list[tuple[int, int, bytes]] | None:
    """Execute the few instructions that a driver has, and return `(account, value, data)`."""
    places, pc = {}, 0
    for op, immediate in instructions(code):
        places[pc] = op, immediate
        pc += 1 + len(immediate)
    stack, memory, calls, pc = [], bytearray(1 << 16), [], 0
    while True:
        op, immediate = places[pc]
        pc += 1 + len(immediate)
        if 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(immediate, "big"))
        elif op in (0x32, 0x33):
            stack.append(origin if op == 0x32 else caller)
        elif op == 0x14:
            stack.append(int(stack.pop() == stack.pop()))
        elif op == 0x57:
            target, condition = stack.pop(), stack.pop()
            if condition:
                assert places[target][0] == 0x5B
                pc = target
        elif op == 0x39:
            to, at, size = stack.pop(), stack.pop(), stack.pop()
            memory[to : to + size] = code[at : at + size].ljust(size, b"\0")
        elif op == 0xF1:
            gas, account, value, at, size, out_at, out_size = (stack.pop() for _ in range(7))
            assert gas > 2_000_000 and (out_at, out_size) == (0, 0)
            calls.append((account, value, bytes(memory[at : at + size])))
            stack.append(0)
        elif op == 0x50:
            stack.pop()
        elif op == 0x00:
            assert not stack
            return calls
        else:
            assert op == 0x5B, hex(op)


def test_a_driver_makes_all_calls_and_does_nothing_if_called_back():
    calls = [(0, b"\x5b" * 4), (1, bytes(range(256)) * 3), (1 << 70, b""), (0, b"\xff" * 300)]
    code = driver(A, calls)
    assert run_driver(code, 1, 1) == [(int(A, 16), value, data) for value, data in calls]
    assert run_driver(code, 1, 2) == []
    with pytest.raises(ValueError):
        driver(A, [(0, b"")] * (MAX_TOGETHER + 1))


def together(*outputs, **changes):
    calls = [result(output, **root)["callTracer"] for output, root in outputs]
    state = {"pre": {}, "post": {_ORIGIN: {"nonce": 1}, **changes}}
    return {**result("0x", calls=calls), "prestateTracer": state}


def test_each_call_of_a_driver_is_judged_and_the_changes_count_once():
    trace = together((WORD, {}), ("0x", {"error": "reverted"}), **{A: {"balance": "0x1"}})
    first, second = outcomes_of(trace, 2)
    assert (first.succeeded, first.output, first.changes) == (True, WORD, {})
    assert (second.succeeded, second.changes) == (False, {A: [{}, {"balance": "0x1"}]})
    assert outcomes_of(trace, 3) is None  # not all calls were made
    assert outcomes_of({**trace, "callTracer": {"error": "out of gas"}}, 0) is None
    logged = result("0x", calls=[result(WORD, [log(1)])["callTracer"], result("0x")["callTracer"]])
    assert [len(outcome.logs) for outcome in outcomes_of(logged, 2)] == [1, 0]


NAMES = ["owner", "right", "wrong", "refused", "many", "empty", "absent"]
SELECTORS = {name: keccak256_hex(f"{name}()")[:10] for name in NAMES}
ENTRIES = {name: {"type": "function", "name": name, "inputs": []} for name in NAMES}
ENTRIES["owner"]["outputs"] = [{"type": "address"}]
STORAGE = keccak256_hex("odd(Set.Data storage)")[:10]


class Getters:
    """Runs codes that return the slots `code -> selector -> slot` of an account."""

    def __init__(self, slots, storage=None, traced=True):
        self.slots, self.storage, self.traced = slots, storage or {}, traced

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, block, options):
        overrides = options["stateOverrides"]
        storage = {**self.storage, **overrides[A]["stateDiff"]}
        slots = self.slots[overrides[A]["code"]]
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        read = [slots["0x" + data[:4].hex()] for _, _, data in made]
        if options["tracer"] == "prestateTracer":
            if not self.traced:
                raise RpcError("debug_traceCall", "tracer timeout")
            return {A: {"storage": {slot: storage.get(slot, ZERO) for slot in read}}}
        return together(*((storage.get(slot, ZERO), {}) for slot in read))


ZERO, ONE, TWO = "0x" + "0" * 64, "0x" + "1".zfill(64), "0x" + "2".zfill(64)


@pytest.mark.parametrize(
    ("storage", "own_slot", "traced", "verdict"),
    [
        ({}, ONE, True, "same"),
        ({}, TWO, True, "wrong"),  # both slots are empty on the chain
        ({}, TWO, False, "idle"),  # the node did not say which slot to fill
        ({ONE: WORD}, ONE, False, "same"),
        ({ONE: WORD, TWO: WORD}, TWO, True, "same"),  # nothing is empty, so nothing is changed
    ],
)
def test_empty_slots_are_filled_so_that_reading_another_one_shows(
    storage, own_slot, traced, verdict
):
    selector, own = "0x11223344", "0x55667788"
    node = Getters({"0x01": {selector: ONE}, "0x02": {own: own_slot}}, storage, traced)
    calls = [Execution(9, A, OWNER, value, bytes.fromhex(selector[2:])) for value in (0, 1)]
    pairs = replay_together(node, calls, b"\x01", b"\x02", own)
    assert judge(pair for _, pair in pairs) == verdict
    repeated = [call for call, _ in pairs[2:]]
    fills = traced and not storage
    assert repeated == (
        [call._replace(stored=((ONE, _FILLING),)) for call in calls] if fills else []
    )
    assert int(_FILLING, 16) >> 248 == int(_FILLING, 16) & 0xFF == 1


def verified_catalog(path, contracts, split="dev"):
    """Create a catalog from `(code, ABI, compiler version)`, the first one at the address `A`."""
    addresses = (A.upper().replace("X", "x"), OWNER)
    catalog(path, [(a, c[0], 5) for a, c in zip(addresses, contracts, strict=False)], split=split)
    conn = sqlite3.connect(path)
    conn.execute("UPDATE addresses SET source = 'sourcify'")
    conn.execute(
        "CREATE TABLE verified_ground_truth "
        "(codehash, abi_json, compiler_version, compiler, sources_json)"
    )
    conn.executemany(
        "INSERT INTO verified_ground_truth VALUES (?, ?, ?, 'solc', '{}')",
        [(keccak_hex(code), json.dumps(abi), version) for code, abi, version in contracts],
    )
    conn.commit()
    conn.close()
    return path


class Node:
    """Answers `owner()` with an address, and lets `code -> selector` decide about the rest."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []

    def block_number(self):
        return 30_000_256

    def call_batch(self, requests):
        self.requests += requests
        return [self.run(*request) for request in requests]

    def run(self, method, params):
        message, block, options = params
        assert (method, message["from"], block) == ("debug_traceCall", _ORIGIN, hex(29_999_999))
        overrides = options["stateOverrides"]
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        assert {account for account, _, _ in made} == {int(A, 16)}
        selectors = ["0x" + data[:4].hex() for _, _, data in made]
        if SELECTORS["refused"] in selectors:
            raise RpcError(method, "tracer timeout")
        answers = self.answers[overrides[A]["code"]]
        return together(*((answers.get(selector, WORD), {}) for selector in selectors))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_verified_contracts_are_called_from_their_abi(tmp_path, monkeypatch, capsys, split):
    code = b"\x01\x02"
    odd = {"type": "function", "name": "odd", "inputs": [{"type": "Set.Data storage"}]}
    contracts = [(code, [*ENTRIES.values(), odd], "0.4.11"), (b"\x03", [], "0.8.20")]
    db = verified_catalog(tmp_path / "verified.db", contracts, split)
    owner = "0x" + OWNER[2:].zfill(64)
    original = {SELECTORS["owner"]: owner}
    skeleton = {SELECTORS["wrong"]: "0x", **original}
    node = Node({"0x" + code.hex(): original, "0xaa": skeleton})
    bodies = [function(name, SELECTORS[name], name != "empty") for name in NAMES[:-1]]
    bodies.append(function("odd", STORAGE, 1))
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "print('source')")))
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: node)
    monkeypatch.setattr(behavior_truth, "_MAX_BODIES", 4)
    versions = []

    def compile_one(_, source, outputs, version):
        versions.append(version)
        return Compiled(None, runtime=b"\xaa", ast=tree(*bodies))

    monkeypatch.setattr(behavior_truth, "compile_skeleton", compile_one)
    assert cli.main(["behavior-eval", "--db", str(db), "--jobs", "1"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    judged = sorted(SELECTORS[name] for name in NAMES[:5])
    verdicts = {"owner": "same", "right": "same", "wrong": "wrong", "refused": "not_replayed"}
    expected = dict.fromkeys(("same", "wrong", "not_replayed", "not_chosen", "idle"), 0)
    for at, selector in enumerate(judged):
        name = next(n for n in NAMES if SELECTORS[n] == selector)
        expected["not_chosen" if at == 4 else verdicts.get(name, "same")] += 1
    assert {key: report[key] for key in expected} == expected
    assert (report["contracts"], report["empty"], report["functions"]) == (2, 1, 6)
    assert (report["block"], report["coverage"], report["have_body"]) == (30_000_000, None, 0.8333)
    assert set(versions) == {evm_version(30_000_000)}
    if split == "dev":
        assert [f["selector"] for f in report["failures"]] == [SELECTORS["wrong"]]
        assert set(report["by_stratum"]) == {"solidity 0.4", "solidity 0.8"}
    else:
        assert not any(text in out for text in (*SELECTORS.values(), A, keccak_hex(code)))
        assert set(report["by_stratum"]) == {"other"}
    # Calls come from strangers and from the owner, whom the contract named.
    senders = {params[0]["to"] for _, params in node.requests}
    assert senders <= {_STRANGER, OWNER} and _STRANGER in senders


def test_a_library_is_not_sent_ether():
    class Silent:
        def call_batch(self, requests):
            raise RpcError("debug_traceCall", "no")

    abi = [
        {"type": "function", "name": "f", "inputs": [], "outputs": [], "stateMutability": "view"}
    ]
    library = b"\x73" + bytes(20) + b"\x30\x14\x00"
    values = []
    for code in (library, b"\x60\x80" + library):
        ((calls,),) = [
            made.values()
            for made in behavior_truth.calls_from_abi(Silent(), {"0x1": (A, abi, code)}, 9).values()
        ]
        values.append([call.value for call in calls])
    assert values[1] == [*values[0], 1] and set(values[0]) == {0}


def test_few_contracts_are_spread_over_all_compilers():
    strata = {f"{at:02}": "common" for at in range(8)} | {"08": "rare", "09": "rare"}
    assert behavior_truth.choose_evenly(strata, 4) == ["00", "08", "01", "09"]
    assert sorted(behavior_truth.choose_evenly(strata, 99)) == sorted(strata)


def test_a_node_that_replays_nothing_is_an_error(tmp_path, monkeypatch):
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01", [ENTRIES["refused"]], "0.4.11")])
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(function("f", SELECTORS["refused"], 1)))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    with pytest.raises(ValueError, match="could not replay any call"):
        behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", Node({}))
