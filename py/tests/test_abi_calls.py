"""Offline tests for calls that are made up from an ABI and run together."""

from __future__ import annotations

import json
import sqlite3

import pytest
from test_behavior_truth import code_at, function, log, result, steering_trace, tree
from test_flow_truth import catalog
from test_split import write_exe

from evm_atlas import behavior_truth, cli
from evm_atlas.abi_calls import (
    MAX_TOGETHER,
    driver,
    forwarder,
    is_address,
    make_calls,
    spoil,
    words_in,
)
from evm_atlas.arguments import LONGEST, Arguments
from evm_atlas.behavior_truth import (
    _FILLING,
    _ORIGIN,
    _STRANGER,
    Execution,
    Outcome,
    Refusal,
    _filled,
    compare_decoding,
    evm_version,
    judge,
    outcomes_of,
    replay_malformed,
    replay_together,
)
from evm_atlas.call_truth import compare, shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.skeleton_abi import keccak256_hex
from evm_atlas.split import instructions, keccak_hex
from evm_atlas.steering import stored_length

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


def test_the_first_call_has_a_length_of_its_own_for_each_text_and_list():
    inputs = [{"type": "bytes"}, {"type": "uint8"}, {"type": "string[]"}, STRUCT]
    members = [shape(param) for param in inputs]
    for seed in map(str, range(20)):
        calls = make_calls("0x11223344", inputs, [], seed)
        found = [
            [length for _, kind, length in Arguments(members, data).places if kind in LONGEST]
            for _, data in calls
        ]
        # The text, the list, and the text in the struct. Items of the list get theirs if it had some.
        assert (found[0][0], found[0][1], len(calls)) == (5, 7, 6)
        assert len(set(found[0])) >= 3 and found[0][-1] in (11, 13, 17, 19)
        assert not any(call == [found[0]] for call in found[1:])
    assert len(make_calls("0x11223344", [{"type": "uint8"}], [], "")) == 5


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


def test_spoiled_data_does_not_decode_and_differs_in_one_bit_or_the_end():
    narrow = {"address", "bool", "int24", "bytes4", "function", "uint8[3]"}
    for inputs in ([], EVERYTHING, *[[param] for param in EVERYTHING]):
        members = [shape(param) for param in inputs]
        datas = [data for _, data in make_calls("0x11223344", inputs, [], "seed")[:-2]]
        spoiled = spoil(datas, members, "seed")
        assert spoiled == spoil(datas, members, "seed")
        # Words behind an offset are left alone, and every number is a `uint256`.
        expected = len(inputs) > 1 or (len(inputs) == 1 and inputs[0]["type"] in narrow)
        assert bool(spoiled["dirty"]) == expected
        for data in spoiled["dirty"]:
            flips = [
                (int.from_bytes(data, "big") ^ int.from_bytes(good, "big")).bit_count()
                for good in datas
                if len(good) == len(data)
            ]
            assert 1 in flips and compare(members, data[4:]) == "unfit"
        assert bool(spoiled["short"]) == bool(inputs)
        for data in spoiled["short"]:
            assert any(good.startswith(data) and good != data for good in datas)
            assert data[:4].hex() == "11223344" and compare(members, data[4:]) == "unfit"
        assert max(map(len, spoiled.values())) <= MAX_TOGETHER


def test_each_narrow_word_is_spoiled_where_it_is():
    pair = {"type": "tuple", "components": [{"type": "uint256"}, {"type": "bool"}]}
    inputs = [{"type": "bytes"}, pair, {"type": "bytes4[2]"}, {"type": "address"}]
    good = make_calls("0x11223344", inputs, [], "")[0][1]
    changed = set()
    for data in spoil([good], [shape(param) for param in inputs], "")["dirty"]:
        (at,) = {index // 32 for index, byte in enumerate(data[4:]) if byte != good[4 + index]}
        changed.add(at)
    assert changed == {2, 3, 4, 5}  # behind the offset and the `uint256`


@pytest.mark.parametrize(
    ("name", "unused"),
    [
        ("address", range(160, 256)),
        ("bool", range(1, 256)),
        ("uint8", range(8, 256)),
        ("bytes4", range(224)),
        ("bytes31", range(8)),
        ("bytes32", range(0)),
        ("uint256", range(0)),
    ],
)
def test_every_unused_bit_can_be_wrong_and_no_other(name, unused):
    members = [shape({"type": name})]
    good = bytes(36)
    found = set()
    for seed in range(400):
        for data in spoil([good], members, str(seed))["dirty"]:
            word = int.from_bytes(data[4:], "big")
            assert word.bit_count() == 1
            found.add(word.bit_length() - 1)
    assert found == set(unused)


def test_words_and_addresses():
    owner, ether = int(OWNER, 16), 5 * 10**18
    word = [value.to_bytes(32, "big") for value in (owner, 0, ether)]
    assert words_in([b"".join(word), word[0], b"\x01" * 31, b""]) == sorted([owner, ether])
    others = [0, 1, ether, 1 << 159, int.from_bytes(b"text".ljust(20, b"\0"), "big"), 1 << 200]
    assert [is_address(value) for value in [owner, *others]] == [True] + [False] * 6


def run_driver(code: bytes, caller: int, origin: int) -> list[tuple[int, int | None, bytes]] | None:
    """Execute the few instructions that a driver has, and return `(account, value, data)`.

    A `STATICCALL` has no value.
    """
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
        elif op in (0xF1, 0xFA):
            gas, account = stack.pop(), stack.pop()
            value = stack.pop() if op == 0xF1 else None
            at, size, out_at, out_size = (stack.pop() for _ in range(4))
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
    static = run_driver(driver(A, calls, is_static=True), 1, 1)
    assert static == [(int(A, 16), None, data) for _, data in calls]
    with pytest.raises(ValueError):
        driver(A, [(0, b"")] * (MAX_TOGETHER + 1))


def test_a_driver_makes_calls_that_are_larger_than_a_contract():
    """Texts are as long as the numbers that the code compares their lengths with."""
    calls = [(0, bytes([n]) * LONGEST["bytes"]) for n in range(MAX_TOGETHER)]
    made = run_driver(driver(A, calls), 1, 1)
    assert [data for *_, data in made] == [data for _, data in calls]


def run_forwarder(code: bytes, data: bytes, target) -> tuple[bool, bytes]:
    """Execute the few instructions that a forwarder has, with `target(account, data)` behind it."""
    places, pc = {}, 0
    for op, immediate in instructions(code):
        places[pc] = op, immediate
        pc += 1 + len(immediate)
    stack, memory, answer, pc = [], bytearray(1 << 16), b"", 0
    binary = {
        0x02: lambda a, b: a * b % (1 << 256),
        0x04: lambda a, b: a // b,
        0x0A: lambda a, b: pow(a, b, 1 << 256),
        0x11: lambda a, b: int(a > b),
        0x14: lambda a, b: int(a == b),
        0x18: lambda a, b: a ^ b,
    }
    while True:
        op, immediate = places[pc]
        pc += 1 + len(immediate)
        if 0x60 <= op <= 0x7F:
            stack.append(int.from_bytes(immediate, "big"))
        elif op in binary:
            stack.append(binary[op](stack.pop(), stack.pop()))
        elif op in (0x36, 0x3D, 0x5A):
            stack.append({0x36: len(data), 0x3D: len(answer), 0x5A: 1 << 24}[op])
        elif op in (0x80, 0x84):
            stack.append(stack[0x7F - op])
        elif op in (0x37, 0x3E):
            to, at, size = stack.pop(), stack.pop(), stack.pop()
            source = data if op == 0x37 else answer
            assert (to, at, size) == (0, 0, len(source))
            memory[:size] = source
        elif op == 0x51:
            at = stack.pop()
            stack.append(int.from_bytes(memory[at : at + 32], "big"))
        elif op == 0x52:
            at = stack.pop()
            memory[at : at + 32] = stack.pop().to_bytes(32, "big")
        elif op == 0x50:
            stack.pop()
        elif op == 0xF4:
            gas, account, at, size, _, out_size = (stack.pop() for _ in range(6))
            assert gas == 1 << 24 and out_size == 0
            succeeded, answer = target(f"0x{account:040x}", bytes(memory[at : at + size]))
            stack.append(int(succeeded))
        elif op == 0x57:
            to, condition = stack.pop(), stack.pop()
            if condition:
                assert places[to][0] == 0x5B
                pc = to
        elif op in (0xF3, 0xFD):
            at, size = stack.pop(), stack.pop()
            assert len(stack) == 1  # the account
            return op == 0xF3, bytes(memory[at : at + size])
        else:
            assert op == 0x5B, hex(op)


@pytest.mark.parametrize("succeeded", [True, False])
@pytest.mark.parametrize("answer", [b"", b"\x07", b"\xff" * 100])
@pytest.mark.parametrize("rest", [b"", b"\x01", b"\xff" * 27, b"\xee" * 28, bytes(range(200))])
@pytest.mark.parametrize("called", ["0x11223344", "0x00005500", "0x00000000", "0xffffffff"])
@pytest.mark.parametrize("own", ["0xaabbccdd", "0x11223344"])
def test_a_forwarder_replaces_one_function_and_nothing_else(called, own, rest, answer, succeeded):
    code = forwarder(called, own, A, OWNER)
    seen = []

    def target(account, data):
        seen.append((account, data))
        return succeeded, answer

    names = {called, own, "0x11223345", "0x91223344", "0x00000001"}
    datas = [bytes.fromhex(name[2:]) + rest for name in sorted(names)]
    # Less than 4 bytes are no selector, although reading them gives one with zeros.
    datas += [b"", b"\0", b"\0\0\x55", b"\0\0\0", b"\x11\x22\x33"]
    for data in datas:
        assert run_forwarder(code, data, target) == (succeeded, answer)
    assert seen == [
        (A, bytes.fromhex(own[2:]) + data[4:])
        if data[:4] == bytes.fromhex(called[2:])
        else (OWNER, data)
        for data in datas
    ]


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

    def __init__(self, slots, storage=None, traced=True, texts=()):
        self.slots, self.storage, self.traced = slots, storage or {}, traced
        self.texts = list(texts)

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, block, options):
        overrides = options["stateOverrides"]
        storage = {**self.storage, **overrides[A]["stateDiff"]}
        slots = self.slots[code_at(overrides, A)]
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        read = [slots["0x" + data[:4].hex()] for _, _, data in made]
        if options["tracer"] == "prestateTracer":
            if not self.traced:
                raise RpcError("debug_traceCall", "tracer timeout")
            return {A: {"storage": {slot: storage.get(slot, ZERO) for slot in read}}}
        if options["tracer"].startswith("{"):
            return {"compared": [], "asked": [], "texts": self.texts, "formulas": []}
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
    selector = "0x11223344"
    node = Getters({"0x01": {selector: ONE}, "0x02": {selector: own_slot}}, storage, traced)
    calls = [Execution(9, A, OWNER, value, bytes.fromhex(selector[2:])) for value in (0, 1)]
    pairs = replay_together(node, calls, b"\x01", b"\x02")
    assert judge(pair for _, pair in pairs) == verdict
    refusals = [(call, pair.reason) for call, pair in pairs if isinstance(pair, Refusal)]
    assert refusals == ([] if traced else [(call, "no error code") for call in calls])
    repeated = [call for call, pair in pairs[2:] if pair]
    fills = traced and not storage
    assert repeated == (
        [call._replace(stored=((ONE, _FILLING),)) for call in calls] if fills else []
    )
    assert int(_FILLING, 16) >> 248 == int(_FILLING, 16) & 0xFF == 1


@pytest.mark.parametrize(
    ("refusing", "verdict"),
    [(("0x01", "0x02"), "same"), (("0x01",), "same"), (("0x02",), "wrong"), ((), "same")],
)
def test_a_filled_length_that_the_original_code_refuses_says_nothing(refusing, verdict):
    """Old code runs out of gas at a list of 2**248 items, new code panics, or does not look."""

    class Lists(Getters):
        def run(self, message, block, options):
            found = super().run(message, block, options)
            overrides = options["stateOverrides"]
            if "callTracer" in found and overrides[A]["stateDiff"]:
                code = code_at(overrides, A)
                if code in refusing:
                    for made in found["callTracer"]["calls"]:
                        made.update(error="no", output="0x" if code == "0x01" else "0x4e487b71")
            return found

    selectors = {"0x11223344": ONE, "0x55667788": TWO}
    node = Lists(dict.fromkeys(("0x01", "0x02"), selectors), {TWO: WORD})
    calls = [Execution(9, A, OWNER, 0, bytes.fromhex(s[2:])) for s in selectors]
    pairs = replay_together(node, calls, b"\x01", b"\x02")
    assert judge(pair for _, pair in pairs) == verdict
    assert len(pairs) == (2 if "0x01" in refusing else 4)


def test_nothing_is_put_behind_a_short_text():
    """Solc before 0.8 clears that when it writes the text, and later releases do not."""
    behind = keccak_hex(bytes.fromhex(ONE[2:]))
    last, far = (f"0x{int(behind, 16) + at:064x}" for at in (1023, 1024))
    storage = dict.fromkeys((ONE, TWO, behind, last, far), ZERO)
    texts = _filled(storage, {ONE})
    assert set(texts) == {ONE, TWO, far} and texts[ONE] != texts[TWO] == _FILLING
    assert set(_filled(storage, ())) == set(storage)
    assert _filled({ONE: WORD, TWO: WORD}, {ONE}) == {}


def test_an_empty_text_is_filled_with_a_valid_one():
    """Compilers do not agree on what to do with a slot that no compiler wrote."""
    selector = "0x11223344"
    node = Getters({"0x01": {selector: ONE}, "0x02": {selector: ONE}}, texts=["1"])
    call = Execution(9, A, OWNER, 0, bytes.fromhex(selector[2:]))
    pairs = replay_together(node, [call], b"\x01", b"\x02")
    word = int(pairs[-1][0].stored[0][1], 16)
    assert (len(pairs), stored_length(word), word >> 248 & 0x80) == (2, 31, 0)


class Decoders:
    """Runs codes that return an address argument, each with its own way to decode it."""

    ADDRESS = (1 << 160) - 1

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, block, options):
        overrides = options["stateOverrides"]
        assert overrides[A]["stateDiff"] == {ONE: WORD}
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        code = code_at(overrides, A)
        assert {value for _, value, _ in made} == {0}
        return together(*(self.decode(code, data[4:]) for _, _, data in made))

    def decode(self, code, data):
        word = int.from_bytes(data[:32].ljust(32, b"\0"), "big")
        strict, lenient_end, raw = code == "0x02", code == "0x01", code == "0x04"
        if (len(data) < 32 and not lenient_end) or (strict and word > self.ADDRESS):
            return "0x", {"error": "execution reverted"}
        return hex(word if raw else word & self.ADDRESS), {}


@pytest.mark.parametrize(
    ("original", "skeleton", "dirty", "short"),
    [
        (1, 1, "same", "same"),
        (2, 2, "same", "same"),
        (1, 2, "refuses", "refuses"),  # solc 0.4 in the declaration of solc 0.8
        (3, 2, "refuses", "same"),  # solc 0.5 to 0.7
        (2, 3, "accepts", "same"),
        (3, 4, "differs", "same"),  # nothing cleans the word
    ],
)
def test_malformed_arguments_show_how_a_code_decodes(original, skeleton, dirty, short):
    selector = "0x11223344"
    good = bytes.fromhex(selector[2:] + OWNER[2:].zfill(64))
    call = Execution(9, A, OWNER, 0, good, ((ONE, WORD),))
    done, refused = Outcome(True, "0x01", [], {}), Outcome(False, "0x", [], {})
    pairs = [
        (call._replace(data=good[:-1] + b"\0"), [refused, refused]),
        (call._replace(stored=()), [Outcome(True, ZERO, [], {})] * 2),  # shows less
        (call._replace(value=1), [done, done]),
        (call._replace(data=b"lost"), Refusal("x")),
        (call, [done, done]),
    ]
    members = [shape({"type": "address"})]
    codes = [bytes([original]), bytes([skeleton])]
    found = replay_malformed(Decoders(), pairs, members, *codes)
    verdicts = {
        kind: {compare_decoding(*pair) for _, pair in others} for kind, others in found.items()
    }
    assert verdicts == {"dirty": {dirty}, "short": {short}}
    # Without a call that works there is nothing to compare with, and without arguments neither.
    assert replay_malformed(Decoders(), pairs[:1], members, *codes) == {}
    assert replay_malformed(Decoders(), pairs, [], *codes) == {}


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
        if (traced := steering_trace(options)) is not None:
            return traced
        overrides = options["stateOverrides"]
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        assert {account for account, _, _ in made} == {int(A, 16)}
        selectors = ["0x" + data[:4].hex() for _, _, data in made]
        if SELECTORS["refused"] in selectors:
            raise RpcError(method, "tracer timeout")
        answers = self.answers[code_at(overrides, A)]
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
    conn = sqlite3.connect(db)
    for built, strings in ((code, "debug"), (b"\x03", "strip")):
        details = json.dumps({"compilerSettings": {"debug": {"revertStrings": strings}}})
        conn.execute(
            "UPDATE verified_ground_truth SET sources_json = ? WHERE codehash = ?",
            (details, keccak_hex(built)),
        )
    conn.commit()
    conn.close()
    owner = "0x" + OWNER[2:].zfill(64)
    original = {SELECTORS["owner"]: owner}
    skeleton = {SELECTORS["wrong"]: "0x", **original}
    node = Node({"0x" + code.hex(): original, "0xaa": skeleton})
    bodies = [function(name, SELECTORS[name], name != "empty") for name in NAMES[:-1]]
    bodies.append(function("odd", STORAGE, 1))
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "evm-atlas", "print('source')")))
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: node)
    monkeypatch.setattr(behavior_truth, "_MAX_BODIES", 4)
    versions, settings = [], []

    def compile_one(_, source, outputs, version, strings):
        versions.append(version)
        settings.append(strings)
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
    # A skeleton explains failures like solc did in the original.
    assert sorted(map(str, settings)) == ["None", "debug", "debug"]
    if split == "dev":
        assert [f["selector"] for f in report["failures"]] == [SELECTORS["wrong"]]
        assert set(report["by_stratum"]) == {"solidity 0.4", "solidity 0.8"}
    else:
        assert not any(text in out for text in (*SELECTORS.values(), A, keccak_hex(code)))
        assert set(report["by_stratum"]) == {"other"}
    # Calls come from strangers and from the owner, whom the contract named.
    senders = {params[0]["to"] for _, params in node.requests}
    assert senders <= {_STRANGER, OWNER} and _STRANGER in senders


TAKERS = {name: keccak256_hex(f"{name}(address)")[:10] for name in ("right", "wrong")}


class PickyNode(Node):
    """Its original code clears unused bits, its skeleton refuses some of them."""

    def run(self, method, params):
        if (traced := steering_trace(params[2])) is not None:
            return traced
        overrides = params[2]["stateOverrides"]
        made = run_driver(bytes.fromhex(overrides[params[0]["to"]]["code"][2:]), 1, 1)
        self.requests += [data for *_, data in made]
        return together(*(self.answer(code_at(overrides, A), data) for *_, data in made))

    @staticmethod
    def answer(code, data):
        word, is_skeleton = int.from_bytes(data[4:36], "big"), code == "0xaa"
        if is_skeleton and data[:4].hex() == TAKERS["wrong"][2:]:
            return WORD, {}
        if len(data) < 36 or (is_skeleton and word >> 208):
            return "0x", {"error": "execution reverted"}
        return hex(word & Decoders.ADDRESS), {}


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_malformed_arguments_are_counted_apart_from_wrong_bodies(tmp_path, monkeypatch, split):
    abi = [{"type": "function", "name": name, "inputs": [{"type": "address"}]} for name in TAKERS]
    code = b"\x01\x02"
    db = verified_catalog(tmp_path / "verified.db", [(code, abi, "0.7.6")], split)
    bodies = [function(name, selector, 1) for name, selector in TAKERS.items()]
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(*bodies))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(
        behavior_truth,
        "compile_skeleton",
        # Without one that takes such calls, they do not count as a wrong body.
        lambda _, source, *__: skeleton if source == "source" else Compiled("TypeError"),
    )
    node = PickyNode({})
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    assert (report["same"], report["wrong"]) == (1, 1)
    # Some of the unused bits are ignored by both, but one call that differs decides.
    nothing = dict.fromkeys(("same", "refuses", "accepts", "differs"), 0)
    expected = {"dirty": {**nothing, "refuses": 1}, "short": {**nothing, "same": 1}}
    assert report["malformed"] == expected
    assert [stratum["malformed"] for stratum in report["by_stratum"].values()] == [expected]
    dirty = [data for data in node.requests if int.from_bytes(data[4:36], "big") >> 160]
    assert {data[:4].hex() for data in dirty} == {TAKERS["right"][2:]}  # not the wrong one
    assert {int.from_bytes(data[4:36], "big") >> 208 == 0 for data in dirty} == {True, False}
    if split == "dev":
        (failure,) = report["malformed_failures"]
        assert (failure["kind"], failure["verdict"]) == ("dirty", "refuses")
        assert failure["selector"] == TAKERS["right"]
        assert int(failure["data"][10:], 16) >> 208 and "False" in failure["skeleton"]
    else:
        assert "malformed_failures" not in report
        assert not any(text in json.dumps(report) for text in (*TAKERS.values(), A))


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


class Ether(Node):
    """The code `0x01` accepts ether, and `0xaa` does not."""

    def __init__(self, accepts):
        super().__init__({})
        self.accepts = accepts

    def run(self, method, params):
        if (traced := steering_trace(params[2])) is not None:
            return traced
        overrides = params[2]["stateOverrides"]
        code = code_at(overrides, A)
        made = run_driver(bytes.fromhex(overrides[params[0]["to"]]["code"][2:]), 1, 1)
        refused = ("0x", {"error": "execution reverted"})
        return together(
            *(refused if value and code not in self.accepts else (WORD, {}) for _, value, _ in made)
        )


@pytest.mark.parametrize(
    ("mutability", "accepts", "verdict"),
    [
        ("view", ["0x01"], "same"),  # a library, which no declaration can match
        ("payable", ["0x01"], "wrong"),
        ("view", ["0xaa"], "wrong"),
        ("view", [], "same"),
        ("payable", ["0x01", "0xaa"], "same"),
    ],
)
def test_ether_only_counts_if_a_declaration_can_accept_it(
    tmp_path, monkeypatch, mutability, accepts, verdict
):
    entry = {**ENTRIES["owner"], "stateMutability": mutability}
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01", [entry], "0.8.28")])
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(function("owner", SELECTORS["owner"], 1)))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", Ether(accepts))
    assert (report["functions"], report[verdict]) == (1, 1)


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
