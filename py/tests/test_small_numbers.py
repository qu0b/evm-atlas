"""Offline tests for telling a small number in storage from a flag."""

from __future__ import annotations

import pytest
from test_abi_calls import OWNER, ZERO, Node, run_driver, together, verified_catalog
from test_behavior_truth import code_at, function, steering_trace, tree
from test_flow_truth import A

from evm_atlas import behavior_truth
from evm_atlas.behavior_truth import (
    Execution,
    Outcome,
    Refusal,
    cleans_flags,
    judge,
    replay_doubled,
)
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.skeleton_abi import keccak256_hex
from evm_atlas.small_numbers import doubled, places_of_ones, tells_apart
from evm_atlas.stand_ins import ACCEPT, Answer

SLOT, SECOND = ZERO, "0x" + "1".zfill(64)
FILLED = "0x" + "01" * 32
TOKEN = "0x" + "01ab" * 10


def word(value):
    return f"0x{value:064x}"


def test_ones_are_found_and_doubled_where_they_are():
    storage = {SECOND: word(0x01_0203_01), SLOT: word(0x1101)}
    places = places_of_ones(storage)
    assert places == [(SLOT, 0), (SECOND, 0), (SECOND, 3)]
    assert doubled(storage, places) == {SLOT: word(0x1102), SECOND: word(0x02_0203_02)}
    assert doubled(storage, places[2:]) == {SECOND: word(0x02_0203_01)}
    assert places_of_ones({SLOT: FILLED}) == [(SLOT, at) for at in range(32)]
    assert (places_of_ones({SLOT: ZERO}), doubled({SLOT: ZERO}, [])) == ([], {})


@pytest.mark.parametrize("behind", [0, 1, 12])
def test_the_address_of_a_called_contract_stays(behind):
    """A `uint8` in front of the address and one behind it are looked at, as far as there is room."""
    contract = int(TOKEN, 16)
    around = (1 << 8 * (behind + 20)) % (1 << 256) | int(behind > 0)
    storage = {SLOT: word(around | contract << 8 * behind)}
    expected = [(SLOT, at) for at in (0, behind + 20) if at < 32 and (at or behind)]
    assert places_of_ones(storage, [contract]) == expected
    assert len(places_of_ones(storage, [contract + 1])) == len(expected) + 10


def outcome(output="0x", ok=True, logs=(), changes=None, calls=()):
    return Outcome(ok, output, list(logs), changes or {}, calls)


def written(before, after, **others):
    return {A: [{SLOT: word(before)}, {"storage": {SLOT: word(after)}, **others}]}


@pytest.mark.parametrize(
    ("one", "two", "apart"),
    [
        (outcome("0x01"), outcome("0x01"), False),
        (outcome("0x01"), outcome("0x02"), True),
        (outcome("0x01"), outcome("0x02", ok=False), False),  # an enum, or a lock
        (outcome(logs=["1"]), outcome(logs=["2"]), True),
        (outcome(calls=["1"]), outcome(calls=["2"]), True),
        # Something else in the same slot is written, and the 2 stays.
        (outcome(changes=written(0x0301, 0x0401)), outcome(changes=written(0x0302, 0x0402)), False),
        (outcome(changes=written(0x0301, 0x0401)), outcome(changes=written(0x0302, 0x0502)), True),
        # It is overwritten, or copied to the byte next to it.
        (outcome(changes=written(0x0301, 0x0300)), outcome(changes=written(0x0302, 0x0300)), False),
        (outcome(), outcome(changes=written(0x0102, 0x0202)), True),
        (outcome(), outcome(changes=written(0x0302, 0x0301)), False),  # `flag = true`
        (outcome(changes=written(0x01, 0x02)), outcome(changes=written(0x02, 0x03)), True),
        # A slot that was empty, or becomes empty, is only listed on one side.
        (
            outcome(changes={A: [{SLOT: word(1)}, {}]}),
            outcome(changes={A: [{SLOT: word(2)}, {}]}),
            False,
        ),
        (outcome(), outcome(changes={A: [{}, {"storage": {SECOND: word(2)}}]}), True),
        (outcome(), outcome(changes={A: [{SECOND: word(5)}, {}]}), True),
        (outcome(), outcome(changes={A: [{}, {"balance": "0x1"}]}), True),
        (outcome(), outcome(changes={OWNER: [{}, {"balance": "0x1"}]}), True),
    ],
)
def test_a_number_is_what_the_original_code_does_something_else_with(one, two, apart):
    assert tells_apart(one, two, A, (SLOT, 0)) == apart


class Machine:
    """Runs functions of the storage, which return a number or None to refuse. `0x02` is the skeleton."""

    def __init__(self, original, skeleton, storage):
        self.codes = {"0x01": original, "0x02": skeleton}
        self.storage, self.states, self.refuses_storage = storage, [], False

    def call_batch(self, requests):
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        storage = {**self.storage, **overrides[A]["stateDiff"]}
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        if options["tracer"] == "prestateTracer":
            if self.refuses_storage:
                raise RpcError("debug_traceCall", "no", -32000)
            return {A: {"storage": storage}}
        code = overrides[A]["code"]
        if code == "0x02":
            self.states.append(tuple(storage.values()))
        found = [self.codes[code](*(int(w, 16) for w in storage.values())) for _ in made]
        return together(
            *(("0x", {"error": "no"}) if value is None else (word(value), {}) for value in found)
        )


def low(value):
    return value & 0xFF


def flag(value):
    return int(low(value) != 0)


def lock(value):
    return None if value == 2 else 1


ON = (word(1), FILLED)
TESTED = [
    # `(original, skeleton, storage, verdict)`
    (lambda a, b: low(b), lambda a, b: low(b), ON, "same"),
    (lambda a, b: low(b), lambda a, b: flag(b), ON, "wrong"),
    (lambda a, b: flag(b), lambda a, b: low(b), ON, "same"),  # nobody can tell
    (lambda a, b: low(b >> 248), lambda a, b: flag(b >> 248), ON, "wrong"),
    (lambda a, b: b, lambda a, b: b & ~0xFF | flag(b), ON, "wrong"),
    # An enum with two members is never 2, and a contract that is locked refuses any call.
    (lambda a, b: a if a < 2 else None, lambda a, b: a, ON, "same"),
    (lambda a, b: lock(a) and low(b), lambda a, b: lock(a) and low(b), ON, "same"),
    (lambda a, b: lock(a) and low(b), lambda a, b: lock(a) and flag(b), ON, "wrong"),
    # A flag that the skeleton reads as a number does not hide the number that it reads as a flag.
    (lambda a, b: 256 * flag(a) + low(b), lambda a, b: 256 * low(a) + flag(b), ON, "wrong"),
    (lambda a, b: 256 * flag(a) + low(b), lambda a, b: 256 * low(a) + low(b), ON, "same"),
    (lambda a, b: a, lambda a, b: flag(a), (ZERO, ZERO), "not_replayed"),  # there is no 1
]


@pytest.mark.parametrize(("original", "skeleton", "stored", "verdict"), TESTED)
def test_a_number_that_is_read_as_a_flag_is_noticed(original, skeleton, stored, verdict):
    node = Machine(original, skeleton, dict(zip((SLOT, SECOND), stored, strict=True)))
    call = Execution(9, A, OWNER, 0, bytes(4))
    given = [(call, [outcome(word(1))] * 2)]
    found = replay_doubled(node, given, b"\x01", b"\x02")
    assert judge(pair for _, pair in found) == verdict
    assert len(node.states) <= behavior_truth._MAX_PARTS
    if verdict == "wrong":  # and it says where
        changed, pair = found[-1]
        assert pair[0] != pair[1] and pair[0].succeeded
        ((slot, now),) = changed.stored
        difference = int(now, 16) - int(stored[int(slot, 16)], 16)
        assert difference.bit_count() == 1 and (difference.bit_length() - 1) % 8 == 0


@pytest.mark.parametrize("budget", range(1, 24))
def test_no_budget_blames_a_flag_for_the_number_next_to_it(monkeypatch, budget):
    """What a larger part of the ones showed says nothing about the last byte that is left of it."""
    monkeypatch.setattr(behavior_truth, "_MAX_PARTS", budget)
    given = [(Execution(9, A, OWNER, 0, bytes(4)), [outcome(word(1))] * 2)]
    for at in (0, 8, 30):  # the number, and the flag behind it
        node = Machine(
            lambda a, at=at: 256 * flag(a >> 8 * at + 8) + low(a >> 8 * at),
            lambda a, at=at: 256 * low(a >> 8 * at + 8) + low(a >> 8 * at),
            {SLOT: FILLED},
        )
        found = replay_doubled(node, given, b"\x01", b"\x02")
        assert judge(pair for _, pair in found) != "wrong"
        assert len(node.states) <= budget


def test_what_else_is_stored_for_a_call_stays():
    node = Machine(lambda a, b: a + b, lambda a, b: a + b, {SLOT: word(1), SECOND: ZERO})
    call = Execution(9, A, OWNER, 0, bytes(4), stored=((SECOND, word(5)),))
    ((changed, _),) = replay_doubled(node, [(call, [outcome(word(6))] * 2)], b"\x01", b"\x02")
    assert dict(changed.stored) == {SLOT: word(2), SECOND: word(5)}


class Levels(Node):
    """Its original code returns one number for each function, which the skeleton takes for a flag."""

    def run(self, method, params):
        message, _, options = params
        overrides = options["stateOverrides"]
        storage = {SLOT: word(1), **overrides[A]["stateDiff"]}
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": storage}}
        if (traced := steering_trace(options)) is not None:
            return traced
        is_skeleton = code_at(overrides, A) == "0xaa"
        found = []
        for *_, data in run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1):
            name = {selector: name for name, selector in LEVELS.items()}["0x" + data[:4].hex()]
            reads_flag = name == ("isOpen()" if not is_skeleton else "wrong()")
            found.append((word((flag if reads_flag else low)(int(storage[SLOT], 16))), {}))
        return together(*found)


LEVELS = {name: keccak256_hex(name)[:10] for name in ("right()", "wrong()", "isOpen()")}


@pytest.mark.parametrize(
    ("split", "release"), [("dev", "0.8.28"), ("holdout", "0.8.28"), ("dev", "0.4.3")]
)
def test_the_report_counts_numbers_that_are_read_as_flags(tmp_path, monkeypatch, split, release):
    abi = [{"type": "function", "name": name[:-2], "inputs": []} for name in LEVELS]
    db = verified_catalog(tmp_path / "verified.db", [(b"\x01\x02", abi, release)], split)
    bodies = [function(name[:-2], selector, 1) for name, selector in LEVELS.items()]
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(*bodies))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", Levels({}))
    if release == "0.4.3":  # nobody knows whether it cleans a flag
        assert (report["same"], report["wrong"]) == (3, 0)
        assert set(report["doubled"].values()) == {0}
        return
    assert (report["same"], report["wrong"]) == (2, 1)
    assert report["doubled"] == {"same": 1, "wrong": 1, "idle": 0, "not_replayed": 1}
    assert report["calls"]["refused"].keys() == {"only a flag"}
    if split == "dev":
        (failure,) = report["failures"]
        assert failure["selector"] == LEVELS["wrong()"]
        assert failure["stored"] == {SLOT: word(2)}


def test_the_search_ends():
    def flags(value):  # in each byte
        return sum(1 << 8 * at for at in range(32) if value >> 8 * at & 0xFF)

    node = Machine(flags, lambda a: a, {SLOT: FILLED})
    given = [(Execution(9, A, OWNER, 0, bytes(4)), [outcome(word(1))] * 2)]
    found = replay_doubled(node, given, b"\x01", b"\x02")
    assert judge(pair for _, pair in found) == "not_replayed" and len(found) > 1
    assert len(node.states) == behavior_truth._MAX_PARTS


def test_real_flags_are_counted_and_not_blamed():
    node = Machine(lambda a: flag(a), lambda a: low(a), {SLOT: word(0x0101)})
    given = [(Execution(9, A, OWNER, 0, bytes(4)), [outcome(word(1))] * 2)]
    found = replay_doubled(node, given, b"\x01", b"\x02")
    reasons = [pair.reason for _, pair in found if isinstance(pair, Refusal)]
    assert reasons == ["only a flag"]
    # The other byte was still tried.
    assert node.states[-1] == (word(0x0201),)


def test_the_contract_that_answers_is_still_the_same():
    token = int(TOKEN, 16)

    def unit(read):
        return lambda a: read(a >> 160) if a % (1 << 160) == token else None

    node = Machine(unit(low), unit(flag), {SLOT: word(1 << 160 | token)})
    call = Execution(9, A, OWNER, 0, bytes(4), answers=(Answer(TOKEN, "0x11223344", ACCEPT),))
    found = replay_doubled(node, [(call, [outcome(word(1))] * 2)], b"\x01", b"\x02")
    assert judge(pair for _, pair in found) == "wrong"
    assert node.states == [(word(2 << 160 | token),)]  # found at once


def test_the_states_that_show_most_are_tried_and_refused_calls_are_not():
    calls = [Execution(9, A, OWNER, 0, bytes(3) + bytes([at])) for at in range(4)]
    filled = [call._replace(stored=((SLOT, word(1 + at)),)) for at, call in enumerate(calls)]
    given = [
        (calls[0], [outcome(word(5))] * 2),
        (calls[1], [outcome(ok=False)] * 2),
        (filled[0], [outcome(word(5))] * 2),  # shows nothing new
        (filled[1], [outcome(word(6))] * 2),
        (calls[2], [outcome(word(7))] * 2),
        (calls[3], Refusal("no")),
    ]
    seen = []

    class Spy(Machine):
        def run(self, message, block, options):
            made = run_driver(
                bytes.fromhex(options["stateOverrides"][message["to"]]["code"][2:]), 1, 1
            )
            seen.append(([data[3] for *_, data in made], options["stateOverrides"][A]["stateDiff"]))
            return super().run(message, block, options)

    node = Spy(low, low, {SLOT: ZERO})
    replay_doubled(node, given, b"\x01", b"\x02")
    first = [([0, 2], {})] * 2  # its outcomes and its storage, where there is no 1
    second = {SLOT: word(2)}
    assert seen == [*first, ([1], second), ([1], second)]
    assert replay_doubled(node, [], b"\x01", b"\x02") == []
    node.refuses_storage = True
    found = replay_doubled(node, given[:1], b"\x01", b"\x02")
    assert [(call, pair.reason) for call, pair in found] == [(calls[0], "error -32000")]


@pytest.mark.parametrize(
    ("stratum", "release", "cleans"),
    [
        ("solidity 0.8 via-ir", "v0.8.28+commit.7893614a", True),
        ("solidity 0.4", "v0.4.26+commit.4563c3fc", True),
        ("solidity 0.4", "0.4.4", True),
        ("solidity 0.4", "v0.4.3+commit.2353da71", False),
        ("solidity 0.3", "0.3.6-3fc68da5/Release-Linux", False),
        ("solidity 0.5", None, True),  # as the code itself says
        ("solidity <0.5.9", None, False),
        ("solidity", "unknown", False),
        ("vyper 0.3", "0.3.10", False),
        ("solar 0.8", "solar 0.8.28", False),
        ("no version", None, False),
    ],
)
def test_only_compilers_that_clean_flags_are_asked(stratum, release, cleans):
    assert cleans_flags(stratum, release) == cleans
