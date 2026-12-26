"""Offline tests for calls that are steered to both ways of a condition."""

from __future__ import annotations

import pytest
from test_abi_calls import (
    ENTRIES,
    OWNER,
    SELECTORS,
    ZERO,
    Node,
    run_driver,
    together,
    verified_catalog,
)
from test_behavior_truth import function, tree
from test_flow_truth import A

from evm_atlas import behavior_truth
from evm_atlas.behavior_truth import (
    _FILLING,
    Execution,
    Outcome,
    Skeleton,
    judge,
    replay_steered,
)
from evm_atlas.call_truth import shape
from evm_atlas.compile_rate import Compiled
from evm_atlas.rpc import RpcError
from evm_atlas.steering import (
    _MAX_CHANGES,
    comparison_tracer,
    has_condition,
    other_arguments,
    other_storage,
)

SLOT, SECOND = "0x" + "4".zfill(64), "0x" + "5".zfill(64)


def word(value):
    return f"0x{value:064x}"


def changed(name, left, right, storage):
    found = other_storage([(7, name, f"{left:x}", f"{right:x}")], storage)
    assert [rank for rank, *_ in found] == list(range(len(found)))
    assert {slot for _, slot, _ in found} <= {SLOT}
    words = {int(value, 16) for *_, value in found}
    assert len(words) == len(found)
    return words


@pytest.mark.parametrize("name", ["LT", "GT", "SLT", "SGT"])
def test_an_order_gets_the_three_values_around_the_other_side(name):
    time = 1_700_000_000
    assert changed(name, 0x1234, time, {SLOT: word(0x1234)}) == {time - 1, time, time + 1}
    assert changed(name, time, 0x1234, {SLOT: word(0x1234)}) == {time - 1, time, time + 1}
    # There is nothing below zero or above the largest word.
    assert changed(name, 7, 0, {SLOT: word(7)}) == {0, 1}
    assert changed(name, 7, 2**256 - 1, {SLOT: word(7)}) == {2**256 - 1, 2**256 - 2}


def test_an_equality_gets_the_other_side_and_values_that_fit_each_type():
    owner = int(OWNER, 16)
    assert changed("EQ", owner, 0, {SLOT: ZERO}) == {owner}
    assert changed("SUB", 5, 9, {SLOT: word(5)}) == {9}
    # Already equal, so any other value will do, but 6 may not be a member of an enum.
    assert changed("EQ", 5, 5, {SLOT: word(5)}) == {0}
    assert changed("EQ", 0, 0, {SLOT: ZERO}) == {1}
    assert changed("ISZERO", 0, 0, {SLOT: ZERO}) == {1}
    assert changed("ISZERO", 5, 0, {SLOT: word(5)}) == {0}


@pytest.mark.parametrize(
    ("name", "left", "right", "best"),
    [
        ("LT", 0, 9, 9),
        ("LT", 9, 0, 0),  # nothing is less than zero
        ("GT", 0, 9, 10),
        ("GT", 20, 9, 9),
        ("SGT", 0, 9, 10),
        ("SLT", 2**256 - 5, 9, 9),
    ],
)
def test_a_change_to_the_other_answer_is_the_best(name, left, right, best):
    found = other_storage([(7, name, f"{left:x}", f"{right:x}", "4")], {SLOT: word(left)})
    assert found[0] == (0, SLOT, word(best))


def test_only_the_bytes_of_the_value_change_in_a_shared_slot():
    owner = int(OWNER, 16)
    packed = 0x01 << 168 | owner
    assert changed("EQ", owner, 0xABCD, {SLOT: word(packed)}) == {0x01 << 168 | 0xABCD}
    assert changed("ISZERO", 1, 0, {SLOT: word(0x01 << 160 | 0xFFFF)}) == {0xFFFF}
    # A larger number does not fit into the byte below another value.
    assert changed("LT", 7, 0x1234, {SLOT: word(0x0907)}) == set()
    assert changed("EQ", 0x99, 0x55, {SLOT: word(0x1234)}) == set()
    # A slot that is not empty does not hold a zero, whatever its upper bytes are.
    assert changed("EQ", 0, 0x55, {SLOT: word(0x1234)}) == set()


def test_slots_that_were_read_just_before_come_first():
    storage = {SLOT: ZERO, SECOND: ZERO}
    comparisons = [
        (1, "ISZERO", "0", "0", "5"),
        (2, "EQ", "0", "9", "4", "7"),
        (3, "ISZERO", "0", "0"),
        (2, "EQ", "0", "8"),
    ]
    assert other_storage(comparisons, storage) == [
        (0, SECOND, word(1)),
        (0, SLOT, word(1)),  # second choice for the first comparison, but the best for the last
        (0, SLOT, word(9)),
        (1, SECOND, word(9)),
        (2, SLOT, word(8)),  # another call at the same place
        (3, SECOND, word(8)),
    ]


def test_changes_are_limited():
    storage = {word(at): ZERO for at in range(99)}
    assert len(other_storage([(7, "EQ", "0", "7")], storage)) == _MAX_CHANGES


def test_arguments_only_get_values_of_their_type():
    names = ["address", "uint8", "bytes4", "string", "uint256[2]", "bool"]
    members = [shape({"type": name}) for name in names]
    head = [0x11, 0x22, 0x01FFC9A7 << 224, 0xE0, 0x33, 0x44, 1]
    data = b"\x01\x02\x03\x04" + b"".join(value.to_bytes(32, "big") for value in head)

    def found(name, left, right):
        results = []
        for other in other_arguments([(7, name, f"{left:x}", f"{right:x}")], members, [data]):
            assert other[:4] == data[:4] and len(other) == len(data)
            words = [int.from_bytes(other[at : at + 32], "big") for at in range(4, len(data), 32)]
            ((place, value),) = [
                (at, new)
                for at, (new, old) in enumerate(zip(words, head, strict=True))
                if new != old
            ]
            results.append((place, value))
        return results

    assert found("EQ", 0x11, 2**160 - 1) == [(0, 2**160 - 1)]
    assert found("EQ", 0x11, 2**160) == []
    assert found("GT", 0x22, 0xFF) == [(1, 0xFF), (1, 0xFE)]
    assert found("EQ", 0x01FFC9A7, 0x80AC58CD) == [(2, 0x80AC58CD << 224)]
    assert found("EQ", 0x01FFC9A7 << 224, 0x80AC58CD << 224) == [(2, 0x80AC58CD << 224)]
    assert found("LT", 1, 5) == []  # neither is a `bool`
    assert found("ISZERO", 1, 0) == [(6, 0)]
    # An offset and the members of an array are left alone.
    assert found("EQ", 0xE0, 5) == found("EQ", 0x33, 5) == []


def test_conditions_are_found_in_the_syntax_tree():
    compared = {"nodeType": "BinaryOperation", "operator": ">="}
    assert has_condition({"statements": [{"nodeType": "Return", "expression": compared}]})
    assert has_condition({"statements": [{"nodeType": "IfStatement"}]})
    added = {"nodeType": "BinaryOperation", "operator": "+"}
    assert not has_condition({"statements": [{"nodeType": "Return", "expression": added}]})
    assert not has_condition(None)


def test_the_tracer_only_looks_at_one_account():
    tracer = comparison_tracer("0x" + "AB" * 20)
    assert "'0x" + "ab" * 20 + "'" in tracer
    assert all(f"{name}:1" in tracer for name in ("LT", "GT", "SLT", "SGT", "EQ", "SUB"))


NOW = 1_700_000_000
ONE_CODE, OTHER_CODE = b"\x01", b"\x02"


class Chain:
    """Runs functions of the storage that say what they compare. `0x02` is the skeleton."""

    def __init__(self, original, skeleton, fails=False):
        self.codes = {"0x01": original, "0x02": skeleton}
        self.fails, self.requests = fails, 0

    def call_batch(self, requests):
        self.requests += len(requests)
        if self.fails:
            raise RpcError("debug_traceCall", "no", -32000)
        return [self.run(*params) for _, params in requests]

    def run(self, message, _, options):
        overrides = options["stateOverrides"]
        changes = overrides[A]["stateDiff"]
        storage = {slot: int(changes.get(slot, ZERO), 16) for slot in (SLOT, SECOND)}
        made = run_driver(bytes.fromhex(overrides[message["to"]]["code"][2:]), 1, 1)
        results = [
            self.codes[overrides[A]["code"]](
                storage[SLOT], storage[SECOND], int(data[4:].hex(), 16)
            )
            for _, _, data in made
        ]
        if options["tracer"] == "prestateTracer":
            return {A: {"storage": {slot: word(value) for slot, value in storage.items()}}}
        if options["tracer"].startswith("{"):
            assert overrides[A]["code"] == "0x01", "the skeleton must not choose its own tests"
            return [
                [pc, name, f"{a:x}", f"{b:x}", *(slot[2:].lstrip("0") for slot in read)]
                for _, seen in results
                for pc, name, a, b, *read in seen
            ]
        return together(*((word(value), {}) for value, _ in results))


def ended(first, second, _):
    return int(NOW >= first), [(1, "LT", NOW, first, SLOT)]


def ended_wrong(first, second, _):
    return int(NOW > first), []


def nested(first, second, argument):
    if first != argument:
        return 0, [(1, "EQ", first, argument, SLOT)]
    return int(second <= NOW), [
        (1, "EQ", first, argument, SLOT),
        (2, "GT", second, NOW, SECOND),
    ]


def nested_wrong(first, second, argument):
    return int(first == argument), []


def locked(first, second, argument):
    seen = [(1, "EQ", first, 9, SLOT)]
    if first == 9:
        seen.append((2, "EQ", second, 8, SECOND))
        if second == 8:
            seen.append((3, "EQ", argument, 7))
            return (6 if argument == 7 else 5), seen
    return 5, seen


def locked_wrong(first, second, _):
    return 5, []


def amount(first, second, _):
    return (second if first <= NOW else 0), [(1, "GT", first, NOW, SLOT)]


def amount_wrong(first, second, _):
    return (second if first < NOW else 0), []


@pytest.mark.parametrize(
    ("original", "skeleton", "verdict"),
    [
        (ended, ended, "same"),
        (ended, ended_wrong, "wrong"),  # only at the very second
        (nested, nested, "same"),
        (nested, nested_wrong, "wrong"),  # only behind the first condition
        (locked, locked, "same"),
        (locked, locked_wrong, "wrong"),  # only if two slots and the argument are right together
        (amount, amount, "same"),
        (amount, amount_wrong, "wrong"),  # only at the very second, and if there is an amount
    ],
)
def test_steered_calls_notice_wrong_conditions(monkeypatch, original, skeleton, verdict):
    monkeypatch.setattr(behavior_truth, "_MAX_STATES", 4)  # needs a good order
    node = Chain(original, skeleton)
    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    members = [shape({"type": "uint256"})]
    pairs = replay_steered(node, calls, members, ONE_CODE, OTHER_CODE)
    assert judge(pair for _, pair in pairs) == verdict
    assert calls[0] not in [call for call, _ in pairs], "those have been replayed before"
    assert node.requests <= 4 * 4


def test_the_same_place_is_not_steered_again_and_again(monkeypatch):
    monkeypatch.setattr(behavior_truth, "_MAX_STATES", 100)
    node = Chain(nested, nested)
    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    members = [shape({"type": "uint256"})]
    replay_steered(node, calls, members, ONE_CODE, OTHER_CODE)
    assert node.requests < 4 * 30, "it has to run out of places"


def test_other_empty_slots_are_tried_empty_and_filled():
    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    pairs = replay_steered(Chain(ended, ended), calls, [], ONE_CODE, OTHER_CODE)
    states = [dict(call.stored) for call, _ in pairs]
    assert states[:2] == [{SLOT: word(NOW + 1), SECOND: _FILLING}, {SLOT: word(NOW + 1)}]


LOGGED = {"typeDescriptions": {"typeIdentifier": "t_function_event_nonpayable$__$returns$__$"}}
WRITES = {"nodeType": "FunctionCall", "expression": LOGGED}
BRANCH = {"nodeType": "IfStatement"}


@pytest.mark.parametrize(("statement", "conditional", "writing"), [(BRANCH, 1, 0), (WRITES, 0, 1)])
def test_functions_with_conditions_or_writes_come_first_and_are_steered(
    tmp_path, monkeypatch, statement, conditional, writing
):
    names = ["owner", "right", "wrong", "many"]
    code = b"\x01\x02"
    db = verified_catalog(tmp_path / "v.db", [(code, [ENTRIES[n] for n in names], "0.4.11")])
    chosen = max(names, key=lambda name: SELECTORS[name])  # the last one otherwise
    bodies = [
        function(n, SELECTORS[n], 1, statement=statement if n == chosen else None) for n in names
    ]
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(*bodies))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    monkeypatch.setattr(behavior_truth, "_MAX_BODIES", 1)
    steered = []

    def differs(_, calls, members, *codes):
        steered.append((calls[0].data, members, *codes))
        found = Outcome(True, "0x", [], {})
        return [(calls[0], [found, found._replace(succeeded=False)])]

    monkeypatch.setattr(behavior_truth, "replay_steered", differs)
    node = Node({"0x" + code.hex(): {}, "0xaa": {}})
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    selector = SELECTORS[chosen]
    replaced = Skeleton(b"\xaa", selector, selector, code)
    assert steered == [(bytes.fromhex(selector[2:]), [], code, replaced)]
    assert (report["wrong"], report["not_chosen"], report["same"]) == (1, 3, 0)
    assert report["conditional"] == {
        "same": 0,
        "wrong": conditional,
        "idle": 0,
        "not_replayed": 0,
    }
    assert report["writing"] == {"same": 0, "wrong": writing, "unseen": 0, "not_replayed": 0}


def test_a_node_that_cannot_trace_leaves_the_other_calls():
    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    pairs = replay_steered(Chain(ended, ended, True), calls, [], ONE_CODE, OTHER_CODE)
    # It is not known where else the calls lead, and that must not look like a tested condition.
    assert [(call, pair.reason) for call, pair in pairs] == [(calls[0], "error -32000")]
