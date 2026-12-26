"""Offline tests for calls that are steered to both ways of a condition."""

from __future__ import annotations

import json
import shutil
import subprocess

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
    MAX_CHANGES,
    comparison_tracer,
    has_condition,
    other_amounts,
    other_arguments,
    other_callers,
    other_storage,
)

SLOT, SECOND = "0x" + "4".zfill(64), "0x" + "5".zfill(64)


def word(value):
    return f"0x{value:064x}"


def changed(name, left, right, storage, *read):
    first = int(not read)
    found = other_storage([(7, name, f"{left:x}", f"{right:x}", 1, *read)], storage)
    assert [rank for rank, *_ in found] == list(range(first, first + len(found)))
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
    found = other_storage([(7, name, f"{left:x}", f"{right:x}", 1, ["4", 0])], {SLOT: word(left)})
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
    assert changed("EQ", 0, 0x55, {SLOT: word(0x1200)}) == set()


def test_a_zero_is_replaced_where_the_code_took_it_from():
    owner = int(OWNER, 16)

    def taken(start, value, new, stored):
        return changed("EQ", value, new, {SLOT: word(stored)}, ["4", start])

    assert taken(1, 0, owner, 0) == {owner << 8}
    assert taken(1, 0, owner, 0x01) == {owner << 8 | 0x01}
    assert taken(0, 0, 0x55, 0x1200) == {0x1255}
    assert taken(20, 0, 1, owner) == {1 << 160 | owner}
    # Something else is there, or the value does not fit above.
    assert taken(1, 0, 0x55, 0x1234) == set()
    assert taken(1, 0, owner, 1 << 160) == set()
    assert taken(13, 0, owner, 0) == set()
    assert taken(12, 0, owner, 0) == {owner << 96}
    # A value that is not zero shows itself where it is, whatever the code did before.
    assert taken(3, 0x99, 0x55, 0x9900) == {0x5500}


def test_slots_that_were_read_just_before_come_first():
    storage = {SLOT: ZERO, SECOND: ZERO}
    comparisons = [
        (1, "ISZERO", "0", "0", 1, ["5", 0]),
        (2, "EQ", "0", "9", 1, ["4", 0], ["7", 0]),
        (3, "ISZERO", "0", "0", 1),
        (2, "EQ", "0", "8", 1),
    ]
    assert other_storage(comparisons, storage) == [
        (0, SECOND, word(1)),
        (1, SLOT, word(1)),  # nothing was read in front of the last comparison
        (0, SLOT, word(9)),
        (1, SECOND, word(9)),
        (2, SLOT, word(8)),  # another call at the same place
        (3, SECOND, word(8)),
    ]


def test_each_time_at_a_place_has_a_best_change():
    same_code = [(6, "ISZERO", "0", "0", time, [slot, 0]) for time, slot in ((1, "4"), (2, "5"))]
    found = other_storage(same_code, {SLOT: ZERO, SECOND: ZERO})
    assert found == [(0, SLOT, word(1)), (0, SECOND, word(1))]


def test_changes_are_limited():
    storage = {word(at): ZERO for at in range(99)}
    assert len(other_storage([(7, "EQ", "0", "7", 1)], storage)) == MAX_CHANGES


def test_arguments_only_get_values_of_their_type():
    names = ["address", "uint8", "bytes4", "string", "uint256[2]", "bool"]
    members = [shape({"type": name}) for name in names]
    head = [0x11, 0x22, 0x01FFC9A7 << 224, 0xE0, 0x33, 0x44, 1]
    data = b"\x01\x02\x03\x04" + b"".join(value.to_bytes(32, "big") for value in head)

    def found(name, left, right):
        results = []
        for other in other_arguments([(7, name, f"{left:x}", f"{right:x}", 1)], members, [data]):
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


def test_the_amount_of_ether_is_steered():
    assert other_amounts([(1, "LT", "1", "64", 1)], 1, 1000) == [100, 101, 99]
    assert other_amounts([(1, "GT", "64", "1", 1), (2, "EQ", "7", "1", 1)], 1, 1000) == [
        100,
        101,
        99,
        7,
    ]
    assert other_amounts([(1, "LT", "1", "64", 1)], 1, 99) == [99]
    assert other_amounts([(1, "LT", "2", "64", 1), (2, "ISZERO", "1", "0", 1)], 1, 1000) == []
    many = [(at, "EQ", "1", f"{at + 100:x}", 1) for at in range(99)]
    assert len(other_amounts(many, 1, 1000)) == MAX_CHANGES


def test_callers_that_only_the_code_knows_are_tried():
    sender, other = OWNER[2:].lstrip("0"), "ab" * 20

    def callers(*sides, name="EQ", storage=None):
        return other_callers([(1, name, *sides, 1)], OWNER, storage or {SLOT: ZERO})

    assert callers(sender, other) == callers(other, sender) == ["0x" + other]
    assert callers(sender, other, name="SUB") == ["0x" + other]
    assert callers(sender, "7") == ["0x" + "7".zfill(40)]
    nothing = [
        callers(sender, other, name="LT"),
        callers("7", other),
        callers(sender, "ff" + other),  # no address
        callers(sender, other, storage={SLOT: "0x01" + other.zfill(62)}),  # changed there
    ]
    assert nothing == [[]] * 4
    many = [(at, "EQ", sender, f"{at + 1000:x}", 1) for at in range(99)]
    assert len(other_callers(many, OWNER, {})) == MAX_CHANGES


def test_conditions_are_found_in_the_syntax_tree():
    compared = {"nodeType": "BinaryOperation", "operator": ">="}
    assert has_condition({"statements": [{"nodeType": "Return", "expression": compared}]})
    assert has_condition({"statements": [{"nodeType": "IfStatement"}]})
    added = {"nodeType": "BinaryOperation", "operator": "+"}
    assert not has_condition({"statements": [{"nodeType": "Return", "expression": added}]})
    assert not has_condition(None)


def run_tracer(steps, account="0x" + "ab" * 20, what="compared", runs_at=None):
    """What the tracer returns for `(pc, opcode, stack..)`, with the top of the stack first.

    The memory has the bytes 0, 1, 2 and so on.
    """
    script = f"""
      function toHex(data) {{
        if (typeof data == 'string') return data;
        return '0x' + data.map(function(x) {{ return ('0' + x.toString(16)).slice(-2); }}).join('');
      }}
      var tracer = {comparison_tracer(account)};
      {json.dumps(steps)}.forEach(function(step) {{
        tracer.step({{
          op: {{ toString: function() {{ return step[1]; }} }},
          getPC: function() {{ return step[0]; }},
          contract: {{ getAddress: function() {{ return {runs_at or account!r}; }} }},
          stack: {{ peek: function(at) {{ return BigInt(step[2 + at]); }} }},
          memory: {{ slice: function(from, to) {{
            var bytes = []; for (var at = from; at < to; at++) bytes.push(at % 256); return bytes;
          }} }},
        }}, null);
      }});
      console.log(JSON.stringify(tracer.result(null, null)));"""
    done = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)[what]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_says_where_values_come_from():
    owner, sender = "0x99", "0x5e"
    assert run_tracer(
        [
            (0, "PUSH1"),
            (1, "SHR", "0xe0", "0x01"),  # the selector, in front of any read
            (2, "EQ", "0x11", "0x11"),
            (3, "SLOAD", "0x4"),
            (4, "DIV", "0x9900", "0x100"),
            (5, "EQ", owner, sender),
            (6, "SLOAD", "0x5"),
            (7, "SHR", "0xa0", "0x1"),
            (8, "ISZERO", "0x0"),
            (8, "SHR", "0x8", "0x1"),  # behind the comparison, so that it says nothing about it
            (9, "JUMPI", "0x20", "0x1"),
            (10, "ISZERO", "0x1"),
            (11, "SLOAD", "0x6"),
            (12, "DIV", "0x64", "0x3e8"),  # not a move
            (13, "SHR", "0x3", "0x64"),
            (14, "SHR", "0x100", "0x64"),
            (15, "LT", "0x7", "0x8"),
        ]
    ) == [
        [2, "EQ", "11", "11", 1],  # the read behind it is not its own
        [5, "EQ", "99", "5e", 1, ["4", 1]],
        # The first one stays as it was when the code went on.
        [8, "ISZERO", "0", "0", 1, ["4", 1], ["5", 20]],
        [9, "ISZERO", "1", "0", 1, ["4", 1], ["5", 1]],  # it branches on the moved value
        [10, "ISZERO", "1", "0", 1],
        [15, "LT", "7", "8", 1, ["6", 0]],
    ]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_a_branch_on_a_value_is_a_comparison_with_zero():
    def branch(*steps, value="0x0"):
        return run_tracer([(1, "SLOAD", "0x4"), *steps, (9, "JUMPI", "0x20", value)])

    plain = [9, "ISZERO", "0", "0", 1, ["4", 0]]
    assert branch() == branch((2, "PUSH1"), (3, "AND"), (4, "PUSH2")) == [plain]
    assert branch(value="0x99") == [[9, "ISZERO", "99", "0", 1, ["4", 0]]]
    # The answer of a comparison has been listed, also if it is combined with another one.
    compared = [3, "LT", "1", "2", 1, ["4", 0]]
    assert branch((3, "LT", "0x1", "0x2"), (4, "PUSH2")) == [compared]
    assert branch((3, "LT", "0x1", "0x2"), (4, "SWAP1"), (5, "OR"), (6, "PUSH2")) == [compared]
    assert branch((3, "LT", "0x1", "0x2"), (4, "ORIGIN"), (5, "PUSH2")) == [compared, plain]
    # Not if something else is loaded behind it, or in front of the next branch.
    loaded = [(3, "LT", "0x1", "0x2"), (4, "MLOAD"), (5, "PUSH2")]
    assert branch(*loaded) == [compared, plain]
    moved = [(3, "LT", "0x1", "0x2"), (4, "SHR", "0x8", "0x100"), (5, "PUSH2")]
    assert branch(*moved) == [compared, [9, "ISZERO", "0", "0", 1, ["4", 1]]]
    again = [(3, "LT", "0x1", "0x2"), (4, "JUMPI", "0x5", "0x1"), (5, "JUMPDEST")]
    assert branch(*again) == [compared, [9, "ISZERO", "0", "0", 1]]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_counts_how_often_a_call_was_at_a_place():
    def helper(slot):
        return [(5, "SLOAD", slot), (6, "ISZERO", "0x0"), (7, "JUMPI", "0x9", "0x1")]

    twice = [(0, "PUSH1"), *helper("0x4"), *helper("0x5")]
    first, second = [6, "ISZERO", "0", "0", 1, ["4", 0]], [6, "ISZERO", "0", "0", 2, ["5", 0]]
    assert run_tracer(twice) == [first, second]
    # The next call begins again, and finds nothing new.
    assert run_tracer([*twice, *twice]) == [first, second]
    loop = [(0, "PUSH1"), *(step for _ in range(50) for step in helper("0x4"))]
    assert [item[4] for item in run_tracer(loop)] == [1, 2, 3, 4]


def test_the_tracer_only_looks_at_one_account():
    tracer = comparison_tracer("0x" + "AB" * 20)
    assert "'0x" + "ab" * 20 + "'" in tracer
    if shutil.which("node"):
        steps = [(1, "EQ", "0x1", "0x2"), (2, "EXTCODESIZE", "0x9999")]
        assert run_tracer(steps) and run_tracer(steps, what="asked")
        for what in ("compared", "asked"):
            assert run_tracer(steps, what=what, runs_at="0x" + "cd" * 20) == []
    assert all(f"{name}:1" in tracer for name in ("LT", "GT", "SLT", "SGT", "EQ", "SUB"))


NOW = 1_700_000_000
ONE_CODE, OTHER_CODE = b"\x01", b"\x02"


def with_times(seen):
    """Put how often its place was reached in front of each comparison."""
    places = [pc for pc, *_ in seen]
    return [(places[: at + 1].count(places[at]), item) for at, item in enumerate(seen)]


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
            compared = [
                [pc, name, f"{a:x}", f"{b:x}", time, *([slot[2:].lstrip("0"), 0] for slot in read)]
                for _, seen in results
                for time, (pc, name, a, b, *read) in with_times(seen)
            ]
            return {"compared": compared, "asked": []}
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


def helper(first, second, argument):
    seen = [(1, "EQ", first, 7, SLOT)]  # asked for two members by the same code
    if first == 7:
        seen.append((1, "EQ", second, 7, SECOND))
    return int(first == second == 7), seen


def helper_wrong(first, second, _):
    return 0, []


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
        (helper, helper, "same"),
        (helper, helper_wrong, "wrong"),  # only if the same code gets the same answer twice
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

    def differs(_, calls, members, *codes, is_payable):
        assert not is_payable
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
