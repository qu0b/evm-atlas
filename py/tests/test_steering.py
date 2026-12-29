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
from evm_atlas.arguments import decode, encode, is_plain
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
    ASKED,
    MAX_CHANGES,
    STORED,
    comparison_tracer,
    has_condition,
    other_amounts,
    other_arguments,
    other_callers,
    other_storage,
    stored_length,
    stored_text,
)

SLOT, SECOND = "0x" + "4".zfill(64), "0x" + "5".zfill(64)


def word(value):
    return f"0x{value:064x}"


def changed(name, left, right, storage, *read):
    first = int(not read)
    found = other_storage([(7, name, f"{left:x}", f"{right:x}", 1, STORED, *read)], storage)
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
    compared = (7, name, f"{left:x}", f"{right:x}", 1, STORED, ["4", 0])
    found = other_storage([compared], {SLOT: word(left)})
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
        (1, "ISZERO", "0", "0", 1, STORED, ["5", 0]),
        (2, "EQ", "0", "9", 1, STORED, ["4", 0], ["7", 0]),
        (3, "ISZERO", "0", "0", 1, STORED),
        (2, "EQ", "0", "8", 1, STORED | ASKED),
        (9, "EQ", "0", "7", 1, ASKED),  # nothing was read yet, so it is not about storage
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
    places = ((1, "4"), (2, "5"))
    same_code = [(6, "ISZERO", "0", "0", time, STORED, [slot, 0]) for time, slot in places]
    found = other_storage(same_code, {SLOT: ZERO, SECOND: ZERO})
    assert found == [(0, SLOT, word(1)), (0, SECOND, word(1))]


def test_changes_are_limited():
    storage = {word(at): ZERO for at in range(99)}
    assert len(other_storage([(7, "EQ", "0", "7", 1, STORED)], storage)) == MAX_CHANGES


def lengths_of(names, comparisons, *made):
    """The values, with lengths for texts, of the calldata that `other_arguments` finds."""
    members = [shape({"type": name}) for name in names]
    datas = [b"\x01\x02\x03\x04" + encode(members, values) for values in made]
    seen = [(at, name, f"{a:x}", f"{b:x}", 1, 0) for at, (name, a, b) in enumerate(comparisons)]
    found = []
    for data in other_arguments(seen, members, datas):
        assert data[:4] == datas[0][:4]
        if not is_plain(members, data):
            continue  # a number can be a place as well, see `test_moved`
        values, end = decode(members, data, 4)
        assert end == len(data)
        found.append(tuple(len(v) if isinstance(v, bytes | list) else v for v in values))
    return found


def test_arguments_only_get_values_of_their_type():
    names = ["address", "uint8", "bytes4", "string", "uint256[2]", "bool"]
    members = [shape({"type": name}) for name in names]
    values = [0x11, 0x22, 0x01FFC9A7 << 224, b"a" * 300, [0x33, 0x44], 1]
    data = b"\x01\x02\x03\x04" + encode(members, values)

    def found(name, left, right):
        results = []
        for other in other_arguments([(7, name, f"{left:x}", f"{right:x}", 1, 0)], members, [data]):
            changed, _ = decode(members, other, 4)
            ((place, value),) = [
                (at, new)
                for at, (new, old) in enumerate(zip(changed, values, strict=True))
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
    assert found("ISZERO", 1, 0) == [(5, 0)]
    assert found("EQ", 0x33, 5) == [(4, [5, 0x44])]  # also within an array
    assert found("EQ", 0xE0, 5) == []  # an offset, which is no value


def test_the_lengths_of_texts_and_lists_are_steered():
    names = ["bytes", "uint256[]", "uint256"]
    text = [b"a" * 7, [100, 101, 102], 99]
    assert lengths_of(names, [("EQ", 7, 65)], text)[0] == (65, 3, 99)
    assert lengths_of(names, [("GT", 3, 50)], text) == [(7, 51, 99), (7, 50, 99), (7, 49, 99)]
    # The code multiplied it: 32 bytes for each item, or modulo 64 as the product wraps.
    assert (7, 5, 99) in lengths_of(names, [("EQ", 3 * 32, 5 * 32)], text)
    longer = [b"a" * 25, *text[1:]]  # 75 is 11 modulo 64
    assert (20, 3, 99) in lengths_of(names, [("EQ", 11 << 250, 60 << 250)], longer)
    # Or it added two of them. That can be a coincidence, so what is certain comes first.
    assert lengths_of(names, [("GT", 23, 200)], text)[:2] == [(185, 3, 99), (7, 181, 99)]
    summed = lengths_of(names, [("EQ", 7, 65), ("EQ", 99, 9)], text)
    assert summed.index((7, 3, 9)) < summed.index((7, 61, 99))
    # Nobody sends so much.
    assert lengths_of(names, [("EQ", 7, 2**64)], text) == []


def test_the_best_change_of_each_side_comes_first():
    # Either 60 or 15 can come from the length 5, with a factor in front of it that wraps.
    found = lengths_of(["bytes"], [("SUB", 60 << 250, 15 << 250)], [b"a" * 5])
    assert set(found[:2]) == {(1,), (20,)}, "the first one asks for 15, the other one for 60"
    both = lengths_of(["bytes", "bytes"], [("EQ", 5, 7), ("EQ", 5, 9)], [b"a" * 5, b"b" * 7])
    assert {(7, 7), (5, 5), (9, 7)} <= set(both[:4])


def test_equal_values_change_together_and_alone():
    names = ["bytes", "bytes", "uint8", "bool"]
    alike = [b"aa", b"bb", 2, 0]
    assert lengths_of(names, [("EQ", 2, 9)], alike) == [
        (9, 9, 9, 0),
        (9, 2, 2, 0),
        (2, 9, 2, 0),
        (2, 2, 9, 0),
    ]
    # Those that cannot have the value stay as they are.
    assert lengths_of(names, [("EQ", 2, 300)], alike)[0] == (300, 300, 2, 0)


def test_equalities_without_a_branch_between_them_become_true_together():
    names = ["bytes"] * 3
    values = [b"a" * 5, b"b" * 7, b"c" * 11]
    together = lengths_of(names, [("EQ", 5, 7), ("EQ", 7, 11)], values)[0]
    assert together == (11, 11, 11)
    assert lengths_of(names, [("EQ", 5, 65), ("EQ", 20, 7)], values)[0] == (65, 20, 11)
    # One of them says which length it has to be.
    assert lengths_of(names, [("EQ", 5, 7), ("EQ", 7, 11), ("EQ", 9, 11)], values)[0] == (9, 9, 9)
    assert lengths_of(names, [("EQ", 9, 5), ("EQ", 5, 7)], values)[0] == (9, 9, 11)
    # A difference or an order can be anything.
    assert lengths_of(names, [("SUB", 5, 7), ("LT", 7, 11)], values)[0] != together


def test_the_size_of_the_calldata_is_steered():
    members = [shape({"type": "uint256"})]
    data = bytes(4) + (77).to_bytes(32, "big")

    def sizes(*comparison):
        found = other_arguments(
            [(1, *(f"{v:x}" for v in comparison[:0]), *comparison)], members, [data]
        )
        assert all(other[:36] == data for other in found), "the argument stays"
        return [len(other) for other in found]

    assert sizes("EQ", "24", "65", 1, 0) == [101]
    assert sizes("GT", "24", "1388", 1, 0) == [5001, 5000, 4999]
    assert sizes("EQ", "20", "61", 1, 0) == [101]  # without the selector
    # Decoders ask whether the arguments are there, and compilers differ in what they say if not.
    assert sizes("LT", "24", "4", 1, 0) == []
    assert sizes("SLT", "20", "20", 1, 0) == []


def test_data_that_no_encoder_writes_is_left_alone():
    members = [shape({"type": "bytes"})]
    data = bytes(4) + (64).to_bytes(32, "big") + bytes(32) + (1).to_bytes(32, "big") + bytes(32)
    assert other_arguments([(1, "EQ", "1", "2", 1, 0)], members, [data]) == []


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

    The memory has the bytes 0, 1, 2 and so on. `runs_at` is an address, or an expression for it.
    """
    where = runs_at if runs_at and "step" in runs_at else repr(runs_at or account)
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
          getDepth: function() {{ return 1; }},
          contract: {{
            getAddress: function() {{ return {where}; }}, getInput: function() {{ return '0x'; }}
          }},
          stack: {{
            peek: function(at) {{ return BigInt(step[2 + at] || 0); }},
            length: function() {{ return Math.max(1, step.length - 2); }}
          }},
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
        [2, "EQ", "11", "11", 1, 0],  # the read behind it is not its own
        [5, "EQ", "99", "5e", 1, STORED, ["4", 1]],
        # The first one stays as it was when the code went on.
        [8, "ISZERO", "0", "0", 1, STORED, ["4", 1], ["5", 20]],
        [9, "ISZERO", "1", "0", 1, STORED, ["4", 1], ["5", 1]],  # it branches on the moved value
        [10, "ISZERO", "1", "0", 1, STORED],
        [15, "LT", "7", "8", 1, STORED, ["6", 0]],
    ]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_a_branch_on_a_value_is_a_comparison_with_zero():
    def branch(*steps, value="0x0"):
        return run_tracer([(1, "SLOAD", "0x4"), *steps, (9, "JUMPI", "0x20", value)])

    plain = [9, "ISZERO", "0", "0", 1, STORED, ["4", 0]]
    assert branch() == branch((2, "PUSH1"), (3, "AND"), (4, "PUSH2")) == [plain]
    assert branch(value="0x99") == [[9, "ISZERO", "99", "0", 1, STORED, ["4", 0]]]
    # The answer of a comparison has been listed, also if it is combined with another one.
    compared = [3, "LT", "1", "2", 1, STORED, ["4", 0]]
    assert branch((3, "LT", "0x1", "0x2"), (4, "PUSH2")) == [compared]
    assert branch((3, "LT", "0x1", "0x2"), (4, "SWAP1"), (5, "OR"), (6, "PUSH2")) == [compared]
    assert branch((3, "LT", "0x1", "0x2"), (4, "ORIGIN"), (5, "PUSH2")) == [compared, plain]
    # Not if something else is loaded behind it, or in front of the next branch.
    loaded = [(3, "LT", "0x1", "0x2"), (4, "MLOAD"), (5, "PUSH2")]
    assert branch(*loaded) == [compared, plain]
    moved = [(3, "LT", "0x1", "0x2"), (4, "SHR", "0x8", "0x100"), (5, "PUSH2")]
    assert branch(*moved) == [compared, [9, "ISZERO", "0", "0", 1, STORED, ["4", 1]]]
    again = [(3, "LT", "0x1", "0x2"), (4, "JUMPI", "0x5", "0x1"), (5, "JUMPDEST")]
    assert branch(*again) == [compared, [9, "ISZERO", "0", "0", 1, STORED]]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_a_difference_is_a_comparison_only_if_its_result_is_tested():
    differs = [(1, "SUB", "0x9", "0x5"), (2, "PUSH2", "0x4")]
    compared = [1, "SUB", "9", "5", 1, 0]
    assert run_tracer([*differs, (3, "JUMPI", "0x20", "0x4")]) == [compared]
    assert run_tracer([*differs, (3, "ISZERO", "0x4")]) == [compared, [3, "ISZERO", "4", "0", 1, 0]]
    # The mask of an address, which is computed, and the size of the arguments.
    mask = [(1, "SUB", hex(1 << 160), "0x1"), (2, "AND", hex((1 << 160) - 1), "0x7")]
    assert run_tracer([*mask, (3, "ISZERO", "0x7")]) == [[3, "ISZERO", "7", "0", 1, 0]]
    assert run_tracer([*mask, (3, "JUMPI", "0x20", "0x7")]) == [[3, "ISZERO", "7", "0", 1, 0]]
    assert run_tracer([*differs, (3, "ADD", "0x4", "0x4"), (4, "MSTORE", "0x8", "0x40")]) == []


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_says_what_a_comparison_can_depend_on():
    here, other = "0x" + "ab" * 20, "0x" + "cd" * 20
    steps = [
        (0, "PUSH1"),
        (1, "EQ", "0x1", "0x2"),
        (2, "SLOAD", "0x4"),
        (3, "EQ", "0x1", "0x2"),
        (4, "EXTCODESIZE", "0x9999"),
        (5, "EQ", "0x1", "0x2"),
        (0, "PUSH1"),  # the next call
        (6, "EQ", "0x1", "0x2"),
        (7, "SELFBALANCE"),
        (8, "EQ", "0x1", "0x2"),
    ]
    found = {pc: after for pc, _, _, _, _, after, *_ in run_tracer(steps)}
    assert found == {1: 0, 3: STORED, 5: STORED | ASKED, 6: 0, 8: ASKED}
    # Somebody else begins at zero as well.
    where = f"(step[0] == 0 && step[2] == '0x77' ? '{other}' : '{here}')"
    called = [
        (0, "PUSH1"),
        (4, "EXTCODESIZE", "0x9999"),
        (0, "PUSH1", "0x77"),
        (5, "LT", "0x1", "0x2"),
    ]
    assert run_tracer(called, runs_at=where) == [[5, "LT", "1", "2", 1, ASKED]]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_lists_the_slots_of_texts():
    def texts(*steps, **where):
        return run_tracer([(0, "SLOAD", "0x4"), *steps], what="texts", **where)

    # The lowest bit of the word says whether the text is somewhere else.
    legacy = [(1, "PUSH1", "0x15"), (2, "DUP2", "0x1", "0x15"), (3, "AND", "0x15", "0x1")]
    assert texts(*legacy) == texts((1, "DUP1", "0x15"), (2, "AND", "0x1", "0x15")) == ["4"]
    assert texts(*legacy, *legacy) == ["4"], "once"
    assert texts((1, "PUSH1", "0x15"), (2, "AND", "0xff", "0x15")) == []  # a byte of it
    assert texts((1, "PUSH1", "0x15"), (2, "AND", "0x15", "0xff")) == []
    assert texts((1, "PUSH1", "0x15"), (2, "AND", "0x1", "0x16")) == []  # something else
    assert texts(*legacy, runs_at="0x" + "cd" * 20) == []


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_tracer_counts_how_often_a_call_was_at_a_place():
    def helper(slot):
        return [(5, "SLOAD", slot), (6, "ISZERO", "0x0"), (7, "JUMPI", "0x9", "0x1")]

    twice = [(0, "PUSH1"), *helper("0x4"), *helper("0x5")]
    first = [6, "ISZERO", "0", "0", 1, STORED, ["4", 0]]
    second = [6, "ISZERO", "0", "0", 2, STORED, ["5", 0]]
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
                [
                    pc,
                    name,
                    f"{a:x}",
                    f"{b:x}",
                    time,
                    STORED,
                    *([s[2:].lstrip("0"), 0] for s in read),
                ]
                for _, seen in results
                for time, (pc, name, a, b, *read) in with_times(seen)
            ]
            return {"compared": compared, "asked": [], "texts": [], "formulas": []}
        return together(*((word(value), {}) for value, _ in results))


def test_what_is_read_behind_a_condition_is_filled_as_well():
    """`require(level != 0); return prices[level];`, where nobody has set either of them."""

    class Reading(Chain):
        def run(self, message, block, options):
            found = super().run(message, block, options)
            if options["tracer"] == "prestateTracer" and int(found[A]["storage"][SLOT], 16) == 0:
                del found[A]["storage"][SECOND]
            return found

    def price(first, second, _):
        return (second if first else 0), [(1, "ISZERO", first, 0, SLOT)]

    calls = [Execution(9, A, OWNER, 0, bytes(4) + bytes(32))]
    for skeleton, verdict in ((price, "same"), (lambda *_: (0, []), "wrong")):
        pairs = replay_steered(Reading(price, skeleton), calls, [], ONE_CODE, OTHER_CODE)
        assert judge(pair for _, pair in pairs) == verdict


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


@pytest.mark.parametrize(("most", "batches"), [(4, 1 + 3 + 1), (2, 1 + 3 * 3 + 1)])
def test_a_round_is_one_request_unless_that_is_too_much_for_the_node(monkeypatch, most, batches):
    """Nodes limit how often they are asked, whatever is in a request.

    First the given calls are traced, then each round is made and traced, and the last one only made.
    """
    monkeypatch.setattr(behavior_truth, "_MAX_STATES", 4)
    sizes = []

    class Limited(Chain):
        def call_batch(self, requests):
            sizes.append(len(requests))
            if len(requests) > most:
                raise RpcError("debug_traceCall", "timeout", -32000)
            return super().call_batch(requests)

    calls = [Execution(9, A, OWNER, 0, bytes(4) + value.to_bytes(32, "big")) for value in (77, 78)]
    node, members = Limited(nested, nested_wrong), [shape({"type": "uint256"})]
    pairs = replay_steered(node, calls, members, ONE_CODE, OTHER_CODE)
    assert judge(pair for _, pair in pairs) == "wrong"
    assert len(sizes) == batches, sizes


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


def text_node(length_of):
    """A node whose original code returns 1 if the text in the slot has the wanted length."""

    def original(first, second, _):
        found = stored_length(first)
        seen = [(1, "LT", found or 0, 32, SLOT), (2, "EQ", found or 0, length_of, SLOT)]
        return int(found == length_of), seen

    class Texts(Chain):
        def run(self, message, block, options):
            result = super().run(message, block, options)
            return {**result, "texts": ["4"]} if "compared" in result else result

    return Texts(original, helper_wrong)


@pytest.mark.parametrize("length", [5, 31, 32, 40, 100])
def test_the_length_of_a_stored_text_is_steered(length):
    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    pairs = replay_steered(text_node(length), calls, [], ONE_CODE, OTHER_CODE)
    assert judge(pair for _, pair in pairs) == "wrong"
    (shown,) = {dict(call.stored)[SLOT] for call, pair in pairs if pair[0] != pair[1]}
    assert stored_length(int(shown, 16)) == length


def test_an_empty_slot_of_a_text_is_filled_with_a_text():
    def original(first, second, _):
        return 0, [(1, "EQ", second, 9, SECOND)]

    node = text_node(5)
    node.codes = dict.fromkeys(node.codes, original)
    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    stored = [dict(call.stored) for call, _ in replay_steered(node, calls, [], b"\x01", b"\x02")]
    assert {SLOT: word(stored_text(31)), SECOND: word(9)} in stored


def test_the_slot_of_a_text_always_says_a_length_that_solc_writes():
    for length in (0, 1, 30, 31, 32, 33, 1000):
        assert stored_length(stored_text(length)) == length
    for word_ in (64, 62 << 1, 2 * 31 + 1, 2 * 5 + 1, 2**200 + 1):
        assert stored_length(word_) is None, "reading it would panic"
    storage = {SLOT: word(stored_text(7)), SECOND: word(7)}
    compared = [(1, "GT", "7", "64", 1, STORED, ["4", 0])]
    found = other_storage(compared, storage, {SLOT})
    assert [(rank, slot[-1], int(w, 16)) for rank, slot, w in found if slot == SLOT] == [
        (0, "4", stored_text(101)),
        (1, "4", stored_text(100)),
        (2, "4", stored_text(99)),
    ]
    # Reading any text compares its length with 32, so that does not come first.
    ((rank, *_), *_) = other_storage([(1, "LT", "7", "20", 1, STORED, ["4", 0])], storage, {SLOT})
    assert rank == 1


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


def test_a_body_without_a_condition_is_steered_too(tmp_path, monkeypatch):
    # It may have lost the condition of the original code.
    db = verified_catalog(tmp_path / "v.db", [(b"\x01", [ENTRIES["owner"]], "0.4.11")])
    skeleton = Compiled(None, runtime=b"\xaa", ast=tree(function("owner", SELECTORS["owner"], 1)))
    monkeypatch.setattr(behavior_truth, "emit", lambda *_: "source")
    monkeypatch.setattr(behavior_truth, "compile_skeleton", lambda *_: skeleton)
    found = Outcome(True, "0x", [], {})
    pair = [found, found._replace(succeeded=False)]
    monkeypatch.setattr(behavior_truth, "replay_steered", lambda _, c, *__, **___: [(c[0], pair)])
    node = Node({"0x01": {}, "0xaa": {}})
    report = behavior_truth.evaluate_behavior(db, tmp_path / "evm-atlas", node)
    assert (report["wrong"], report["same"], report["conditional"]["wrong"]) == (1, 0, 0)


def test_a_node_that_cannot_trace_leaves_the_other_calls():
    calls = [Execution(9, A, OWNER, 0, bytes(36))]
    pairs = replay_steered(Chain(ended, ended, True), calls, [], ONE_CODE, OTHER_CODE)
    # It is not known where else the calls lead, and that must not look like a tested condition.
    assert [(call, pair.reason) for call, pair in pairs] == [(calls[0], "error -32000")]
